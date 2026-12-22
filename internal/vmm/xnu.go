package vmm

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/blacktop/ipsw/pkg/img4"
	"github.com/blacktop/ipsw/pkg/lzfse"
)

// XNU (iOS kernelcache) boot — "aligned physBase / real high-VA" model.
//
// The kernel is linked at high VAs (virtBase = 0xfffffff007004000+). On real
// hardware iBoot loads it at a 32MB-aligned physical DRAM base (gPhysBase),
// runs the pre-MMU code at that physical address, and the kernel builds its own
// page tables mapping virtBase -> physBase, enables the MMU, and jumps to its
// real high VAs. We reproduce that faithfully:
//
//   - Guest RAM is mapped at IPA xnuRamBase (0x7000000000), which is 32MB-
//     aligned and inside the 40-bit IPA window.
//   - physBase == xnuRamBase, so the kernel's physical load base is 32MB-
//     aligned (this is what pmap_bootstrap assumes; the earlier truncated-alias
//     model used an unaligned physBase and broke pmap).
//   - Each Mach-O segment loads at physBase + (vmaddr - virtBase); __TEXT lands
//     at physBase. Pre-MMU the guest runs at these in-window physical addresses
//     (adrp yields physBase-relative, slide = 0). Post-MMU it runs at its real
//     0xfffffff0... VAs, which the guest MMU translates back to in-window IPAs.
//   - boot_args/device-tree/etc. live above the kernel image, still physical.
const (
	xnuRamBase = 0x7000000000 // guest IPA where RAM is mapped (32MB-aligned)
	// virtBase/physBase are the WHOLE-FILESET base = the lowest segment vmaddr
	// (__PRELINK_TEXT at 0xfffffff0054c4000), NOT __TEXT. The kernel sets
	// gPhysBase = boot_args.physBase and REJECTS any PA below it (ml_static_ptovirt
	// "illegal PA" panic). Since a fileset links __PRELINK/__PLK_* below __TEXT,
	// physBase must sit at the bottom of the image so every segment's PA >=
	// gPhysBase. physBase keeps the SAME 32MB offset as virtBase (0x14c4000) —
	// the kernel floors both to 32MB and maps floored virtBase -> floored physBase,
	// so a mismatched offset would mis-map every high VA.
	xnuVirtBase = 0xfffffff0054c4000     // lowest fileset vmaddr (__PRELINK_TEXT)
	xnuPhysBase = xnuRamBase + 0x14c4000 // 0x70014c4000 (offset 0x14c4000 matches virtBase)
	// bumped 2GB->3GB. iOS 15 on 2GB is compression-heavy: the CPU-render capture buffer's pages get
	// compressed (only page 0's plaintext reaches the VMM's DRAM scan; mlock/keep_hot/gpu_add-touch all failed).
	// More RAM = less memory pressure = less aggressive compression -> the buffer stays uncompressed-resident.
	// 3GB is a real device config (iPhone7+/X), lower panic risk than 4GB. Revert to 0x84000000/0x80000000 if
	// the boot regresses (no loaded-in:SpringBoard).
	xnuRamSize = 0xC4000000 // ~3GB + headroom
	xnuMapSize = 0xC0000000 // DRAM size reported to the kernel (3GB)
	// Boot framebuffer (VMM_XNU_FB): a linear FB placed at the OLD topOfKernelData
	// (right after the CPU table, within the static boot-data region) and PROTECTED
	// by bumping topOfKernelData past it — the same guaranteed reservation the
	// kernel gives boot_args/DT (it never allocates general RAM below topOfKernelData).
	// iPhone8,4 panel is 640x1136; size 640*1136*4=0x2c5000, rounded to 4MB.
	xnuFramebufferIPA = xnuBootArgsIPA + 0x400000
	xnuFbWidth        = 640
	xnuFbHeight       = 1136
	xnuFbSize         = 0x400000
	xnuEntry          = 0xfffffff00715705c // start_first_cpu (VA)
	kBootArgsRev      = 2

	// Boot-data placements. These MUST live within the "static region"
	// [physBase, topOfKernelData) that the kernel maps linearly into kernel_pmap:
	// start_first_cpu converts the boot_args pointer to a KVA (x0 = phys +
	// virtBase - physBase) before arm_init, so BootArgs and every pointer it
	// holds (deviceTreeP, ...) are KVAs, and they must remain mapped after the
	// kernel switches from the bootstrap map to kernel_pmap. topOfKernelData is
	// physBase+0x8400000, so everything below sits at 128..132MB, contiguous and
	// under the static-region top.
	xnuBootArgsIPA   = xnuPhysBase + 0x8000000 // 128MB in
	xnuDeviceTreeIPA = xnuPhysBase + 0x8100000 // 129MB in (below topOfKernelData)
	xnuBootCpuTblIPA = xnuPhysBase + 0x8300000 // 131MB in
	xnuCatcherIPA    = xnuPhysBase + 0xc000000 // 192MB in (unused by XNU, kept for VM struct)
	// Restore ramdisk (HFSX root FS) loaded at 1GB into DRAM, reserved via the DT
	// /chosen/memory-map/RAMDisk entry and mounted as md0 (boot-arg rd=md0).
	xnuRamdiskIPA = xnuPhysBase + 0x40000000
	// FULL-OS rootfs (VMM_XNU_ROOTFS): the ~7.4GB raw APFS disk image, mapped
	// FILE-BACKED (mmap, on-demand — never resident in full) directly after the
	// anon guest RAM at xnuRamBase+xnuRamSize, and exposed as md0 the same way the
	// ramdisk is. dram-size / boot_args memSize are extended to cover it so it lands
	// in the kernel's physical aperture (ml_static_ptovirt), and it is reserved via
	// /chosen/memory-map/RAMDisk so the kernel doesn't hand it out as general RAM.
	xnuRootfsIPA = xnuRamBase + xnuRamSize // 0x7084000000, contiguous after DRAM
	// Static trust cache (covers the restore ramdisk's adhoc-signed binaries, incl.
	// launchd), reserved via /chosen/memory-map/TrustCache. The kernel's static-TC
	// loader (SecureDTGetProperty("TrustCache")) reads the raw trust cache from here
	// so AMFI accepts launchd's cdhash. (iBoot normally unwraps the .im4p and hands
	// the kernel this raw blob.) MUST live BELOW topOfKernelData (physBase+0x8400000)
	// — the loader runs after the switch to kernel_pmap, which only maps the kernel
	// data region; a high placement (e.g. by the ramdisk at 1GB) faults unmapped.
	// Slotted between the device tree (0x8100000) and the boot CPU table (0x8300000).
	xnuTrustCacheIPA = xnuPhysBase + 0x8200000
)

// Apple S5L UART (Samsung S3C6400-derived), base from the device tree. The XNU
// serial console (serial_init / uart_putc) drives it; emulating it streams the
// boot banner to stdout.
const (
	s5lUartBase = 0x20a0c0000
	s5lUartSize = 0x1000
	// Register offsets.
	s5lUCON    = 0x04
	s5lUTRSTAT = 0x10 // bit0 RX ready, bit1 TX buf empty, bit2 transmitter idle
	s5lUFSTAT  = 0x18 // FIFO fill counts
	s5lUTXH    = 0x20 // transmit holding
	s5lURXH    = 0x24 // receive holding
)

// SoC peripheral MMIO window. The A9 (s8000) maps its on-chip devices (AIC,
// PMGR, timers, GPIO, ...) in the 0x2_0000_0000 range. We back the whole window
// with a permissive stub (reads 0, writes dropped) so driver bring-up proceeds;
// devices that need real behaviour (the UART) are handled before the stub.
const (
	socMmioBase = 0x200000000
	socMmioSize = 0x20000000 // 0x200000000 .. 0x220000000
)

type sensorOffCtr struct {
	mu  sync.Mutex
	n   int
	val func() uint64
}

type s5lUart struct {
	out       *os.File
	mu        sync.Mutex
	rx        []byte
	reg       [0x40]uint32 // backing store so serial_init's write-then-readback detection passes
	line      []byte       // current output line (for phase detection)
	phase     *int32       // set to 1 (atomically) when a marker line is seen (diagnostics)
	panic     *int32       // set to 1 once the panic's fp has been parsed and is ready to walk
	panicFP   *uint64      // parsed "fp:  0x..." value from the panic register dump
	sensorOff *sensorOffCtr
}

func (u *s5lUart) pushRX(b byte) { u.mu.Lock(); u.rx = append(u.rx, b); u.mu.Unlock() }

func (u *s5lUart) read(off uint64) uint32 {
	switch off {
	case s5lUTRSTAT:
		u.mu.Lock()
		st := uint32(0x06) // TX buffer empty + transmitter idle, always ready
		if len(u.rx) > 0 {
			st |= 1 // RX data ready
		}
		u.mu.Unlock()
		return st
	case s5lUFSTAT:
		return 0 // both FIFOs empty (TX/RX counts 0)
	case s5lURXH:
		u.mu.Lock()
		var b byte
		if len(u.rx) > 0 {
			b = u.rx[0]
			u.rx = u.rx[1:]
		}
		u.mu.Unlock()
		return uint32(b)
	default:
		// Control/config registers (ULCON/UCON/UFCON/UMCON/UBRDIV/...) read back
		// what was written, so the driver's probe/readback verification succeeds.
		if off < uint64(len(u.reg))*4 {
			return u.reg[off/4]
		}
		return 0
	}
}

func (u *s5lUart) write(off uint64, val uint32) {
	if off == s5lUTXH {
		b := byte(val)
		u.out.Write([]byte{b})
		if u.phase != nil {
			if b == '\n' {
				if bytes.Contains(u.line, []byte("L2TP")) || bytes.Contains(u.line, []byte("launchd")) || bytes.Contains(u.line, []byte("adhoc")) {
					atomic.StoreInt32(u.phase, 1)
				}
				// Count the temp-sensor timeout spam per rotation window so a
				// single VMM_SOC_SENSOR_ROT boot shows which stable value stops
				// the sensor poll (the driver's "sensor off" line per timeout).
				if u.sensorOff != nil && bytes.Contains(u.line, []byte("sensor off")) {
					u.sensorOff.mu.Lock()
					u.sensorOff.n++
					n := u.sensorOff.n
					u.sensorOff.mu.Unlock()
					if n%10 == 1 || n <= 3 {
						val := u.sensorOff.val()
						log.Printf("xnu: SENSOR-OFF #%d (current rot value=0x%x)", n, val)
					}
				}
				// Parse "fp:  0x..." straight out of XNU's own printed register dump
				// (reliable — it's the ORIGINAL fault's fp, unlike sampling live vcpu
				// registers later, which by then reflect panic()'s own printf call
				// frame, not the faulting code's). Once parsed, signal readiness so the
				// vmm can walk the chain from guest RAM (register state doesn't matter,
				// only the address + RAM content, both stable across the panic spin).
				if u.panicFP != nil && u.panic != nil {
					if idx := bytes.Index(u.line, []byte("fp:")); idx >= 0 {
						rest := bytes.TrimLeft(u.line[idx+3:], " \t")
						end := 0
						for end < len(rest) && rest[end] != ' ' && rest[end] != '\t' {
							end++
						}
						if v, err := strconv.ParseUint(strings.TrimPrefix(string(rest[:end]), "0x"), 16, 64); err == nil && v != 0 {
							atomic.StoreUint64(u.panicFP, v)
							atomic.StoreInt32(u.panic, 1)
						}
					}
				}
				u.line = u.line[:0]
			} else if len(u.line) < 256 {
				u.line = append(u.line, b)
			}
		}
		return
	}
	if off < uint64(len(u.reg))*4 {
		u.reg[off/4] = val
	}
}

// sepTraceOrig maps a cold-patched (hvc) RTKit trace PC to its original instruction,
// so the HVC handler can emulate it and continue. Populated by VMM_SEP_TRACE in BootXNU.
var sepTraceOrig = map[uint64]uint32{}

// patchDriverAsserts neutralises fatal bring-up assertions in IOKit platform
// drivers whose SoC/DT config we don't fully model yet.
func patchDriverAsserts(ram []byte) {
	type patch struct {
		va   uint64
		orig uint32
		repl uint32
		what string
	}
	// AppleS8000PMGR::initDriver REQUIRE _pllFrequencies[0]/[1]. These come from a
	// virtual getPLLFrequency(index) that walks the S8000 clock tree (mux/divider
	// regs at 0x20e080xxx, PLL config at 0x210280xxx) — a whole SoC clock subsystem
	// we don't model. getPLLFrequency is a pure query, so replace the two call
	// sites with an injected constant (1.2 GHz = 0x47868c00) so init proceeds:
	//   ldr x8,[vt+0x550]; movz w1,#i; blr x8  ==>  ... movz w0,#0x8c00; movk w0,#0x4786,lsl16
	patches := []patch{
		{0xfffffff005fad44c, 0x52800001, 0x52918000, "PMGR pll[0] movz"},
		{0xfffffff005fad450, 0xd63f0100, 0x72a8f0c0, "PMGR pll[0] movk"},
		{0xfffffff005fad470, 0x52800021, 0x52918000, "PMGR pll[1] movz"},
		{0xfffffff005fad474, 0xd63f0100, 0x72a8f0c0, "PMGR pll[1] movk"},
		// ApplePMGR::waitReg32 polls (reg & mask)==expected, spinning ~192k times
		// then panicking. We model SoC registers as an ack'ing register file but
		// can't know each call's expected value; make the success branch (b.eq
		// after the compare) unconditional so the wait returns on the first read.
		{0xfffffff005f8f5d8, 0x54000240, 0x14000012, "PMGR waitReg32 -> success"},
		// bsd_init -> IOSecureBSDRoot(rootdevice) blocks forever in
		// pe->callPlatformFunction("SecureRoot", false, rootName, ...): the S8000
		// platform expert's SecureRoot handler coordinates locking the root device
		// through the SEP / effaceable storage, hardware we don't emulate, so it
		// never completes. bsd_init IGNORES IOSecureBSDRoot's return value (no
		// cbz/panic on it), and securing the root is meaningless on a research VM
		// booted with AMFI/codesign disabled, so no-op the function: mov w0,#0; ret.
		// (Diagnosed by spin-bisecting bsd_init: mount loop exits with
		// vfs_mountroot()==0, then the thread parks inside IOSecureBSDRoot's
		// callPlatformFunction; dispatch string "SecureRoot" confirms the handler.)
		{0xfffffff00777a744, 0xa9bd57f6, 0x52800000, "IOSecureBSDRoot no-op: mov w0,#0"},
		{0xfffffff00777a748, 0xa9014ff4, 0xd65f03c0, "IOSecureBSDRoot no-op: ret"},
	}
	if os.Getenv("VMM_SEP_BYPASS") != "" {
		// SEP-dependency bypass (the SEP can't boot — needs real SEPOS firmware).
		// keybagd's IOServiceOpen(AppleKeyStore) hangs at the AppleKeyStore kext call
		// @0x670234c (blr x8 -> the SEP endpoint send-and-wait, IOCommandGate 0x7727db0),
		// and the return site @0x6702350 does NOT check the result. NOP the call so the open
		// proceeds without the SEP -> keybagd finishes init -> serves usermanagerd.xpc ->
		// containermanagerd persona fetch returns -> unblocks the container/display chain.
		patches = append(patches, patch{0xfffffff00670234c, 0xd63f0100, 0xd503201f, "AppleKeyStore SEP-call NOP (keybagd bypass)"})
	}
	if os.Getenv("VMM_AKS_KEYBAG_STUB") != "" {
		// keybagd HOSTS com.apple.mobile.usermanagerd.synchronous.xpc (the service
		// containermanager→backboardd→SpringBoard block on for pixels). keybagd's keybag/
		// UserManager init calls IOConnectCallMethod(AppleKeyStore, sel 0) → kernel
		// AppleKeyStoreUserClient::externalMethod → the SEP request wrapper @0x6707798.
		// At 0x670785c `blr x8` invokes the SEP endpoint op ([x22+0x110]→vtable+0xe8), which
		// returns e00002d8 (kIOReturnNotReady — no real SEP); 0x6707860 `mov x21,x0` captures
		// that failure and the wrapper returns it → keybagd's UserManager never wires up.
		// Force the wrapper to report SUCCESS: mov x21,x0 → mov x21,#0. The real blr still
		// runs (no behavioural change / no new derefs), only the returned status is overridden.
		// Single choke-point for every op routed through the wrapper. (Fork RE, patch A.)
		patches = append(patches, patch{0xfffffff006707860, 0xaa0003f5, 0xd2800015, "SEP req wrapper -> force success (keybag sel0)"})
	}
	if os.Getenv("VMM_SEP_GATE") != "" {
		// EXPERIMENTS (off by default; they crash — the RTKit boot state machine is
		// interdependent and won't be driven by patching individual gates). Kept for the
		// record: (a) re-point RTKit power-state w1==2 -> the w1==1 (state=4/HELLO-ready)
		// case; (b) force the HELLO state-gate b.eq unconditional. Neither yields HELLO_ACK
		// alone — the AP's RTKit init must genuinely progress (faithful emulation needed).
		patches = append(patches, patch{0xfffffff005530f3c, 0x3d54004b, 0x3d00004b, "SEP RTKit pwr2->state4 (exp)"})
		// (experiment, off by default) force the RTKit HELLO state-gate b.eq unconditional.
		// Insufficient on its own: the RTKit endpoint sub-object must be initialized too, so
		// forcing the HELLO out of order derefs a not-ready object. Kept behind its own flag.
		patches = append(patches, patch{0xfffffff005c88730, 0x54000060, 0x14000003, "SEP RTKit HELLO gate -> always process"})
	}
	// The faithful PMGR (pmgr.go) models the PS power-state register file faithfully (power
	// domains on/off/clock-gate converge for real). The clock-gen sub-block (getPLLFrequency's
	// clock-tree walk + the PLL lock/status waitReg32 polls) is coupled: the 4 "PMGR pll[...]"
	// constants AND "PMGR waitReg32 -> success" all paper over it, so they retire together only
	// once pmgr.go seeds the exact PLL/divider/mux registers + models the lock bit. Until then,
	// VMM_XNU_PMGR arms the faithful PS model with those 5 patches KEPT as a clock-gen backstop;
	// VMM_XNU_PMGR_PLL drops all 5 (the full retirement, once the PLL seed table is wired in).
	if os.Getenv("VMM_XNU_PMGR_PLL") != "" {
		kept := patches[:0]
		for _, p := range patches {
			if len(p.what) >= 4 && p.what[:4] == "PMGR" {
				log.Printf("xnu: PMGR patch %q dropped (faithful pmgr.go handles it)", p.what)
				continue
			}
			kept = append(kept, p)
		}
		patches = kept
	}
	for _, p := range patches {
		off := vaOff(p.va)
		if off+4 > uint64(len(ram)) {
			continue
		}
		cur := binary.LittleEndian.Uint32(ram[off:])
		if cur != p.orig {
			log.Printf("xnu: drv-patch %s: unexpected word 0x%08x at 0x%x (want 0x%08x), skipping", p.what, cur, p.va, p.orig)
			continue
		}
		binary.LittleEndian.PutUint32(ram[off:], p.repl)
		log.Printf("xnu: drv-patch %s @0x%x: 0x%08x -> 0x%08x", p.what, p.va, p.orig, p.repl)
	}
}

// vaToIPA maps a kernel VA to its guest-physical (IPA) load address.
func vaToIPA(va uint64) uint64 { return xnuPhysBase + (va - xnuVirtBase) }

// vaOff returns the offset into the RAM mmap for a kernel VA.
func vaOff(va uint64) uint64 { return vaToIPA(va) - xnuRamBase }

// ipaToVA maps a guest-physical (physBase-relative) IPA to its kernel VA.
func ipaToVA(ipa uint64) uint64 { return xnuVirtBase + (ipa - xnuPhysBase) }

// loadDeviceTree finds the Apple DeviceTree image next to the kernelcache
// (../devicetree/DeviceTree.*.im4p), strips the IMG4/im4p ASN.1 wrapper, LZFSE-
// decompresses the payload if needed, and returns the raw flattened device
// tree (Apple's node/property format). The flattened DT is self-contained (no
// internal pointers), so it can be loaded verbatim into guest RAM.
func loadDeviceTree(kcPath string) ([]byte, error) {
	dir := filepath.Join(filepath.Dir(filepath.Dir(kcPath)), "devicetree")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("devicetree dir: %w", err)
	}
	var pick string
	for _, e := range entries {
		n := e.Name()
		if filepath.Ext(n) == ".im4p" && len(n) >= 10 && n[:10] == "DeviceTree" {
			if pick == "" || bytes.Contains([]byte(n), []byte("n69uap")) {
				pick = n
			}
		}
	}
	if pick == "" {
		return nil, fmt.Errorf("no DeviceTree*.im4p in %s", dir)
	}
	data, err := os.ReadFile(filepath.Join(dir, pick))
	if err != nil {
		return nil, err
	}
	p, err := img4.ParsePayload(data)
	if err != nil {
		return nil, fmt.Errorf("parse im4p %s: %w", pick, err)
	}
	raw := p.Data
	if len(raw) >= 4 && bytes.Equal(raw[:4], []byte("bvx2")) {
		raw, err = lzfse.NewDecoder(p.Data).DecodeBuffer()
		if err != nil {
			return nil, fmt.Errorf("lzfse decompress DT: %w", err)
		}
	}
	log.Printf("xnu: loaded device tree %s (%d bytes)", pick, len(raw))
	return raw, nil
}

// loadRamdisk reads the restore ramdisk (extracted HFSX image) sitting next to
// the extraction root (../../ramdisk.dmg relative to the kernelcache), if present.
func loadRamdisk(kcPath string) ([]byte, error) {
	p := filepath.Join(filepath.Dir(filepath.Dir(kcPath)), "ramdisk.dmg")
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	log.Printf("xnu: loaded ramdisk %s (%d bytes)", p, len(data))
	return data, nil
}

// loadTrustCache reads the raw static trust cache (im4p already stripped) sitting
// next to the extraction root (../trustcache.bin relative to the kernelcache), if
// present. It covers the restore ramdisk's adhoc-signed binaries so AMFI accepts
// them without codesign enforcement being globally disabled.
func loadTrustCache(kcPath string) ([]byte, error) {
	p := filepath.Join(filepath.Dir(filepath.Dir(kcPath)), "trustcache.bin")
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	log.Printf("xnu: loaded trust cache %s (%d bytes)", p, len(data))
	return data, nil
}

// dtWalk walks a flattened Apple device tree in place, calling fn for every
// property with its name and slices into its length field and value bytes.
// Format: node = {u32 nProps; u32 nChildren; nProps x [char name[32]; u32 len;
// byte val[len] padded to 4]; nChildren x node}.
func dtWalk(buf []byte, fn func(name string, lenField, val []byte)) {
	var walk func(off int) int
	walk = func(off int) int {
		if off+8 > len(buf) {
			return -1
		}
		nProps := binary.LittleEndian.Uint32(buf[off : off+4])
		nChildren := binary.LittleEndian.Uint32(buf[off+4 : off+8])
		off += 8
		for i := uint32(0); i < nProps; i++ {
			if off+36 > len(buf) {
				return -1
			}
			name := string(bytes.TrimRight(buf[off:off+32], "\x00"))
			lenField := buf[off+32 : off+36]
			l := binary.LittleEndian.Uint32(lenField) & 0x7fffffff
			off += 36
			if off+int(l) > len(buf) {
				return -1
			}
			fn(name, lenField, buf[off:off+int(l)])
			off += (int(l) + 3) &^ 3
		}
		for i := uint32(0); i < nChildren; i++ {
			off = walk(off)
			if off < 0 {
				return -1
			}
		}
		return off
	}
	walk(0)
}

// patchDeviceTree applies the runtime fixups iBoot normally makes: clears iBoot
// placeholder flags (high bit of property length), fills the generic-timer
// frequency (A9 = 24 MHz), and seeds a non-zero random-seed for boot_entropy.
func patchDeviceTree(buf []byte) {
	const timebaseHz = 24000000
	freqs, flags := 0, 0
	dtWalk(buf, func(name string, lenField, val []byte) {
		if binary.LittleEndian.Uint32(lenField)&0x80000000 != 0 {
			binary.LittleEndian.PutUint32(lenField, binary.LittleEndian.Uint32(lenField)&0x7fffffff)
			flags++
		}
		if name == "name" && os.Getenv("VMM_DT_NAMES") != "" {
			log.Printf("xnu: DT node %q", string(bytes.TrimRight(val, "\x00")))
		}
		switch name {
		case "timebase-frequency", "clock-frequency", "fixed-frequency":
			if len(val) >= 4 {
				binary.LittleEndian.PutUint32(val[:4], timebaseHz)
				freqs++
			}
		case "random-seed":
			for i := range val {
				val[i] = byte(0x9e*(i+1) + 0x3b)
			}
		case "debug-enabled":
			if len(val) >= 4 {
				binary.LittleEndian.PutUint32(val[:4], 1) // enable serial console / debugger
			}
		case "nvram-proxy-data":
			// iBoot fills this with the real NVRAM image; the static DT ships it
			// zeroed, so IODTNVRAM's proxy init rejects it (bad magic) and the NVRAM
			// service never publishes — which blocks bsd_init/AMFI in
			// IOService::waitForService. Write a valid but empty NVRAM proxy header
			// (format from IODTNVRAM init at 0x74b938): [0]=magic 0x4e565633,
			// [4]=total length (must equal the property length), [0xe]=version 1,
			// [0x10]=system-partition size (0), [0x14]=0x18+common-size (0x18 => 0).
			if len(val) >= 0x18 {
				for i := range val {
					val[i] = 0
				}
				binary.LittleEndian.PutUint32(val[0x00:], 0x4e565633)
				binary.LittleEndian.PutUint32(val[0x04:], uint32(len(val)))
				val[0x0e] = 1
				binary.LittleEndian.PutUint32(val[0x10:], 0)
				binary.LittleEndian.PutUint32(val[0x14:], 0x18)
				log.Printf("xnu: nvram-proxy-data seeded (valid empty NVRAM, %d bytes)", len(val))
			}
		case "nvram-bank-size":
			if len(val) >= 4 {
				binary.LittleEndian.PutUint32(val[:4], 0x2000) // 8KB bank
			}
		case "chip-id":
			// iBoot fills chip-id from the SoC; the static DT ships it zeroed, so
			// AppleSEPManager (SEPROMPanicBuffer) REQUIREs a non-zero _chip_id and
			// panics. S8000 (A9) chip-id = 0x8000.
			if len(val) >= 4 && binary.LittleEndian.Uint32(val[:4]) == 0 {
				binary.LittleEndian.PutUint32(val[:4], 0x8000)
				log.Printf("xnu: chip-id seeded 0x8000 (S8000)")
			}
		}
		if os.Getenv("VMM_DVFS_LOG") != "" {
			ln := strings.ToLower(name)
			if strings.Contains(ln, "state") || strings.Contains(ln, "volt") || strings.Contains(ln, "freq") || strings.Contains(ln, "perf") || strings.Contains(ln, "p-state") {
				b0 := uint32(0)
				if len(val) >= 4 {
					b0 = binary.LittleEndian.Uint32(val[:4])
				}
				log.Printf("xnu: DVFS-prop %q len=%d first=0x%x", name, len(val), b0)
			}
		}
		switch name {
		case "voltage-states0", "voltage-states1", "voltage-states2", "voltage-states5", "perf-states":
			// CPU/GPU DVFS tables: {u32 frequency(Hz), u32 voltage(mV)} pairs that
			// iBoot fills from SoC fuses at runtime; the static DT ships them zeroed,
			// so ApplePMGR sees 0 states and panics. Populate a plausible monotonic
			// A9 (s8000) DVFS ladder so the state count/index checks pass.
			freqs := []uint32{396000000, 600000000, 840000000, 1080000000, 1320000000, 1512000000, 1680000000, 1848000000}
			volts := []uint32{800, 850, 900, 950, 1000, 1050, 1100, 1150}
			for i := 0; i+8 <= len(val); i += 8 {
				s := i / 8
				if s >= len(freqs) {
					s = len(freqs) - 1
				}
				binary.LittleEndian.PutUint32(val[i:i+4], freqs[s])
				binary.LittleEndian.PutUint32(val[i+4:i+8], volts[s])
			}
		}
	})
	log.Printf("xnu: device-tree patched (%d placeholder flags cleared, %d freq props)", flags, freqs)
}

// dtFindNode returns (headerOffset, propsEndOffset) of the first node whose
// "name" property equals wantName, or (-1,-1). propsEndOffset is the byte offset
// just after the node's last property (i.e. before its first child) — the safe
// insertion point for new properties.
func dtFindNode(buf []byte, wantName string) (int, int) {
	var find func(off int) (int, int, int) // (hdr, propsEnd, next)
	find = func(off int) (int, int, int) {
		hdr := off
		nProps := binary.LittleEndian.Uint32(buf[off:])
		nCh := binary.LittleEndian.Uint32(buf[off+4:])
		off += 8
		match := false
		for i := uint32(0); i < nProps; i++ {
			name := string(bytes.TrimRight(buf[off:off+32], "\x00"))
			l := int(binary.LittleEndian.Uint32(buf[off+32:off+36]) & 0x7fffffff)
			val := buf[off+36 : off+36+l]
			if name == "name" && string(bytes.TrimRight(val, "\x00")) == wantName {
				match = true
			}
			off += 36 + ((l + 3) &^ 3)
		}
		propsEnd := off
		if match {
			return hdr, propsEnd, off
		}
		for i := uint32(0); i < nCh; i++ {
			h, pe, n := find(off)
			if h >= 0 {
				return h, pe, n
			}
			off = n
		}
		return -1, -1, off
	}
	h, pe, _ := find(0)
	return h, pe
}

// dtNodeEnd returns the offset just past the node at off (skipping its props and
// all descendant children) — i.e. the node's full serialized extent.
func dtNodeEnd(buf []byte, off int) int {
	nProps := binary.LittleEndian.Uint32(buf[off : off+4])
	nCh := binary.LittleEndian.Uint32(buf[off+4 : off+8])
	off += 8
	for i := uint32(0); i < nProps; i++ {
		l := int(binary.LittleEndian.Uint32(buf[off+32:off+36]) & 0x7fffffff)
		off += 36 + ((l + 3) &^ 3)
	}
	for i := uint32(0); i < nCh; i++ {
		off = dtNodeEnd(buf, off)
	}
	return off
}

// dtPruneNodes rebuilds the flattened DeviceTree, dropping every subtree whose
// "name" property is in skip (and decrementing each parent's child count). Used to
// excise the real NVMe/PCIe storage controllers (apcie, s3e, dart-apcie*, nvme-mmu0,
// ...) so their drivers never probe — the rootfs is md0 (a VMM RAM disk), and probing
// the absent controllers reads garbage from the stubbed MMIO and crashes.
func dtPruneNodes(buf []byte, skip map[string]bool) []byte {
	var rebuild func(off int) ([]byte, int)
	rebuild = func(off int) ([]byte, int) {
		start := off
		nProps := binary.LittleEndian.Uint32(buf[off:])
		nCh := binary.LittleEndian.Uint32(buf[off+4:])
		p := off + 8
		name := ""
		for i := uint32(0); i < nProps; i++ {
			pn := string(bytes.TrimRight(buf[p:p+32], "\x00"))
			l := int(binary.LittleEndian.Uint32(buf[p+32:p+36]) & 0x7fffffff)
			if pn == "name" {
				name = string(bytes.TrimRight(buf[p+36:p+36+l], "\x00"))
			}
			p += 36 + ((l + 3) &^ 3)
		}
		propsEnd := p
		if skip[name] {
			return nil, dtNodeEnd(buf, start)
		}
		var childBytes []byte
		kept := uint32(0)
		for i := uint32(0); i < nCh; i++ {
			cb, next := rebuild(p)
			if cb != nil {
				childBytes = append(childBytes, cb...)
				kept++
			}
			p = next
		}
		out := make([]byte, 0, (propsEnd-start)+len(childBytes))
		out = append(out, buf[start:propsEnd]...)
		binary.LittleEndian.PutUint32(out[4:], kept)
		out = append(out, childBytes...)
		return out, p
	}
	newBuf, _ := rebuild(0)
	log.Printf("xnu: DT pruned storage nodes %v (%d -> %d bytes)", keysOf(skip), len(buf), len(newBuf))
	return newBuf
}

func keysOf(m map[string]bool) []string {
	var k []string
	for s := range m {
		k = append(k, s)
	}
	return k
}

// dtRemoveCpu1 excises the /cpus/cpu1 node from the flattened DeviceTree and
// decrements /cpus's child count, so XNU registers a SINGLE processor. The A9 is
// dual-core but the VMM runs one vCPU with no Apple secondary-CPU bringup; leaving
// cpu1 in the DT makes XNU schedule threads onto a phantom CPU1 that never runs
// (the launchd EL0 thread ends up runnable-but-never-scheduled). Returns the
// shrunk buffer (unchanged if the nodes aren't found).
func dtRemoveCpu1(buf []byte) []byte {
	cpusHdr, _ := dtFindNode(buf, "cpus")
	if cpusHdr < 0 {
		log.Printf("xnu: 1CPU WARNING /cpus node not found; DT unchanged")
		return buf
	}
	// Iterate /cpus children, find the one whose "name" == "cpu1".
	nCh := binary.LittleEndian.Uint32(buf[cpusHdr+4 : cpusHdr+8])
	// skip /cpus own props to reach its first child.
	off := cpusHdr + 8
	nProps := binary.LittleEndian.Uint32(buf[cpusHdr : cpusHdr+4])
	for i := uint32(0); i < nProps; i++ {
		l := int(binary.LittleEndian.Uint32(buf[off+32:off+36]) & 0x7fffffff)
		off += 36 + ((l + 3) &^ 3)
	}
	for i := uint32(0); i < nCh; i++ {
		childHdr := off
		childEnd := dtNodeEnd(buf, childHdr)
		// read this child's "name" property.
		name := ""
		p := childHdr + 8
		cP := binary.LittleEndian.Uint32(buf[childHdr : childHdr+4])
		for j := uint32(0); j < cP; j++ {
			pn := string(bytes.TrimRight(buf[p:p+32], "\x00"))
			l := int(binary.LittleEndian.Uint32(buf[p+32:p+36]) & 0x7fffffff)
			if pn == "name" {
				name = string(bytes.TrimRight(buf[p+36:p+36+l], "\x00"))
			}
			p += 36 + ((l + 3) &^ 3)
		}
		if name == "cpu1" {
			out := make([]byte, 0, len(buf)-(childEnd-childHdr))
			out = append(out, buf[:childHdr]...)
			out = append(out, buf[childEnd:]...)
			binary.LittleEndian.PutUint32(out[cpusHdr+4:], nCh-1) // /cpus nChildren--
			log.Printf("xnu: 1CPU excised /cpus/cpu1 (%d bytes), /cpus nChildren %d->%d, DT %d->%d",
				childEnd-childHdr, nCh, nCh-1, len(buf), len(out))
			return out
		}
		off = childEnd
	}
	log.Printf("xnu: 1CPU WARNING /cpus/cpu1 not found among %d children; DT unchanged", nCh)
	return buf
}

// dtProp builds one flattened property: name[32] + u32 len + value (padded to 4).
func dtProp(name string, val []byte) []byte {
	b := make([]byte, 36+((len(val)+3)&^3))
	copy(b[:32], name)
	binary.LittleEndian.PutUint32(b[32:36], uint32(len(val)))
	copy(b[36:], val)
	return b
}

// dtAddNodeProps splices property records into the named node (found via its
// "name" property) and bumps that node's nProps count. Returns the grown buffer.
func dtAddNodeProps(buf []byte, node string, props [][]byte) []byte {
	hdr, at := dtFindNode(buf, node)
	if hdr < 0 {
		log.Printf("xnu: WARNING DT node %q not found; cannot add %d props", node, len(props))
		return buf
	}
	var ins []byte
	for _, p := range props {
		ins = append(ins, p...)
	}
	out := make([]byte, 0, len(buf)+len(ins))
	out = append(out, buf[:at]...)
	out = append(out, ins...)
	out = append(out, buf[at:]...)
	binary.LittleEndian.PutUint32(out[hdr:], binary.LittleEndian.Uint32(out[hdr:])+uint32(len(props)))
	log.Printf("xnu: DT added %d props to %q, size %d->%d", len(props), node, len(buf), len(out))
	return out
}

func dtU64(v uint64) []byte { b := make([]byte, 8); binary.LittleEndian.PutUint64(b, v); return b }

// dtAddChosenProps injects the iBoot-supplied properties the kernel requires but
// that are absent from the static DeviceTree: /chosen's dram-base/dram-size (both
// u64), without which arm_init panics.
func dtAddChosenProps(buf []byte, dramSize uint64) []byte {
	return dtAddNodeProps(buf, "chosen", [][]byte{
		dtProp("dram-base", dtU64(uint64(xnuRamBase))),
		dtProp("dram-size", dtU64(dramSize)),
	})
}

// dtAddRamdisk adds /chosen/memory-map/RAMDisk = {u64 paddr, u64 size}, the entry
// iBoot writes so the kernel's memory-disk driver can expose the loaded ramdisk
// as md0 (with boot-arg rd=md0). This also reserves the region from the VM map.
func dtAddRamdisk(buf []byte, paddr, size uint64) []byte {
	val := append(dtU64(paddr), dtU64(size)...)
	return dtAddNodeProps(buf, "memory-map", [][]byte{dtProp("RAMDisk", val)})
}

// dtAddTrustCache adds /chosen/memory-map/TrustCache = {u64 paddr, u64 size}. The
// kernel's static trust-cache loader looks this entry up (SecureDTLookupEntry +
// SecureDTGetProperty("TrustCache")) and parses the raw trust cache at paddr.
func dtAddTrustCache(buf []byte, paddr, size uint64) []byte {
	val := append(dtU64(paddr), dtU64(size)...)
	return dtAddNodeProps(buf, "memory-map", [][]byte{dtProp("TrustCache", val)})
}

// dtAddFramebuffer reserves the boot framebuffer region via a /chosen/memory-map
// entry so the kernel carves it out of usable DRAM (won't allocate over the pixels
// boot_args.Video points the PE console at). iBoot uses the name "vram" for it.
func dtAddFramebuffer(buf []byte, paddr, size uint64) []byte {
	val := append(dtU64(paddr), dtU64(size)...)
	return dtAddNodeProps(buf, "memory-map", [][]byte{dtProp("vram", val)})
}

// vramCarveSize is the display carveout iBoot would reserve for the display (IOSurface's
// "vram"/"PurpleGfxMem" region, see IOSurfaceRoot::start). With VMM_XNU_VRAM_MB the protected boot
// framebuffer region grows into a carveout of that many MiB (the boot console FB stays at its start,
// as iBoot places the logo FB inside the carveout); otherwise it is just the boot FB.
func vramCarveSize() uint64 {
	if v, err := strconv.Atoi(os.Getenv("VMM_XNU_VRAM_MB")); err == nil && v > 0 {
		return uint64(v) << 20
	}
	return xnuFbSize
}

// dtSetNodeProp replaces (or adds) property prop on the node named node with val. The flattened
// DeviceTree has no absolute offsets, so a re-sized property record is spliced in place.
func dtSetNodeProp(buf []byte, node, prop string, val []byte) []byte {
	hdr, _ := dtFindNode(buf, node)
	if hdr < 0 {
		log.Printf("xnu: WARNING DT node %q not found; cannot set %q", node, prop)
		return buf
	}
	nProps := binary.LittleEndian.Uint32(buf[hdr:])
	off := hdr + 8
	for i := uint32(0); i < nProps; i++ {
		name := string(bytes.TrimRight(buf[off:off+32], "\x00"))
		raw := binary.LittleEndian.Uint32(buf[off+32 : off+36])
		l := int(raw & 0x7fffffff)
		end := off + 36 + ((l + 3) &^ 3)
		if name == prop {
			log.Printf("xnu: DT %s/%s was len=%d (placeholder=%v) val=%x -> %x", node, prop, l, raw&0x80000000 != 0, buf[off+36:off+36+l], val)
			out := make([]byte, 0, len(buf)+len(val))
			out = append(out, buf[:off]...)
			out = append(out, dtProp(prop, val)...)
			out = append(out, buf[end:]...)
			return out
		}
		off = end
	}
	return dtAddNodeProps(buf, node, [][]byte{dtProp(prop, val)})
}

// dtAddDispTimingInfo injects disp0/display-timing-info — the panel-timing blob
// AppleMobileADBE0::startWithIBoot() reads via readDataInEDT (an array of uint32).
// iBoot normally supplies it; without it the ADBE driver logs "timings have not
// been set nor given in EDT" and "APPLE CLCD DRIVER DIDN'T LOAD". First empirical
// guess (640x1136@60), refined against the driver's KLOG reaction. Override the
// values via VMM_XNU_DISP_TIMING (comma-separated u32 decimals) for fast iteration.
func dtAddDispTimingInfo(buf []byte) []byte {
	// AppleMobileADBE0::startWithIBoot reads EXACTLY 8 u32 (readDataInEDT len=8, RE'd
	// via tools/kextre.py @0x5f0c8c0). u32[0]->this+0xfc0, u32[4]->this+0xfc4 (width/
	// height). First 8-u32 guess for 640x1136; iterate values via VMM_XNU_DISP_TIMING.
	vals := []uint32{
		640,   // [0] -> +0xfc0 (width)
		1136,  // [1]
		16, 8, // [2],[3] h porches
		1136, // [4] -> +0xfc4 (height)
		640,  // [5]
		4, 2, // [6],[7] v porches
	}
	if s := os.Getenv("VMM_XNU_DISP_TIMING"); s != "" {
		var out []uint32
		for _, p := range strings.Split(s, ",") {
			if n, err := strconv.ParseUint(strings.TrimSpace(p), 10, 32); err == nil {
				out = append(out, uint32(n))
			}
		}
		if len(out) > 0 {
			vals = out
		}
	}
	blob := make([]byte, len(vals)*4)
	for i, v := range vals {
		binary.LittleEndian.PutUint32(blob[i*4:], v)
	}
	// Inject on disp0 (the ADBE provider) AND /chosen (where the other display-*
	// props live) — the driver's readDataInEDT node is ambiguous; try both.
	buf = dtAddNodeProps(buf, "disp0", [][]byte{dtProp("display-timing-info", blob)})
	buf = dtAddNodeProps(buf, "chosen", [][]byte{dtProp("display-timing-info", blob)})
	return buf
}

// xnuRootfsBlocks is the true 512-byte block count of the full-OS rootfs served
// as md0 (VMM_XNU_ROOTFS). The sampler's MD0FIX uses it to repair XNU's 32-bit
// truncation of the memory-disk size. Zero unless a rootfs is being served.
var xnuRootfsBlocks uint64

// xnuRootfsMem is the file-backed mmap serving md0 (MAP_PRIVATE, so guest writes
// land here as COW). Exposed so the read handler can check whether the guest has
// overwritten the beyond-4GB region (launchd's data) after a truncated reservation.
var xnuRootfsMem []byte
var xnuRootfsBytes uint64

// VMM_XNU_VARDISK: a second ramdisk (md1) serving a writable /var (a bare HFS+ image).
// xnuVarDiskIPA = where var.raw is mapped in guest phys (right after the rootfs);
// xnuVarDiskPages = its size in 4KB pages (the mdevadd nblk arg); xnuVarDiskOrigInsn =
// the saved original instruction at IOFindBSDRoot's md0-mdevadd return (0x7779bc4), which
// the sampler restores after injecting the second mdevadd that creates /dev/md1.
var xnuVarDiskIPA uint64
var xnuVarDiskPages uint64
var xnuVarDiskOrigInsn uint32
var xnuMountOrigInsn uint32 // saved insn at load_init_program (0x758ef90), restored after the md1 kernel_mount injection

// parseShimMacho reads the Mach-O at mem[s:] and returns its LC_ID_DYLIB install name
// and total logical file size (max segment/codesig end). ok=false if not a 64-bit dylib.
func parseShimMacho(mem []byte, s int) (idname string, total int, ok bool) {
	if s < 0 || s+32 > len(mem) {
		return
	}
	le := binary.LittleEndian
	if le.Uint32(mem[s:]) != 0xfeedfacf { // MH_MAGIC_64
		return
	}
	if le.Uint32(mem[s+12:]) != 6 { // MH_DYLIB
		return
	}
	ncmds := le.Uint32(mem[s+16:])
	o := s + 32
	maxend := 0
	for k := uint32(0); k < ncmds; k++ {
		if o+8 > len(mem) {
			return
		}
		cmd := le.Uint32(mem[o:])
		csize := int(le.Uint32(mem[o+4:]))
		if csize < 8 || o+csize > len(mem) {
			break
		}
		switch cmd {
		case 0x0d: // LC_ID_DYLIB
			noff := int(le.Uint32(mem[o+8:]))
			if o+noff < o+csize {
				if end := bytes.IndexByte(mem[o+noff:o+csize], 0); end >= 0 {
					idname = string(mem[o+noff : o+noff+end])
				}
			}
		case 0x19: // LC_SEGMENT_64
			fileoff := int(le.Uint64(mem[o+32:]))
			filesz := int(le.Uint64(mem[o+40:]))
			if fileoff+filesz > maxend {
				maxend = fileoff + filesz
			}
		case 0x1d: // LC_CODE_SIGNATURE
			end := int(le.Uint32(mem[o+8:])) + int(le.Uint32(mem[o+12:]))
			if end > maxend {
				maxend = end
			}
		}
		o += csize
	}
	return idname, maxend, true
}

// overlayShim replaces the deployed /usr/lib/shim.dylib inside the rootfs mmap with a
// host-built copy (env VMM_SHIM_OVERLAY). The mmap is MAP_PRIVATE, so writes stay host-
// side (never hit the image file) yet the guest's dyld reads them. The overlay is bounded
// by the deployed shim's logical file size (the guest reads at most that many bytes); a
// larger host shim is refused rather than corrupting the following file.
func overlayShim(rootfsMem []byte) {
	hp := os.Getenv("VMM_SHIM_OVERLAY")
	if hp == "" {
		return
	}
	host, err := os.ReadFile(hp)
	if err != nil {
		log.Printf("vmm: SHIM_OVERLAY read %s failed: %v", hp, err)
		return
	}
	needle := []byte("/usr/lib/shim.dylib\x00")
	// Overlay EVERY Mach-O copy of /usr/lib/shim.dylib in the image (APFS may hold more
	// than one — snapshot/clone/prior-write): whichever one dyld actually maps then gets
	// our bytes. Each copy is bounded independently by its own logical file size.
	done := map[int]bool{}
	applied, skipped := 0, 0
	from := 0
	for {
		rel := bytes.Index(rootfsMem[from:], needle)
		if rel < 0 {
			break
		}
		i := from + rel
		from = i + 1
		lo := i - 0x180000
		if lo < 0 {
			lo = 0
		}
		back := bytes.LastIndex(rootfsMem[lo:i], []byte{0xcf, 0xfa, 0xed, 0xfe})
		if back < 0 {
			continue
		}
		S := lo + back
		if done[S] {
			continue
		}
		idname, slot, okp := parseShimMacho(rootfsMem, S)
		if !okp || idname != "/usr/lib/shim.dylib" || slot <= 0 {
			continue
		}
		done[S] = true
		if len(host) > slot {
			log.Printf("vmm: SHIM_OVERLAY host shim %d > slot %d at off 0x%x — skip (grow slot via sudo deploy)", len(host), slot, S)
			skipped++
			continue
		}
		copy(rootfsMem[S:S+len(host)], host)
		for j := S + len(host); j < S+slot; j++ {
			rootfsMem[j] = 0
		}
		log.Printf("vmm: SHIM_OVERLAY overlaid %d-byte host shim (%s) at rootfs off 0x%x (slot %d)", len(host), hp, S, slot)
		applied++
	}
	if applied == 0 && skipped == 0 {
		log.Printf("vmm: SHIM_OVERLAY could not locate deployed /usr/lib/shim.dylib in rootfs")
	} else {
		log.Printf("vmm: SHIM_OVERLAY summary: %d copies overlaid, %d skipped (too big)", applied, skipped)
	}
}

func BootXNU(kcPath string, ramSize uint64, quiet bool, trace bool, stepPath string) error {
	data, err := os.ReadFile(kcPath)
	if err != nil {
		return err
	}
	if len(data) < 0x100 || binary.LittleEndian.Uint32(data[0:4]) != 0xfeedfacf {
		return fmt.Errorf("not a 64-bit Mach-O kernelcache (magic=0x%x)", binary.LittleEndian.Uint32(data[0:4]))
	}
	ncmds := binary.LittleEndian.Uint32(data[16:20])
	log.Printf("xnu: kernelcache %d bytes, %d load commands", len(data), ncmds)

	ram, err := syscall.Mmap(-1, 0, int(xnuRamSize), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		return fmt.Errorf("mmap guest ram: %w", err)
	}
	defer syscall.Munmap(ram)

	if err := vmCreate(); err != nil {
		return err
	}
	defer vmDestroy()
	machVmCreate := machTime()

	if err := gicCreate(); err != nil {
		return err
	}
	if err := vmMap(ram, xnuRamBase, MemoryRead|MemoryWrite|MemoryExec); err != nil {
		return err
	}

	// FULL-OS rootfs: map the raw APFS disk image file-backed right after DRAM and
	// extend the reported memory so it sits in the kernel's physical aperture.
	// MAP_PRIVATE => guest writes (APFS log replay, etc.) go to COW pages, never to
	// the file. dramSize is threaded into boot_args memSize + DT dram-size below.
	dramSize := uint64(xnuMapSize)
	var serveRootfs bool
	var rootfsSize uint64
	if rp := os.Getenv("VMM_XNU_ROOTFS"); rp != "" {
		rf, err := os.OpenFile(rp, os.O_RDWR, 0)
		if err != nil {
			return fmt.Errorf("open rootfs %s: %w", rp, err)
		}
		fi, err := rf.Stat()
		if err != nil {
			rf.Close()
			return fmt.Errorf("stat rootfs: %w", err)
		}
		rootfsSize = uint64(fi.Size())
		// hv_vm_map requires a 16KB-aligned length (Apple Silicon page). A raw disk
		// image is only 512-aligned; round the mmap length up to 16KB — the extra
		// bytes fall inside the file's final page and are zero-filled (no SIGBUS).
		mapLen := (rootfsSize + 0x3fff) &^ uint64(0x3fff)
		rootfsMem, err := syscall.Mmap(int(rf.Fd()), 0, int(mapLen), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE)
		rf.Close()
		if err != nil {
			return fmt.Errorf("mmap rootfs (%d bytes): %w", mapLen, err)
		}
		defer syscall.Munmap(rootfsMem)
		xnuRootfsMem = rootfsMem

		// VMM_SHIM_OVERLAY: overlay a host-built /usr/lib/shim.dylib into the rootfs mmap
		// (MAP_PRIVATE, so this stays host-side and never touches the file). Lets us iterate
		// the injected shim WITHOUT re-mounting the image as root each time. This MUST run
		// BEFORE vmMap: writing to a MAP_PRIVATE page triggers copy-on-write into a fresh
		// host-physical page, and hv_vm_map pins whatever physical page backs each host-
		// virtual page at map time — overlay after the map and the guest keeps seeing the
		// original file bytes. Bounded by each deployed copy's logical file size.
		overlayShim(rootfsMem)

		// map the rootfs EXECUTABLE. Guest processes whose binaries have
		// UNCOMPRESSED __TEXT (or file pages the pager maps directly rather than
		// decompressing into DRAM) execute straight from these rootfs image pages at
		// GPA xnuRootfsIPA+off; without MemoryExec that fetch takes a stage-2 permission
		// fault (IABT, IFSC=0xf) and the VMM aborts. This stayed hidden until the CM
		// unblock let the extra daemons (securityd/cloudd/siri*/…) launch — one of them
		// executed from the rootfs region (e.g. GPA 0x7084d6cc5c) and killed the boot.
		if err := vmMap(rootfsMem, xnuRootfsIPA, MemoryRead|MemoryWrite|MemoryExec); err != nil {
			return fmt.Errorf("vmMap rootfs at ipa 0x%x: %w", uint64(xnuRootfsIPA), err)
		}
		padded := (rootfsSize + 0x1ffffff) &^ uint64(0x1ffffff) // 32MB align
		dramSize = (uint64(xnuRootfsIPA) - uint64(xnuRamBase)) + padded
		serveRootfs = true
		xnuRootfsBlocks = rootfsSize / 512 // true 512-byte block count for the MD0FIX
		xnuRootfsBytes = rootfsSize        // exact size, for the truncated-value match
		log.Printf("xnu: ROOTFS %s (%d bytes) mapped file-backed at ipa 0x%x; dram-size/memSize -> 0x%x", rp, rootfsSize, uint64(xnuRootfsIPA), dramSize)

		// VMM_XNU_VARDISK: map a second ramdisk (var.raw, a bare HFS+ /var image) in guest
		// phys right after the rootfs, exposed as /dev/md1 (via a sampler-injected 2nd
		// mdevadd). A LaunchDaemon then mount_hfs /dev/md1 /private/var -> a writable /var
		// without needing IOMedia/volume-group/APFS-data-volume synthesis (md0 is a BSD-only
		// device that never gets an IOMedia, so its container volumes are never published).
		// MUST fit under the guest's accessible rootfs limit (~4.2GB from xnuRootfsIPA), so
		// the rootfs image is shrunk to leave room.
		if vp := os.Getenv("VMM_XNU_VARDISK"); vp != "" {
			vf, verr := os.Open(vp)
			if verr != nil {
				return fmt.Errorf("open vardisk %s: %w", vp, verr)
			}
			vfi, _ := vf.Stat()
			varSize := uint64(vfi.Size())
			varMapLen := (varSize + 0x3fff) &^ uint64(0x3fff)
			varMem, verr := syscall.Mmap(int(vf.Fd()), 0, int(varMapLen), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE)
			vf.Close()
			if verr != nil {
				return fmt.Errorf("mmap vardisk (%d bytes): %w", varMapLen, verr)
			}
			xnuVarDiskIPA = uint64(xnuRootfsIPA) + mapLen // page-aligned, right after the rootfs mmap
			if err := vmMap(varMem, xnuVarDiskIPA, MemoryRead|MemoryWrite); err != nil {
				return fmt.Errorf("vmMap vardisk at ipa 0x%x: %w", xnuVarDiskIPA, err)
			}
			xnuVarDiskPages = varMapLen / 4096
			vpadded := (varMapLen + 0x1ffffff) &^ uint64(0x1ffffff) // 32MB align
			dramSize = (xnuVarDiskIPA - uint64(xnuRamBase)) + vpadded
			log.Printf("xnu: VARDISK %s (%d bytes) mapped at ipa 0x%x (%d pages) for md1; dram-size -> 0x%x", vp, varSize, xnuVarDiskIPA, xnuVarDiskPages, dramSize)
		}
	}

	// Load Mach-O segments at physBase + (vmaddr - virtBase).
	o := uint32(32)
	for i := uint32(0); i < ncmds; i++ {
		cmd := binary.LittleEndian.Uint32(data[o : o+4])
		cmdsize := binary.LittleEndian.Uint32(data[o+4 : o+8])
		if cmd == 0x19 { // LC_SEGMENT_64
			vmaddr := binary.LittleEndian.Uint64(data[o+24 : o+32])
			vmsize := binary.LittleEndian.Uint64(data[o+32 : o+40])
			fileoff := binary.LittleEndian.Uint64(data[o+40 : o+48])
			filesize := binary.LittleEndian.Uint64(data[o+48 : o+56])
			// A fileset kernelcache has segments both below and above __TEXT
			// (virtBase). Load every segment whose linear IPA lands within RAM;
			// vaToIPA handles below-virtBase VAs via uint64 wraparound.
			ipa := vaToIPA(vmaddr)
			if vmsize == 0 || ipa < xnuRamBase || ipa+vmsize > xnuRamBase+xnuRamSize {
				log.Printf("xnu: SKIP seg vmaddr=0x%x ipa=0x%x size=0x%x (outside RAM 0x%x..0x%x)",
					vmaddr, ipa, vmsize, uint64(xnuRamBase), uint64(xnuRamBase+xnuRamSize))
				o += cmdsize
				continue
			}
			if filesize > 0 {
				copy(ram[ipa-xnuRamBase:], data[fileoff:fileoff+filesize])
				log.Printf("xnu: loaded seg vmaddr=0x%x -> ipa=0x%x size=0x%x", vmaddr, ipa, vmsize)
			} else {
				log.Printf("xnu: zerofill seg vmaddr=0x%x -> ipa=0x%x size=0x%x", vmaddr, ipa, vmsize)
			}
		}
		o += cmdsize
	}

	// Apple IMPLEMENTATION-DEFINED sysregs (CRn==15) are UNDEFINED under
	// Hypervisor.framework; patch them to RAZ/WI in the executable image
	// (__TEXT + __TEXT_EXEC, ram offsets [0, 0x7d0000)).
	patchImpdefSysregs(ram, vaOff(0xfffffff007004000), vaOff(0xfffffff007148000)+0x68c000)
	// Also RAZ/WI the CRn=15 IMPDEF sysreg accesses in the prelinked kext code
	// (__PLK_TEXT_EXEC), else a kext's `mrs xN, s3_1_c15_c0_0` traps as an
	// "Undefined kernel instruction" in sleh.c and panics.
	patchImpdefSysregs(ram, vaOff(0xfffffff005b04000), vaOff(0xfffffff006d14000))

	// Timebase (generic-timer) frequency global (VA 0xfffffff007859ac8): the
	// static DT/global is garbage without iBoot; seed 24 MHz so pe_arm_init_timer
	// and the event-stream calc get a valid value.
	binary.LittleEndian.PutUint64(ram[vaOff(0xfffffff007859ac8):], 24000000)

	// Driver bring-up assertion bypasses. These IOKit platform drivers assert on
	// SoC/DT config that iBoot normally populates (power-state tables, etc.) but
	// that our static DT lacks; neutralising the fatal check lets bring-up proceed
	// to the next driver. Each entry: VA, expected original word, replacement.
	if os.Getenv("VMM_XNU_NO_DRVPATCH") == "" {
		patchDriverAsserts(ram)
	}
	// VMM_SEP_TRACE: cold-patch key RTKit PCs with `hvc #0x40` so the VMM sees when they
	// execute (guest never caches the original -> no I-cache issue). The HVC handler
	// emulates the trapped instruction (see sepTraceHVC) and logs regs/state. Answers:
	// does our HELLO reach the Management handler, and what is the RTKit connection state?
	if os.Getenv("VMM_SEP_TRACE") != "" {
		// site VA -> original instruction (for emulation): Mgmt handler (stp),
		// power handler (sub sp), state-setter (stp), HELLO handler (sub sp).
		for va, orig := range map[uint64]uint32{
			0xfffffff005c87ee0: 0xa9bd57f6, // Mgmt handler entry: stp x22,x21,[sp,#-0x30]!
			0xfffffff005c8870c: 0xd10203ff, // HELLO handler entry: sub sp,sp,#0x80
			0xfffffff005c7d064: 0xd10203ff, // power handler entry: sub sp,sp,#0x80
			0xfffffff005c7d4c0: 0xa9be4ff4, // state-setter entry: stp x20,x19,[sp,#-0x20]!
		} {
			off := vaOff(va)
			if off+4 <= uint64(len(ram)) && binary.LittleEndian.Uint32(ram[off:]) == orig {
				sepTraceOrig[va] = orig
				binary.LittleEndian.PutUint32(ram[off:], 0xd4000802) // hvc #0x40
				log.Printf("xnu: SEP_TRACE armed hvc @0x%x (orig 0x%08x)", va, orig)
			}
		}
	}
	// VMM_XNU_SPIN=0xVA[,0xVA...]: patch each VA's instruction to `b .` (spin in
	// place). Used to bisect where the init/launchd thread blocks: if the sampler
	// then shows a hot PC at a patched VA, the thread REACHED it; if not, it blocks
	// before that point. High-VA HVC/MMIO don't trap under Apple hv, so this
	// spin+sampler pair is the reliable "did the thread get here" probe (the same
	// method used to localize the IOSecureBSDRoot block).
	if s := os.Getenv("VMM_XNU_SPIN"); s != "" {
		for _, tok := range strings.Split(s, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			va, err := strconv.ParseUint(strings.TrimPrefix(tok, "0x"), 16, 64)
			if err != nil {
				log.Printf("xnu: VMM_XNU_SPIN bad va %q: %v", tok, err)
				continue
			}
			orig := binary.LittleEndian.Uint32(ram[vaOff(va):])
			binary.LittleEndian.PutUint32(ram[vaOff(va):], 0x14000000) // b .
			log.Printf("xnu: SPIN probe installed at 0x%x (orig=0x%08x)", va, orig)
		}
	}
	// VMM_XNU_NOP=0xVA[,..]: patch each VA's instruction to `nop`. Used to test
	// bypassing a hardware-dependent wait once spin-bisection has named it (the
	// same clean-bypass shape as IOSecureBSDRoot / IORTC).
	if s := os.Getenv("VMM_XNU_NOP"); s != "" {
		for _, tok := range strings.Split(s, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			va, err := strconv.ParseUint(strings.TrimPrefix(tok, "0x"), 16, 64)
			if err != nil {
				log.Printf("xnu: VMM_XNU_NOP bad va %q: %v", tok, err)
				continue
			}
			orig := binary.LittleEndian.Uint32(ram[vaOff(va):])
			binary.LittleEndian.PutUint32(ram[vaOff(va):], 0xd503201f) // nop
			log.Printf("xnu: NOP patch at 0x%x (orig=0x%08x)", va, orig)
		}
	}
	if os.Getenv("VMM_XNU_NORTC") != "" {
		// bsd_init blocks in IOService::waitForService(resourceMatching("IORTC")):
		// no RTC driver publishes "IORTC" on this hardware-less VM. The helper at
		// 0x76eef7c waits for and returns the RTC service (stored to a global);
		// make it return NULL immediately so bsd_init proceeds (XNU tolerates a
		// NULL RTC — calendar just starts at epoch).
		binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0076eef7c):], 0xd2800000) // mov x0,#0
		binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0076eef80):], 0xd65f03c0) // ret
		log.Printf("xnu: IORTC wait helper (0x76eef7c) patched to return NULL")
	}
	if serveRootfs {
		// md0 >4GB fix: XNU's memory-disk truncates the device byte-size to 32 bits,
		// so the 7.4GB rootfs is seen as ~3.13GB and APFS refuses to mount (container
		// bigger than device, err 79). We can't easily find the truncation statically,
		// so spin the guest at dev_init's block-count log (0x6792ed4, the "%s
		// device_handle block size %d block count %lld ..." printf) — x19 is the
		// dev_handle. The sampler (VMM_XNU_MD0FIX path) reads it, rewrites the
		// truncated block-count field to the true 64-bit count, then steps past.
		binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006792bc0):], 0x14000000) // b . (right after str x0,[x19,#0x500], before the IOMedia is built)
		log.Printf("xnu: md0 dev_init block-count set (0x6792bc0) armed for MD0FIX (rootfs blocks=%d)", xnuRootfsBlocks)
		// SOURCE FIX for the md0 >4GB truncation: the DiskImages driver reads the
		// memory-map RAMDisk entry {paddr u64 @0, size u64 @8} but loads size with a
		// 32-bit `ldr w8,[Xn,#8]`, narrowing a 7.4GB byte-size to 32 bits (3.13GB).
		// Widen both sites to a 64-bit `ldr x8,[Xn,#8]` so the full size propagates
		// into the IOMedia. (0x67b05b4: base x24; 0x67b0a5c: base x22.)
		binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0067b05b4):], 0xf9400708) // ldr x8,[x24,#8]
		binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0067b0a5c):], 0xf94006c8) // ldr x8,[x22,#8]
		log.Printf("xnu: md0 byte-size truncation patched at 0x67b05b4 + 0x67b0a5c (ldr w->x, #8)")
		// REAL md0 >4GB FIX: the memory-disk's getBlockCount (0x6790d60) issues
		// DKIOCGETBLOCKCOUNT, whose handler narrows the 7.4GB byte-size to 32 bits
		// (returning 3.13GB/512 blocks). The read path calls getBlockCount FRESH for
		// every bounds check, so patching the stored dev_handle field (MD0FIX) or
		// sweeping RAM never sticks. Overwrite getBlockCount to return the true full
		// 512-byte block count directly: `movz x0,#lo; movk x0,#hi,lsl#16; ret`. This
		// makes md0 accept reads of blocks past 3.13GB (launchd's data @7.4GB), which
		// then reach the full stage-2 backing. md0 is the only memory-disk => safe.
		if xnuRootfsBlocks > 0 && xnuRootfsBlocks < 0x100000000 {
			lo := uint32(xnuRootfsBlocks & 0xffff)
			hi := uint32((xnuRootfsBlocks >> 16) & 0xffff)
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006790d60):], 0xd2800000|(lo<<5)) // movz x0,#lo
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006790d64):], 0xf2a00000|(hi<<5)) // movk x0,#hi,lsl#16
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006790d68):], 0xd65f03c0)         // ret
			log.Printf("xnu: md0 getBlockCount (0x6790d60) overridden -> full 512-block count 0x%x (movz #0x%x/movk #0x%x)", xnuRootfsBlocks, lo, hi)
		}
		// GPU_ALLOCHOOK diagnostic: hook AGXMetaFirmwareG5::alloc's return (0x6cf09d8
		// `mov x19,x0`, right after the Z_ZERO zalloc at 0x6cf09d4, BEFORE the ctor) ->
		// hvc #0x7b. The handler dumps the RAW allocation M (x0) zeroness, settling whether
		// zalloc(Z_ZERO) returned dirty (zeroing skipped) vs zeroed-then-dirtied-later.
		if os.Getenv("VMM_GPU_ALLOCHOOK") != "" {
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006cf09d8):], 0xd4000f62) // hvc #0x7b
			// Second hook: right AFTER start() stores the factory result into accel+0x3f0
			// (0x6ccd2c0 `str x0,[x19,#0x3f0]`); patch the next insn 0x6ccd2c4 `ldr x8,[x19]`
			// -> hvc #0x7c. Handler logs x0 (value stored = M), x19 (accel), [accel+0x3f0].
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006ccd2c4):], 0xd4000f82) // hvc #0x7c
			// NOTE: the read-hook at 0x6ccdd60 (#0x7d) is intentionally NOT patched — it
			// replaces the critical read and perturbs/moves the crash. We observe the read's
			// outcome PASSIVELY via the panic dump (reads the captured physical directly).
			log.Printf("xnu: GPU_ALLOCHOOK armed (alloc 0x6cf09d8#0x7b, store 0x6ccd2c4#0x7c; read observed passively)")
		}
		// GPU_KEXTD: our minimal ramdisk never runs kextd, so AGXFirmwareKextG5P's IOResources personality
		// never catalogues and AGXAccelerator::start() spins forever in waitForMatchingService. Hook the wait
		// loop head (0x6ccdd94 `mov x0,x21`) with hvc #0x7f; the handler (vmm.go) injects a one-shot
		// OSKextLoadKextWithIdentifier("com.apple.AGXFirmwareKextG5P") on that thread, then resumes the wait.
		if os.Getenv("VMM_GPU_KEXTD") != "" {
			// Recipe 8: stage AGXFirmwareKextG5P's IOResources personality as XML in the __PRELINK_INFO
			// null tail (mapped + live at the early boot hook), so the handler can OSUnserializeXML it into a
			// real OSArray and gIOCatalogue->addDrivers(arr,startMatching) directly — bypassing the kext's own
			// (apparently empty) copyPersonalitiesArray. Hook 0x77d40c0 `mov w0,#1` -> hvc #0x7a.
			const xmlVA = 0xfffffff007d83000 // free null-tail slot inside __PRELINK_INFO (0x7ad8000..0x7d84000)
			xml := []byte(`<array><dict><key>CFBundleIdentifier</key><string>com.apple.AGXFirmwareKextG5P</string><key>IOClass</key><string>AGXFirmwareKextG5P</string><key>IOProviderClass</key><string>IOResources</string><key>IOMatchCategory</key><string>AGXFirmwareKextG5P</string><key>IOProbeScore</key><integer>0</integer></dict></array>` + "\x00")
			xoff := vaOff(xmlVA)
			if xoff+uint64(len(xml)) <= uint64(len(ram)) {
				copy(ram[xoff:], xml)
				log.Printf("xnu: GPU_KEXTD staged %d-byte AGX personality XML @0x%x", len(xml), uint64(xmlVA))
			}
			old := binary.LittleEndian.Uint32(ram[vaOff(0xfffffff0077d40c0):])
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0077d40c0):], 0xd4000f42) // hvc #0x7a
			log.Printf("xnu: GPU_KEXTD armed @0x77d40c0 (was 0x%08x -> hvc #0x7a; OSUnserializeXML+addDrivers)", old)
			// Tracer: hook AGXFirmwareKextG5P::start at its post-prologue `mov x19,x0` (0x6676084) so we see
			// whether the REAL IOKit match ever instantiates+starts AGX (and from which caller). hvc #0x79.
			s0 := binary.LittleEndian.Uint32(ram[vaOff(0xfffffff006676084):])
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006676084):], 0xd4000f22) // hvc #0x79
			log.Printf("xnu: GPU_KEXTD start-tracer armed @0x6676084 (was 0x%08x -> hvc #0x79)", s0)
			// Success-path tracer: hook AGXAccelerator::start's found-service head (0x6ccdde8 `mov x22,x0`)
			// -> hvc #0x78, to see whether waitForMatchingService now resolves (AGX found) and start proceeds.
			w0 := binary.LittleEndian.Uint32(ram[vaOff(0xfffffff006ccdde8):])
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006ccdde8):], 0xd4000e82) // hvc #0x74
			log.Printf("xnu: GPU_KEXTD wait-success tracer armed @0x6ccdde8 (was 0x%08x -> hvc #0x74)", w0)
			// Success-path decision tracers: cbz w0 after useFirmwareService (0x6ccde08 #0x70) and after
			// vtbl[0x810] (0x6ccde28 #0x6f) — to see which (if any) fails before loadFirmware/the mailbox.
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006ccde08):], 0xd4000e02) // hvc #0x70
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006ccde28):], 0xd4000de2) // hvc #0x6f
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006ccde5c):], 0xd4000dc2) // hvc #0x6e (loadFirmware result)
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006cf4154):], 0xd4000d02) // hvc #0x68 (post-publish makeUsable)
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff005c7d014):], 0xd4000d82) // hvc #0x6c (RTBuddy::powerOn)
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff005c667dc):], 0xd4000d62) // hvc #0x6b (setCPUControl)
			log.Printf("xnu: GPU_KEXTD success-path tracers armed @0x6ccde08 #0x70, @0x6ccde28 #0x6f, @0x6ccde5c #0x6e")
			// MTL device-creation GATE trace: AGXShared::init
			// @0x6d00f54 calls (*(*0x6ff1de0 + 0x90))(AGXShared,device,task) at `blr x8` @0x6d00fb0, then
			// `cbz w0` @0x6d00fb4 — w0==0 => createDevice NULL => IOServiceOpen fails => MTL nil. Hook the blr
			// (#0x60: log the resolved callee x8 + args, emulate blr) and the cbz (#0x61: log the verdict w0,
			// emulate the branch). Tells us the HAL callee address + whether the chain reaches the gate.
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006d00fb0):], 0xd4000c82) // hvc #0x64 (AGXShared::init +0x90 blr)
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006d00fb4):], 0xd4000ca2) // hvc #0x65 (gate cbz w0)
			log.Printf("xnu: GPU_KEXTD MTL-gate trace armed @0x6d00fb0 #0x64 (blr), @0x6d00fb4 #0x65 (cbz w0)")
			// OPEN-FUNNEL trace: the gate (#0x64) never fired, so the open stops upstream. Hook the post-
			// prologue `mov x19,x0` (resp. x22,x0) of each stage to localize: newUserClient@0x6cc05e8,
			// deviceUserClientStart@0x6cacee8, createDevice@0x6cc09d8. (If none fire, MTL fails in userspace
			// before IOServiceOpen.)
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006cc05e8):], 0xd4000cc2) // hvc #0x66 (newUserClient entry)
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006cacee8):], 0xd4000ce2) // hvc #0x67 (deviceUserClientStart entry)
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006cc09d8):], 0xd4000d22) // hvc #0x69 (createDevice entry)
			log.Printf("xnu: GPU_KEXTD OPEN-FUNNEL trace armed @0x6cc05e8 #0x66, @0x6cacee8 #0x67, @0x6cc09d8 #0x69")
			// base IOService::newUserClient(5-arg) @0x76fc024 (mov x20,x5) -> hvc #0x6a: catch (and filter to
			// AGXAccelerator) every IOServiceOpen that reaches the kernel's newUserClient dispatch.
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0076fc024):], 0xd4000d42) // hvc #0x6a (base newUserClient)
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006cc06e0):], 0xd4001002) // hvc #0x80 (newUserClient SUCCESS)
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006cac0b8):], 0xd4001022) // hvc #0x81 (UC-ready writer, strb w0,[x19,#0x100])
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006cad19c):], 0xd4001042) // hvc #0x82 (externalMethod readiness gate)
			// IOUserClient::externalMethod entry (mov x19,x2 @0x7756a60) + ret (@0x7756bf4): per-selector result
			// capture for the GPU UC + robust post-handler getDriverInfo features injection.
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff007756a60):], 0xd4001062) // hvc #0x83 (IOUserClient::externalMethod entry)
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff007756bf4):], 0xd4001082) // hvc #0x84 (IOUserClient::externalMethod ret)
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006cef8ec):], 0xd40010a2) // hvc #0x85 (isFirmwareAlive [dev+0xc55] read)
			log.Printf("xnu: GPU_KEXTD base-newUserClient open filter armed @0x76fc024 #0x6a, success @0x6cc06e0 #0x80, UC-ready @0x6cac0b8 #0x81, extMethod @0x6cad19c #0x82, extResult @0x7756a60/#0x83 0x7756bf4/#0x84")
		}
		// GPU_BLR_PROBE: capture x8 (the real branch target) at the crashing `blr x8` @0x6ced7c4 in
		// agxk_fwc_meta.cpp's power routine — the panic reports pc=0x4 but the panic-time vtable reads
		// valid, so we must see x8 AT the blr. Replace `blr x8` (0xd63f0100) with hvc #0x7e; the handler
		// logs x8/obj/vtable then faithfully re-executes the blr (LR=0x6ced7c8, PC=x8).
		if os.Getenv("VMM_GPU_BLR_PROBE") != "" {
			old := binary.LittleEndian.Uint32(ram[vaOff(0xfffffff006ced7c4):])
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006ced7c4):], 0xd4000fc2) // hvc #0x7e
			log.Printf("xnu: GPU_BLR_PROBE armed @0x6ced7c4 (was 0x%08x -> hvc #0x7e)", old)
		}
		// APFS root-mount diagnostic: spin at the EFTYPE(0x4f) site in the container
		// mount (0x67b3cac: mov w8,#0x4f) so the sampler can dump the state and learn
		// WHY apfs refuses the root (which lookup returned null).
		if os.Getenv("VMM_XNU_APFSDBG") != "" {
			for _, va := range []uint64{0xfffffff0067a2358, 0xfffffff0067b3cac, 0xfffffff0067b4484, 0xfffffff0067d729c, 0xfffffff0067d7c68, 0xfffffff006808140, 0xfffffff00680b6a8, 0xfffffff00680d004} {
				binary.LittleEndian.PutUint32(ram[vaOff(va):], 0x14000000) // b .
			}
			log.Printf("xnu: APFSDBG armed at 8 EFTYPE(0x4f) sites")
		}
		// SSV authenticator bypass. With the bare container served, APFS now parses
		// md0 as a container, creates md0s1 (System vol), reads root-snapshot-name and
		// looks up the snapshot — then fails "root snapshot: Need authenticator (81)".
		// errno 81 = ENEEDAUTH. The sole return site is 0x67fbf00 (mov w24,#0x51),
		// reached only when the authenticator global [0x7a34d40] is NULL — it's
		// populated from the signed boot manifest/img4 (which our VMM doesn't pass),
		// so it's always NULL here. w24 is the errno stored to [sp,#0xdc] and returned;
		// rewrite the NULL-authenticator path to return 0 (success) instead of 81.
		if os.Getenv("VMM_XNU_NO_SSVBYPASS") == "" {
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0067fbf00):], 0x52800018) // mov w24, #0 (was mov w24,#0x51 / ENEEDAUTH)
			log.Printf("xnu: SSV authenticator bypass armed (0x67fbf00: ENEEDAUTH->0)")
		}
		// EXECMAGIC: trap the init-program exec Mach-O magic check (0x77c9abc: ldr w8,[x23])
		// to dump the header bytes the GUEST read for /sbin/launchd — reveals whether the
		// ENOEXEC is a bad APFS read (garbage magic) or a valid Mach-O rejected later.
		if os.Getenv("VMM_XNU_EXECMAGIC") != "" {
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0077c9abc):], 0x14000000) // b .
			log.Printf("xnu: EXECMAGIC armed at 0x77c9abc (init-program Mach-O magic read)")
		}
		// FORCE_LIVEFS: apfs_vfsop_mountroot's snapshot-lookup result check is
		// `cbz w24,0x67fc0b4` at 0x67fc060 (w24==0 => mount the found snapshot). The
		// sealed container's snapshot has COMPRESSED launchd (decmpfs) -> exec ENOEXEC.
		// NOP the cbz so apfs always takes the not-found / live-fs path (0x67fc064+),
		// mounting the LIVE volume (where we decompressed launchd/dyld) instead.
		if os.Getenv("VMM_XNU_FORCE_LIVEFS") != "" {
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0067fc060):], 0xd503201f) // nop
			log.Printf("xnu: FORCE_LIVEFS armed (0x67fc060 cbz->nop: root from live fs, not snapshot)")
		}
		// WAITQUIET bypass: IOFindBSDRoot prints "Waiting for matching to complete" and
		// calls waitQuiet(timeout=-1) — waiting FOREVER for IOKit matching to quiesce.
		// A stubbed/absent-hardware driver never finishes matching, so the registry never
		// goes quiet and bsd_init hangs here, before mountroot is ever called. Skip the
		// wait: the tbz w8,#0 at 0x7779c08 branches past the log+waitQuiet to 0x7779c28
		// when a flag is clear; force it unconditional so the wait is always skipped.
		if os.Getenv("VMM_XNU_NO_WAITQUIET") == "" {
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff007779c08):], 0x14000008) // b 0x7779c28
			log.Printf("xnu: IOFindBSDRoot waitQuiet-for-matching skipped (0x7779c08 -> b 0x7779c28)")
		}
		// WGFIX (macOS-26 write-gate recovery): patch the EL1h synchronous
		// exception-vector trampoline (kernelcache alias of VBAR+0x200) to `b .` at
		// LOAD time — so the guest never caches the original, and the sampler catches
		// same-EL faults at vector entry with clean state. The trampoline is:
		//   0x200 mrs x18,tpidr_el1; 0x204 ldr x18,[x18,#0x188]; 0x208 ldr x18,[x18,#0xb0];
		//   0x20c ldr x18,[x18,#0x20]; 0x210 br x18  (branch to the real sync handler).
		// The runtime handler (vmm.go) promotes RO->RW write-gate faults + software-ERETs,
		// and emulates this trampoline (compute x18, jump) to forward all other faults.
		if os.Getenv("VMM_XNU_WGFIX") != "" { // default OFF: guest's native arm_fast_fault handles write-gate faults
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff007150000):], 0x14000000) // VBAR+0x000 EL1t sync
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff007150200):], 0x14000000) // VBAR+0x200 EL1h sync
			log.Printf("xnu: WGFIX sync vectors armed at 0x7150000 + 0x7150200 (b .)")
		}
		// PCBSPIN: patch the SP_EL0->kstackptr save-block entry (0x71512cc) to `b .`
		// so the sampler catches the guest THERE, with ELR/SPSR/ESR/FAR still holding
		// the *originating* exception's context (before the NULL-kstackptr nested fault
		// at 0x71512e4 overwrites them). This tells us WHERE + from which EL the
		// exception that lands on the NULL-kstackptr thread comes from.
		if os.Getenv("VMM_XNU_PCBSPIN") != "" {
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0071512cc):], 0x14000000) // b .
			log.Printf("xnu: PCBSPIN armed at 0x71512cc (b .)")
		}
		// PANICTRAP: spin at _panic's message-emitter helper (0x7188514, called from
		// inside _panic 0x77c83ec) so the sampler can read the reason string (x0 fmt)
		// before the panic machinery runs. (NB: 0x7188514 is NOT panic() itself — the
		// old "0x71a11bc" label was wrong; _panic entry is 0x77c83ec, see PANICCAP.)
		if os.Getenv("VMM_XNU_PANICTRAP") != "" {
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff007188514):], 0x14000000) // b .
			log.Printf("xnu: PANICTRAP armed at _panic msg-emitter 0x7188514 (b .)")
		}
		// CHGPROCCNTFIX: our hand-injected personas reuse proc0's uid-0 cred, so when a
		// root daemon leaves a persona the swap path (0x759a468) does chgproccnt(0,-1).
		// If uid 0 isn't in the uihash at that instant (the join skipped its +1 because
		// the daemon's uid already equalled the persona's), chgproccnt panics
		// "chgproccnt: lost user" (kern_proc.c:303) — a loop that freezes launchd at
		// maxpid~68 and never spawns SpringBoard. NOP the not-found gate (0x759b014
		// `b.le lost_user`) so a decrement of a missing uid falls through to the
		// allocate-uidinfo path (0x759b01c) and self-heals instead of panicking.
		if os.Getenv("VMM_XNU_CHGPROCCNTFIX") != "" {
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff00759b014):], 0xd503201f) // nop
			log.Printf("xnu: CHGPROCCNTFIX: chgproccnt lost-user gate NOP'd (0x759b014 -> alloc-on-demand)")
		}
		// REASONCAP: trap _os_reason_create (0x7624a40) entry to capture the namespace/
		// code/caller of EVERY crash+abort reason — the definitive signal for WHY the
		// data-protection daemons (tccd/containermanagerd) die. The sampler logs x0/x1/
		// x30, then emulates the trapped `stp x20,x19,[sp,#-0x20]!` and advances so the
		// reason is still created and the guest proceeds.
		if os.Getenv("VMM_XNU_REASONCAP") != "" {
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff007624a40):], 0x14000000) // b .
			log.Printf("xnu: REASONCAP armed at _os_reason_create 0x7624a40 (b .)")
		}
		// VARDISK md1 hook: spin (b .) at the instruction after IOFindBSDRoot's md0 mdevadd
		// (call @0x7779bc0, return @0x7779bc4) so the sampler can inject a SECOND
		// mdevadd(-1, xnuVarDiskIPA>>12, xnuVarDiskPages, 0) to create /dev/md1 from var.raw.
		// The sampler restores this original insn once md1 is created and continues.
		if os.Getenv("VMM_XNU_VARDISK") != "" && xnuVarDiskIPA != 0 {
			// NOTE: md1 is NO LONGER created here (early, during IOFindBSDRoot). Creating it
			// before devfs is fully mounted produced a /dev/md1 node bound to minor 0 (md0).
			// The mdevadd is now injected LATE, at the mount FSM (REASONCAP spin), so devfs is
			// up and /dev/md1 resolves to minor 1. The 0x7779bc4 spin hook is disabled.
			_ = xnuVarDiskOrigInsn
			_ = xnuMountOrigInsn // retained for compatibility; unused now
			// mount_common generic-args copyin gate: at 0x73290f8 `tbz w8,#1,0x7329144` skips
			// the copyin when VFC_VFSGENERICARGS is CLEAR. HFS has it SET, so a kernel mount
			// of HFS copyins the args from `data` — which for our injected kernel_mount is a
			// KERNEL pointer => EFAULT(14). Force the branch unconditional so HFS is treated
			// as native-args and our kernel hfs_mount_args flow straight to hfs_mount. Patched
			// COLD at boot (runtime patching is defeated by the hot I-cache line, since
			// mount_common runs for every mount). Only VFC_VFSGENERICARGS (HFS) mounts reach
			// this gate, and our injected mount is the sole HFS mount, so this is inert for
			// all the boot's APFS/devfs mounts. b 0x7329144 = 0x14000013 (offset 0x4c).
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0073290f8):], 0x14000013)
			log.Printf("xnu: VARDISK copyin-gate patched COLD @0x73290f8 -> b 0x7329144 (HFS native-args)")
			// hfs_mount (0x6c4f970) copyins sizeof(hfs_mount_args)=0x28 from `data` at
			// 0x6c4f9bc, guarded by `cbz x19,0x6c4f9dc` (x19=data): data==NULL skips the
			// copyin and mounts with zeroed/default args + the devvp (x23). Our injected
			// mount passes a KERNEL `data` (needed non-NULL for mount_common's fromname
			// strlcpy), so the copyin faults EFAULT(14). Force the cbz unconditional so
			// hfs_mount always skips the copyin: the device comes from devvp, args default
			// to zero. b 0x6c4f9dc = 0x1400000c (offset 0x30). In the HFS kext, only our
			// injected mount ever executes it, so the cold patch is inert for all else.
			hm := vaOff(0xfffffff006c4f9ac)
			before := binary.LittleEndian.Uint32(ram[hm:])
			binary.LittleEndian.PutUint32(ram[hm:], 0x1400000c)
			log.Printf("xnu: VARDISK hfs_mount copyin-skip patched COLD @0x6c4f9ac (was 0x%08x -> 0x1400000c)", before)
			// hfs_mount entry (0x6c4f970): PERMANENT spin so the sampler can force our md1
			// devvp into x1. mount_common drops the fresh-md1 devvp before the VFS_MOUNT
			// dispatch ([sp+0x68]=0), so hfs_mount would otherwise arrive with devvp=0 and
			// fail EINVAL. Handler emulates the entry `sub sp,sp,#0xb0` and, for our mount
			// (mountState==4, x1==0), sets x1 = resolved md1 devvp; other hfs mounts pass
			// through. REQUIRED for the mount to succeed.
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006c4f970):], 0x14000000)
			log.Printf("xnu: VARDISK hfs_mount entry spin armed COLD @0x6c4f970 (devvp force)")
			// DBG-only spins (VMM_XNU_HFSDBG): emulate native branches to trace the mount.
			if os.Getenv("VMM_XNU_HFSDBG") != "" {
				binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006c4fa1c):], 0x14000000)
				binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006c550f8):], 0x14000000) // after DKIOCGETBLOCKCOUNT
				binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006c55318):], 0x14000000) // after VHB read (0x6c6ca60)
				binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0072f98a0):], 0x14000000) // mdevadd block devfs_make_node
				binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0073297cc):], 0x14000000) // VFS_MOUNT dispatch in mount_common
				log.Printf("xnu: VARDISK hfs_mountfs DBG spins armed @0x6c4fa1c,0x6c550f8,0x6c55318,0x72f98a0,0x73297cc")
			}
		}
		// SKIPCMRPC: break the 2nd-wave launchd stall. A MAC-policy kext's exec cred-label
		// hook (fn @0x6945640) does host_get_special_port(host,-1,HOST_CONTAINERMANAGERD_PORT
		// =25,&out) then a SYNCHRONOUS mach RPC (mach_msg_rpc_from_kernel @0x6947834) to
		// containermanagerd to set up the process's container. containermanagerd registers the
		// port but its handler blocks (waiting on another 2nd-wave service), so every later
		// exec deadlocks in the RPC -> launchd never gets the check-ins -> the whole 2nd daemon
		// wave (securityd/opendirectoryd/powerd/backboardd/SpringBoard) stalls. Early daemons
		// (pid<containermanagerd) exec'd when the port was IP_NULL and took the immediate
		// MACH_SEND_INVALID_DEST (non-fatal) path -> they launched fine. Reproduce that for ALL
		// execs by forcing the RPC's remote port (x28 @0x6945738 `ldr x28,[sp,#0x28]`) to NULL:
		// `movz x28,#0` (0xd280001c). The RPC then fails immediately instead of blocking; the
		// hook treats it as non-fatal and the exec proceeds (container setup skipped).
		if os.Getenv("VMM_XNU_SKIPCMRPC") != "" {
			old := binary.LittleEndian.Uint32(ram[vaOff(0xfffffff006945738):])
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006945738):], 0xd280001c) // movz x28,#0
			log.Printf("xnu: SKIPCMRPC patched COLD @0x6945738 (was 0x%08x -> movz x28,#0) — exec container RPC null-port'd", old)
			// NOTE: also forcing the hook's return to 0 (0x6945b6c) to avoid the platform-app
			// kill made things WORSE — daemons then block at a *different* exec-time RPC and
			// fewer stay live. Null-port alone gets SpringBoard + backboardd stable (platform
			// apps that need a container crash-loop, but the UI comes up). Keeping null-port only.
			_ = old
		}
		if os.Getenv("VMM_XNU_SURFLOG") != "" {
			// IOSurface-create probe: hook the `b 0x5dcfb04` at 0x5dcfac8 in the IOSurface
			// create/parse fn (after width->[x19+0x90] & height->[x19+0x94] are stored) with
			// hvc #0x71, so the VMM logs every surface's dimensions. Gating test for the
			// software-compositor path: are screen-sized layer backing stores being allocated
			// (i.e. is SpringBoard CPU-rendering the UI)? handlePSCI case 0x71 emulates the
			// branch, so behaviour is unchanged.
			old := binary.LittleEndian.Uint32(ram[vaOff(0xfffffff005dcfac8):])
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff005dcfac8):], 0xd4000e22) // hvc #0x71
			log.Printf("xnu: SURFLOG hooked IOSurface dict-create @0x5dcfac8 (was 0x%08x -> hvc #0x71)", old)
			// The REAL path (CoreAnimation/IOSurfaceCreate binary props) is @0x5dd692c:
			// `mov x0,x20`, right after width->[x19+0x90] & height->[x19+0x94] are stored.
			old2 := binary.LittleEndian.Uint32(ram[vaOff(0xfffffff005dd692c):])
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff005dd692c):], 0xd4000e42) // hvc #0x72
			log.Printf("xnu: SURFLOG hooked IOSurface bin-create @0x5dd692c (was 0x%08x -> hvc #0x72)", old2)
			// Console-registration probe: IOPlatformExpert::setConsoleInfo(this, PE_Video*,op)
			// @0x7740f8c is how a display driver registers a NEW console framebuffer (its
			// scanout) so kernel/verbose text draws there (CPU, no GPU). Hook @0x7740f94
			// (`mov x0,x1`, x1=PE_Video*) -> hvc #0x73 to log every console FB registered.
			old3 := binary.LittleEndian.Uint32(ram[vaOff(0xfffffff007740f94):])
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff007740f94):], 0xd4000e62) // hvc #0x73
			log.Printf("xnu: SURFLOG hooked setConsoleInfo @0x7740f94 (was 0x%08x -> hvc #0x73)", old3)
		}
		// VMM_CM_DECMPFS (retired): hooking the decmpfs decompress path (hvc #0x76 at
		// 0x735ac34) is abandoned. Every variant failed: cold-patch from t=0 grinds early IOKit
		// (AES-accel matching race) or breaks decompression with a kernel data abort
		// (even in the inert emulate-only path — the decmpfs helper is too hot/fragile
		// to trap on every call); runtime-arm avoids that but the guest I-cache serves the stale
		// instruction for ~5s, missing the fast daemon-launch burst that decompresses CM's page
		//. The CM patch instead goes back to the proven full-RAM scan (CM_LEGACY),
		// with vtimer halt-compensation to keep it from tripping the ApplePMGR watchdog.
		if os.Getenv("VMM_DISP_FORCE") != "" {
			// Force the display "online" by making IOMobileFramebufferLegacy::start
			// (0x5ee0bb8) ignore the failure of start_hardware() (the vtable-0x870
			// call that resolves to AppleMobileADBE0::start_hardware -> startWithIBoot,
			// which bails: "timings have not been set nor given in EDT!" -> "APPLE CLCD
			// DRIVER DIDN'T LOAD" because there's no iBoot/panel handoff & no DSI panel).
			// The decisive gate is at 0x5ee1698: `tbnz w0,#0,#0x5ee16b4` (0x370000e0);
			// rewrite it to an unconditional `b #0x5ee16b4` (0x14000007) so start treats
			// start_hardware as always-succeeded -> super::start publishes the
			// IOMobileFramebuffer service -> CoreDisplay can create a UIScreen. (Pure
			// code patch: makes IOKit BELIEVE a display exists; a valid mode/scanout may
			// still need EDT display-timing-info — added separately if this proves it.)
			// VMM_DISP_NOMASK: skip the three FAILURE-MASK patches (so AppleMobileADBE0::
			// start_hardware runs for REAL and we can trace the ADP2 ParamFIFO/VFTG handshake it
			// polls on disp0) while keeping the EDT-timing supply (hvc #0x75) below. This is the
			// ground-truth step toward modeling the handshake in disp0.go and retiring the mask.
			if os.Getenv("VMM_DISP_NOMASK") == "" {
				old := binary.LittleEndian.Uint32(ram[vaOff(0xfffffff005ee1698):])
				binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff005ee1698):], 0x14000007) // b #0x5ee16b4
				log.Printf("xnu: DISP_FORCE patched IOMFBLegacy::start gate @0x5ee1698 (was 0x%08x -> b 0x5ee16b4, ignore start_hardware fail)", old)
				// Also force AppleMobileADBE0::start_hardware's two result gates to take the
				// success branch (0xf0bd30) regardless of startWithIBoot's result, so the ADBE
				// object still runs its own setup (alloc/DART/mode) before returning success.
				o1 := binary.LittleEndian.Uint32(ram[vaOff(0xfffffff005f0be14):])
				binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff005f0be14):], 0x17ffffc7) // b #0xf0bd30 (main path)
				o2 := binary.LittleEndian.Uint32(ram[vaOff(0xfffffff005f0bd90):])
				binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff005f0bd90):], 0x17ffffe8) // b #0xf0bd30 (alt path)
				log.Printf("xnu: DISP_FORCE patched ADBE0::start_hardware gates @0x5f0be14(was 0x%08x) @0x5f0bd90(was 0x%08x) -> success", o1, o2)
			} else {
				log.Printf("xnu: DISP_NOMASK — start_hardware failure masks SKIPPED (tracing the real ADP2 bring-up); keeping hvc #0x75 EDT timing")
				// Gate trace: replace IOMFBLegacy::start's start_hardware-result gate
				// (`tbnz w0,#0,0x5ee16b4` @0x5ee1698) with `hvc #0x60` so we log start_hardware's
				// REAL return (bit0) — decisive: bit0=1 => registerService(0)@0x5ee1820 publishes the
				// IOMobileFramebuffer nub; bit0=0 => "start_hardware failed", no display registers.
				gt := binary.LittleEndian.Uint32(ram[vaOff(0xfffffff005ee1698):])
				binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff005ee1698):], 0xd40010c2) // hvc #0x86
				log.Printf("xnu: DISP_NOMASK gate-trace armed @0x5ee1698 (was 0x%08x -> hvc #0x86, logs start_hardware w0)", gt)
			}
			// VMM_DISP_SWAPTRACE: count the kernel swap path stages to see how far a
			// CoreAnimation swap gets: IOMobileFramebufferLegacy::swap_submit (0x5ee747c) ->
			// AppleDisplayPipe::swap_begin_gated (0x5f163b8) -> AppleMobileADBE0::swap_begin_gated
			// (0x5f0d044) -> AppleH7DisplayPipe::programFifoPacket_gated (0x5f034f8) -> APB kick.
			// Each patch replaces a trivially-emulated instruction; vmm.go hvc 0x87-0x8a emulates it.
			if os.Getenv("VMM_DISP_SWAPTRACE") != "" {
				for _, t := range []struct {
					va   uint64
					want uint32
					hvc  uint32
					name string
				}{
					{0xfffffff005ee7488, 0, 0x8a, "swap_submit adrp x8"},
					{0xfffffff005f163d0, 0xaa0003f3, 0x87, "DisplayPipe::swap_begin_gated mov x19,x0"},
					{0xfffffff005f0d054, 0xaa0003f3, 0x88, "ADBE0::swap_begin_gated mov x19,x0"},
					{0xfffffff005f03508, 0xaa0003f3, 0x89, "programFifoPacket_gated mov x19,x0"},
				} {
					old := binary.LittleEndian.Uint32(ram[vaOff(t.va):])
					if t.want != 0 && old != t.want {
						log.Printf("xnu: SWAPTRACE %s @%#x SKIPPED (insn 0x%08x != expected 0x%08x)", t.name, t.va, old, t.want)
						continue
					}
					binary.LittleEndian.PutUint32(ram[vaOff(t.va):], 0xd4000002|t.hvc<<5)
					log.Printf("xnu: SWAPTRACE armed %s @%#x (was 0x%08x -> hvc #%#x)", t.name, t.va, old, t.hvc)
				}
			}
			// Supply the missing panel timing: AppleMobileADBE0::startWithIBoot @0x5f0c8c4
			// calls readDataInEDT(provider, 1, "display-timing-info", 8, out=x4) and BAILS
			// on failure (cbz w0 -> 0xf0cc48) so the display dimensions [x19+0xfc0/0xfc4]
			// (from out[0]=width, out[4]=height) are never set -> CoreDisplay has no mode.
			// Replace that `bl` with hvc #0x75: the VMM writes a 640x1136 timing blob into
			// the out buffer (x4) and returns w0=1, so startWithIBoot proceeds and the
			// object reports a valid 640x1136 display to userspace CoreDisplay.
			ob := binary.LittleEndian.Uint32(ram[vaOff(0xfffffff005f0c8c4):])
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff005f0c8c4):], 0xd4000ea2) // hvc #0x75
			log.Printf("xnu: DISP_FORCE patched startWithIBoot timing-read @0x5f0c8c4 (was 0x%08x -> hvc #0x75, supply 640x1136)", ob)
		}
		if os.Getenv("VMM_CSBYPASS") != "" {
			// Disable page code-signing TAINT so userspace can inline-hook shared-cache
			// code (Metal / QuartzCore CARenderServer) without getting CS_KILLED. In
			// cs_validate_hash, @0x75e2a54 `orr w8,w8,#1` is the ONLY place the tainted
			// bit is set (on a page-hash mismatch). NOP it -> a modified page reports
			// validated=1, tainted=0 (identical to a clean page); the matching path is
			// byte-for-byte unchanged. Root-cause patch: covers every fault/caller.
			old := binary.LittleEndian.Uint32(ram[vaOff(0xfffffff0075e2a54):])
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0075e2a54):], 0xd503201f) // orr w8,w8,#1 -> nop
			log.Printf("xnu: CSBYPASS patched cs_validate_hash taint @0x75e2a54 (was 0x%08x -> nop) — page cs-taint disabled", old)
		}
		if os.Getenv("VMM_XNU_CMREPLY") != "" {
			// Synthesize a valid "0 containers" reply for the exec container upcall so the
			// hook completes NORMALLY (allow, no SIGKILL) instead of deadlocking (real RPC
			// undelivered) or being killed (null-port fail). Replace the mach_msg_rpc call at
			// 0x69458e4 with a shellcode that fills the message buffer (x0) with the minimal
			// complex reply the success path validates, then returns KERN_SUCCESS(0):
			//   size(x0+0x04)=0x40, remote_port(x0+0x08)=0, msgh_id(x0+0x1c)=0x13393038,
			//   count(x0+0x30)=0, count2(x0+0x3c)=0. (bits complex, desc_count=1, [+0x2f]=1
			//   are already set by the send path.) Success path: 0x69459d8 (complex) ->
			//   0x6945af4 -> count==0 -> 0x6945b90 -> w24=0 -> hook returns 0 (allow).
			const cave = 0xfffffff007148b70
			shell := []uint32{
				0x52800809, // movz w9, #0x40
				0xb9000409, // str  w9, [x0, #0x04]   (msgh_size)
				0xf900041f, // str  xzr,[x0, #0x08]   (remote_port=0)
				0x52860709, // movz w9, #0x3038
				0x72a26729, // movk w9, #0x1339, lsl #16   (msgh_id=0x13393038)
				0xb9001c09, // str  w9, [x0, #0x1c]
				0xb900301f, // str  wzr,[x0, #0x30]   (container count=0)
				0xb9003c1f, // str  wzr,[x0, #0x3c]   (count2=0)
				0x52800000, // movz w0, #0            (KERN_SUCCESS)
				0xd65f03c0, // ret
			}
			for i, insn := range shell {
				binary.LittleEndian.PutUint32(ram[vaOff(uint64(cave)+uint64(i*4)):], insn)
			}
			off := uint64(cave) - uint64(0xfffffff0069458e4)
			bl := uint32(0x94000000) | (uint32(off/4) & 0x03ffffff)
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0069458e4):], bl)
			log.Printf("xnu: CMREPLY shellcode @0x%x, exec upcall RPC @0x69458e4 -> bl shellcode (0x%08x) — fake 0-containers reply", uint64(cave), bl)
		}
		if os.Getenv("VMM_XNU_ALLOWEXEC") != "" {
			// Force the exec hook's sole return (0x6945b6c `mov x0,x19`) to 0 (allow) so a
			// missing container is non-fatal (no SIGKILL). Diagnostic: reveals the NEXT
			// exec-time blocker the platform apps hit after the container hook.
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006945b6c):], 0xd2800000) // movz x0,#0
			log.Printf("xnu: ALLOWEXEC patched COLD @0x6945b6c -> movz x0,#0 (exec-hook always allows)")
		}
		// RWROOT: force vfs_isrdonly() to always return 0 so apfs mounts the root volume
		// READ-WRITE. iOS keeps / read-only and expects a separate DATA volume at
		// /private/var, but our data volume never mounts ("not in a volume group"), so
		// /var is stuck read-only -> daemons can't create their per-user dirs and hard
		// trap: tccd's confstr("failed to get directory") for /var/folders/<hash>, and
		// containermanagerd hits EROFS (x0=30). vfs_isrdonly @0x7346748 is
		//   ldr w8,[x0,#0x70]; and w0,w8,#1; ret  ->  mov w0,#0 ; ret.
		if os.Getenv("VMM_XNU_RWROOT") != "" {
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff007346748):], 0x52800000) // mov w0, #0
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff00734674c):], 0xd65f03c0) // ret
			// The ACTUAL RO lever: apfs_vfsop_mountroot opens the container device with
			// `uVar9 = (vfs_flags(mp) & 1) ? O_RDONLY : O_RDWR`. vfs_flags @0x734667c returns
			// `mnt_flag & 0xdffff7ff` (keeps MNT_RDONLY bit0). Change the mask low half from
			// 0xf7ff to 0xf7fe so bit0 (MNT_RDONLY) is cleared -> vfs_flags never reports RO
			// -> apfs opens the device O_RDWR -> the whole volume (incl /var) is writable.
			//   @0x7346680 mov w9, #0xf7ff (0x529effe9) -> mov w9, #0xf7fe (0x529effc9)
			//   (0x734667c is the `ldr w8,[x0,#0x70]` prologue — do NOT touch it.)
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff007346680):], 0x529effc9)
			log.Printf("xnu: RWROOT: vfs_isrdonly()->0 + vfs_flags mask clears MNT_RDONLY (apfs opens device O_RDWR)")
		}
		// MRTRACE: trap apfs_vfsop_mountroot's snapshot-lookup result branch
		// (0x67fc060: cbz w24,0x67fc0b4) to capture w24 = apfs_find_named_root_snapshot_xid's
		// error (0=found). Also the "live-fs not allowed on RELEASE" gate call at 0x67fc1b0.
		if os.Getenv("VMM_XNU_MRTRACE") != "" {
			for _, a := range []uint64{0xfffffff0067f8da4, 0xfffffff0067fc060, 0xfffffff0067fc1b0} {
				binary.LittleEndian.PutUint32(ram[vaOff(a):], 0x14000000) // b .
			}
			log.Printf("xnu: MRTRACE armed (mountroot snapshot-lookup 0x67fc060 + live-fs gate 0x67fc1b0)")
		}
		// APFSTRACE: trap the APFS checkpoint-mount calls after the geometry query so
		// the handler logs how far the mount thread gets before it blocks.
		if os.Getenv("VMM_XNU_APFSTRACE") != "" {
			for _, a := range []uint64{0xfffffff00685b984, 0xfffffff00685b998, 0xfffffff00685b9a4, 0xfffffff00685b9a8, 0xfffffff00685b9cc} {
				binary.LittleEndian.PutUint32(ram[vaOff(a):], 0x14000000) // b .
			}
			log.Printf("xnu: APFSTRACE armed (4 sites after the checkpoint geometry query)")
		}
		// DEVGEO: spin at dev_init's geometry check (0x6792c00, cbz w8) to capture the
		// md0 geometry values the backing-store method returned (w8=0 => failure path).
		if os.Getenv("VMM_XNU_DEVGEO") != "" {
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff006792c00):], 0x14000000) // b .
			log.Printf("xnu: DEVGEO armed at 0x6792c00 (b .)")
		}
		// DEVINITRET: spin at dev_init's caller return (0x685b8e0, cbz w0) so the
		// sampler reliably reads dev_init's return value (the VMM handler emulates the
		// cbz + advances).
		if os.Getenv("VMM_XNU_DEVINITRET") != "" {
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff00685b8e0):], 0x14000000) // b .
			log.Printf("xnu: DEVINITRET armed at 0x685b8e0 (b .)")
		}
		// SLEHTRAP: spin at the sleh exception->panic function (0x72a6d24) so the
		// sampler reliably catches it with x0 = arm_saved_state, to dump the real
		// faulting pc/far/esr of the NULL-deref.
		if os.Getenv("VMM_XNU_SLEHTRAP") != "" {
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0072a6d24):], 0x14000000) // b .
			log.Printf("xnu: SLEHTRAP armed at 0x72a6d24 (b .)")
		}
		// DVFS BYPASS: ApplePMGR::getThermalUPOPerfLimiting(CPUComplex*, PerfState,
		// PerfState, UInt32 *out1, UInt32 *out2) REQUIREs perfStateFrequenciesMHz!=0,
		// which is 0 in the VM (no real SoC fuses/PLL). Thermal perf-limiting is
		// meaningless in a VM, so stub it: *out1=0; *out2=0; return 0 (no limit).
		if os.Getenv("VMM_XNU_NO_DVFS_BYPASS") == "" {
			// getThermalUPOPerfLimiting(this=x0, CPUComplex*=x1, PerfState=w2,
			// PerfState=w3, UInt32 *out1=x4, UInt32 *out2=x5); returns x11/x8 where
			// x8=perfStateFrequenciesMHz[w2] (0 in the VM -> div-by-0, hence the
			// REQUIRE). Stub: *out1=0; *out2=0; return 0.
			b := vaOff(0xfffffff005f9a66c)
			binary.LittleEndian.PutUint32(ram[b:], 0x52a00028)    // movz w8, #1, lsl #16  (0x10000 = 1.0 in 16.16)
			binary.LittleEndian.PutUint32(ram[b+4:], 0xb9000088)  // str w8, [x4]
			binary.LittleEndian.PutUint32(ram[b+8:], 0xb90000a8)  // str w8, [x5]
			binary.LittleEndian.PutUint32(ram[b+12:], 0x52800020) // mov w0, #1  (no limiting)
			binary.LittleEndian.PutUint32(ram[b+16:], 0xd65f03c0) // ret
			log.Printf("xnu: ApplePMGR getThermalUPOPerfLimiting stubbed (return 1, out=0x10000 full-perf)")
		}
		// PER-CPU THREAD-WAIT SKIP: 0x71b48b4 calls thread_wait(0x71b4540) for a
		// per-cpu idle-thread (base 0x780b868) to leave TH_RUN. On a single vCPU that
		// never happens (the idle thread stays marked running), so the wait spins/
		// times-out repeatedly and blocks the md0 mount. Skip this specific call site
		// (return 0 = "stopped/success") so the caller proceeds.
		if os.Getenv("VMM_XNU_NO_TWAIT_SKIP") == "" {
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0071b48b4):], 0x52800000) // mov w0, #0 (was bl thread_wait)
			log.Printf("xnu: per-cpu idle thread_wait skipped at 0x71b48b4")
		}
		// TWISTER ERROR-HANDLER BYPASS: AppleTwisterErrorHandler configures the A9
		// CPU-complex RAS/error registers (device @IPA 0x200000000) in a long MMIO
		// loop that never settles against the stub. Not needed in a VM; stub the
		// per-domain config fn (0x667cca4; its return is unused by the 15-domain loop).
		if os.Getenv("VMM_XNU_NO_TWISTER_BYPASS") == "" {
			b := vaOff(0xfffffff00667cca4)
			binary.LittleEndian.PutUint32(ram[b:], 0x52800000)   // mov w0, #0
			binary.LittleEndian.PutUint32(ram[b+4:], 0xd65f03c0) // ret
			log.Printf("xnu: AppleTwisterErrorHandler config fn stubbed (0x667cca4)")
		}
		// FAIRPLAY BYPASS: FairPlayIOKit's firmware method (0x64d8a70) reads an
		// uninitialized `this` field (+0x2d00) because its SEP/firmware dependency is
		// absent in the VM -> data-abort/alignment panic. DRM isn't boot-critical;
		// stub the method to return 0 (fail) so it never derefs the garbage field.
		if os.Getenv("VMM_XNU_NO_FAIRPLAY_BYPASS") == "" {
			b := vaOff(0xfffffff0064d8a70)
			binary.LittleEndian.PutUint32(ram[b:], 0x52800000)   // mov w0, #0
			binary.LittleEndian.PutUint32(ram[b+4:], 0xd65f03c0) // ret
			log.Printf("xnu: FairPlayIOKit firmware method stubbed (return 0)")
		}
		// PCIe BYPASS: AppleS800xPCIe::configure(IOService*) REQUIREs _phyTunables
		// (a DT phy-tunables blob iBoot supplies) and panics without it. The rootfs
		// is md0 (no real PCIe/NVMe), so stub configure() to return false — IOKit
		// then just doesn't bring up the PCIe controller.
		if os.Getenv("VMM_XNU_NO_PCIE_BYPASS") == "" {
			b := vaOff(0xfffffff005feb130)
			rv := uint32(0x52800020) // mov w0, #1 (true) — fully "succeed" so dependents construct
			if os.Getenv("VMM_XNU_PCIE_FALSE") != "" {
				rv = 0x52800000 // mov w0, #0 (false)
			}
			binary.LittleEndian.PutUint32(ram[b:], rv)
			binary.LittleEndian.PutUint32(ram[b+4:], 0xd65f03c0) // ret
			log.Printf("xnu: AppleS800xPCIe::configure stubbed (return %d)", (rv>>5)&1)
		}
		// READDBG: spin right AFTER `bl _cluster_read` (0x67c4d0c, the `cmp w0,#0x16`)
		// so the sampler can dump the retval + inode flags for the read that returns
		// EINVAL (the dyld shared-cache read). Sampler emulates the cmp (NZCV) + steps on.
		if os.Getenv("VMM_XNU_READDBG") != "" || os.Getenv("VMM_XNU_CACHESERVE") != "" || os.Getenv("VMM_XNU_SERVEDIR") != "" || os.Getenv("VMM_XNU_SRMAP") != "" || os.Getenv("VMM_XNU_OPENTRACE") != "" || os.Getenv("VMM_XNU_CSBLOB") != "" {
			// Re-targeted capture: 0x67c4d08 is NOT on the failing read's path. The
			// retval-22 reaches the diagnostic via a w19-setter — 0x67c4e7c (mov x19,x0,
			// after the cluster_read branch) or 0x67c4ec0 (mov x19,x0, inline uiomove).
			// Spin at BOTH (apfs-text spins ARE caught by the sampler, like APFSDBG); the
			// handler dumps GPRs when x0==EINVAL(22), emulates mov x19,x0, and steps past.
			// The REAL failing-read cluster_read is at 0x67ceb40 (diagnostic line 10081 is
			// at 0x67ceb84 — the 0x67c4xxx function was never even executed). Spin at the
			// call; the handler dumps args (x0=ubc,x1=uio,x2=filesize,x3=flags) for the
			// main-cache read, then emulates the `bl _cluster_read` (via stub 0x687d8d4)
			// so the read still runs.
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0067ceb40):], 0x14000000) // b . (before call: args)
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0067ceb48):], 0x14000000) // b . (after call: retval)
			icacheFlush(unsafe.Pointer(&ram[vaOff(0xfffffff0067ceb40)]), 4)
			icacheFlush(unsafe.Pointer(&ram[vaOff(0xfffffff0067ceb48)]), 4)
			log.Printf("xnu: READDBG armed at 0x67ceb40 (REAL cluster_read call) + 0x67ceb48 (retval)")
			if os.Getenv("VMM_XNU_SRMAP") != "" {
				binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff007267c70):], 0x14000000)
				icacheFlush(unsafe.Pointer(&ram[vaOff(0xfffffff007267c70)]), 4)
				log.Printf("xnu: SRMAP armed at 0x7267c70 (shared-region map setup fn)")
			}

			if os.Getenv("VMM_XNU_OPENTRACE") != "" {
				binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff00730d8c0):], 0x14000000)
				icacheFlush(unsafe.Pointer(&ram[vaOff(0xfffffff00730d8c0)]), 4)
				log.Printf("xnu: OPENTRACE armed at 0x730d8c0 (cache_lookup name trace)")
			}

			if os.Getenv("VMM_XNU_CSBLOB") != "" {
				binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0075e0b78):], 0x14000000)
				icacheFlush(unsafe.Pointer(&ram[vaOff(0xfffffff0075e0b78)]), 4)
				log.Printf("xnu: CSBLOB armed at 0x75e0b78")
			}
			if os.Getenv("VMM_XNU_CRINNER") != "" {
				// spin at cluster_read_ext's loop-top error detect (0x73144ec: ccmp w0,#0):
				// when a state-machine handler set w0!=0, x30 still points just AFTER the
				// failing `bl`, so we can decode exactly which callee returned EINVAL(22).
				binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0073144ec):], 0x14000000)
				icacheFlush(unsafe.Pointer(&ram[vaOff(0xfffffff0073144ec)]), 4)
				log.Printf("xnu: CRINNER armed at 0x73144ec (loop-top error detect)")
			}
		}
		// CRFIX: apfs_vnop_read's chunk loop calls cluster_read; if it returns EINVAL
		// (22) AND a retry flag (w24) is set, it falls through to a buffered re-read
		// (0x681ba4c) instead of failing. The dyld shared-cache read gets EINVAL from
		// cluster_read with w24=0, so it errors -> "Library not loaded". Drop the w24
		// mask (`and w8,w24,w8` -> `mov w8,w8`) so ANY cluster_read EINVAL takes the
		// buffered retry path, which handles the read our md0 mount rejects directly.
		// NOTE: CRFIX (force the buffered retry) does NOT fix it — the retry path
		// reads via the same extents and also fails, confirming the failure is at the
		// APFS extent/blockmap DATA read, not the read strategy. Left opt-in for study.
		if os.Getenv("VMM_XNU_CRFIX") != "" {
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0067c4d14):], 0x2a0803e8) // mov w8, w8 (was and w8,w24,w8)
			log.Printf("xnu: CRFIX armed (0x67c4d14: force buffered retry on cluster_read EINVAL)")
		}
		// NOCACHEOFF: no-op _vnode_setnocache so dyld's F_NOCACHE on the shared cache is
		// ignored -> reads go through the buffered cluster_read_copy path instead of the
		// direct/UPL path that returns EINVAL past ~512MB on our md0 mount.
		if os.Getenv("VMM_XNU_NOCACHEOFF") != "" {
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff007347be8):], 0xd65f03c0) // ret (no-op)
			log.Printf("xnu: vnode_setnocache no-op'd (VNOCACHE disabled)")
		}
	}
	if os.Getenv("VMM_XNU_NO_AMFI") == "" {
		// CoreTrust / static-trust-cache bypass — a direct port of checkra1n/
		// palera1n kpf's "trustcache" patch (checkra1n/PongoOS iOS15 branch,
		// kpf/trustcache.c, kpf_trustcache_old_callback — the pattern used for
		// iOS 12.0 through 16.3, which covers 15.8.8). This is the documented,
		// established fix for exactly the "shenanigans!"/StaticPlatformPolicy wall:
		// AMFI's in-kernel CoreTrust check calls pmap_lookup_in_static_trust_cache
		// to see if a binary's cdhash is in the (real, hardware-backed) static trust
		// cache; on a jailbroken/no-TC device this always misses, so AMFI falls back
		// to querying userspace amfid — which can't exist pre-launchd, hence the
		// panic. checkra1n's fix: make the lookup unconditionally report "found,
		// flags=0x101" (TC_FLAG / trusted), so AMFI validates in-kernel with no TC
		// and no amfid needed.
		//
		// Located AMFI's own call site by resolving the kext's real __TEXT_EXEC
		// range from __PRELINK_INFO (_PrelinkExecutableLoadAddr) and its embedded
		// Mach-O's __TEXT_EXEC segment (0x5c0c000..0x5c1bf2c) — a `bl <stub>` at
		// 0x5c10414 immediately followed by `mov w8,#0x101` (checkra1n's exact
		// "old" match pattern). The stub at the bl target is a standard
		// adrp+ldr+br GOT trampoline; resolving its GOT pointer gives
		// 0xfffffff00729a91c, which the kernel's own symbol table names
		// _pmap_lookup_in_static_trust_cache — confirming the match.
		//
		// Patch (verbatim from checkra1n): overwrite the lookup's entry with
		//   movz x0, #0x101 ; ret
		binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff00729a91c):], 0xd2802020) // movz x0, #0x101
		binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff00729a920):], 0xd65f03c0) // ret
		log.Printf("xnu: pmap_lookup_in_static_trust_cache stubbed to report trusted (checkra1n trustcache port, 0x729a91c)")

		// AMFI code-signature bypass — a direct port of the checkra1n/palera1n kpf
		// "amfi_execve_tail" patch (checkra1n/PongoOS iOS15 branch, kpf/main.c +
		// shellcode.S). Was meant as belt-and-suspenders alongside the trust-cache
		// stub above, but A/B testing implicated it in the post-AMFI MAC-policy-hook
		// panic (kauth_proc_label_update -> garbage blr, see STATUS.md): with this
		// shellcode disabled, boot proceeds much further — sustained genuine EL0
		// execution (varying CPSR, PC touching the userspace commpage range
		// 0xffffffc0...) instead of panicking at the same spot every run. Root cause
		// not fully confirmed, but the mechanism is plausible: this hijacks a RET
		// inside AMFI's own __TEXT_EXEC, and Sandbox.kext (which cross-kext-calls
		// into AMFI per its OSBundleLibraries dependency) may route through the same
		// address with a different calling convention than this shellcode assumes,
		// corrupting Sandbox's registration/stack state. DISABLED BY DEFAULT
		// (opt-in via VMM_XNU_AMFI_SHELLCODE) — the trust-cache stub alone already
		// clears the actual AMFI/CoreTrust wall; this was never load-bearing for that.
		//
		// Locate the hook exactly as kpf does: the sequence
		//   ldr w8,[xN] ; cbz w0,fwd ; movz w9,0x2200
		// (matched uniquely at 0x5c1191c here); amfi_ret is the next RET (0x5c11a84).
		// Install checkra1n's amfi_execve_hook shellcode in a __TEXT_EXEC code cave and
		// branch amfi_ret -> shellcode. The shellcode (per shellcode.S):
		//   ldr x0,[sp,#8]        ; cs_flags (stack-passed arg, live at the RET's sp)
		//   ldr w1,[x0]
		//   orr w1,#0x0400000f    ; CS_PLATFORM_BINARY|CS_VALID|CS_ADHOC|CS_GET_TASK_ALLOW|CS_INSTALLER
		//   bic w1,#0x3f00        ; clear CS_HARD|CS_KILL|CS_CHECK_EXPIRATION|CS_RESTRICT|CS_ENFORCEMENT|CS_REQUIRE_LV
		//   str w1,[x0] ; mov x0,#0 ; ret
		if os.Getenv("VMM_XNU_AMFI_SHELLCODE") != "" {
			const amfiRet = 0xfffffff005c11a84
			const cave = 0xfffffff00714d714 // 0x28ec-byte zero pad in __TEXT_EXEC __text
			shellcode := []uint32{
				0xf94007e0, // ldr x0, [sp, #8]
				0xb9400001, // ldr w1, [x0]
				0x528001e2, // movz w2, #0x000f
				0x72a08002, // movk w2, #0x0400, lsl #16   -> w2 = 0x0400000f
				0x2a020021, // orr w1, w1, w2
				0x5287e002, // movz w2, #0x3f00
				0x0a220021, // bic w1, w1, w2              -> clear kill/enforce bits
				0xb9000001, // str w1, [x0]
				0xd2800000, // mov x0, #0
				0xd65f03c0, // ret
			}
			for i, insn := range shellcode {
				binary.LittleEndian.PutUint32(ram[vaOff(cave)+uint64(i*4):], insn)
			}
			delta := (uint64(cave) - uint64(amfiRet)) & 0x03ffffff
			binary.LittleEndian.PutUint32(ram[vaOff(amfiRet):], uint32(0x14000000|delta)) // b cave
			log.Printf("xnu: AMFI cs-flags shellcode installed (checkra1n port): amfi_ret 0x%x -> cave 0x%x", uint64(amfiRet), uint64(cave))
		}
	}
	if os.Getenv("VMM_XNU_NOWAIT") != "" {
		// Make IOService::waitForService (its notification-wait worker) non-blocking
		// by clamping the sleep deadline to an already-past absolute time (x4=1):
		// lck_mtx_sleep_deadline then returns TIMED_OUT immediately AND re-acquires
		// the lock correctly. Unlike returning NULL, a service that's already
		// present is still returned (the initial match precedes the sleep), so the
		// root-media wait still works — only genuinely-absent services yield NULL.
		// bsd_init blocks here pre-launchd waiting for a service that never
		// publishes on this hardware-less VM.
		binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff007703cd8):], 0xd2800024) // mov x4,#1
		log.Printf("xnu: waitForService wait-deadline clamped (non-blocking)")
	}
	if os.Getenv("VMM_XNU_TIMEJUMP") != "" {
		// Jetsam tolerance for the VMM_XNU_TIMEJUMP clock jump: jumping the guest
		// clock +90h fires every queued timer, and memorystatus_jetsam_thread then
		// panics ("no victim! ... @kern_memorystatus.c:4256" — its backlog delta is
		// huge and launchd is the only process). Redirect the panic preamble
		// (0x75b564c) to the function epilogue (0x75b562c) so the jetsam check
		// returns cleanly instead.
		binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0075b564c):], 0x17fffff8) // b 0x75b562c
		log.Printf("xnu: TIMEJUMP jetsam no-victim panic patched to return")
	}
	// 1PROC: confine the scheduler to CPU0. The A9 is dual-core and the DT declares
	// cpu0+cpu1, so XNU registers 2 processors — but the VMM runs one vCPU with no
	// Apple secondary-CPU bringup, so CPU1 never executes. choose_processor
	// (0x71a8964) otherwise routes runnable threads onto phantom CPU1 (launchd's
	// post-exec EL0 thread ends up runnable-but-never-scheduled) and faults at
	// 0x71a8a84 walking CPU1's uninitialised struct. Force its "skip CPU1" branch
	// (0x71a89f8 tbz w9,#1,0x71a8a60) unconditional so every scheduling decision
	// keeps x10=0 (CPU0) → thread runs on the CPU that exists → first EL0. Keeps
	// the 2-CPU DT intact (IOKit needs it; excising cpu1 panics SEP/PCIe).
	if os.Getenv("VMM_XNU_1PROC") != "" {
		binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0071a89f8):], 0x1400001a) // b 0x71a8a60
		log.Printf("xnu: 1PROC choose_processor pinned to CPU0 (0x71a89f8 -> b 0x71a8a60)")
		// VMM_XNU_1PROC2: also NOP the EARLIER CPU1-routing branch. This block
		// (0x71a8964..0x71a8ab0) is a pset max-priority recompute (`strh w8,[x0]`
		// stores max(pri_a,pri_b) to pset+0). It picks the processor index via TWO
		// branches: 0x71a89f8 (both-available load-compare, patched above) and the
		// earlier 0x71a89f0 `tbz w9,#0,0x71a8a44` — when CPU0's bit in the candidate
		// mask [pset+0x30] is CLEAR, it jumps to 0x71a8a44 → lowest set bit (bit0
		// masked off) = CPU1. NOP 0x71a89f0 so x10 stays 0 (CPU0). RESULT (2026-09-01):
		// this removes the CPU1-commit user-memory abort (FAR 0x16xxxxxxx) but exposes
		// the NEXT wall — the runq-priority scan at 0x71a8a60 derefs a wild pointer
		// (reads 0xffffffff via [pset+0x78] index), a Data Abort (ESR 0x96000005,
		// EC=0x25, DFSC=0x05) because the pset's per-processor runq bookkeeping is
		// uninitialised: CPU1 never came up. So confinement alone can't reach EL0;
		// CPU1 must be initialised (real bringup) or the pset reduced to 1 processor.
		// Kept opt-in so plain VMM_XNU_1PROC keeps its documented behaviour.
		if os.Getenv("VMM_XNU_1PROC2") != "" {
			binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0071a89f0):], 0xd503201f) // nop
			log.Printf("xnu: 1PROC2 also NOP 0x71a89f0 (second CPU1-routing branch → pset-priority scan wall)")
		}
	}
	// PSETMASK: install a boot-time trampoline at choose_processor's entry
	// (0x71a85bc) that records the pset pointer (x0) into a writable scratch and
	// then runs the original prologue — so the VMM learns pset0 WITHOUT halting
	// the vCPU (a spin-capture trips XNU's spinlock timeout). The sampler then
	// clears CPU1 from pset0's schedulable mask.
	if os.Getenv("VMM_XNU_PSETMASK") != "" {
		const cave = uint64(0xfffffff00714d814)
		scratch := ipaToVA(xnuBootCpuTblIPA) + 0x100
		psetScratchVA = scratch
		bl := func(from, to uint64) uint32 { return 0x14000000 | uint32((int64(to)-int64(from))>>2)&0x03ffffff }
		ret := uint64(0xfffffff0071a85c0)
		insns := []uint32{
			0xd2800011 | uint32(scratch&0xffff)<<5,     // movz x17, #lo16
			0xf2a00011 | uint32(scratch>>16&0xffff)<<5, // movk x17, #mid16, lsl 16
			0xf2c00011 | uint32(scratch>>32&0xffff)<<5, // movk x17, #hi16, lsl 32
			0xf2e00011 | uint32(scratch>>48&0xffff)<<5, // movk x17, #top16, lsl 48
			0xf9000220,                             // str x0, [x17]
			0xf657bda9,                             // stp x22,x21,[sp,#-0x30]! (orig)
			0xd2800010 | uint32(ret&0xffff)<<5,     // movz x16, #lo16(ret)
			0xf2a00010 | uint32(ret>>16&0xffff)<<5, // movk x16, #mid16, lsl 16
			0xf2c00010 | uint32(ret>>32&0xffff)<<5, // movk x16, #hi16, lsl 32
			0xf2e00010 | uint32(ret>>48&0xffff)<<5, // movk x16, #top16, lsl 48
			0xd61f0200,                             // br x16
		}
		_ = bl
		for i, w := range insns {
			binary.LittleEndian.PutUint32(ram[vaOff(cave)+uint64(i*4):], w)
		}
		binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0071a85bc):], bl(0xfffffff0071a85bc, cave)) // b cave
		icacheFlush(unsafe.Pointer(&ram[vaOff(cave)]), 0x80)
		icacheFlush(unsafe.Pointer(&ram[vaOff(0xfffffff0071a85bc)]), 8)
		var cb []string
		for i := 0; i < len(insns); i++ {
			cb = append(cb, fmt.Sprintf("0x%08x", binary.LittleEndian.Uint32(ram[vaOff(cave)+uint64(i*4):])))
		}
		log.Printf("xnu: PSETMASK trampoline installed (cave 0x%x = %v, entry@0x71a85bc=0x%08x, scratch 0x%x)", cave, cb, binary.LittleEndian.Uint32(ram[vaOff(0xfffffff0071a85bc):]), scratch)
	}
	if os.Getenv("VMM_XNU_KILLSENSOR") != "" {
		// The sensor thread's termination frees the driver's static (0x7885490);
		// its still-running poll then crashes in these four kernel accessors
		// ("Kernel data abort at pc 0x77a1974"). Patch them to safe constants so
		// the handler completes without touching the freed state: ready=1 (the
		// bic w0,1,v>>9 gate — bit 9 of the value clear => ready), the write
		// accessor becomes a ret, and the two read accessors return 0.
		put := func(va uint64, w uint32, what string) {
			binary.LittleEndian.PutUint32(ram[vaOff(va):], w)
			log.Printf("xnu: KILLSENSOR patch %s @0x%x", what, va)
		}
		put(0xfffffff0077a1948, 0x52800020, "sensor-ready -> 1")   // mov w0, #1
		put(0xfffffff0077a194c, 0xd65f03c0, "sensor-ready ret")    // ret
		put(0xfffffff0077a1960, 0xd65f03c0, "sensor-write -> ret") // ret
		put(0xfffffff0077a1970, 0x52800000, "sensor-read -> 0")    // mov w0, #0
		put(0xfffffff0077a1974, 0xd65f03c0, "sensor-read ret")     // ret
		put(0xfffffff0077a1984, 0x52800000, "sensor-read2 -> 0")   // mov w0, #0
		put(0xfffffff0077a1988, 0xd65f03c0, "sensor-read2 ret")    // ret
		// MISTAKEN EARLIER DIAGNOSIS — these five are NOT the sensor poll's
		// sysctl-string copyout/strlcpy. 0x58efc0/0x58f01c/0x58f050/0x58f070 are
		// load_init_program_at_path's OWN copyouts (path "/sbin/launchd", the
		// RB_SINGLE argv, and the argv64/argv32 block), and 0x588f58 is
		// exec_save_path's strlcpy that copies the exec path into ip_strings.
		// Skipping them left the exec path empty -> namei("") -> ENOENT, the
		// "Process 1 exec of /sbin/launchd failed, errno 2" wall. Gated off so
		// the boot's real exec-path copies run again.
		if os.Getenv("VMM_XNU_SKIPCOPY") != "" {
			put(0xfffffff00758efc0, 0x52800000, "load_init copyout path -> skip (w0=0)") // mov w0, #0
			put(0xfffffff00758f01c, 0x52800000, "load_init copyout -s -> skip (w0=0)")
			put(0xfffffff00758f050, 0x52800000, "load_init copyout argv64 -> skip (w0=0)")
			put(0xfffffff00758f070, 0x52800000, "load_init copyout argv32 -> skip (w0=0)")
			put(0xfffffff007588f58, 0x52800000, "exec_save_path strlcpy -> skip (w0=0)")
		}
		// The exec reap parks the old thread in the F2 continuation (wait-timer
		// inactivate, 0x71bb27c). On resume F2 walks a lck_rw lock that the task
		// teardown already freed, so the thread faults (data abort 0x71a8a84)
		// and the reap never completes. Gate a bypass: make F2 just `ret` so the
		// reaped thread skips the freed lock and completes termination.
		if os.Getenv("VMM_XNU_SKIPF2") != "" {
			put(0xfffffff0071bb27c, 0xd65f03c0, "F2 wait-timer-inactivate -> ret (skip freed lock)")
		}
		// task_deallocate_internal's terminal park (0x71cafa8: thread_block_internal
		// with thread_terminate_continue) is where the LAST old-task thread parks
		// and waits for a release (depress_abandon from the sensor poll) that never
		// comes. Gate a bypass: NOP the park so the deallocation returns without
		// parking (its return value is unused), letting the exec wake launchd.
		if os.Getenv("VMM_XNU_SKIPPARK") != "" {
			put(0xfffffff0071cafa8, 0xd503201f, "task_deallocate terminal park -> nop")
		}
		// The reaped threads resume via the F2 continuation (wait-timer
		// inactivate, 0x71bb27c). Its epilogue tail-branches to
		// _ml_set_interrupts_enabled whose `ret` goes through the context's
		// never-set x30 -> PC 0 -> instruction-abort panic (the observed
		// fetch-at-0). Route the F2 tail into a trampoline (cave past the
		// injection stub, so the boot-time write survives) that calls
		// thread_block(thread, thread_terminate_continue, thread) — the
		// terminal park the reap chain is supposed to end in.
		// GATED: this only ever runs on the boot's OWN reaps (the F2 = the
		// other-thread path), and it makes the boot panic EARLIER
		// (thread_terminate_continue wake) than the native chain would.
		if os.Getenv("VMM_XNU_TRAMP") != "" {
			put(0xfffffff0071bb340, 0x17fe4965, "F2 tail -> terminal-park trampoline")
			// thread_block_internal(cont=x0, param=x1, reason=x2) — the thread is
			// the CURRENT one (tpidr_el1), not an argument.
			put(0xfffffff00714d8d4, 0x52800020, "tramp: mov w0, #1 (enable)")
			put(0xfffffff00714d8d8, 0x94056c4c, "tramp: bl _ml_set_interrupts_enabled")
			put(0xfffffff00714d8dc, 0xd2962300, "tramp: mov x0, #0xb118")
			put(0xfffffff00714d8e0, 0xf2a0e380, "tramp: movk x0, #0x71c, lsl 16")
			put(0xfffffff00714d8e4, 0xf2dffe00, "tramp: movk x0, #0xfff0, lsl 32")
			put(0xfffffff00714d8e8, 0xf2ffffe0, "tramp: movk x0, #0xffff, lsl 48")
			put(0xfffffff00714d8ec, 0xd538d088, "tramp: mrs x8, tpidr_el1 (thread)")
			put(0xfffffff00714d8f0, 0xaa0803e1, "tramp: mov x1, x8 (param)")
			put(0xfffffff00714d8f4, 0xd2800002, "tramp: mov x2, #0 (reason)")
			put(0xfffffff00714d8f8, 0xb901911f, "tramp: str wzr, [x8,#0x190] (irq-depth=0)")
			put(0xfffffff00714d8fc, 0xb901d11f, "tramp: str wzr, [x8,#0x1d0] (preemption=0)")
			put(0xfffffff00714d900, 0xf901051f, "tramp: str xzr, [x8,#0x208] (deadline=0)")
			put(0xfffffff00714d904, 0x52800fc9, "tramp: mov w9, #0x7e")
			put(0xfffffff00714d908, 0x394f6d0a, "tramp: ldrb w10, [x8,#0x3db]")
			put(0xfffffff00714d90c, 0x0a09014a, "tramp: and w10, w10, w9")
			put(0xfffffff00714d910, 0x390f6d0a, "tramp: strb w10, [x8,#0x3db]")
			put(0xfffffff00714d914, 0xb941990a, "tramp: ldr w10, [x8,#0x198]")
			put(0xfffffff00714d918, 0x5280020b, "tramp: mov w11, #0x10")
			put(0xfffffff00714d91c, 0x2a0b014a, "tramp: orr w10, w10, w11")
			put(0xfffffff00714d920, 0xb901990a, "tramp: str w10, [x8,#0x198]")
			put(0xfffffff00714d924, 0xf900751f, "tramp: str xzr, [x8,#0xe8]")
			put(0xfffffff00714d928, 0x14017eaa, "tramp: b thread_block")
		}
	}
	if s := os.Getenv("VMM_XNU_SPIN"); s != "" {
		for _, part := range strings.Split(s, ",") {
			if va, e := strconv.ParseUint(part, 0, 64); e == nil {
				binary.LittleEndian.PutUint32(ram[vaOff(va):], 0x14000000) // b . (spin marker)
				log.Printf("xnu: SPIN probe installed at 0x%x", va)
			}
		}
	}

	// boot_args (Revision 2, Version 1). virtBase is the REAL high VA; physBase
	// is the aligned RAM base; slide is 0.
	// Restore ramdisk: load it into DRAM at xnuRamdiskIPA (if present). When it is,
	// boot with rd=md0 and advertise it in the DT so the kernel mounts it as root.
	var ramdisk []byte
	var rdErr error
	if serveRootfs {
		rdErr = fmt.Errorf("full-OS rootfs served as md0 (VMM_XNU_ROOTFS)")
		log.Printf("xnu: %v — skipping restore ramdisk", rdErr)
	} else {
		ramdisk, rdErr = loadRamdisk(kcPath)
		if rdErr != nil {
			log.Printf("xnu: no ramdisk (%v); kernel will wait for a root device", rdErr)
		} else {
			rdOff := uint64(xnuRamdiskIPA - xnuRamBase)
			if rdOff+uint64(len(ramdisk)) > uint64(len(ram)) {
				return fmt.Errorf("ramdisk (%d bytes) doesn't fit at ipa 0x%x in ram", len(ramdisk), uint64(xnuRamdiskIPA))
			}
			copy(ram[rdOff:], ramdisk)
			log.Printf("xnu: ramdisk at ipa 0x%x len 0x%x", uint64(xnuRamdiskIPA), len(ramdisk))
		}
	}

	// Static trust cache: load next to the ramdisk so AMFI trusts the ramdisk's
	// adhoc-signed launchd (its cdhash is in this TC). Wired via the DT memory-map
	// TrustCache entry below.
	var trustCache []byte
	tcErr := fmt.Errorf("disabled")
	if os.Getenv("VMM_XNU_TRUSTCACHE") != "" {
		trustCache, tcErr = loadTrustCache(kcPath)
	}
	if tcErr != nil {
		log.Printf("xnu: no trust cache (%v); AMFI may reject adhoc-signed binaries", tcErr)
	} else {
		tcOff := uint64(xnuTrustCacheIPA - xnuRamBase)
		if tcOff+uint64(len(trustCache)) > uint64(len(ram)) {
			return fmt.Errorf("trust cache (%d bytes) doesn't fit at ipa 0x%x in ram", len(trustCache), uint64(xnuTrustCacheIPA))
		}
		copy(ram[tcOff:], trustCache)
		log.Printf("xnu: trust cache at ipa 0x%x len 0x%x", uint64(xnuTrustCacheIPA), len(trustCache))
	}

	baOff := uint64(xnuBootArgsIPA - xnuRamBase)
	ba := ram[baOff : baOff+0x400]
	binary.LittleEndian.PutUint16(ba[0:2], kBootArgsRev)
	binary.LittleEndian.PutUint16(ba[2:4], 1)
	binary.LittleEndian.PutUint64(ba[0x08:0x10], xnuVirtBase) // virtBase (high)
	binary.LittleEndian.PutUint64(ba[0x10:0x18], xnuPhysBase) // physBase (aligned)
	binary.LittleEndian.PutUint64(ba[0x18:0x20], dramSize)    // memSize (extended for rootfs)
	// topOfKernelData: with a boot framebuffer, extend it past the FB so the FB sits
	// inside the reserved static region (kernel never allocates general RAM there).
	topKD := uint64(xnuBootArgsIPA + 0x400000)
	if os.Getenv("VMM_XNU_FB") != "" {
		topKD = uint64(xnuFramebufferIPA) + vramCarveSize()
	}
	binary.LittleEndian.PutUint64(ba[0x20:0x28], topKD) // topOfKernelData (physical)
	// Boot framebuffer (VMM_XNU_FB): fill boot_args.Boot_Video (offset 0x28) with a
	// linear framebuffer the kernel's PE console (initialize_screen/vc_progress)
	// draws into. This bypasses the disp0/IOMFB display-controller driver (which is
	// DT-disabled), so we get the verbose-boot console + boot spinner pixels WITHOUT
	// emulating display hardware. The FB is protected via the topOfKernelData bump above.
	if os.Getenv("VMM_XNU_FB") != "" {
		fbIPA := uint64(xnuFramebufferIPA)
		binary.LittleEndian.PutUint64(ba[0x28:0x30], fbIPA)        // v_baseAddr (phys)
		binary.LittleEndian.PutUint64(ba[0x30:0x38], 1)            // v_display = 1 (graphics active)
		binary.LittleEndian.PutUint64(ba[0x38:0x40], xnuFbWidth*4) // v_rowBytes
		binary.LittleEndian.PutUint64(ba[0x40:0x48], xnuFbWidth)   // v_width
		binary.LittleEndian.PutUint64(ba[0x48:0x50], xnuFbHeight)  // v_height
		binary.LittleEndian.PutUint64(ba[0x50:0x58], 32)           // v_depth (bpp)
		log.Printf("xnu: boot framebuffer %dx%d 32bpp @ipa 0x%x (boot_args.Video set, topKD->0x%x)", xnuFbWidth, xnuFbHeight, fbIPA, topKD)
	}
	{
		// CommandLine[] starts at 0x6c (immediately after deviceTreeLength@0x68),
		// NOT 0x70 — writing at 0x70 left 4 leading NULs so the kernel parsed an
		// empty boot-args string (serial/verbose never took effect).
		// amfi/cs args disable code-signing enforcement so the ramdisk's signed
		// launchd is allowed to exec without a trust cache (bring-up).
		// NOTE: amfi_get_out_of_my_way does NOT exist in iOS 15.8 AMFI (verified: the
		// string isn't in the kernelcache). The real boot-arg is
		// amfi_allow_any_signature=1. cs_enforcement_disable + amfi_allow_any_signature
		// let the ramdisk's adhoc-signed launchd exec without a trust cache.
		// gpu=0 is the documented default iOS boot-arg in the reference: it is the historical
		// lever that forced iOS onto CoreAnimation's software (CPU) compositor and kept
		// the GPU from being brought up. We run the reference-exact no-GPU path (the sgx
		// node is pruned, see below; AGXAccelerator never attaches), so this matches
		// their config. NOTE: iOS 14+ reportedly ignores this token (the CA software-path
		// selection moved into QuartzCore), so the real force-software lever is a
		// userspace QuartzCore/deny-MTLDevice patch, not this boot-arg — gpu=0 is kept
		// for fidelity/belt-and-suspenders only.
		cmdline := "debug=0x14e -v serial=3 amfi_allow_any_signature=1 amfi=0xff cs_enforcement_disable=1 -unsafe_kernel_text gpu=0"
		// A9 is dual-core but we run 1 vCPU by default; XNU otherwise registers a
		// phantom 2nd processor the scheduler can dispatch to (choose_processor
		// faults on it). VMM_XNU_CPUS caps the CPU count via the boot-arg.
		if c := os.Getenv("VMM_XNU_CPUS"); c != "" {
			cmdline += " cpus=" + c
		}
		// IOKit matching diagnostics: VMM_XNU_IODEBUG=0x1c sets gIOKitDebug to
		// log Match(0x10)|Register(0x08)|Start(0x04) for every driver, so a boot
		// trace shows whether a given kext's IOResources match actually runs/starts
		// (used to diagnose the AGXFirmwareKextG5P matching-liveness wall). Default off.
		if io := os.Getenv("VMM_XNU_IODEBUG"); io != "" {
			cmdline += " io=" + io
		}
		if rdErr == nil || serveRootfs {
			// rd=md0 makes the root the md0 RAM disk itself — but md0 is an APFS
			// *container*, not a directly-mountable volume, so IOFindBSDRoot loops
			// "Still waiting for root device". VMM_XNU_BOOTUUID switches to the
			// rd=uuid + boot-uuid=<fsUUID> mechanism so IOFindBSDRoot matches the
			// APFS *volume* (published from md0's container) by its fs UUID.
			if bu := os.Getenv("VMM_XNU_BOOTUUID"); bu != "" {
				if os.Getenv("VMM_XNU_RDUUID") != "" {
					cmdline += " rd=uuid boot-uuid=" + bu
				} else {
					cmdline += " rd=md0 boot-uuid=" + bu
				}
			} else {
				cmdline += " rd=md0"
			}
		}
		// Full-OS boot extras (APFS/SSV). Overridable via VMM_XNU_BOOTARGS_EXTRA.
		if serveRootfs {
			if x := os.Getenv("VMM_XNU_BOOTARGS_EXTRA"); x != "" {
				cmdline += " " + x
			}
		}
		copy(ba[0x6c:0x6c+len(cmdline)], cmdline)
	}
	binary.LittleEndian.PutUint64(ba[0x2d8:0x2e0], dramSize) // memSizeActual (extended for rootfs)

	// Device tree above boot_args; deviceTreeP is the physical IPA (the kernel
	// reads it pre-MMU and via the identity map post-MMU).
	dt, dtErr := loadDeviceTree(kcPath)
	if dtErr != nil {
		log.Printf("xnu: WARNING no device tree: %v", dtErr)
	} else {
		patchDeviceTree(dt)
		if os.Getenv("VMM_XNU_1CPU") != "" {
			dt = dtRemoveCpu1(dt)
		}
		// Excise the real NVMe/PCIe storage controllers so their drivers don't probe
		// absent hardware and crash — the rootfs is served as md0 (a VMM RAM disk).
		if os.Getenv("VMM_XNU_NO_STORAGE_PRUNE") == "" {
			prune := map[string]bool{
				// real NVMe/PCIe storage (rootfs is md0)
				"apcie": true, "s3e": true, "nvme-mmu0": true,
				"dart-apcie0": true, "dart-apcie1": true, "dart-apcie3": true,
				"mapper-apcie0": true, "mapper-apcie1": true, "mapper-apcie3": true,
				// firmware coprocessors / peripherals absent in the VM (they half-init
				// off stubbed MMIO -> uninitialized fields -> alignment/data-abort panics)
				"aop": true, "aop-gpio": true, "iop-aop-nub": true,
				"isp": true, "isp-horizon": true, "dart-isp": true, "mapper-isp": true,
				// stockholm = the NFC/embedded-Secure-Element controller (arm-io/uart2/stockholm,
				// compatible "nfc,primary,gpio"). Absent in the VM. keybagd's --init synchronously
				// calls [SEmanager embeddedSecureElement] -> NearField.framework -> nfcd -> SE query
				// which HANGS with no SE hw, blocking keybagd before it registers
				// usermanagerd.synchronous.xpc. Prune so nfcd/NearField report no SE and
				// the query fast-fails/returns nil. (gated by VMM_XNU_KEEP_NFC to re-enable.)
				"stockholm": true,
				"sio-dma":   true, "iop-sio-nub": true,
				"ave": true, "dart-ave": true, "mapper-ave": true,
				// sgx (the AGX GPU) stays pruned — no way to emulate it; leaving it in
				// panics. disp0 (ADBE display controller) + its DART are kept when
				// VMM_XNU_DISP is set, for display bring-up (IOMobileFramebuffer).
				"sgx":       true,
				"dart-jpeg": true, "dart-scaler": true,
			}
			if os.Getenv("VMM_XNU_KEEP_SGX") != "" {
				// EXPERIMENT: keep the AGX GPU node so the driver attaches — probe how far
				// GPU/Metal bring-up gets (and where it faults) as the starting point for a
				// GPU MMIO stub.
				delete(prune, "sgx")
				log.Printf("xnu: VMM_XNU_KEEP_SGX — sgx (AGX GPU) NOT pruned; GPU driver will attach")
			}
			if os.Getenv("VMM_XNU_KEEP_NFC") != "" {
				delete(prune, "stockholm")
				log.Printf("xnu: VMM_XNU_KEEP_NFC — stockholm (NFC/SE) NOT pruned")
			}
			if os.Getenv("VMM_XNU_DISP") == "" {
				prune["disp0"] = true
				prune["dart-disp0"] = true
				prune["mapper-disp0"] = true
			} else {
				log.Printf("xnu: VMM_XNU_DISP set — keeping disp0/dart-disp0/mapper-disp0 in DT (display/IOMFB bring-up)")
			}
			dt = dtPruneNodes(dt, prune)
		}
		if os.Getenv("VMM_XNU_DISP") != "" {
			dt = dtAddDispTimingInfo(dt)
			log.Printf("xnu: injected disp0/display-timing-info (VMM_XNU_DISP)")
		}
		dt = dtAddChosenProps(dt, dramSize)
		if serveRootfs {
			dt = dtAddRamdisk(dt, uint64(xnuRootfsIPA), rootfsSize)
			// Full-OS boot: tell the kernel which sealed System-volume snapshot to
			// boot (iBoot normally sets this). apfs_vfsop_mountroot reads it via
			// fs_lookup_root_snapshot_name; absent => "failed to find bootable volume".
			// Overridable so we can match whatever name the offline snapshot got.
			snap := os.Getenv("VMM_XNU_ROOT_SNAPSHOT")
			if snap == "" {
				snap = "com.apple.os.update-eidolon"
			}
			dt = dtAddNodeProps(dt, "chosen", [][]byte{dtProp("root-snapshot-name", append([]byte(snap), 0))})
			log.Printf("xnu: DT /chosen root-snapshot-name = %q", snap)
		} else if rdErr == nil {
			dt = dtAddRamdisk(dt, uint64(xnuRamdiskIPA), uint64(len(ramdisk)))
		}
		if tcErr == nil {
			dt = dtAddTrustCache(dt, uint64(xnuTrustCacheIPA), uint64(len(trustCache)))
		}
		if os.Getenv("VMM_XNU_SEP") != "" {
			// Option B, step 1 (stand in for iBoot's SEP load): AppleSEPManager::start
			// (kc FUN_fffffff006539d04) only builds its firmware object (mgr+0xd0) when
			// provider->getProperty("sepfw-loaded") is non-null, and _setPowerState only
			// calls _bootSEP (the AKF op2/op5/op7 handshake) when mgr+0xd0 != 0. Without it
			// the AP takes the no-SEP degraded path (zero mailbox frames; sep.go:207). The
			// AppleSEPFirmware ctor also REQUIREs /chosen/memory-map/SEPFW = {u64 paddr,u64
			// size} (else ::start panics). So publish both, and preload the SEP image at
			// paddr (fromPreload does not copy the bytes — iBoot's job). The blob content is
			// immaterial for the boot handshake (AP never reads it before op6).
			const xnuSepFwIPA = xnuPhysBase + 0x30000000 // 0x70314c4000: 16KB-aligned, below ramdisk, above kernel/TrustCache
			const xnuSepFwSize = 0x800000                // 8MB (matches the SEP model's sepDramSize carveout)
			if img, e := os.ReadFile(sepImagePath()); e == nil {
				copy(ram[xnuSepFwIPA-xnuRamBase:], img)
				dt = dtAddNodeProps(dt, "memory-map", [][]byte{dtProp("SEPFW", append(dtU64(xnuSepFwIPA), dtU64(xnuSepFwSize)...))})
				dt = dtAddNodeProps(dt, "sep", [][]byte{dtProp("sepfw-loaded", []byte{1, 0, 0, 0})})
				log.Printf("xnu: SEP firmware carveout @ipa 0x%x size 0x%x; DT sepfw-loaded + /chosen/memory-map/SEPFW added (AppleSEPManager should now run bootSEP)", uint64(xnuSepFwIPA), uint64(xnuSepFwSize))
			} else {
				log.Printf("xnu: VMM_XNU_SEP set but SEP image read failed: %v (SEP enablement skipped)", e)
			}
		}
		if os.Getenv("VMM_XNU_FB") != "" {
			// FB is protected by the topOfKernelData bump (static region); the DT
			// memory-map entry is belt-and-suspenders (harmless if the kernel ignores it).
			dt = dtAddFramebuffer(dt, uint64(xnuFramebufferIPA), vramCarveSize())
			log.Printf("xnu: framebuffer @ipa 0x%x size 0x%x (in reserved static region)", uint64(xnuFramebufferIPA), vramCarveSize())
			if os.Getenv("VMM_XNU_VRAM_MB") != "" {
				// iBoot fills the root /vram node's reg with the display carveout; IOSurfaceRoot
				// registers it as memory region "vram" alias "PurpleGfxMem", which CoreAnimation's
				// framebuffer IOSurfaces are allocated from.
				dt = dtSetNodeProp(dt, "vram", "reg", append(dtU64(uint64(xnuFramebufferIPA)), dtU64(vramCarveSize())...))
				log.Printf("xnu: /vram reg = {0x%x, 0x%x} (display carveout, PurpleGfxMem)", uint64(xnuFramebufferIPA), vramCarveSize())
			}
		}
		dtOff := uint64(xnuDeviceTreeIPA - xnuRamBase)
		copy(ram[dtOff:], dt)
		if os.Getenv("VMM_XNU_DTDUMP") != "" {
			os.WriteFile(os.Getenv("VMM_XNU_DTDUMP"), dt, 0644)
			log.Printf("xnu: DT dumped to %s", os.Getenv("VMM_XNU_DTDUMP"))
		}
		// deviceTreeP is a KVA (the iBoot contract): the kernel dereferences it
		// directly with the MMU on and never converts it. The DT lives inside the
		// static region below topOfKernelData, so its KVA is mapped by BOTH the
		// bootstrap TTBR1 (virtBase->physBase linear, covering all of memSize) and
		// kernel_pmap (which keeps the static region linearly mapped). This is what
		// lets the SecureDT walker at 0x779ea58 dereference DTstart after the switch
		// to kernel_pmap. (A raw-physical deviceTreeP faults there; a KVA above
		// topOfKernelData also faults, since kernel_pmap only maps up to it.)
		dtVA := ipaToVA(xnuDeviceTreeIPA)
		binary.LittleEndian.PutUint64(ba[0x60:0x68], dtVA)            // deviceTreeP (KVA)
		binary.LittleEndian.PutUint32(ba[0x68:0x6c], uint32(len(dt))) // deviceTreeLength
		log.Printf("xnu: device tree at ipa 0x%x va 0x%x len 0x%x", uint64(xnuDeviceTreeIPA), dtVA, len(dt))
	}

	// Empty boot CPU table (walked by the reset vector, not our start_first_cpu
	// entry, but the __const pointer at 0xfffffff0070b8068 is dereferenced with
	// the MMU on, so store its VA).
	tblOff := uint64(xnuBootCpuTblIPA - xnuRamBase)
	for i := uint64(0); i < 0x20; i++ {
		ram[tblOff+i] = 0
	}
	binary.LittleEndian.PutUint64(ram[vaOff(0xfffffff0070b8068):], ipaToVA(xnuBootCpuTblIPA))

	// Diagnostic: overwrite the kernel's EL1 vector pages with hvc stubs so an
	// early native EL1 fault exits to the VMM with ESR/ELR/FAR intact.
	if os.Getenv("VMM_XNU_VECPROBE") == "1" {
		// Apple hv only intercepts HVC/sysreg-traps when the guest PC is LOW
		// (physical); at high VAs they are delivered natively as EC-0. So instead
		// of stubbing the kernel's high-VA vector page, we NOP the kernel's two
		// `msr vbar_el1,x0` sites (0x157074 pre-MMU, 0x157328 post-MMU) and point
		// VBAR at the LOW/physical image of the vector page (0x700014c000). Post-
		// MMU that low VA translates through TTBR0's identity map, and an HVC there
		// DOES exit — so case 0x77 catches the first fault with ESR/ELR/FAR intact.
		for _, vaddr := range []uint64{0xfffffff007157074, 0xfffffff007157328} {
			if binary.LittleEndian.Uint32(ram[vaOff(vaddr):]) == 0xd518c000 {
				binary.LittleEndian.PutUint32(ram[vaOff(vaddr):], 0xd503201f) // nop
			}
		}
		lowVec := uint64(xnuRamBase) + vaOff(0xfffffff007150000)
		// Each slot: mrs x10,esr_el1; mrs x11,far_el1; mrs x12,elr_el1;
		// mrs x13,spsr_el1; b . — capture the fault regs (native mrs, no trap)
		// and spin; the sampler reads x10..x13 when it parks here.
		for slot := 0; slot < 16; slot++ {
			off := lowVec - xnuRamBase + uint64(slot)*0x80
			binary.LittleEndian.PutUint32(ram[off:], 0x14000000) // b . (spin; VMM reads ESR/FAR/ELR)
		}
		xnuLowVec = lowVec
		log.Printf("xnu: VECPROBE low vector page at 0x%x (kernel vbar writes NOP'd)", lowVec)
	}
	if os.Getenv("VMM_XNU_PANICCAP") == "1" {
		// Overwrite panic()'s entry with a stub that stores x0..x7 to a RAM
		// scratch (VA 0xfffffff040000000 -> ram[0x3a000000]) and spins. For the
		// sleh panic "%s at pc 0x%x, lr 0x%x (saved state %p)", that captures
		// x0=fmt, x2=fault PC, x3=fault LR, x4=saved_state — read back by the
		// sampler when the stub spins.
		binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0077c83ec):], 0x14000000) // b . at panic entry
		log.Printf("xnu: PANICCAP stub installed at panic() 0xfffffff0077c83ec")
	}

	if os.Getenv("VMM_XNU_PAPROBE") == "1" {
		binary.LittleEndian.PutUint32(ram[vaOff(0xfffffff0072a0aec):], 0xd4000f02) // hvc #0x78
	}

	stepFile, err := openStepFile(stepPath)
	if err != nil {
		return err
	}
	defer stepFile.Close()

	// trap catcher (unused by XNU: the guest installs its own VBAR).
	catcherOff := uint64(xnuCatcherIPA - xnuRamBase)
	for i := 0; i < catcherSlots; i++ {
		off := catcherOff + uint64(i)*0x80
		binary.LittleEndian.PutUint32(ram[off:off+4], 0xd2800000|(uint32(i)<<5)|10)
		binary.LittleEndian.PutUint32(ram[off+4:off+8], 0xd4000222)
		binary.LittleEndian.PutUint32(ram[off+8:off+12], 0xd69f03e0)
	}

	entryIPA := vaToIPA(xnuEntry)

	// VMM_XNU_CPU1: bring up a real second vCPU (the A9 is dual-core; XNU registers
	// 2 processors from the DT). Without CPU1, launchd's post-exec thread is routed
	// to phantom CPU1 and never scheduled (the Session-5/6 EL0 wall). We create a
	// parked 2nd vCPU and release it at XNU's LowResetVectorBase so it runs the real
	// Apple secondary-init path and initialises its pset/runq slot.
	xnuNumCPUs := 1
	if os.Getenv("VMM_XNU_CPU1") != "" {
		xnuNumCPUs = 2
	}
	xnuSlots := make([]vcpuSlot, xnuNumCPUs)
	for i := range xnuSlots {
		xnuSlots[i] = vcpuSlot{released: make(chan struct{})}
	}

	// VMM_XNU_CRCSTEP: scoped single-step tracer for the failing launchd
	// cluster_read (the XNU boot path builds its own VM here, so crcFile must be
	// opened here — BootWithOptions' copy never runs for -xnu).
	var crcFile *os.File
	if p := os.Getenv("VMM_XNU_CRCSTEP"); p != "" {
		if f, e := os.Create(p); e == nil {
			crcFile = f
			defer f.Close()
			log.Printf("xnu: CRCSTEP trace file %s — will single-step the failing cluster_read (launchd, filesize 0x6ef80)", p)
		} else {
			log.Printf("xnu: CRCSTEP create %s failed: %v", p, e)
		}
	}

	vm := &VM{
		crcFile:   crcFile,
		ram:       ram,
		xnu:       true,
		mmioZero:  os.Getenv("VMM_MMIO_ZERO") != "",
		vcpus:     xnuSlots,
		uart:      &uartPL011{out: os.Stdout},
		s5l:       &s5lUart{out: os.Stdout},
		bootTime:  time.Now(),
		machBoot:  machVmCreate,
		detMode:   os.Getenv("VMM_DETERMINISTIC") != "",
		trace:     trace,
		exitStats: make(map[uint32]uint64),
		idRegs:    make(map[uint32]uint64),
		cpuSnap:   make([]cpuSnapshot, xnuNumCPUs),
		catcherPA: xnuCatcherIPA,
		catcherVA: ipaToVA(xnuCatcherIPA),
		stepFile:  stepFile,
		bootInit: func(h uint64) error {
			// iBoot handoff: MMU OFF, boot_args in x0, PC at the physical entry.
			if err := vcpuSetSysReg(h, 0xc080, 0x30900180); err != nil { // SCTLR_EL1: M=0
				return err
			}
			if err := vcpuSetReg(h, 0, xnuBootArgsIPA); err != nil { // x0 = boot_args (physical)
				return err
			}
			for r := 1; r <= 3; r++ {
				if err := vcpuSetReg(h, uint32(r), 0); err != nil {
					return err
				}
			}
			if err := vcpuSetReg(h, HV_REG_PC, entryIPA); err != nil {
				return err
			}
			if xnuLowVec != 0 {
				if err := vcpuSetSysReg(h, 0xc600, xnuLowVec); err != nil { // VBAR_EL1
					return err
				}
			}
			if probeEntry {
				binary.LittleEndian.PutUint32(ram[entryIPA-xnuRamBase:], 0xd4000222) // hvc #0x11
				log.Printf("xnu: PROBE: entry replaced with hvc, pc=0x%x", entryIPA)
			}
			if pc, err := vcpuGetReg(h, HV_REG_PC); err == nil {
				log.Printf("xnu: bootInit PC readback = 0x%x", pc)
			}
			if stepPath != "" {
				if err := vcpuSetTrapDebugExceptions(h, true); err != nil {
					log.Printf("vmm: trap_debug_exceptions: %v", err)
				}
				if err := vcpuSetSysReg(h, 0x8012, 1); err != nil { // MDSCR_EL1.SS
					return err
				}
			}
			// Clear the hv-level virtual-timer mask so that when the guest's CNTV
			// timer fires (CNTV_CTL.ISTATUS), hv exits with VTIMER_ACTIVATED and we
			// can inject the FIQ that drives XNU's scheduler. (Default-masked; the
			// XNU path never went through the GIC watchdog that unmasks it.)
			if err := vcpuSetVtimerMask(h, false); err != nil {
				log.Printf("vmm: xnu vtimer unmask: %v", err)
			}
			return nil
		},
	}
	vm.s5l.phase = &vm.csPhase
	vm.s5l.sensorOff = &sensorOffCtr{val: func() uint64 {
		rots := []uint64{0x1, 0x3, 0x7, 0xffffffff, 0x80000000, 0x1000001,
			0x6db6, 0x36b0, 0x1b58, 0x4000, 0x2000, 0x1234}
		return rots[int(time.Since(vm.bootTime).Seconds()/20)%len(rots)]
	}}
	vm.s5l.panic = &vm.ifetchPanic
	vm.s5l.panicFP = &vm.ifetchPanicFP
	// Faithful AIC (aic.go): owns the 0x20E100000 interrupt-controller aperture and drives the
	// hv IRQ line from modeled device state. Single-core home-screen boot -> 1 CPU; it asserts
	// on whichever vCPU last exited (vm.aicVcpu, set in handleExit).
	vm.aic = newAIC(1, func(cpu int, level bool) {
		if vm.aicVcpu != 0 {
			vcpuSetPendingIRQ(vm.aicVcpu, level)
		}
	})
	// Faithful GPU (gpu.go): models the sgx AGX regs + the RTBuddy/Fender mailbox, answering the firmware
	// boot handshake via the AIC. Only active when sgx is un-pruned (VMM_XNU_KEEP_SGX) — otherwise the
	// apertures never get touched. Allocated unconditionally; harmless if sgx stays pruned.
	vm.gpu = newGPU(vm.aic)
	// Faithful display controller (disp0.go): owns disp0 reg[0] (0x206200000), answers the
	// SPDS version gate + int-status so the IOMFB driver starts, and drives the 60Hz vblank
	// on AIC 140. Gated by VMM_XNU_DISP (the disp0 DT node is only kept under it); nil otherwise.
	if os.Getenv("VMM_XNU_DISP") != "" {
		// readReg lets disp0.go read the DART-disp0 TTBR the driver programmed (stored in
		// socRegs by socStub) so it can walk the scanout surface. ramBase = xnuRamBase.
		vm.disp = newDisp(vm.aic, vm.ram, xnuRamBase, func(a uint64) uint32 { return vm.socRegs[a] })
		log.Printf("xnu: faithful disp0 model armed (ADP2 @0x%x, vblank AIC %d, scanout via dart-disp0)", uint64(dispBase), dispIRQVblank)
	}
	// Faithful SEP (sep.go): AppleA7IOP V2 mailbox @0x20DA00000 + the SEP two-phase protocol
	// (ROM/loader boot handshake -> SEPOS endpoint discovery). Replaces the VMM_SEP_EMU stub;
	// a working sks endpoint retires VMM_SEP_BYPASS + VMM_AKS_KEYBAG_STUB. Gated by VMM_XNU_SEP.
	if os.Getenv("VMM_XNU_SEP") != "" {
		vm.sep = newSEP(vm.aic)
		log.Printf("xnu: faithful SEP model armed (A7IOP V2 @0x%x, outbox AIC %d)", uint64(sepBase), sepIrqOutbox)
	}
	// Faithful PMGR (pmgr.go): owns the power-state register file @0x20E080000 + the PLL bank
	// @0x210280000. Makes every device power-on / clock-gate / PLL-enable converge so ApplePMGR
	// drives it unpatched. Replaces the socStub cycling register-file + retires the PLL/waitReg
	// driver patches. Gated by VMM_XNU_PMGR.
	if os.Getenv("VMM_XNU_PMGR") != "" {
		vm.pmgr = newPMGR()
		log.Printf("xnu: faithful PMGR model armed (PS file @0x%x, PLL bank @0x%x)", uint64(pmgrBase+0x80000), uint64(pmgrPLLBase+0x80000))
	}
	if p := os.Getenv("VMM_XNU_CACHESERVE"); p != "" {
		if data, err := os.ReadFile(p); err == nil {
			vm.cacheServe = data
			log.Printf("xnu: CACHESERVE loaded %s (%d bytes / 0x%x) — will service kernel (UIO_SYSSPACE) reads of the dyld cache", p, len(data), len(data))
		} else {
			log.Printf("xnu: CACHESERVE failed to load %s: %v", p, err)
		}
	}
	// SERVEDIR: load every file in the dir into serveFiles keyed by SIZE, so the VMM
	// services the exec's kernel (UIO_SYSSPACE) cluster_reads of launchd/dyld/cache
	// (which apfs cluster_read EINVALs on). Sizes of these key files are distinct.
	if dir := os.Getenv("VMM_XNU_SERVEDIR"); dir != "" {
		vm.serveFiles = map[uint64][]byte{}
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			if e.IsDir() {
				continue
			}
			if data, err := os.ReadFile(dir + "/" + e.Name()); err == nil {
				vm.serveFiles[uint64(len(data))] = data
				log.Printf("xnu: SERVEDIR loaded %s (%d bytes) -> serve by size", e.Name(), len(data))
			}
		}
	}
	// VMM_XNU_RETPROBE: comma-separated hex return-site addresses (each must be an
	// unconditional `b <tgt>`). Patch each with `b .` and record the original branch
	// so the full-speed handler logs w0 there and re-emulates the branch. Bisects
	// which callee returns EINVAL(22) without single-stepping the whole read.
	if s := os.Getenv("VMM_XNU_RETPROBE"); s != "" {
		vm.retProbes = map[uint64]uint32{}
		vm.retProbeHits = map[uint64]int{}
		for _, tok := range strings.Split(s, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			addr, err := strconv.ParseUint(strings.TrimPrefix(tok, "0x"), 16, 64)
			if err != nil {
				log.Printf("xnu: RETPROBE bad addr %q: %v", tok, err)
				continue
			}
			off := vaOff(addr)
			orig := binary.LittleEndian.Uint32(ram[off:])
			vm.retProbes[addr] = orig
			binary.LittleEndian.PutUint32(ram[off:], 0x14000000) // b .
			icacheFlush(unsafe.Pointer(&ram[off]), 4)
			log.Printf("xnu: RETPROBE armed at 0x%x (orig 0x%08x)", addr, orig)
		}
	}
	// VMM_XNU_RETFORCE: comma-separated hex sites where the probe forces w0=0
	// (test whether a spurious error is the only blocker). Each is also armed as a
	// RETPROBE so the handler runs there.
	if s := os.Getenv("VMM_XNU_RETFORCE"); s != "" {
		if vm.retProbes == nil {
			vm.retProbes = map[uint64]uint32{}
			vm.retProbeHits = map[uint64]int{}
		}
		vm.retForce = map[uint64]bool{}
		for _, tok := range strings.Split(s, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			addr, err := strconv.ParseUint(strings.TrimPrefix(tok, "0x"), 16, 64)
			if err != nil {
				log.Printf("xnu: RETFORCE bad addr %q: %v", tok, err)
				continue
			}
			// 0x67ceb48 (cluster_read.RET) has a dedicated handler already armed by
			// READDBG; just flag it for forcing, do not arm it as a retProbe (its
			// bytes are already `b .`, which would self-loop as a branch emulation).
			if addr != 0xfffffff0067ceb48 {
				if _, ok := vm.retProbes[addr]; !ok {
					off := vaOff(addr)
					vm.retProbes[addr] = binary.LittleEndian.Uint32(ram[off:])
					binary.LittleEndian.PutUint32(ram[off:], 0x14000000) // b .
					icacheFlush(unsafe.Pointer(&ram[off]), 4)
				}
			}
			vm.retForce[addr] = true
			log.Printf("xnu: RETFORCE armed at 0x%x (w0 -> 0)", addr)
		}
	}
	log.Printf("xnu: entry=ipa 0x%x boot_args=ipa 0x%x virtBase=0x%x physBase=0x%x ram=ipa 0x%x..0x%x",
		entryIPA, uint64(xnuBootArgsIPA), uint64(xnuVirtBase), uint64(xnuPhysBase),
		uint64(xnuRamBase), uint64(xnuRamBase+xnuRamSize))

	// CPU1 release trigger. Poll CpuDataEntries until cpu1's cpu_data is registered
	// (its cpu_reset_handler at +0xb8 and phys-id at +0x1c8 are set by XNU during
	// ml_processor_register), then release vCPU1 at LowResetVectorBase (physical) so
	// XNU's own secondary-reset path runs: it reads MPIDR aff0 (=1 for vCPU1, set by
	// configureVcpu), walks CpuDataEntries to find cpu_data[1], and blr's to the
	// reset handler (0x7157000 phys). The reset code runs MMU-off (configureVcpu
	// leaves SCTLR.M=0); its adrp accesses are PC-relative so they land on the right
	// IPA (VA and IPA slide by the same constant). CpuDataEntries table base is the
	// physical pointer stored at [0x70b8068]; entries are cpu_data phys pointers,
	// stride 0x10.
	if xnuNumCPUs > 1 {
		read64 := func(ipa uint64) (uint64, bool) {
			off := ipa - xnuRamBase
			if ipa < xnuRamBase || off+8 > uint64(len(vm.ram)) {
				return 0, false
			}
			return binary.LittleEndian.Uint64(vm.ram[off:]), true
		}
		resetVecPA := vaToIPA(0xfffffff007155400)           // LowResetVectorBase
		resetHandlerColdPA := vaToIPA(0xfffffff007157000)   // cold-start entry
		resetHandlerResumePA := vaToIPA(0xfffffff00715700c) // resume entry (what cpu1 is registered with)
		// Minimum delay before releasing cpu1. Releasing during early single-threaded
		// driver init (e.g. mid-AppleS8000PCIe::start) races cpu0 and trips its
		// `_provider != nullptr` REQUIRE. Default 40s lets driver init finish; cpu1
		// then comes up, idles, and is ready when the scheduler dispatches launchd's
		// post-exec thread (the deadlock normally forms ~40-90s in).
		minDelay := 40 * time.Second
		if v := os.Getenv("VMM_XNU_CPU1_DELAY"); v != "" {
			if secs, err := strconv.Atoi(v); err == nil {
				minDelay = time.Duration(secs) * time.Second
			}
		}
		go func() {
			logDbg := os.Getenv("VMM_XNU_CPU1_DBG") != ""
			for i := 0; i < 30000; i++ { // ~300s max (10ms poll)
				time.Sleep(10 * time.Millisecond)
				if vm.halted {
					return
				}
				if time.Since(vm.bootTime) < minDelay {
					continue
				}
				tableBase, ok := read64(vaToIPA(0xfffffff0070b8068))
				if !ok || tableBase == 0 {
					continue
				}
				// Scan CpuDataEntries for the entry whose cpu_data->[+0x1c8]==1
				// (entries are {cpu_data_ptr, ...} stride 0x10; the reset vector
				// matches on cpu_data->phys_id, not array index).
				var cd1, rh, physID uint64
				found := false
				for e := 0; e < 8; e++ {
					cd, ok := read64(tableBase + uint64(e)*0x10)
					if !ok || cd == 0 {
						continue
					}
					pid, ok := read64(cd + 0x1c8)
					if !ok {
						continue
					}
					if (pid & 0xff) == 1 {
						cd1 = cd
						physID = pid
						rh, _ = read64(cd + 0xb8)
						found = true
						break
					}
				}
				if logDbg && i%100 == 0 {
					e0, _ := read64(tableBase)
					e1, _ := read64(tableBase + 0x10)
					log.Printf("xnu: CPU1 poll[%d] tableBase=0x%x entry0=0x%x entry1=0x%x found=%v cd1=0x%x rh=0x%x pid=0x%x", i, tableBase, e0, e1, found, cd1, rh, physID)
				}
				if !found || (rh != resetHandlerColdPA && rh != resetHandlerResumePA) {
					continue
				}
				// cpu1 is registered and startable — release vCPU1.
				s := &vm.vcpus[1]
				s.mu.Lock()
				s.bootPC = resetVecPA
				s.bootX0 = 0
				select {
				case <-s.released:
				default:
					close(s.released)
				}
				s.mu.Unlock()
				log.Printf("xnu: CPU1 released at LowResetVectorBase pa=0x%x (cpu_data[1]=0x%x reset_handler=0x%x)", resetVecPA, cd1, rh)
				return
			}
			log.Printf("xnu: CPU1 release trigger timed out — cpu_data[1] never registered")
		}()
	}

	// PSET0 probe: locate the default processor_set at runtime and inspect its cpu
	// availability bitmask. Walk cpu0 cpu_data (static VA 0x780bd80) -> processor ->
	// processor_set. cpu_data fields that point at the processor / pset are HEAP VAs
	// (0xfffffff4/5...), so translate them through TTBR1. We dump candidate offsets
	// so the real chain + the 0x3 (cpu0|cpu1) mask can be identified, then (with
	// VMM_XNU_PSET0_FIX) clear cpu1's bit so the scheduler confines dispatch to cpu0.
	if os.Getenv("VMM_XNU_PSET0") != "" {
		go func() {
			cd0IPA := vaToIPA(0xfffffff00780bd80) // cpu0 BootCpuData (static)
			rdRam := func(ipa uint64) (uint64, bool) {
				off := ipa - xnuRamBase
				if ipa < xnuRamBase || off+8 > uint64(len(vm.ram)) {
					return 0, false
				}
				return binary.LittleEndian.Uint64(vm.ram[off:]), true
			}
			for i := 0; i < 30000; i++ {
				time.Sleep(10 * time.Millisecond)
				if vm.halted {
					return
				}
				if time.Since(vm.bootTime) < 30*time.Second {
					continue
				}
				ttbr1 := vm.cpuSnap[0].ttbr1 // populated by the sampler
				if ttbr1 == 0 {
					if v, err := vcpuGetSysReg(vm.vcpus[0].handle, 0xc101); err == nil && v != 0 {
						ttbr1 = v
					} else {
						ttbr1 = 0x70098c8000 // observed constant fallback
					}
				}
				transRd := func(va uint64) (uint64, bool) {
					pa, _, ok := vm.xnuTranslate(ttbr1, va)
					if !ok || pa < xnuRamBase || pa-xnuRamBase+8 > uint64(len(vm.ram)) {
						return 0, false
					}
					return binary.LittleEndian.Uint64(vm.ram[pa-xnuRamBase:]), true
				}
				proc, ok := rdRam(cd0IPA + 0xe0)
				if !ok || proc < 0xfffffff000000000 {
					if i%500 == 0 {
						log.Printf("xnu: PSET0 dbg[%d] proc read fail ok=%v proc=0x%x ttbr1=0x%x", i, ok, proc, ttbr1)
					}
					continue
				}
				pset, _ := transRd(proc + 0x220) // may be 0 on flaky boots; not required for the runq check
				log.Printf("xnu: PSET0 proc=0x%x pset=0x%x", proc, pset)
				// cpu1's processor struct too (via CpuDataEntries[1] cpu_data + 0xe0)
				var proc1 uint64
				if tb, ok := rdRam(vaToIPA(0xfffffff0070b8068)); ok && tb != 0 {
					if cd1, ok := rdRam(tb + 0x10); ok && cd1 != 0 {
						proc1, _ = transRd(cd1 + 0xe0)
					}
				}
				// Wait until we're deep in the post-exec deadlock (~70s), then dump both
				// processors' structs broadly so the runq (a nonzero count => a thread is
				// enqueued and only an AST is missing) can be located.
				for time.Since(vm.bootTime) < 70*time.Second {
					if vm.halted {
						return
					}
					time.Sleep(200 * time.Millisecond)
				}
				dumpProc := func(name string, p uint64) {
					if p < 0xfffffff000000000 {
						log.Printf("xnu: PSET0 %s proc ptr invalid 0x%x", name, p)
						return
					}
					var b []string
					for off := uint64(0); off < 0x120; off += 8 {
						v, ok := transRd(p + off)
						if !ok {
							continue
						}
						if v != 0 {
							b = append(b, fmt.Sprintf("+0x%x=0x%x", off, v))
						}
					}
					// idle-loop reschedule check: [proc+0x188]=resched flag, [proc+0x4a0]=
					// runq head (empty iff == proc self). Non-empty runq with cpu0 idling
					// => lost AST; empty => launchd's thread was never enqueued on cpu0.
					resched, _ := transRd(p + 0x188)
					runqHead, _ := transRd(p + 0x4a0)
					runqTail, _ := transRd(p + 0x4a8)
					empty := runqHead == p
					log.Printf("xnu: PSET0 %s proc=0x%x resched[+0x188]=0x%x runqHead[+0x4a0]=0x%x runqTail[+0x4a8]=0x%x runq-empty=%v", name, p, resched, runqHead, runqTail, empty)
					log.Printf("xnu: PSET0 %s proc=0x%x nonzero: %s", name, p, strings.Join(b, " "))
				}
				dumpProc("cpu0", proc)
				dumpProc("cpu1", proc1)
				// pset fields incl. the scan region: the fault at 0x71a8a80 walks
				// [pset+0x78] (a processor queue/index) then derefs entry+0x18+0x18;
				// a NULL entry (phantom cpu1) => NULL-deref. Also dump the inline
				// processor array slots (pset + idx*0x458) so cpu1's null slot shows.
				psetRd := func(va uint64) (uint64, bool) {
					if v, ok := transRd(va); ok {
						return v, true
					}
					return rdRam(vaToIPA(va)) // static psets live in the image
				}
				var pf []string
				for off := uint64(0); off < 0x100; off += 8 {
					if v, ok := psetRd(pset + off); ok && v != 0 {
						pf = append(pf, fmt.Sprintf("+0x%x=0x%x", off, v))
					}
				}
				log.Printf("xnu: PSET0 pset=0x%x nonzero[0..0x100]: %s", pset, strings.Join(pf, " "))
				// The 0x71a8a80 scan path with cpu-index 0 (1PROC): x=pset; idx=[x+0x78];
				// e=(x+0x78)+idx*8; p=[e+0x18]; final=[ (p? p-0x38 : 0) +0x18].
				q78, _ := psetRd(pset + 0x78)
				elem := pset + 0x78 + q78*8
				p18, _ := psetRd(elem + 0x18)
				var fin uint64
				if p18 != 0 {
					fin, _ = psetRd(p18 - 0x38 + 0x18)
				}
				log.Printf("xnu: PSET0 SCAN [pset+0x78]=0x%x elem=0x%x [elem+0x18]=0x%x -> final deref [%s]=0x%x (0 or unreadable => the fault)",
					q78, elem, p18, map[bool]string{true: "NULL+0x18", false: fmt.Sprintf("0x%x", p18-0x38+0x18)}[p18 == 0], fin)
				// inline processor slots pset+idx*0x458 (cpu0=0, cpu1=1): dump the head
				// so cpu1's uninitialized/zero slot is visible.
				for idx := uint64(0); idx < 2; idx++ {
					base := pset + idx*0x458
					var sb []string
					for off := uint64(0); off < 0x40; off += 8 {
						if v, ok := psetRd(base + off); ok && v != 0 {
							sb = append(sb, fmt.Sprintf("+0x%x=0x%x", off, v))
						}
					}
					log.Printf("xnu: PSET0 inline-proc[%d] @0x%x (+0x78=0x%x): %s", idx, base, func() uint64 { v, _ := psetRd(base + 0x78); return v }(), strings.Join(sb, " "))
				}
				return
			}
		}()
	}

	opts := BootOptions{Trace: trace, StepTrace: stepPath}
	return vm.run(entryIPA, opts)
}

var probeEntry = os.Getenv("VMM_PROBE_ENTRY") == "1"

// xnuLowVec, when non-zero (VECPROBE mode), is the low/physical VBAR the guest
// is forced to use so early faults trap via HVC at a low PC.
var xnuLowVec uint64

// patchImpdefSysregs rewrites every mrs/msr to an IMPLEMENTATION-DEFINED system
// register (CRn==15) in ram[lo,hi) to RAZ/WI (read -> movz xT,#0, write -> nop).
func patchImpdefSysregs(ram []byte, lo, hi uint64) {
	const nop = 0xd503201f
	n := 0
	for off := lo; off+4 <= hi && off+4 <= uint64(len(ram)); off += 4 {
		instr := binary.LittleEndian.Uint32(ram[off : off+4])
		top := instr & 0xfff00000
		isMRS := top == 0xd5300000
		isMSR := top == 0xd5100000
		if !isMRS && !isMSR {
			continue
		}
		if (instr>>12)&0xf != 0xf { // CRn != 15
			continue
		}
		if isMRS {
			binary.LittleEndian.PutUint32(ram[off:off+4], 0xd2800000|(instr&0x1f)) // movz xRt, #0
		} else {
			binary.LittleEndian.PutUint32(ram[off:off+4], nop)
		}
		n++
	}
	log.Printf("xnu: patched %d IMPDEF (CRn=15) sysreg accesses to RAZ/WI", n)
}

func openStepFile(stepPath string) (*os.File, error) {
	if stepPath == "" {
		return nil, nil
	}
	return os.Create(stepPath)
}

var psetScratchVA uint64
var readDbgScratchVA uint64
