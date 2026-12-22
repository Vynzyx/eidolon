package vmm

import (
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
)

// dispDev is a faithful model of the A9 (S8000) display controller — the ADP2 /
// AppleH7DisplayPipe block at disp0 reg[0] (0x206200000), driven by the unmodified
// AppleMobileADBE0 / ADBE0H8Driver / IOMobileFramebufferLegacy stack. It answers the
// SPDS version gate + the interrupt-status registers so the driver's start_hardware
// succeeds on its own, and generates the ~60Hz vblank on AIC line 140 (delivered
// through the faithful AIC, aic.go). This replaces the socStub disp0 serves + the
// VMM_DISP_VBLANK injector with a real device object; the scanout read-back (walk
// dart-disp0 to the BGRA8888 surface) is layered on next.
const (
	dispBase         = 0x206200000 // disp0 reg[0]
	dispSize         = 0x100000    // 1 MiB
	dispSPDSVersion  = 0x1014      // R -> 0x13 (low16): the display "chip-ID" gate
	dispIntStatusReg = 0x102c      // R pending (bit0=vblank) / W1C ack; error bits 0xa42 masked
	dispIntStatus2   = 0x1038      // R mirror (bit0 = frame pending)
	dispIRQVblank    = 140         // disp0 interrupts[0]
	// ADP parameter FIFO, programmed-I/O flavor (ADPParamFIFODriver, the one S8000 binds).
	dispPFIFOState   = 0x101c // R: bits[7:4] ADP FIFO engine state (2 = executing)
	dispADPCount     = 0x1034 // R: sequence number of the last packet the ADP executed
	dispPFIFOLevel   = 0x1040 // R: words queued in the FIFO (& 0x1fff)
	dispPFIFOData    = 0x10c0 // W: FIFO data port (packet header + commands, word by word)
	dispRefreshTicks = 400000 // 24 MHz / 60 Hz ≈ one frame
	// Scanout fetch descriptor (pipe 0; per-pipe stride 0x2000). RE: disp0_scanout_spec.md.
	dispReg_FetchBase = 0x4030 // W: (IOVA & 0xffffffc0)|0x2a — the DART-disp0 scanout IOVA
	dispReg_Stride    = 0x4038 // W: (stride & 0xffffffc0)|0x2a
	dispReg_PlaneCtl  = 0x402c // W: pixfmt; (v & 0xff000)==0xe4000 => BGRA8888
	dispReg_SrcWH     = 0x4040 // W: H=v&0x3fff, W=(v>>16)&0x3fff
	// dart-disp0 (legacy AppleS5L8960XDART): TTBR array @ reg[1]=0x20633c000 +0x40.
	dartDisp0TTBR = 0x20633c040 // reg1+0x40: u32 TTBR[sid*4 + i]
	dartTTBRValid = 0x80000000
	dartPhysMask  = 0xffffff000 // bits[35:12] of a descriptor/PTE
)

type dispDev struct {
	aic       *aicDev
	ram       []byte              // guest DRAM
	ramBase   uint64              // guest-physical base of ram[] (xnuRamBase)
	readReg   func(uint64) uint32 // read a SoC MMIO reg the driver wrote (for the DART TTBR)
	intStatus uint32              // reg[0]+0x102c pending bits (bit0 = frame/vblank done)
	lastTick  uint64              // guest-counter timestamp of the last vblank
	vblankN   int
	ackN      int // count of guest W1C vblank-acks (IOMFB ISR consuming the vblank)
	logN      int
	// Scanout descriptor snooped from the ParamFIFO/MMIO fetch writes:
	scanIOVA   uint64
	scanStride uint32
	scanW      uint32
	scanH      uint32
	scanBGRA   bool
	scanSID    int // DART stream id mapper-disp0 uses ([needs-boot]; default 0)
	// Per-interval MMIO traffic histogram (cheap, always on): which disp0 registers the
	// kernel touches, how often, and the last value written. Dumped + reset every
	// dispHistFrames vblanks so swap-rate traffic (ParamFIFO flush/commit) is visible
	// without the per-access VMM_DISP_LOG flood.
	wHist map[uint64]*dispWStat
	rHist map[uint64]uint64
	// reg[0] backing store for offsets without a modeled register (the ADP param SRAM the
	// kernel writes ParamFIFO packets into through its reg0 IOMemoryMap). Writes only.
	sram map[uint64]uint32
	// APB = BlockType::AppleParameterBuffer = disp0 reg[5] @0x206500000 (0x1c bytes).
	// Kernel HAL (ADBEParamFIFOHalV1): +0xc = packet addr & 0x3fffff, +0x10 = len (push),
	// +0x4 = 1 kick / bit0 busy, +0x8 & 0xffff fill level, +0x14 control.
	apb        [7]uint32
	apbQ       [][2]uint32 // queued (addr, len) commands, pushed by +0x10 writes
	apbKicks   int
	apbPending bool   // a kick was processed: raise status bit10 (update applied) at next vblank
	irqEnable  uint32 // reg[0]+0x1028 IRQ-enable mirror (kernel this+0x1230)
	bit10N     int
	// ADP parameter FIFO (PIO): words streamed into 0x10c0 since the last frame start, the
	// ADP count register (0x1034) and packet bookkeeping. See pfifoExecute.
	pfifo    []uint32
	adpCount uint32
	pktN     int
	pfifoBad int
}

// dispStatusUpdateDone is reg[0]+0x102c bit10: the ISR's "parameter update applied"
// event (retires the swap via the +0xe80 swap state + FIFO completion).
const dispStatusUpdateDone = 0x400

type dispWStat struct {
	n    uint64
	last uint64
}

const dispHistFrames = 120 // ~2 s guest @60 Hz (~50 s wall in this VM)

// disp0 (adbe0,s8000) DT reg[1..5]: the other display-block windows (ADBE back end,
// APB parameter buffer, color manager, ...). Today they are served by socStub; auxNote
// records their traffic in the same histogram (key = win<<28 | off) so the APB
// ParamFIFO kick (+0xc addr, +0x10 len, +0x4 go) can be located on a live boot.
var dispAuxWins = [...]struct{ base, size uint64 }{
	{0x206400000, 0x8000}, // reg[1]
	{0x206440000, 0x8000}, // reg[2]
	{0x206480000, 0x8000}, // reg[3]
	{0x2064c0000, 0x8000}, // reg[4]
	{0x206500000, 0x1c},   // reg[5]
}

// auxWin returns the disp0 reg index (1..5) and offset for ipa, or 0 if outside.
func dispAuxWin(ipa uint64) (int, uint64) {
	for i, w := range dispAuxWins {
		if ipa >= w.base && ipa < w.base+w.size {
			return i + 1, ipa - w.base
		}
	}
	return 0, 0
}

// auxNote records an access to a disp0 aux window (called after socStub served it).
func (d *dispDev) auxNote(win int, off uint64, write bool, val uint64) {
	key := uint64(win)<<28 | off
	if write {
		if d.wHist == nil {
			d.wHist = map[uint64]*dispWStat{}
		}
		st := d.wHist[key]
		if st == nil {
			st = &dispWStat{}
			d.wHist[key] = st
		}
		st.n++
		st.last = val
	} else {
		if d.rHist == nil {
			d.rHist = map[uint64]uint64{}
		}
		d.rHist[key]++
	}
}

// mmioAPB serves the AppleParameterBuffer window (disp0 reg[5]); off relative to 0x206500000.
func (d *dispDev) mmioAPB(vcpu uint64, off uint64, syndrome uint64) {
	write := (syndrome>>6)&1 == 1
	rt := uint32((syndrome >> 16) & 0x1f)
	var wv, retv uint64
	if write {
		wv, _ = vcpuGetReg(vcpu, rt)
	}
	d.auxNote(5, off, write, wv)
	idx := int(off / 4)
	if idx < 0 || idx >= len(d.apb) {
		if !write {
			mmioLoadWriteback(vcpu, rt, 0)
		}
		return
	}
	if write {
		d.apb[idx] = uint32(wv)
		switch off {
		case 0x10: // len: push (addr,len) as one command
			d.apbQ = append(d.apbQ, [2]uint32{d.apb[3], uint32(wv)})
		case 0x4:
			if wv&1 != 0 {
				d.apbKick()
			}
		}
		return
	}
	switch off {
	case 0x4:
		retv = uint64(d.apb[1] &^ 1) // never busy: the packet is applied synchronously
	case 0x8:
		retv = 0 // command FIFO empty
	default:
		retv = uint64(d.apb[idx])
	}
	mmioLoadWriteback(vcpu, rt, retv)
}

// apbKick processes the queued ParamFIFO commands. For now it LOGS the packets (format
// discovery) and reports completion; applying the register writes comes next.
func (d *dispDev) apbKick() {
	d.apbKicks++
	q := d.apbQ
	d.apbQ = nil
	d.apbPending = true
	if d.apbKicks > 12 && d.apbKicks%120 != 0 {
		return
	}
	for ci, c := range q {
		addr, n := c[0], c[1]
		var b strings.Builder
		found := 0
		if a := uint64(addr & 0x3fffff); a >= 0x200000 {
			base := a - 0x200000 // reg[0] (0x206200000) sits at +0x200000 of the 4 MiB display window
			for i := uint64(0); i < 48; i++ {
				v, ok := d.sram[base+i*4]
				if ok {
					found++
				}
				fmt.Fprintf(&b, " %08x", v)
			}
			log.Printf("vmm: disp0 APB kick#%d cmd%d addr=%#x len=%#x -> reg0+%#x (sram hits %d/48):%s", d.apbKicks, ci, addr, n, base, found, b.String())
		} else {
			log.Printf("vmm: disp0 APB kick#%d cmd%d addr=%#x len=%#x (outside reg0 window)", d.apbKicks, ci, addr, n)
		}
	}
	if len(q) == 0 {
		log.Printf("vmm: disp0 APB kick#%d with EMPTY queue (apb=%x)", d.apbKicks, d.apb)
	}
}

func (d *dispDev) histDump() {
	if len(d.wHist) == 0 && len(d.rHist) == 0 {
		log.Printf("vmm: disp0 HIST frames<=%d: no MMIO traffic (acks=%d)", d.vblankN, d.ackN)
		return
	}
	var wk, rk []uint64
	for k := range d.wHist {
		wk = append(wk, k)
	}
	for k := range d.rHist {
		rk = append(rk, k)
	}
	sort.Slice(wk, func(i, j int) bool { return wk[i] < wk[j] })
	sort.Slice(rk, func(i, j int) bool { return rk[i] < rk[j] })
	var b strings.Builder
	for i, k := range wk {
		if i >= 48 {
			fmt.Fprintf(&b, " ...+%d", len(wk)-i)
			break
		}
		st := d.wHist[k]
		fmt.Fprintf(&b, " %#x:%dx=%#x", k, st.n, st.last)
	}
	var r strings.Builder
	for i, k := range rk {
		if i >= 32 {
			fmt.Fprintf(&r, " ...+%d", len(rk)-i)
			break
		}
		fmt.Fprintf(&r, " %#x:%dx", k, d.rHist[k])
	}
	log.Printf("vmm: disp0 HIST frames<=%d W[%s ] R[%s ]", d.vblankN, b.String(), r.String())
	d.wHist = nil
	d.rHist = nil
}

func newDisp(aic *aicDev, ram []byte, ramBase uint64, readReg func(uint64) uint32) *dispDev {
	return &dispDev{aic: aic, ram: ram, ramBase: ramBase, readReg: readReg}
}

// --- dart-disp0 IOVA -> guest-physical walk (2-level, 4KB pages) ---
func (d *dispDev) dartTTBR(sid, i int) (l2base uint64, valid bool) {
	if d.readReg == nil {
		return 0, false
	}
	raw := d.readReg(dartDisp0TTBR + uint64((sid*4+i)*4))
	return uint64(raw&0x00ffffff) << 12, raw&dartTTBRValid != 0
}

func (d *dispDev) rd64(gp uint64) uint64 {
	if gp < d.ramBase {
		return 0
	}
	off := gp - d.ramBase
	if off+8 > uint64(len(d.ram)) {
		return 0
	}
	return binary.LittleEndian.Uint64(d.ram[off : off+8])
}

func (d *dispDev) dartTranslate(sid int, iova uint64) (gp uint64, ok bool) {
	l2base, valid := d.dartTTBR(sid, int((iova>>30)&0x3))
	if !valid {
		return 0, false
	}
	l2e := d.rd64(l2base + ((iova>>21)&0x1ff)*8)
	if l2e&0x3 == 0 {
		return 0, false
	}
	pte := d.rd64((l2e & dartPhysMask) + ((iova>>12)&0x1ff)*8)
	if pte&0x3 == 0 {
		return 0, false
	}
	return (pte & dartPhysMask) | (iova & 0xfff), true
}

// scanout reads the BGRA8888 framebuffer the IOMFB driver programmed, via dart-disp0.
// Returns nil if the descriptor hasn't been captured yet or the walk fails.
func (d *dispDev) scanout() (pix []byte, w, h int) {
	if d.scanIOVA == 0 {
		return nil, 0, 0
	}
	w, h = int(d.scanW), int(d.scanH)
	if w == 0 || h == 0 {
		w, h = 640, 1136
	}
	stride := int(d.scanStride)
	if stride == 0 {
		stride = w * 4
	}
	pix = make([]byte, w*h*4)
	got := false
	for row := 0; row < h; row++ {
		ry := d.scanIOVA + uint64(row*stride)
		for x := 0; x < w*4; {
			iova := ry + uint64(x)
			gp, ok := d.dartTranslate(d.scanSID, iova&^0xfff)
			n := 0x1000 - int(iova&0xfff)
			if x+n > w*4 {
				n = w*4 - x
			}
			if ok {
				poff := gp - d.ramBase
				if poff+uint64(n) <= uint64(len(d.ram)) {
					copy(pix[row*w*4+x:row*w*4+x+n], d.ram[poff:poff+uint64(n)])
					got = true
				}
			}
			x += n
		}
	}
	if !got {
		return nil, 0, 0
	}
	return pix, w, h
}

func (d *dispDev) dlog(off uint64) bool {
	if os.Getenv("VMM_DISP_LOG") == "" {
		return false
	}
	// Suppress the high-frequency vblank status poll/ack (0x102c/0x1038) so the
	// one-shot start_hardware bring-up trace — the ADP2 ParamFIFO / ADPCSTATE /
	// VFTG-down poll we need to model to retire DISP_FORCE — isn't drowned out.
	if off == dispIntStatusReg || off == dispIntStatus2 {
		return false
	}
	d.logN++
	return d.logN < 20000
}

// vblankTick is called from the run loop with the guest-counter time; it raises the
// ~60Hz frame interrupt on AIC 140 (delivered iff the guest has unmasked that line).
func (d *dispDev) vblankTick(gnow uint64) {
	if d.aic == nil {
		return
	}
	if d.lastTick == 0 || gnow-d.lastTick >= dispRefreshTicks {
		d.lastTick = gnow
		d.intStatus |= 1
		if len(d.pfifo) > 0 && d.pfifoExecute() {
			d.intStatus |= dispStatusUpdateDone // packet IRQ
			d.bit10N++
			if d.bit10N <= 5 || d.bit10N%120 == 0 {
				log.Printf("vmm: disp0 packet IRQ (status bit10) #%d adpCount=%d irqEnable=%#x", d.bit10N, d.adpCount, d.irqEnable)
			}
		}
		if d.apbPending {
			d.apbPending = false
			d.intStatus |= dispStatusUpdateDone
			d.bit10N++
			if d.bit10N <= 5 || d.bit10N%120 == 0 {
				log.Printf("vmm: disp0 raised status bit10 (param update applied) #%d irqEnable=%#x", d.bit10N, d.irqEnable)
			}
		}
		d.aic.raise(dispIRQVblank)
		d.vblankN++
		if d.vblankN%dispHistFrames == 0 {
			d.histDump()
		}
		if d.vblankN <= 3 || d.vblankN%180 == 0 {
			log.Printf("vmm: disp0 vblank frame #%d AIC %d (guest vblank-acks=%d) — if acks climb, the IOMFB ISR is consuming it", d.vblankN, dispIRQVblank, d.ackN)
		}
	}
}

// ADP parameter FIFO (PIO). From kernelcache 19H422:
//
//	ADPParamFIFODriver::push (vt+0xe0 @0x5efbac0) streams one packet into reg0+0x10c0:
//	  header = 0x80000000 | irq<<30 | len<<16 | seq  (len = words that follow; seq =
//	           ++AppleH7DisplayPipe+0x1260 via 0x5f06d58, which also sets irq)
//	  burst  = 0x20000000 | n<<16 | reg, then n data words for reg, reg+4, ...
//	  single = 0x60020000, then reg (full 32-bit), then the value
//	readCurrentParamFIFOState (vt+0xd8 @0x5efb9e0): busy iff (0x1040 & 0x1fff) != 0, else
//	  state[(0x101c >> 4) & 0xf] with {0,0,1,0,0,0} (hardware state 2 = executing).
//	interruptHandler_gated: status bit10 is the packet IRQ; the handler compares
//	  0x1034 & 0xffff ("ADP count") with the last submitted seq to retire the swap, and the
//	  vblank path panics "no packet IRQ received after 5 VBIs, ADP count %d" if it never comes.
//
// At frame start the ADP executes every complete queued packet: it applies the register
// writes, latches the packet's seq into 0x1034, and raises bit10 for packets that asked.
func (d *dispDev) pfifoExecute() (irq bool) {
	w := d.pfifo
	i := 0
	for i < len(w) {
		h := w[i]
		if h&0x80000000 == 0 {
			d.pfifoBad++
			if d.pfifoBad <= 5 {
				log.Printf("vmm: disp0 PFIFO stray word %#x at %d/%d (expected packet header)", h, i, len(w))
			}
			i++
			continue
		}
		n := int((h >> 16) & 0x1fff)
		if i+1+n > len(w) {
			break // the kernel is still streaming this packet: it executes next frame
		}
		d.pfifoRun(w[i+1:i+1+n], h)
		d.adpCount = h & 0xffff
		if h&0x40000000 != 0 {
			irq = true
		}
		i += 1 + n
	}
	d.pfifo = append(d.pfifo[:0], w[i:]...)
	return irq
}

// pfifoRun applies one packet's commands to the register file.
func (d *dispDev) pfifoRun(body []uint32, hdr uint32) {
	d.pktN++
	verbose := d.pktN <= 3 || d.pktN%300 == 0
	var b strings.Builder
	nreg := 0
	for j := 0; j < len(body); {
		c := body[j]
		cnt := int((c >> 16) & 0x1fff)
		switch c >> 29 {
		case 1: // burst write
			reg := uint64(c & 0xffff)
			if j+1+cnt > len(body) {
				log.Printf("vmm: disp0 PFIFO packet #%d burst %#x overruns packet (%d+%d > %d)", d.pktN, c, j+1, cnt, len(body))
				return
			}
			for k := 0; k < cnt; k++ {
				d.regWrite(reg+uint64(4*k), body[j+1+k])
			}
			nreg += cnt
			if verbose && b.Len() < 3000 {
				fmt.Fprintf(&b, " B%#x/%d=%#x", reg, cnt, body[j+1])
			}
			j += 1 + cnt
		case 3: // single write: reg, value
			if cnt != 2 || j+3 > len(body) {
				log.Printf("vmm: disp0 PFIFO packet #%d bad single %#x at %d/%d", d.pktN, c, j, len(body))
				return
			}
			d.regWrite(uint64(body[j+1]), body[j+2])
			nreg++
			if verbose && b.Len() < 3000 {
				fmt.Fprintf(&b, " S%#x=%#x", body[j+1], body[j+2])
			}
			j += 3
		default:
			log.Printf("vmm: disp0 PFIFO packet #%d unknown command %#x at %d/%d", d.pktN, c, j, len(body))
			return
		}
	}
	if verbose {
		log.Printf("vmm: disp0 PFIFO packet #%d seq=%d irq=%v words=%d regs=%d:%s", d.pktN, hdr&0xffff, hdr&0x40000000 != 0, len(body), nreg, b.String())
	}
}

// regWrite applies a register write, from the CPU (MMIO) or from an executed FIFO packet.
func (d *dispDev) regWrite(off uint64, v uint32) {
	switch off {
	case dispIntStatusReg:
		if v&1 != 0 {
			d.ackN++ // guest W1C-acked the vblank bit => the IOMFB vblank ISR ran (vblank consumed)
		}
		d.intStatus &^= v // W1C ack
		if d.aic != nil && d.intStatus&^0xa42 == 0 {
			d.aic.lower(dispIRQVblank) // level-correct: deassert once nothing visible is pending
		}
	case dispReg_PlaneCtl: // 0x402c pixfmt
		d.scanBGRA = (v & 0xff000) == 0xe4000
	case dispReg_FetchBase: // 0x4030 scanout base (DART IOVA)
		prev := d.scanIOVA
		d.scanIOVA = uint64(v) & 0xffffffc0
		if d.scanIOVA != 0 && d.scanIOVA != prev {
			log.Printf("vmm: disp0 SCANOUT base captured: IOVA=0x%x stride=%d %dx%d BGRA=%v (SID %d)", d.scanIOVA, d.scanStride, d.scanW, d.scanH, d.scanBGRA, d.scanSID)
		}
	case dispReg_Stride: // 0x4038
		d.scanStride = v & 0xffffffc0
	case dispReg_SrcWH: // 0x4040
		d.scanH = v & 0x3fff
		d.scanW = (v >> 16) & 0x3fff
	case 0x1028: // IRQ enable (kernel this+0x1230 mirror)
		if v != d.irqEnable {
			log.Printf("vmm: disp0 IRQ-enable 0x1028 = %#x (was %#x)", v, d.irqEnable)
		}
		d.irqEnable = v
	case dispPFIFOData:
		d.pfifo = append(d.pfifo, v)
	default:
		// Other control regs + parameter SRAM: remember writes (packet decode), read 0.
		if d.sram == nil {
			d.sram = map[uint64]uint32{}
		}
		d.sram[off] = v
	}
}

func (d *dispDev) regRead(off uint64) uint32 {
	switch {
	case off == dispSPDSVersion:
		return 0x13 // SPDS version gate: driver checks (v&0xffff)==0x13 else panics
	case off == dispIntStatusReg:
		return d.intStatus &^ 0xa42 // never expose error bits (fatal-error check mustn't trip)
	case off == dispIntStatus2:
		return d.intStatus & 1 // mirror: frame/vblank pending
	case off == dispADPCount:
		return d.adpCount
	case off == dispPFIFOLevel:
		return uint32(len(d.pfifo)) & 0x1fff
	case off == dispPFIFOState:
		if len(d.pfifo) > 0 {
			return 2 << 4 // executing: packets queued for the next frame start
		}
		return 0
	case off == 0x1028:
		return d.irqEnable
	}
	return 0 // incl. 0x4030..0x404c per-pipe detail/error status: clean
}

// mmio handles the disp0 reg[0] aperture. off is relative to dispBase. Syndrome decode
// matches aic.go/gpu.go (write=bit6, rt=bits[20:16]).
func (d *dispDev) mmio(vcpu uint64, off uint64, syndrome uint64) {
	write := (syndrome>>6)&1 == 1
	rt := uint32((syndrome >> 16) & 0x1f)
	var wv, retv uint64
	if write {
		wv, _ = vcpuGetReg(vcpu, rt)
		if d.wHist == nil {
			d.wHist = map[uint64]*dispWStat{}
		}
		st := d.wHist[off]
		if st == nil {
			st = &dispWStat{}
			d.wHist[off] = st
		}
		st.n++
		st.last = wv
		d.regWrite(off, uint32(wv))
	} else {
		if d.rHist == nil {
			d.rHist = map[uint64]uint64{}
		}
		d.rHist[off]++
		retv = uint64(d.regRead(off))
		mmioLoadWriteback(vcpu, rt, retv)
	}
	if d.dlog(off) {
		log.Printf("vmm: disp0 %s off=0x%x rt=%d wv=0x%x ret=0x%x", map[bool]string{true: "W", false: "R"}[write], off, rt, wv, retv)
	}
}
