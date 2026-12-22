package vmm

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
	"os"
	"syscall"
	"time"
)

// Running the REAL decrypted iBoot (iBootStage2, n69u) as the boot stage before XNU — the
// reference-faithful "boot the real chain" approach that establishes genuine boot state
// (clocks, boot_args, DT) instead of the VMM fabricating it.
//
// iBoot links at 0x870000000 and expects A9 DRAM at 0x800000000 (so it loads 0x70000000 into DRAM).
// Entry (+0x0) is a self-relocation stub; the handoff to XNU is MMU-off/EL1/x0=boot_args, drop-in
// compatible with the VMM's existing XNU bring-up. This file is an ISOLATED new boot path
// (BootIBoot) — it does not touch BootXNU. Built in phases:
//
//	Stage 0: iBoot entry executes; MMIO echoed; uart0 console captured -> first serial bytes.
//	Stage 1+: faithful clock/PMGR/PLL models, memboot kernelcache, img4-verify stub, boot_args, jump.
const (
	ibootDRAMBase = 0x800000000 // A9 DRAM base iBoot assumes
	ibootLoadAddr = 0x870000000 // iBoot link/load base (0x70000000 into DRAM)
	ibootUART0    = 0x20a0c0000 // uart0 console base (s5l-style)
	ibootUARTWin  = 0x1000
	// s5l UART register offsets
	uartUTRSTAT = 0x10 // status: TX/RX ready bits
	uartUFSTAT  = 0x18 // FIFO status
	uartUTXH    = 0x20 // transmit holding (write a byte)
	uartURXH    = 0x24 // receive holding
)

// BootIBoot loads a decrypted iBoot image and runs it under Hypervisor.framework.
// ibootPath = decrypted iBootStage2 (raw arm64). kcPath = the kernelcache iBoot will load
// (used in the later stages).
func BootIBoot(ibootPath, kcPath string) error {
	ib, err := os.ReadFile(ibootPath)
	if err != nil {
		return fmt.Errorf("read iBoot: %w", err)
	}
	log.Printf("iboot: decrypted image %d bytes; link base 0x%x, DRAM base 0x%x", len(ib), uint64(ibootLoadAddr), uint64(ibootDRAMBase))

	ramSize := uint64(xnuRamSize) // ~3GB; iBoot sits at +0x70000000
	ram, err := syscall.Mmap(-1, 0, int(ramSize), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		return fmt.Errorf("mmap guest ram: %w", err)
	}
	defer syscall.Munmap(ram)

	loadOff := uint64(ibootLoadAddr - ibootDRAMBase) // 0x70000000
	if loadOff+uint64(len(ib)) > ramSize {
		return fmt.Errorf("iBoot load offset 0x%x + size 0x%x exceeds ram 0x%x", loadOff, len(ib), ramSize)
	}
	copy(ram[loadOff:], ib)

	// At EL1 we trap exception vectors with `hvc` (exits to host). At EL2 `hvc` is UNDEF (no EL3
	// above to take it), so a vector uses a stage-2-fault stub instead — `mov x18,#0; ldr x18,[x18]`
	// faults on the unmapped IPA 0, which Apple HV always exits on, WITHOUT touching ELR_EL2 (so
	// the original faulting PC is preserved). putVec writes the right trap at a RAM offset.
	el2 := os.Getenv("VMM_EL2") != ""
	putVec := func(off uint64) {
		if el2 {
			binary.LittleEndian.PutUint32(ram[off:], 0xd2800012)   // mov x18, #0
			binary.LittleEndian.PutUint32(ram[off+4:], 0xf9400252) // ldr x18, [x18]
		} else {
			binary.LittleEndian.PutUint32(ram[off:], 0xd4000002) // hvc #0
		}
	}

	// iBoot installs its own VBAR_EL1=0x1e000 at 0x870000160; its sync-SPx vector (0x1e200)
	// is a dead spin ("hint; b .") because iBoot never expects a synchronous exception while
	// running. But running A9 firmware on a host M-series CPU UNDEFs on Apple-A9 IMPDEF
	// sysregs, raising exactly that exception. Redirect iBoot's sync-SPx vector to `hvc #0`
	// so those UNDEFs reach our IMPDEF-sysreg emulator (what real A9 hardware would service)
	// instead of dead-spinning. (vector image offset 0x1e200; 0xd4000002 = hvc #0, LE.)
	// Redirect BOTH synchronous vectors: 0x1e000 (current-EL SP0 = EL1t, which iBoot runs at
	// after `msr spsel,#0`) and 0x1e200 (current-EL SPx = EL1h). An IMPDEF UNDEF at either SP
	// mode must reach our emulator, not iBoot's reg-dump "ARM abort" panic handler.
	putVec(loadOff + 0x1e000)
	putVec(loadOff + 0x1e200)
	putVec(loadOff + 0x1e400) // sync from lower EL (EL0->EL1 privileged-op traps / svc)
	log.Printf("iboot: redirected sync vectors 0x1e000/0x1e200/0x1e400 to %s", map[bool]string{true: "stage2-fault stub (EL2)", false: "hvc"}[el2])
	// Trap iBoot's panic() entry (0x19e28) + the panic_halt()/reset path (0x17c44) to hvc so we
	// capture the assert/halt reason + caller.
	const ibootPanicEntry = 0x19e28
	binary.LittleEndian.PutUint32(ram[loadOff+ibootPanicEntry:], 0xd4000002)
	const ibootHaltEntry = 0x17c44
	binary.LittleEndian.PutUint32(ram[loadOff+ibootHaltEntry:], 0xd4000002)
	// Force the serial console on: putc (0x19de8) only emits when flag [0x6e9c0] bit0 is set
	// (serial-disabled by default). NOP the gate `tbz w8,#0,0x19e14` @0x19e04 so putc always
	// writes to uart0 — gives us iBoot's own logs to follow the bring-up.
	binary.LittleEndian.PutUint32(ram[loadOff+0x19e04:], 0xd503201f) // nop
	// Trap the panic() BODY (0x19e48) too — the first panic is often a direct panic("msg") that
	// bypasses assert_fail (0x19e28); this catches it with its message (x0) + caller before the
	// double-panic halt.
	const ibootPanicBody = 0x19e48
	binary.LittleEndian.PutUint32(ram[loadOff+ibootPanicBody:], 0xd4000002)

	// iBoot is EL3 firmware: it configures EL3/EL2 state and ERETs to drop EL (EL3->EL1 to run
	// its C-runtime at EL1). At our real EL1 a native `eret` would return to EL0 via ELR_EL1 and
	// diverge. Patch every eret to hvc #0 so we emulate the EL transition from the shadowed
	// ELR_ELx/SPSR_ELx of the current emulated EL. (0xd69f03e0 = eret.)
	// Apple HV runs the guest EL1-only and REJECTS a host-set EL0 CPSR, so iBoot's EL0 "main"
	// is run at EL1 (just as its EL3 firmware runs at EL1). Patch every eret to hvc and emulate
	// all transitions to EL1t: EL3/EL2 drops via the shadow ELR, EL1->EL0/EL1 via the real ELR_EL1.
	eretPCs := map[uint64]bool{}
	for off := 0; off+4 <= len(ib); off += 4 {
		if binary.LittleEndian.Uint32(ram[loadOff+uint64(off):]) == 0xd69f03e0 {
			binary.LittleEndian.PutUint32(ram[loadOff+uint64(off):], 0xd4000002)
			eretPCs[ibootLoadAddr+uint64(off)] = true
		}
	}
	log.Printf("iboot: patched %d eret sites to hvc (all EL transitions emulated to EL1)", len(eretPCs))

	if err := vmCreate(); err != nil {
		return err
	}
	defer vmDestroy()
	if err := gicCreate(); err != nil {
		return err
	}
	if err := vmMap(ram, ibootDRAMBase, MemoryRead|MemoryWrite|MemoryExec); err != nil {
		return fmt.Errorf("map ram @0x%x: %w", uint64(ibootDRAMBase), err)
	}

	vcpu, exitPtr, err := vcpuCreate()
	if err != nil {
		return err
	}
	// Minimal EL1 setup for MMU-off execution of iBoot's self-reloc stub.
	vcpuSetSysReg(vcpu, 0xc080, 0x30900180) // SCTLR_EL1: MMU off (bit0=0), caches off
	vcpuSetSysReg(vcpu, 0xc082, 0x300000)   // CPACR_EL1: FPEN (iBoot uses NEON in memcpy)
	vcpuSetReg(vcpu, HV_REG_CPSR, 0x3c5)    // EL1h, DAIF masked
	vcpuSetReg(vcpu, HV_REG_PC, ibootLoadAddr)

	// Early-fault catcher: before iBoot installs its own VBAR_EL1, point VBAR at a page of
	// hvc #0 so ANY early EL1 exception exits to the host with ELR_EL1/ESR_EL1 intact (the
	// VMM's standard bring-up catcher). iBoot overwrites VBAR once it sets up its own vectors.
	const catchOff = 0x10000000 // IPA ibootDRAMBase+catchOff = 0x810000000 (mapped, below iBoot)
	for i := 0; i < 16; i++ {
		putVec(uint64(catchOff + i*0x80))
	}
	vcpuSetSysReg(vcpu, 0xc600, ibootDRAMBase+catchOff) // VBAR_EL1

	// EL2 mode (VMM_EL2): run iBoot at EL2 so its EL1/EL0 transitions (its EL0 "main") execute
	// NATIVELY beneath us — Apple HV supports an EL2 guest on this host. iBoot's (nonexistent)
	// EL3 ops still UNDEF->emulated; the EL3->EL1 eret is emulated; EL1<->EL0 runs for real.
	if os.Getenv("VMM_EL2") != "" {
		e := func(reg uint32, v uint64, name string) {
			if err := vcpuSetSysReg(vcpu, reg, v); err != nil {
				log.Printf("iboot: EL2 set %s(0x%x)=0x%x FAILED: %v", name, reg, v, err)
			}
		}
		e(0xe080, 0x30c50830, "SCTLR_EL2")            // MMU off (RES1 bits)
		e(0xe088, 0x80000000, "HCR_EL2")              // RW=1: EL1 is AArch64
		e(0xe08a, 0x33ff, "CPTR_EL2")                 // don't trap FP/SIMD
		e(0xe600, ibootDRAMBase+catchOff, "VBAR_EL2") // EL2 exceptions -> catcher
		vcpuSetReg(vcpu, HV_REG_CPSR, 0x3c9)          // EL2h, DAIF masked
		log.Printf("iboot: EL2 entry armed (CPSR=EL2h, HCR.RW=1, VBAR_EL2->catcher)")
	}

	// Prior-stage handoff: iBoot-stage2 relies on TPIDR_EL0 (the "current task" pointer) being
	// set by the preceding boot stage (LLB) — set_current_task is never called in stage2, and
	// current_task()/enter_critical() deref it immediately. We skip LLB, so provide a boot-task
	// struct and point TPIDR_EL0 at it. enter_critical uses [task+0x2c] (a lock-nesting count);
	// a zeroed struct in mapped RAM suffices. (TPIDR_EL0 HV sysreg encoding = 0xde82.)
	const bootTaskOff = 0x10004000 // IPA 0x810004000, mapped + zeroed, below iBoot
	vcpuSetSysReg(vcpu, 0xde82, ibootDRAMBase+bootTaskOff)

	log.Printf("iboot: entering at PC=0x%x (EL1h, MMU off); boot-task @0x%x", uint64(ibootLoadAddr), uint64(ibootDRAMBase+bootTaskOff))

	h := &ibootHarness{ram: ram, echo: map[uint64]uint64{}, sysShadow: map[uint32]uint64{}, sysSeen: map[uint32]int{}, eretPCs: eretPCs, curEL: 3, pmgr: newPMGR()}
	// Sampler: force the vCPU out of hv_vcpu_run periodically so a trap-free native spin
	// (clock/timer delay or a status poll) becomes visible as a PC sample.
	stopSampler := make(chan struct{})
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stopSampler:
				return
			case <-t.C:
				vcpusExit(vcpu)
			}
		}
	}()
	defer close(stopSampler)

	deadline := time.Now().Add(60 * time.Second)
	var lastSample time.Time
	var exits uint64
	for {
		exit, err := vcpuRun(vcpu, exitPtr)
		if err != nil {
			pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
			cpsr, _ := vcpuGetReg(vcpu, HV_REG_CPSR)
			sctlr, _ := vcpuGetSysReg(vcpu, 0xc080)
			sp0, _ := vcpuGetSysReg(vcpu, 0xc100) // SP_EL0 (HV enc)
			log.Printf("iboot: vcpu_run REJECTED state: PC=0x%x CPSR=0x%x SCTLR_EL1=0x%x SP_EL0=0x%x (%d eret, %d priv)", pc, cpsr, sctlr, sp0, h.eretN, h.privTotal)
			return fmt.Errorf("vcpu_run: %w", err)
		}
		exits++
		if exits%80000 == 0 && exit.Reason == ExitReasonException {
			ec := (exit.Syndrome >> 26) & 0x3f
			gpc, _ := vcpuGetReg(vcpu, HV_REG_PC)
			log.Printf("iboot: [loop probe] exit #%d ec=0x%x PA=0x%x PC=0x%x", exits, ec, exit.PhysicalAddress, gpc)
		}
		switch exit.Reason {
		case ExitReasonCanceled, ExitReasonVtimerActivated:
			// host-side wakeups (incl. the sampler kick); log where iBoot is if it's spinning.
			if time.Since(lastSample) > 1900*time.Millisecond {
				lastSample = time.Now()
				pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
				fi := uint32(0)
				if off := pc - ibootDRAMBase; pc >= ibootDRAMBase && off+4 <= uint64(len(h.ram)) {
					fi = binary.LittleEndian.Uint32(h.ram[off:])
				}
				lr, _ := vcpuGetReg(vcpu, 30)
				x0, _ := vcpuGetReg(vcpu, 0)
				x1, _ := vcpuGetReg(vcpu, 1)
				log.Printf("iboot: sample PC=0x%x instr=0x%08x LR=0x%x x0=0x%x x1=0x%x (exit #%d, %d priv, %d uart)", pc, fi, lr, x0, x1, exits, h.privTotal, h.uartBytes)
			}
		case ExitReasonException:
			ec := (exit.Syndrome >> 26) & 0x3f
			// EL2 vector trap: the stage-2-fault stub loads from IPA 0 -> data abort with a
			// low fault address; treat it like the EL1 `hvc` trap (dispatch the vectored fault).
			el2Trap := (ec == 0x24 || ec == 0x25) && exit.PhysicalAddress < 0x1000
			if ec == 0x18 { // trapped MSR/MRS (e.g. CNTPCT at EL2) — emulate at PC, advance
				gpc, _ := vcpuGetReg(vcpu, HV_REG_PC)
				fi := uint32(0)
				if off := gpc - ibootDRAMBase; gpc >= ibootDRAMBase && off+4 <= uint64(len(h.ram)) {
					fi = binary.LittleEndian.Uint32(h.ram[off:])
				}
				if !h.emulateSysregTrap(vcpu, fi) {
					h.flushUART()
					log.Printf("iboot: unhandled sysreg trap @0x%x instr=0x%08x syn=0x%x", gpc, fi, exit.Syndrome)
					return fmt.Errorf("iboot: unhandled sysreg trap at 0x%x", gpc)
				}
				advancePCRaw(vcpu, 4)
			} else if (ec == 0x24 || ec == 0x25) && !el2Trap { // real device MMIO
				h.mmio(vcpu, exit.PhysicalAddress, exit.Syndrome)
				advancePCRaw(vcpu, 4)
			} else if ec == 0x16 || el2Trap { // hvc (EL1) or stage-2 stub (EL2): a vectored exception
				gpc, _ := vcpuGetReg(vcpu, HV_REG_PC)
				cpsr, _ := vcpuGetReg(vcpu, HV_REG_CPSR)
				curEL := (cpsr >> 2) & 3
				// EL-aware fault registers: an exception taken at EL2 saves to *_EL2; at EL1
				// (incl. EL0->EL1) to *_EL1.
				elrReg, esrReg, farReg, spsrReg := uint32(0xc201), uint32(0xc290), uint32(0xc300), uint32(0xc200)
				if curEL == 2 {
					elrReg, esrReg, farReg, spsrReg = 0xe201, 0xe290, 0xe300, 0xe200
				}
				elr, _ := vcpuGetSysReg(vcpu, elrReg)
				esr, _ := vcpuGetSysReg(vcpu, esrReg)
				far, _ := vcpuGetSysReg(vcpu, farReg)
				spsr, _ := vcpuGetSysReg(vcpu, spsrReg)
				// Faulting instruction PC: if the exception VECTORED (EL2 stub, or an EL1
				// vector-region hvc) it's ELR; a direct-hvc patch (panic/eret) traps at gpc.
				fpc := gpc
				inVec := el2Trap ||
					(gpc >= ibootDRAMBase+catchOff && gpc < ibootDRAMBase+catchOff+0x800) ||
					(gpc >= ibootLoadAddr+0x1e000 && gpc < ibootLoadAddr+0x1e800)
				if inVec {
					fpc = elr
				}
				if fpc >= ibootLoadAddr+0x19e44 && fpc <= ibootLoadAddr+0x19e50 { // panic() body
					x0, _ := vcpuGetReg(vcpu, 0)
					lr, _ := vcpuGetReg(vcpu, 30)
					msg := ""
					if x0 >= ibootLoadAddr && x0-ibootDRAMBase < uint64(len(h.ram)) {
						if e := bytes.IndexByte(h.ram[x0-ibootDRAMBase:], 0); e >= 0 && e < 160 {
							msg = string(h.ram[x0-ibootDRAMBase : x0-ibootDRAMBase+uint64(e)])
						}
					}
					h.flushUART()
					log.Printf("iboot: FIRST panic() x0=0x%x caller=0x%x msg=%q — %d priv, %d eret", x0, lr, msg, h.privTotal, h.eretN)
					return fmt.Errorf("iboot: panic() from caller 0x%x msg=%q", lr, msg)
				}
				if fpc >= ibootLoadAddr+0x17c40 && fpc <= ibootLoadAddr+0x17c48 { // panic_halt()/reset
					x0, _ := vcpuGetReg(vcpu, 0)
					lr, _ := vcpuGetReg(vcpu, 30)
					h.flushUART()
					log.Printf("iboot: HALT/reset (panic_halt) x0=0x%x caller=0x%x — %d priv, %d eret, %d uart", x0, lr, h.privTotal, h.eretN, h.uartBytes)
					return fmt.Errorf("iboot: panic_halt from caller 0x%x (x0=0x%x)", lr, x0)
				}
				if fpc >= ibootLoadAddr+0x19e24 && fpc <= ibootLoadAddr+0x19e30 { // assert_fail
					x0, _ := vcpuGetReg(vcpu, 0)
					x1, _ := vcpuGetReg(vcpu, 1)
					lr, _ := vcpuGetReg(vcpu, 30)
					h.flushUART()
					log.Printf("iboot: PANIC (assert) file=0x%x line=%d caller=0x%x — %d priv, %d uart", x0, x1, lr, h.privTotal, h.uartBytes)
					return fmt.Errorf("iboot: assert from caller 0x%x (file=0x%x line=%d)", lr, x0, x1)
				}
				if h.eretPCs[fpc] || h.eretPCs[fpc-4] { // patched eret -> emulate EL transition
					epc := fpc
					if h.eretPCs[fpc-4] {
						epc = fpc - 4
					}
					h.emulateEret(vcpu, epc)
					continue
				}
				fec := (esr >> 26) & 0x3f
				fi := uint32(0)
				if off := fpc - ibootDRAMBase; fpc >= ibootDRAMBase && off+4 <= uint64(len(h.ram)) {
					fi = binary.LittleEndian.Uint32(h.ram[off:])
				}
				// A9 IMPDEF (ec=0 UNDEF) + trapped-sysreg (ec=0x18, e.g. CNTPCT at EL2)
				// emulation at the faulting PC.
				if (fec == 0 || fec == 0x18) && h.emulatePrivInstr(vcpu, fi, fpc, spsr) {
					continue
				}
				h.flushUART()
				log.Printf("iboot: unemulated fault ELR=0x%x instr=0x%08x ESR=0x%x(ec=0x%x) FAR=0x%x SPSR=0x%x EL%d (exit #%d)",
					fpc, fi, esr, fec, far, spsr, curEL, exits)
				return fmt.Errorf("iboot: unemulated fault at 0x%x ec=0x%x", fpc, fec)
			} else {
				pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
				elr, _ := vcpuGetSysReg(vcpu, 0xc201)
				far, _ := vcpuGetSysReg(vcpu, 0xc300)
				h.flushUART()
				log.Printf("iboot: EL1 exception ec=0x%x pc=0x%x ELR=0x%x FAR=0x%x syn=0x%x (exit #%d, uart=%d bytes)",
					ec, pc, elr, far, exit.Syndrome, exits, h.uartBytes)
				return fmt.Errorf("iboot: unhandled EL1 exception ec=0x%x at pc=0x%x", ec, pc)
			}
		default:
			h.flushUART()
			log.Printf("iboot: exit reason %d syn=0x%x (exit #%d)", exit.Reason, exit.Syndrome, exits)
		}
		if time.Now().After(deadline) {
			h.flushUART()
			pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
			log.Printf("iboot: 60s deadline; stopping. last PC=0x%x, %d exits, %d uart bytes captured", pc, exits, h.uartBytes)
			return nil
		}
	}
}

type ibootHarness struct {
	ram       []byte
	echo      map[uint64]uint64 // IPA -> last written value (echo model for all non-UART MMIO)
	uartLine  []byte
	uartBytes uint64
	// Privileged-execution emulation: iBoot is EL2/EL3 firmware but Apple HV runs it at EL1,
	// so its privileged MRS/MSR (and some IMPDEF reads) UNDEF. We emulate them via a shadow
	// system-register file so iBoot runs as if at the higher EL.
	sysShadow map[uint32]uint64 // sysreg id -> shadow value
	sysSeen   map[uint32]int    // sysreg id -> times touched (for logging)
	privTotal uint64
	eretPCs   map[uint64]bool // addresses of iBoot's eret instructions (patched to hvc)
	curEL     uint64          // emulated current EL (iBoot starts "at EL3")
	pmgr      *pmgrDev        // faithful PMGR model (clock/power convergence)
	eretN     uint64
	cnt       uint64 // monotonic counter for CNTPCT/CNTVCT (iBoot delay loops)
	freqIdx   uint   // serial-readout bit index for the freq-counter reg 0x20e101020
}

// freqCountReg is the PMGR frequency-counter serial-readout register iBoot bit-bangs (bit0,
// 32x MSB-first) to measure a clock. freqCountTarget (24 MHz) is a clean multiple of 1e6 so
// iBoot's /1000000 MHz computation passes.
const (
	freqCountReg    = 0x20e101020
	freqCountTarget = 24000000 // 0x16E3600
)

const (
	idCNTPCT = 3<<16 | 3<<12 | 14<<8 | 0<<4 | 1 // S3_3_c14_c0_1
	idCNTVCT = 3<<16 | 3<<12 | 14<<8 | 0<<4 | 2 // S3_3_c14_c0_2
)

// emulateSysregTrap handles a trapped (ec=0x18) MRS/MSR at EL2: decode it, provide a value for
// a read (a monotonic counter for CNTPCT/CNTVCT so iBoot's delay loops advance, else the shadow)
// or store a write. The caller advances PC by 4. Returns false if not an MRS/MSR we handle.
func (h *ibootHarness) emulateSysregTrap(vcpu uint64, instr uint32) bool {
	if instr>>24 != 0xd5 {
		return false
	}
	op0 := (instr >> 19) & 0x3
	if op0 < 2 {
		return false
	}
	l := (instr >> 21) & 1
	id := sysID(op0, (instr>>16)&7, (instr>>12)&0xf, (instr>>8)&0xf, (instr>>5)&7)
	rt := instr & 0x1f
	if l == 1 { // MRS read
		var v uint64
		switch id {
		case idCNTPCT, idCNTVCT:
			h.cnt += 0x400000
			v = h.cnt
		default:
			v = h.sysReadShadow(id)
		}
		if rt != 31 {
			mmioLoadWriteback(vcpu, rt, v)
		}
	} else if rt != 31 { // MSR write
		wv, _ := vcpuGetReg(vcpu, rt)
		h.sysShadow[id] = wv
	}
	return true
}

// sysreg ids for the EL2/EL3 return state used by ERET emulation.
const (
	idSPSR_EL3 = 3<<16 | 6<<12 | 4<<8 | 0<<4 | 0 // S3_6_c4_c0_0
	idELR_EL3  = 3<<16 | 6<<12 | 4<<8 | 0<<4 | 1 // S3_6_c4_c0_1
	idSPSR_EL2 = 3<<16 | 4<<12 | 4<<8 | 0<<4 | 0 // S3_4_c4_c0_0
	idELR_EL2  = 3<<16 | 4<<12 | 4<<8 | 0<<4 | 1 // S3_4_c4_c0_1
)

// sysID packs (op0,op1,CRn,CRm,op2) into a comparable id.
func sysID(op0, op1, crn, crm, op2 uint32) uint32 {
	return op0<<16 | op1<<12 | crn<<8 | crm<<4 | op2
}

// sysName renders S<op0>_<op1>_c<CRn>_c<CRm>_<op2>.
func sysName(id uint32) string {
	return fmt.Sprintf("S%d_%d_c%d_c%d_%d", (id>>16)&0xf, (id>>12)&0xf, (id>>8)&0xf, (id>>4)&0xf, id&0xf)
}

// emulatePrivInstr handles an UNDEF (ec=0) from iBoot executing a privileged / Apple-IMPDEF
// instruction illegal at EL1 (where Apple HV runs it): MRS/MSR of EL2/EL3 or IMPDEF sysregs,
// cache/TLB SYS ops, barriers, SMC, and ERET. It emulates the effect via a shadow sysreg file
// and resumes the guest PAST the instruction (a host-side ERET to elr+4 with the saved SPSR).
// Returns false if the instruction isn't one we should emulate (let it fault for real).
func (h *ibootHarness) emulatePrivInstr(vcpu uint64, instr uint32, elr, spsr uint64) bool {
	resume := func() {
		vcpuSetReg(vcpu, HV_REG_PC, elr+4)
		vcpuSetReg(vcpu, HV_REG_CPSR, spsr)
	}
	// ERET — iBoot drops to a lower EL. Emulated below (needs EL tracking); handle explicitly.
	if instr == 0xd69f03e0 {
		return h.emulateEret(vcpu, elr)
	}
	// SMC #imm — call to the EL3 secure monitor; emulate as an immediate no-op return.
	if instr&0xffe0001f == 0xd4000003 {
		h.privTotal++
		resume()
		return true
	}
	if instr>>24 != 0xd5 { // not a system-register / system instruction
		return false
	}
	op0 := (instr >> 19) & 0x3 // 2/3 = MRS/MSR(register); 1 = SYS/SYSL; 0 = MSR-imm/hints/barriers
	l := (instr >> 21) & 1     // 1 = read (MRS/SYSL), 0 = write (MSR/SYS)
	op1 := (instr >> 16) & 7
	crn := (instr >> 12) & 0xf
	crm := (instr >> 8) & 0xf
	op2 := (instr >> 5) & 7
	rt := instr & 0x1f
	h.privTotal++

	switch {
	case op0 >= 2: // MRS/MSR of a system register
		id := sysID(op0, op1, crn, crm, op2)
		h.sysSeen[id]++
		if h.sysSeen[id] <= 1 || h.sysSeen[id] == 20000 {
			kind := map[uint32]string{1: "MRS", 0: "MSR"}[l]
			log.Printf("iboot: priv %s %s (x%d) @0x%x seen=%d val=0x%x", kind, sysName(id), rt, elr, h.sysSeen[id], h.sysReadShadow(id))
		}
		if l == 1 { // MRS read -> shadow value (sane A9 default)
			if rt != 31 {
				mmioLoadWriteback(vcpu, rt, h.sysReadShadow(id))
			}
		} else { // MSR write -> store to shadow
			if rt != 31 {
				v, _ := vcpuGetReg(vcpu, rt)
				h.sysShadow[id] = v
			} else {
				h.sysShadow[id] = 0
			}
		}
	case op0 == 1: // SYS / SYSL: cache/TLB/AT maintenance illegal at this EL -> no-op
		if l == 1 && rt != 31 { // SYSL reads into Rt
			mmioLoadWriteback(vcpu, rt, 0)
		}
	default: // op0 == 0: MSR-immediate (DAIF/PAN/...), hints, barriers -> no-op
	}
	resume()
	return true
}

// sysReadShadow returns the value a shadowed/IMPDEF sysreg reads back: the last written value
// if any, else a sane A9 default. Refined per-register as iBoot's needs surface.
func (h *ibootHarness) sysReadShadow(id uint32) uint64 {
	switch id {
	case idCNTPCT, idCNTVCT: // monotonic counter; jump big so timed poll/delay loops resolve fast
		h.cnt += 0x400000
		return h.cnt
	}
	if v, ok := h.sysShadow[id]; ok {
		return v
	}
	return 0
}

// emulateEret handles iBoot's ERET at the patched site `pc`. iBoot runs as EL3 firmware; at our
// real EL1 the native eret would mis-return, so we emulate the EL transition using the shadowed
// ELR_ELx/SPSR_ELx of the current emulated EL (EL3 then EL2), or the real EL1 regs for an EL1
// exception return. Apple HV is EL1-only, so the target (iBoot drops to EL1) stays at EL1.
func (h *ibootHarness) emulateEret(vcpu uint64, pc uint64) bool {
	h.eretN++
	// Determine the return state source by the nearest preceding `msr elr_el{1,2,3}`: an EL1
	// trampoline (common) sets ELR_EL1/SPSR_EL1 (real regs); an EL-drop sets ELR_EL3/EL2 (shadow).
	srcEL := uint64(1)
	for d := uint64(4); d <= 28; d += 4 {
		if pc < ibootDRAMBase+d {
			break
		}
		w := binary.LittleEndian.Uint32(h.ram[pc-ibootDRAMBase-d:])
		if w&^uint32(0x1f) == 0xd5184020 { // msr elr_el1 (op0=3,op1=0,c4,c0,1)
			srcEL = 1
			break
		} else if w&^uint32(0x1f) == 0xd51c4020 { // msr elr_el2 (op1=4)
			srcEL = 2
			break
		} else if w&^uint32(0x1f) == 0xd51e4020 { // msr elr_el3 (op1=6)
			srcEL = 3
			break
		}
	}
	var tgtPC, tgtSPSR uint64
	switch srcEL {
	case 3:
		tgtPC, tgtSPSR = h.sysShadow[idELR_EL3], h.sysShadow[idSPSR_EL3]
	case 2:
		tgtPC, tgtSPSR = h.sysShadow[idELR_EL2], h.sysShadow[idSPSR_EL2]
	default: // EL1 trampoline / exception return: the real ELR_EL1/SPSR_EL1 the guest set
		tgtPC, _ = vcpuGetSysReg(vcpu, 0xc201)
		tgtSPSR, _ = vcpuGetSysReg(vcpu, 0xc200)
	}
	newEL := (tgtSPSR >> 2) & 3
	// Apple HV rejects a host-set EL0 CPSR and has no EL2/EL3, so run every emulated target at
	// EL1t: keep NZCV + DAIF from the SPSR, force M = EL1t (SP_EL0, matching iBoot's SPSel=0).
	cpsr := (tgtSPSR & 0xf00003c0) | 0x4
	_ = newEL
	if h.eretN <= 8 {
		log.Printf("iboot: ERET #%d @0x%x  src=EL%d->EL%d  target=0x%x SPSR=0x%x -> CPSR=0x%x", h.eretN, pc, srcEL, newEL, tgtPC, tgtSPSR, cpsr)
	}
	h.curEL = newEL
	vcpuSetReg(vcpu, HV_REG_PC, tgtPC)
	// Always land the guest at EL1t (SP_EL0): the EL3/EL2 drop lowers to EL1, and an EL1->EL0/EL1
	// transition is run at EL1 too (Apple HV won't host-set EL0). Critically, the eret arrived
	// via an hvc that moved the guest to EL2 (EL2 mode) or stayed EL1 (EL1 mode); forcing EL1t
	// restores the SP_EL0 stack iBoot uses throughout, so the function epilogue pops correctly.
	vcpuSetReg(vcpu, HV_REG_CPSR, cpsr)
	return true
}

func advancePCRaw(vcpu uint64, n uint64) {
	pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
	vcpuSetReg(vcpu, HV_REG_PC, pc+n)
}

// mmio handles a data-abort MMIO access during iBoot execution (echo + uart0).
func (h *ibootHarness) mmio(vcpu uint64, ipa uint64, syndrome uint64) {
	write := (syndrome>>6)&1 == 1
	rt := uint32((syndrome >> 16) & 0x1f)

	// Frequency-counter serial readout: iBoot reads bit0 of this reg 32x (MSB-first) to
	// assemble a clock-tick count. Return the bits of freqCountTarget so the measured clock
	// is a real 24 MHz (a clean multiple of 1e6), satisfying iBoot's MHz computation.
	if ipa == freqCountReg {
		if !write && rt != 31 {
			bit := uint64((freqCountTarget >> (31 - (h.freqIdx % 32))) & 1)
			if os.Getenv("VMM_IBOOT_BLANKSER") != "" {
				bit = 0 // test: blank serial data (does iBoot fall back to defaults?)
			}
			h.freqIdx++
			mmioLoadWriteback(vcpu, rt, bit)
			if h.freqIdx == 32 || h.freqIdx == 32*2000 {
				lr, _ := vcpuGetReg(vcpu, 30)
				x0, _ := vcpuGetReg(vcpu, 0)
				log.Printf("iboot: freq-counter read #%d bit-bang caller(LR)=0x%x x0=0x%x", h.freqIdx, lr, x0)
			}
		}
		return
	}

	// Faithful PMGR (pmgr.go): power-state convergence (actual[7:4]:=requested[3:0]) + PLL —
	// iBoot's clock init polls these, which pure echo can't satisfy.
	if h.pmgr != nil {
		if ipa >= pmgrBase && ipa < pmgrBase+pmgrSize {
			h.pmgr.mmio(vcpu, ipa-pmgrBase, syndrome)
			return
		}
		if ipa >= pmgrPLLBase && ipa < pmgrPLLBase+pmgrPLLSize {
			h.pmgr.mmioPLL(vcpu, ipa-pmgrPLLBase, syndrome)
			return
		}
	}

	// uart0 console
	if ipa >= ibootUART0 && ipa < ibootUART0+ibootUARTWin {
		off := ipa - ibootUART0
		if write {
			wv := uint64(0)
			if rt != 31 {
				wv, _ = vcpuGetReg(vcpu, rt)
			}
			if off == uartUTXH {
				h.uartPut(byte(wv))
			}
			return
		}
		var v uint64
		switch off {
		case uartUTRSTAT:
			v = 0x6 // TX buffer empty | transmitter empty -> always ready
		case uartUFSTAT:
			v = 0 // TX FIFO count 0 (not full), RX empty
		default:
			v = h.echo[ipa]
		}
		if rt != 31 {
			mmioLoadWriteback(vcpu, rt, v)
		}
		return
	}

	// everything else: echo (store writes, return last value)
	if write {
		if rt != 31 {
			wv, _ := vcpuGetReg(vcpu, rt)
			h.echo[ipa] = wv
		}
		return
	}
	if rt != 31 {
		mmioLoadWriteback(vcpu, rt, h.echo[ipa])
	}
}

func (h *ibootHarness) uartPut(b byte) {
	h.uartBytes++
	if b == '\n' {
		log.Printf("iboot-uart: %s", string(h.uartLine))
		h.uartLine = h.uartLine[:0]
		return
	}
	if b == '\r' {
		return
	}
	h.uartLine = append(h.uartLine, b)
	if len(h.uartLine) > 512 {
		log.Printf("iboot-uart: %s", string(h.uartLine))
		h.uartLine = h.uartLine[:0]
	}
}

func (h *ibootHarness) flushUART() {
	if len(h.uartLine) > 0 {
		log.Printf("iboot-uart: %s", string(h.uartLine))
		h.uartLine = h.uartLine[:0]
	}
}
