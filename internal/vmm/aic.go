package vmm

import (
	"log"
	"os"
	"strconv"
)

// aicDev is a FAITHFUL model of the Apple Interrupt Controller v1 (S8000 / A9 Twister,
// iPhone8,4), replacing the former host-wall-clock IRQ-injection fake. It implements the
// register contract + ACK discipline that iOS's own AppleInterruptControllerV1.cpp driver
// expects (reverse-engineered from the 19H422 kernelcache).
//
// The whole point: IRQ delivery is driven ONLY by emulated device line state + the guest's
// own mask/target writes — never by host time or host exit-rate. The hv IRQ line is
// re-evaluated (recompute) on every device raise/lower, every MASK/SW/TARGET write, and every
// IACK read, so delivery is synchronous with modeled device events. That removes the
// host-scheduler-jitter sensitivity that wedged the boot under contention.
//
// All callers run on the single vCPU run loop (single-core home-screen boot), so no locking
// is needed; device sources raise/lower from inside handleExit, not a background goroutine.
const (
	aicBase       = 0x20E100000
	aicApSize     = 0x100000 // 1 MB aperture -> 0x20E100000 .. 0x20E200000
	aicNumExtInts = 288      // DT ipid-mask = 9 words; XNU reads numExtInts = AIC_INFO & 0x3FF
	aicWords      = (aicNumExtInts + 31) / 32
)

type aicDev struct {
	numCPUs    int
	aicVersion uint32
	masked     [aicWords]uint32      // bit=1 => DISABLED. Power-on: all 0xFFFFFFFF.
	hwLine     [aicWords]uint32      // raw device LEVEL lines (set/cleared by raise/lower)
	swPending  [aicWords]uint32      // software-generated / EDGE pending (SW_SET / post; cleared on IACK read)
	target     [aicNumExtInts]uint32 // per-IRQ CPU-affinity mask (0 => route to cpu0, single-core)
	setIRQ     func(cpu int, level bool)
	asserted   bool // latest cpu0 line state (OR of deliverable); lets the run loop re-assert per-run
}

func newAIC(numCPUs int, setIRQ func(cpu int, level bool)) *aicDev {
	a := &aicDev{numCPUs: numCPUs, aicVersion: 2, setIRQ: setIRQ}
	for i := range a.masked {
		a.masked[i] = 0xFFFFFFFF // boot masked; the driver MASK_CLRs the lines it wants (e.g. 140)
	}
	return a
}

// deliverable: IRQ n is asserted (level) or posted (edge) AND enabled AND routed to cpu c.
func (a *aicDev) deliverable(n, c int) bool {
	g := n >> 5
	b := uint32(1) << (uint(n) & 31)
	if (a.hwLine[g]|a.swPending[g])&b == 0 {
		return false
	}
	if a.masked[g]&b != 0 {
		return false
	}
	if a.target[n] != 0 && a.target[n]&(uint32(1)<<uint(c)) == 0 {
		return false // not routed to c (single-core: target==0 means cpu0)
	}
	return true
}

// pending returns the lowest-numbered deliverable IRQ for cpu c, or -1.
func (a *aicDev) pending(c int) int {
	for n := 0; n < aicNumExtInts; n++ {
		if a.deliverable(n, c) {
			return n
		}
	}
	return -1
}

// recompute drives the hv IRQ line for cpu c from OR(deliverable) — this is the fix: the
// line is ASSERTED and DEASSERTED strictly from model state, never left stuck.
func (a *aicDev) recompute(c int) {
	if a.setIRQ != nil {
		lvl := a.pending(c) >= 0
		if c == 0 {
			a.asserted = lvl
		}
		a.setIRQ(c, lvl)
	}
}

// raise/lower set a device's LEVEL line (e.g. display vblank 140). lower() on quiesce is what
// keeps the line level-correct and avoids the driver's interrupt-storm panic.
func (a *aicDev) raise(irq uint32) {
	a.hwLine[irq>>5] |= 1 << (irq & 31)
	a.recompute(0)
	a.sepRaiseLog(irq)
}

// sepRaiseLog (VMM_AIC_SEPLOG): when a SEP mailbox line (98-101) is raised, log what the AIC
// would actually deliver — pending(0) — and any lower-numbered deliverable lines that would
// be serviced BEFORE it (priority starvation: pending() returns the lowest deliverable IRQ).
func (a *aicDev) sepRaiseLog(irq uint32) {
	if os.Getenv("VMM_AIC_SEPLOG") == "" || irq < 96 || irq > 103 {
		return
	}
	var lower []int
	for n := 0; n < int(irq); n++ {
		if a.deliverable(n, 0) {
			lower = append(lower, n)
		}
	}
	log.Printf("vmm: aic raise SEP %d -> pending(0)=%d; deliverable lines BELOW %d (would starve it): %v", irq, a.pending(0), irq, lower)
}
func (a *aicDev) lower(irq uint32) {
	a.hwLine[irq>>5] &^= 1 << (irq & 31)
	a.recompute(0)
}

// post sets an EDGE/software-posted pending (cleared on the acknowledging IACK read). Used for
// one-shot sources that must not leave a level line asserted.
func (a *aicDev) post(irq uint32) {
	a.swPending[irq>>5] |= 1 << (irq & 31)
	a.recompute(0)
}

// readEvent (AIC_EVENT / IACK @0x2004) is THE acknowledge: it returns + dequeues the highest
// (lowest-numbered) deliverable event for cpu c. HW (level) lines are NOT cleared or masked on
// read (they follow the device); edge/sw-posted bits clear on read. type1=HW, type0=none.
func (a *aicDev) readEvent(c int) uint32 {
	n := a.pending(c)
	if n < 0 {
		a.recompute(c)
		return 0 // nothing deliverable -> handler loop exits cleanly
	}
	g := n >> 5
	b := uint32(1) << (uint(n) & 31)
	if a.swPending[g]&b != 0 {
		a.swPending[g] &^= b // edge dequeue; hwLine (level) is left to follow the device
	}
	if n >= 96 && n <= 103 && os.Getenv("VMM_AIC_SEPLOG") != "" {
		log.Printf("vmm: aic IACK cpu%d -> SEP IRQ %d (the AP is servicing a SEP mailbox interrupt)", c, n)
	}
	a.recompute(c)
	return (uint32(1) << 16) | (uint32(n) & 0x3FF) // vectorType 1 = HW IRQ
}

// sepMaskLog (VMM_AIC_SEPLOG) logs AIC (un)mask writes touching the SEP mailbox lines 98-101
// (word 3, bits 2-5) — a diagnostic for whether the AP ever unmasks the SEP's outbox line (if it
// never does, raise() on those lines delivers nothing, which is the stalled-handshake hypothesis).
func (a *aicDev) sepMaskLog(what string, word uint64, bits uint32) {
	if os.Getenv("VMM_AIC_SEPLOG") == "" || word != 3 || bits&0x3c == 0 {
		return
	}
	var lines []int
	for _, l := range []uint{98, 99, 100, 101} {
		if bits&(1<<(l&31)) != 0 {
			lines = append(lines, int(l))
		}
	}
	log.Printf("vmm: aic %s SEP lines %v (word3 wv=0x%x) -> masked[3]=0x%08x", what, lines, bits, a.masked[3])
}

// mmio decodes an access to the AIC aperture (off relative to aicBase), matching socStub's
// syndrome decode. Unhandled offsets (timer/timestamp cfg, per-CPU IPI bank) are accepted and
// ignored (reads return 0), which is correct for the single-core home-screen boot.
func (a *aicDev) mmio(vcpu uint64, off uint64, syndrome uint64) {
	write := (syndrome>>6)&1 == 1
	rt := uint32((syndrome >> 16) & 0x1f)
	var wv uint64
	if write {
		wv, _ = vcpuGetReg(vcpu, rt)
	}
	rd := func(v uint64) {
		if !write {
			mmioLoadWriteback(vcpu, rt, v)
		}
	}
	switch {
	case off == 0x0: // AIC_REVISION (low byte)
		rd(1)
	case off == 0x4: // AIC_INFO = ((numCPU-1)<<16) | numExtInts
		v := uint64(((a.numCPUs - 1) << 16) | aicNumExtInts)
		if s := os.Getenv("VMM_AIC_INFO"); s != "" {
			if n, e := strconv.ParseUint(s, 0, 64); e == nil {
				v = n
			}
		}
		rd(v)
	case off == 0x2000: // AIC_WHOAMI (single-core -> 0)
		rd(0)
	case off == 0x2004: // AIC_EVENT / IACK
		rd(uint64(a.readEvent(0)))
	case off == 0x2008 || off == 0x202c || off == 0x200c: // IPI send/ack (single-core: no-op)
	case off >= 0x3000 && off < 0x3000+aicNumExtInts*4: // AIC_TARGET_CPU[irq]
		irq := (off - 0x3000) / 4
		if write {
			a.target[irq] = uint32(wv)
			a.recompute(0)
		} else {
			rd(uint64(a.target[irq]))
		}
	case off >= 0x4000 && off < 0x4000+aicWords*4: // AIC_SW_SET (software-generate)
		if write {
			a.swPending[(off-0x4000)/4] |= uint32(wv)
			a.recompute(0)
		}
	case off >= 0x4080 && off < 0x4080+aicWords*4: // AIC_SW_CLR
		if write {
			a.swPending[(off-0x4080)/4] &^= uint32(wv)
			a.recompute(0)
		}
	case off >= 0x4100 && off < 0x4100+aicWords*4: // AIC_MASK_SET (bit=1 -> DISABLE)
		if write {
			w := (off - 0x4100) / 4
			a.masked[w] |= uint32(wv)
			a.sepMaskLog("MASK_SET(disable)", w, uint32(wv))
			a.recompute(0)
		}
	case off >= 0x4180 && off < 0x4180+aicWords*4: // AIC_MASK_CLR (bit=1 -> ENABLE)
		if write {
			w := (off - 0x4180) / 4
			a.masked[w] &^= uint32(wv)
			a.sepMaskLog("MASK_CLR(enable)", w, uint32(wv))
			a.recompute(0)
		}
	case off >= 0x4200 && off < 0x4200+aicWords*4: // AIC_HW_STATE (raw line state)
		rd(uint64(a.hwLine[(off-0x4200)/4]))
	default:
		rd(0) // timer/timestamp cfg, per-CPU IPI mask bank, etc: accept + ignore
	}
}
