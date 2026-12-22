package vmm

import (
	"log"
	"os"
	"strconv"
	"strings"
)

// parseUintAny parses a hex (0x..) or decimal unsigned value.
func parseUintAny(s string) (uint64, error) { return strconv.ParseUint(s, 0, 64) }

// parsePair parses "offHex:valHex" into *o,*v; returns false on malformed input.
func parsePair(s string, o, v *uint64) bool {
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 {
		return false
	}
	a, e1 := parseUintAny(parts[0])
	b, e2 := parseUintAny(parts[1])
	if e1 != nil || e2 != nil {
		return false
	}
	*o, *v = a, b
	return true
}

// pmgrDev is a faithful model of the A9 (S8000/Twister) PMGR — the Power Manager that owns
// the per-device power-state (PS) register file + the PLL/clk-gen bank, driven by iOS's
// unmodified ApplePMGR / AppleS5L8960X driver stack. Two contracts:
//
//  1. PS registers: requested power level is bits[3:0] (driver writes), ACTUAL is bits[7:4]
//     (driver polls). _setPS spins (waitReg32 mask 0xF0) until actual==requested or panics. So
//     the model echoes [3:0]->[7:4] on every write, clearing transition[30] + reset/busy[10].
//     CRUCIAL: only the 79 real PS device registers get this echo; the clock mux/divider words
//     interleaved in the same 0x80000 window must be stored VERBATIM — getPLLFrequency reads
//     them to compute the clock tree, and mangling their bits yields a zero frequency -> panic.
//
//  2. PLL/clk-gen (aperture 1): enable=bit[31], lock-pending=bit[30] (cleared on write => locks
//     instantly). getPLLFrequency(idx) reads 0x210280000+idx*4 and returns 0 unless ENABLE[31]
//     is set, so un-seeded PLL config reads default to 0x80000C81 (enable + M=50 + P=1 ~1.2GHz).
//
// This replaces the socStub cycling register-file and retires all 5 PMGR driver patches (the 4
// getPLLFrequency constants + the forced-waitReg32 success).
const (
	pmgrBase    = 0x20E000000 // DT /arm-io/pmgr reg[0]; PS file @ +0x80000
	pmgrSize    = 0x100000    // 1 MiB
	pmgrPLLBase = 0x210200000 // reg[1]; PLL/clk-gen, PLL config bank @ +0x80000 (0x210280000)
	pmgrPLLSize = 0x100000

	pmgrPLLSeed = 0x80000C81 // enable[31]=1, M[23:6]=50, P[5:0]=1 -> 24MHz*50 ~ 1.2GHz, no div0
)

type pmgrDev struct {
	reg       map[uint64]uint32 // aperture-0 backing store (off -> value)
	pll       map[uint64]uint32 // aperture-1 backing store
	psOffsets map[uint64]bool   // the 79 true PS device registers (die 0) that get the [3:0]->[7:4] echo
	logN      int
	// clk-gen seed values (bisection-tunable via env; see pllSeed)
	sCfg, sDiv, sMux, sGate, sDef uint32
	probeOff, probeVal            uint64 // VMM_PMGR_PLL_PROBE=<off>:<val> forces one offset's read
	probeSet                      bool
}

func newPMGR() *pmgrDev {
	p := &pmgrDev{reg: map[uint64]uint32{}, pll: map[uint64]uint32{}, psOffsets: map[uint64]bool{}}
	// Default clk-gen seeds (RE: pmgr_faithful_spec §4b); each overridable for bisection.
	envU32 := func(name string, def uint32) uint32 {
		if s := os.Getenv(name); s != "" {
			if n, err := parseUintAny(s); err == nil {
				return uint32(n)
			}
		}
		return def
	}
	p.sCfg = envU32("VMM_PMGR_PLL_CFG", pmgrPLLSeed)
	p.sDiv = envU32("VMM_PMGR_PLL_DIV", 0x00320032)
	p.sMux = envU32("VMM_PMGR_PLL_MUX", 0x00000001)
	p.sGate = envU32("VMM_PMGR_PLL_GATE", 0x80000001)
	p.sDef = envU32("VMM_PMGR_PLL_DEF", 0x80000001)
	if s := os.Getenv("VMM_PMGR_PLL_PROBE"); s != "" { // "<offHex>:<valHex>"
		var o, v uint64
		if parsePair(s, &o, &v) {
			p.probeOff, p.probeVal, p.probeSet = o, v, true
		}
	}
	// The 79 PS device registers (die 0), 6 sub-banks, stride 8 (RE: pmgr_faithful_spec §4b).
	// Everything else in aperture-0 is a clock mux/divider/control word stored verbatim.
	add := func(base uint64, idxs ...int) {
		for _, i := range idxs {
			p.psOffsets[base+uint64(i)*8] = true
		}
	}
	addRange := func(base uint64, lo, hi int) {
		for i := lo; i <= hi; i++ {
			p.psOffsets[base+uint64(i)*8] = true
		}
	}
	add(0x80000, 0, 1, 8)    // bank1
	addRange(0x80100, 0, 31) // bank2
	addRange(0x80200, 0, 31) // bank3
	addRange(0x80300, 1, 8)  // bank4
	add(0x80400, 0)          // bank5
	addRange(0x88000, 0, 2)  // bank6
	return p
}

func (p *pmgrDev) plog(format string, a ...interface{}) {
	if os.Getenv("VMM_PMGR_LOG") == "" {
		return
	}
	p.logN++
	if p.logN < 400 {
		log.Printf("vmm: pmgr "+format, a...)
	}
}

// settlePS enforces the PS contract: actual[7:4] := requested[3:0], transition[30]=0,
// reset/busy[10]=0. Preserves AUTO_PM_EN[28], enable[31], aux[15:11].
func settlePS(v uint32) uint32 {
	req := v & 0xF
	v &^= 0x40000000             // bit30 transition -> settled
	v &^= 0x400                  // bit10 reset/busy -> idle
	v = (v &^ 0xF0) | (req << 4) // actual nibble converges to requested
	return v
}

// mmio decodes aperture-0 (main PMGR) accesses; off is pmgrBase-relative.
func (p *pmgrDev) mmio(vcpu uint64, off uint64, syndrome uint64) {
	write := (syndrome>>6)&1 == 1
	rt := uint32((syndrome >> 16) & 0x1f)
	if write {
		wv, _ := vcpuGetReg(vcpu, rt)
		if p.psOffsets[off] {
			p.reg[off] = settlePS(uint32(wv)) // true PS register: converge the power state
			p.plog("PS W off=0x%x req=%d -> 0x%x", off, wv&0xF, p.reg[off])
		} else {
			p.reg[off] = uint32(wv) // clock/mux/divider/ACG: store verbatim (getPLLFrequency reads these)
			p.plog("W off=0x%x wv=0x%x", off, wv)
		}
		return
	}
	v := p.reg[off]
	mmioLoadWriteback(vcpu, rt, uint64(v))
	p.plog("R off=0x%x -> 0x%x", off, v)
}

// mmioPLL decodes aperture-1 (PLL/clk-gen) accesses; off is pmgrPLLBase-relative.
// Un-seeded PLL config words (0x80000..0x80010) read back as an enabled, locked PLL so
// getPLLFrequency != 0. Writes keep bit[30]=0 ("locked instantly").
func (p *pmgrDev) mmioPLL(vcpu uint64, off uint64, syndrome uint64) {
	write := (syndrome>>6)&1 == 1
	rt := uint32((syndrome >> 16) & 0x1f)
	if write {
		wv, _ := vcpuGetReg(vcpu, rt)
		p.pll[off] = uint32(wv) &^ 0x40000000 // bit30 lock-pending clears == "locked"
		p.plog("PLL W off=0x%x wv=0x%x -> 0x%x", off, wv, p.pll[off])
		return
	}
	v, ok := p.pll[off]
	if !ok {
		v = p.pllSeed(off) // iBoot-programmed clock-tree state the kernel reads back
	}
	mmioLoadWriteback(vcpu, rt, uint64(v))
	p.plog("PLL R off=0x%x -> 0x%x", off, v)
}

// pllSeed returns the boot-time value an un-written clk-gen register reads back, so
// getPLLFrequency's clock-tree walk computes a non-zero frequency (RE: pmgr_faithful_spec §4b).
// getPLLFrequency reads three groups: config (enable/M/P), a divider/multiplier group, and
// source-mux/root-gate nodes — a zero in any makes it return 0. [needs-boot]: exact divider/mux
// fields (the provider vtable is GOT-indirect) — seeds bisection-tunable via VMM_PMGR_PLL_*.
func (p *pmgrDev) pllSeed(off uint64) uint32 {
	if p.probeSet && off == p.probeOff {
		return uint32(p.probeVal) // bisection: force this one offset's read
	}
	switch {
	case off >= 0x80000 && off <= 0x80010: // PLL config group: enable[31]+M[23:6]+P[5:0]
		return p.sCfg
	case off >= 0x80040 && off <= 0x80050: // divider/multiplier group
		return p.sDiv
	case off == 0xb001c: // source mux
		return p.sMux
	case off == 0xd0000: // root clock-source gate
		return p.sGate
	case off >= 0x80000 && off < 0x100000: // any other clk-gen node
		return p.sDef
	default:
		return 0
	}
}
