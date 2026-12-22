package vmm

import (
	"log"
	"os"
)

// gpuDev is a faithful model of the A9 GPU's AppleA7IOPV2GFX (RTBuddy) control mailbox + the AGX "Fender"
// power/perf registers, living in the two sgx apertures (reg[0] AGX registers @0x201000000, reg[1] Fender
// @0x201E00000). Its job: answer the RTBuddy firmware-boot handshake so AGXG5P's GPU IOP reaches
// _iopStatus=Running and MTLCreateSystemDefaultDevice() can succeed — WITHOUT running the real PowerVR META
// microcode. Actual rendering is paravirtualized later at the userspace Metal layer. The GPU IOP is the same
// AppleA7IOP V2 AKF family as the SEP the VMM already models; register map and handshake come
// from the kernelcache. IRQ delivery reuses the faithful AIC (aic.go) — sgx IRQs are AIC 170-174.
//
// Layer 1 (implemented here): the RTBuddy management handshake (HELLO/EPMAP/power) that drives
// RTBuddy::_iopStatus 4(WaitVer)->5(VersOK)->6(Ready)->8(Running), so powerOn() completes.
// Layer 2 (AGX "Firmware not alive", a DRAM event ring): deferred — added only if a trace shows the render
// server reaching kickFirmware.
const (
	gpuRegBase    = 0x201000000 // AGX register block (sgx reg[0]), 1 MiB
	gpuRegSize    = 0x100000
	gpuFenderBase = 0x201E00000 // AppleA7IOP AKF mailbox + AGX Fender power/perf (sgx reg[1]), 1 MiB
	gpuFenderSize = 0x100000

	// Fender AKF V2 mailbox offsets (same layout as the SEP A7IOP block)
	akfCpuCtrl    = 0x0044 // RUN = bit4 (0x10)
	akfMboxSet    = 0x4000 // doorbell (pulse bit12=0x1000)
	akfMboxClr    = 0x4004
	akfInboxCtrl  = 0x4008 // AP->IOP; bit17 = empty (1 = AP may send)
	akfInboxData  = 0x4010 // 64-bit AP->IOP send
	akfOutboxCtrl = 0x4020 // IOP->AP; bit17 = empty (0 = a message is waiting)
	akfOutboxData = 0x4038 // 64-bit IOP->AP FIFO pop
	akfIdle       = 0x4040
	akfSubStatus  = 0x0b88 // bit0 queried by a sub-status accessor

	// AGX Fender power/perf (same aperture, disjoint from the 0x4000 mailbox bank)
	agxPerfState = 0x1000  // bits[3:0]=requested state, bit4=change-busy (must read 0 = done)
	agxPowerEn   = 0x20000 // AP writes 0x20 (bit5) then polls bit5=1
	agxScratch14 = 0x0014  // scratch; driver writes 7

	// GPU register aperture (0x201000000) answers Metal/AGX expects a faithful VMM must satisfy
	gpuPowerPoll   = 0x0a18 // read -> 0x5000000 (post-alive type-6 power poll)
	gpuAltDoorbell = 0x0b00 // alt firmware-boot doorbell / run gate (reads back 0x10)

	// GPU AKF interrupt lines (AIC) — sgx DT interrupts = [170..174]; index1=inbox, index2=outbox
	gpuIrqInbox  = 171 // inbox-empty / AP-send ack
	gpuIrqOutbox = 172 // outbox message-available (delivers a firmware->AP message)
)

type gpuDev struct {
	aic       *aicDev
	outbox    []uint64 // IOP->AP messages queued for the AP to read at 0x4038 (FIFO)
	started   bool     // the "IOP started" edge (first mailbox touch) has fired the boot handshake
	powerEn   uint32   // Fender 0x20000 power-domain register
	perfState uint32   // Fender 0x1000 requested perf state (bit4 busy always read 0)
	scratch14 uint32
	// AGX register aperture (0x201000000) power/reset state — the GPU core bring-up handshake the driver
	// runs AFTER passing the chip-ID gate (gpu4_start_flow.md / gpu4_reg_values.md).
	regR0    uint32 // +0x0 (driver writes 0x40000000, reads back)
	regR8    uint32 // +0x8 scratch
	regR10   uint32 // +0x10 scratch
	regR14   uint32 // +0x14 scratch
	regPerf  uint32 // +0x1000 GPU-core perf-state (bit4 busy read 0)
	regPower uint32 // +0x20000 GPU-core power-domain (driver writes 0x20=bit5, polls bit5=1)
	logN     int
}

func newGPU(aic *aicDev) *gpuDev { return &gpuDev{aic: aic} }

// akfMsg builds a 64-bit AKF message: [63:56]=endpoint, [55:52]=type, [51:0]=payload.
func akfMsg(ep, typ, payload uint64) uint64 {
	return (ep << 56) | (typ << 52) | (payload & 0xFFFFFFFFFFFFF)
}

func (g *gpuDev) glog() bool {
	if os.Getenv("VMM_GPU_LOG") == "" {
		return false
	}
	g.logN++
	return g.logN < 500
}

// queueBootHandshake injects the three firmware->AP management messages that drive RTBuddy::_iopStatus
// 4->5->6->8 (HELLO -> empty endpoint-map(last) -> power-notify code 0x20 => Running). RE: gpu3_boot_handshake.md §5.
func (g *gpuDev) queueBootHandshake() {
	g.outbox = append(g.outbox,
		akfMsg(0, 1, 0x000c000c),    // HELLO (max=0xc,min=0xc) -> VersOK(5)
		akfMsg(0, 1, uint64(1)<<51), // endpoint-map, "last" flag, no endpoints -> Ready(6)
		akfMsg(0, 7, 0x20),          // IOP power-state notification code 0x20 -> Running(8)
	)
}

// outboxIRQ keeps AIC 172 asserted (level) while the outbox has a message for the AP, deasserted when empty.
func (g *gpuDev) outboxIRQ() {
	if g.aic == nil {
		return
	}
	if len(g.outbox) > 0 {
		g.aic.raise(gpuIrqOutbox)
	} else {
		g.aic.lower(gpuIrqOutbox)
	}
}

// mmioFender handles the Fender aperture (mailbox + AGX power/perf). off is relative to gpuFenderBase.
func (g *gpuDev) mmioFender(vcpu uint64, off uint64, syndrome uint64) {
	write := (syndrome>>6)&1 == 1
	rt := uint32((syndrome >> 16) & 0x1f)
	var wv uint64
	if write {
		wv, _ = vcpuGetReg(vcpu, rt)
	}
	var retv uint64
	rd := func(v uint64) { retv = v }
	// "IOP started" edge: the first time the driver touches the mailbox control/data path (after powerOn
	// has set _iopStatus=4 and begun waiting), inject the boot handshake. The exact start register is an
	// AppleIOP vtbl call, so we trigger on the first mailbox poll/send (confirm the real cue via VMM_GPU_LOG).
	// "IOP started" edge: the driver boots the GPU coprocessor by writing the AKF CPU_CTRL RUN bit
	// (akfCpuCtrl 0x44, via RTBuddy::setCPUControl, downstream of loadFirmware) — THAT is the first real
	// mailbox touch. Inject the boot handshake then. (This only fires once AGXAccelerator::start gets past
	// its waitForMatchingService("AGXFirmwareKextG5P") wait — which needs that kext to register in-kernel.)
	if !g.started && (off == akfOutboxCtrl || off == akfInboxData || off == akfCpuCtrl) {
		g.started = true
		g.queueBootHandshake()
		g.outboxIRQ()
		if g.glog() {
			log.Printf("vmm: GPU IOP-started edge (Fender off=0x%x) -> queued RTBuddy handshake (%d msgs), raised AIC %d", off, len(g.outbox), gpuIrqOutbox)
		}
	}
	switch off {
	case akfCpuCtrl: // RUN bit4
		rd(0x10)
	case akfMboxSet, akfMboxClr: // doorbell pulse — accept
	case akfInboxCtrl:
		rd(1 << 17) // inbox empty: AP may send
	case akfInboxData:
		if write { // AP->IOP message (HELLO_REPLY, EPMAP ack, power request). Accept + ack via inbox-empty IRQ.
			if g.aic != nil {
				g.aic.post(gpuIrqInbox)
			}
		}
	case akfOutboxCtrl:
		if len(g.outbox) > 0 {
			rd(0) // not empty: a message is waiting
		} else {
			rd(1 << 17) // empty
		}
	case akfOutboxData:
		if !write {
			var m uint64
			if len(g.outbox) > 0 {
				m = g.outbox[0]
				g.outbox = g.outbox[1:]
			}
			rd(m)
			g.outboxIRQ()
		}
	case akfIdle:
		rd(0)
	case akfSubStatus:
		rd(0) // bit0 = 0
	case agxPerfState:
		if write {
			g.perfState = uint32(wv) & 0xf
		} else {
			rd(uint64(g.perfState)) // bit4 (change-busy) = 0 => change done
		}
	case agxPowerEn:
		if write {
			g.powerEn = uint32(wv)
		} else {
			rd(uint64(g.powerEn)) // AP wrote 0x20 -> reads back bit5 set
		}
	case agxScratch14:
		if write {
			g.scratch14 = uint32(wv)
		} else {
			rd(uint64(g.scratch14))
		}
	default:
		// IRQ-cfg (0xc00/0xc04/0xc004/0xc024) + everything else: accept writes, read 0.
		rd(0)
	}
	if !write {
		mmioLoadWriteback(vcpu, rt, retv)
	}
	if g.glog() {
		gpc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		glr, _ := vcpuGetReg(vcpu, 30)
		log.Printf("vmm: GPU Fender %s off=0x%x isv=%d rt=%d wv=0x%x ret=0x%x outbox=%d pc=0x%x lr=0x%x", map[bool]string{true: "W", false: "R"}[write], off, (syndrome>>24)&1, rt, wv, retv, len(g.outbox), gpc, glr)
	}
}

// mmioReg handles the AGX register aperture (0x201000000). off is relative to gpuRegBase.
func (g *gpuDev) mmioReg(vcpu uint64, off uint64, syndrome uint64) {
	write := (syndrome>>6)&1 == 1
	isv := (syndrome >> 24) & 1
	rt := uint32((syndrome >> 16) & 0x1f)
	var wv, retv uint64
	if write {
		wv, _ = vcpuGetReg(vcpu, rt)
	}
	rd := func(v uint64) { retv = v }
	switch off {
	case 0x20:
		// CORE_ID / chip-ID. TWO gates must both pass (gpu5_probe_identify.md): (1) readChipID @0xcf21c0 requires
		// (V&0xFF0000)==0x090000 and v=(V>>8)&0xff in {7,10,13,15} (n=v-7 in {0,3,6,8}); (2) identifyGPU's static
		// config-table @0x5af8bb0 has ONE entry {G5P(1), C0(5), 0} and requires cfg[0x04]==5, i.e. coreRev_tbl[n]==5,
		// which holds ONLY at n=8 -> v=15. So the UNIQUE passing value is 0x00090F00 ("G5P C0") — the faithful
		// identity (matched kext = AGXAcceleratorG5P_C0). (0x00090A00/B0 fails gate 2; 0x00090800/v=8 fails gate 1.)
		rd(0x00090F00)
	case 0x18:
		// CORE_REVISION: bits[15:8] (silicon revision) must be non-zero.
		rd(0x00000100)
	case 0x0:
		if write {
			g.regR0 = uint32(wv)
		} else {
			rd(uint64(g.regR0)) // driver writes 0x40000000 then reads back
		}
	case 0x8:
		if write {
			g.regR8 = uint32(wv)
		} else {
			rd(uint64(g.regR8))
		}
	case 0x10:
		if write {
			g.regR10 = uint32(wv)
		} else {
			rd(uint64(g.regR10))
		}
	case 0x14:
		if write {
			g.regR14 = uint32(wv)
		} else {
			rd(uint64(g.regR14))
		}
	case agxPerfState: // 0x1000 GPU-core perf-state: bit4 (busy) must read 0 (change done)
		if write {
			g.regPerf = uint32(wv) & 0xf
		} else {
			rd(uint64(g.regPerf))
		}
	case agxPowerEn: // 0x20000 GPU-core power: driver writes 0x20 (bit5) then polls bit5=1 -> echo it back
		if write {
			g.regPower = uint32(wv)
		} else {
			rd(uint64(g.regPower))
		}
	case gpuPowerPoll: // 0xa18
		rd(0x5000000)
	case gpuAltDoorbell: // 0xb00
		rd(0x10)
	default:
		rd(0)
	}
	if !write {
		mmioLoadWriteback(vcpu, rt, retv)
	}
	if g.glog() {
		gpc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		glr, _ := vcpuGetReg(vcpu, 30)
		log.Printf("vmm: GPU reg %s off=0x%x isv=%d rt=%d wv=0x%x ret=0x%x pc=0x%x lr=0x%x", map[bool]string{true: "W", false: "R"}[write], off, isv, rt, wv, retv, gpc, glr)
	}
}
