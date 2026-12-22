package vmm

import (
	"log"
	"os"
	"path/filepath"

	seppkg "github.com/Vynzyx/conclave/sep"
)

// sepImagePath is the decrypted SEPOS the co-exec Machine runs, the same firmware the DT
// SEPFW carveout points the AP at (xnu.go). Keep both call sites in sync.
// sepImagePath returns the decrypted SEPOS image, from SEP_IMAGE or the usual extraction path.
func sepImagePath() string {
	if p := os.Getenv("SEP_IMAGE"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".ipswlab/extracted/iPhone8,4/19H422/sep/sepos.n69u.decrypted.bin")
}

// sepDev is a faithful model of the A9 Secure Enclave Processor (SEP) as seen by the
// unmodified AppleSEPManager / AppleA7IOP V2 driver stack. The SEP is NOT an RTKit/RTBuddy
// client — it is an AppleSEPManager client of the generic AppleA7IOP V2 *mailbox transport*
// (same mailbox registers as the GPU's Fender AKF, gpu.go), speaking the SEP's own two-phase
// protocol (ROM/loader boot handshake, then SEPOS endpoint discovery/advertise). This replaces
// the VMM_SEP_EMU stub (wrong protocol) + retires VMM_SEP_BYPASS + VMM_AKS_KEYBAG_STUB once the
// sks (keystore) endpoint answers. See docs/architecture.md in CONCLAVE.
//
// Frame (8-byte LE): byte0=endpoint, byte1=tag, byte2=opcode, byte3=param, bytes4-7=data.
// Mailbox regs mirror gpu.go (AppleA7IOP V2): empty = bit17. AIC lines [99,98,101,100];
// idx1=98 (inbox send-ack), idx2=101 (outbox message-available).
const (
	sepBase      = 0x20DA00000 // DT sep@DA00000, size 0x10000
	sepSize      = 0x10000
	sepCpuCtrl   = 0x0044 // RUN = bit4 (0x10) -> CPU-started edge
	sepInboxCtrl = 0x4008 // AP->SEP: bit17 = empty (AP may send)
	sepInboxData = 0x4010 // AP->SEP 64-bit frame
	sepOutCtrl   = 0x4020 // SEP->AP: bit17 = empty (0 = frame waiting)
	sepOutData   = 0x4038 // SEP->AP 64-bit frame
	// 0x4000/0x4004 (+ their mirror 0xc00/0xc04, and 0xc004/0xc024) are the AKF KIC interrupt-CONFIG
	// bank, written ONCE at init (capture: 0x1111 then 0x1/0x1000), NOT per-message outbox-ack regs
	// (RE: SEND-RECV-REGS; gpu.go treats the GPU's identical 0xc00/0xc04/0xc004/0xc024 as config).
	// They fall to the default accept/read-0 handler — the outbox line is driven PURELY by outbox
	// occupancy via outboxIRQ(), never by a write here. (Earlier they wrongly lowered the outbox line.)
	sepSubStatus = 0x0b88 // bit0 = outbox queued
	sepIrqInbox  = 98     // DT interrupts idx1 = inbox send-ack
	sepIrqOutbox = 101    // DT interrupts idx2 = outbox message-available
	// endpoints. The control/SEPROM endpoint is 0xFF (RE'd: the AP's reply handler FUN_006532448
	// is registered for endpoint 0xFF, every AP->SEP control frame is written with byte0=0xFF by
	// the A7IOP send primitive, and every SEP->AP reply must have byte0==0xFF). bootSEP's op2/op5/op7
	// and FUN_006532a74's debug op=0x1e all ride this endpoint. (Earlier epControl=0x00 was wrong,
	// so the Phase-A responder never matched the AP's ep=0xFF frames.)
	epControl   = 0xFF
	epDiscovery = 0xFD
	epLoader    = 0xFE
)

// sepMsg assembles a frame: ep | tag<<8 | op<<16 | param<<24 | data<<32.
func sepMsg(ep, tag, op, param uint8, data uint32) uint64 {
	return uint64(ep) | uint64(tag)<<8 | uint64(op)<<16 | uint64(param)<<24 | uint64(data)<<32
}

// nameU32 packs a 4-char endpoint name little-endian ("sks " -> 's'|'k'<<8|'s'<<16|' '<<24).
func nameU32(s string) uint32 {
	var v uint32
	for i := 0; i < 4 && i < len(s); i++ {
		v |= uint32(s[i]) << (8 * uint(i))
	}
	return v
}

type sepEP struct {
	id    uint8
	name  string
	ool   uint32 // ADVERTISE_OOL data: in_min|in_max<<8|out_min<<16|out_max<<24
	advOK bool   // both advertise frames pushed
}

type sepDev struct {
	aic    *aicDev
	outbox []uint64 // queued SEP->AP frames (read at 0x4038)
	phase  int      // 0 idle; 1 Phase-A (ROM/loader); 2 Phase-B (discovery); 3 up
	stage  int      // Phase-A boot-stage the SEP reports (advances 1 then 2)
	gotART bool     // op-7 (ART phys page) handed over (legacy; the real bootSEP never sends op7)
	gotFW  bool     // op-6 firmware-page handoff seen — the true final Phase-A step (SEPOS boots)
	eps    []sepEP  // endpoints to advertise
	advIdx int      // next endpoint to advertise in Phase B
	logN   int

	// Co-execution bridge (VMM_SEP_COEXEC): when set, the real SEPOS runs on an embedded SEP
	// Machine (internal/sep) and Phase B is driven by FORWARDING frames to it instead of the
	// local fakes (advertiseAll + generic-OK). Phase A stays the local SEPROM responder (a genuine
	// no-op for the real SEP). nil broker => today's self-contained behavior, unchanged.
	broker     *seppkg.Broker
	forwarding bool // Phase B is being served by the real SEP via broker
	obN        int  // outbound-frame observation counter (bring-up logging cap)
}

func newSEP(aic *aicDev) *sepDev {
	d := &sepDev{aic: aic}
	// Boot-critical set + log (ids assigned sequentially; firmware normally assigns — see spec §6).
	// The AP keys everything by name; id only correlates the two advertise frames.
	names := []string{"sks ", "scrd", "arts", "artr", "xarm", "xars", "log "}
	for i, n := range names {
		d.eps = append(d.eps, sepEP{id: uint8(i + 1), name: n, ool: 0x04010401}) // in{1,4} out{1,4}
	}
	if os.Getenv("VMM_SEP_COEXEC") != "" {
		if err := d.startCoexec(); err != nil {
			log.Printf("vmm: sep co-exec DISABLED (falling back to local Phase-B fakes): %v", err)
		}
	}
	return d
}

// startCoexec boots the real SEPOS on an embedded SEP Machine and runs it on its own OS thread via
// the Broker. Phase B will forward AP<->SEP mailbox frames to it (see inbox/drainCoexec). The SEP
// boots to its mailbox-init idle (~0.1s) and waits for the AP to drive discovery.
func (d *sepDev) startCoexec() error {
	m, err := seppkg.NewMachine(seppkg.Config{
		Image: sepImagePath(),
		Logf: func(format string, a ...interface{}) {
			if os.Getenv("VMM_SEP_LOG") != "" {
				log.Printf("vmm: "+format, a...)
			}
		},
	})
	if err != nil {
		return err
	}
	d.broker = seppkg.NewBroker(m, 0)
	go func() {
		if err := d.broker.RunLoop(); err != nil {
			log.Printf("vmm: sep co-exec RunLoop ended: %v", err)
		}
	}()
	log.Printf("vmm: sep co-exec started — real SEPOS running on embedded Machine (Phase B will forward to it)")
	return nil
}

// drainCoexec moves SEP->AP frames the real SEP emitted (captured on the SEP thread) into the AP
// outbox, decoding each doorbell's DRAM-ring snapshot. Called from the run loop on the vcpu thread,
// so the resulting d.push() (and its AIC raise) stays on the vcpu thread as required.
func (d *sepDev) drainCoexec() {
	if d.broker == nil {
		return
	}
	for _, of := range d.broker.DrainToAP() {
		d.decodeOutbound(of)
	}
}

// decodeOutbound forwards one real SEP->AP mailbox frame (captured at the outbox data regs 0x4030/
// 0x4034) to the AP: it reassembles the 8-byte frame (W0 lo | W1 hi) and pushes
// it into the AP outbox (read at 0x4038, with the outbox IRQ). These are the SEP's genuine ep=0xFD
// endpoint ADVERTISE frames + subsequent endpoint traffic.
func (d *sepDev) decodeOutbound(of seppkg.OutFrame) {
	f := uint64(of.W0) | uint64(of.W1)<<32
	d.obN++
	if d.obN <= 128 {
		d.slog("COEXEC SEP->AP frame #%d = 0x%016x (ep=0x%02x op=%d param=0x%x data=0x%x)",
			d.obN, f, uint8(of.W0), uint8(of.W0>>16), uint8(of.W0>>24), of.W1)
	}
	d.push(f)
}

func (d *sepDev) slog(format string, a ...interface{}) {
	if os.Getenv("VMM_SEP_LOG") == "" {
		return
	}
	d.logN++
	if d.logN < 400 {
		log.Printf("vmm: sep "+format, a...)
	}
}

// outboxIRQ keeps the SEP outbox line (AIC 101) asserted as a LEVEL while a SEP->AP frame is
// queued, and deasserts it once the AP has drained them — identical level semantics to the
// working GPU model (gpu.go outboxIRQ / AIC 172). The AP's AppleA7IOP outbox filter ISR (kc
// FUN_005c63b9c, filterInterruptEventSource intIndex 2 -> /arm-io/sep interrupts[2] = line 101)
// only fires while the level is held; holding it until the 0x4038 drain is what lets each reply
// reach bootSEP's commandSleep. Confirmed in sep_handshake.log: raise 101 -> IACK 101 -> R 0x4038.
func (d *sepDev) outboxIRQ() {
	if d.aic == nil {
		return
	}
	if len(d.outbox) > 0 {
		d.aic.raise(sepIrqOutbox)
	} else {
		d.aic.lower(sepIrqOutbox)
	}
}

// push queues a SEP->AP frame and re-evaluates the (level) outbox IRQ. Only line 101 is raised:
// 98 (inbox) is kept masked by the driver and 99/100 are unused by the handshake (the old
// VMM_SEP_IRQ_ALL shotgun is gone now that 101 is confirmed correct).
func (d *sepDev) push(f uint64) {
	d.outbox = append(d.outbox, f)
	d.outboxIRQ()
}

// advertiseAll enqueues the ADVERTISE(op0)+ADVERTISE_OOL(op1) pair for every endpoint (Phase B).
func (d *sepDev) advertiseAll() {
	for i := range d.eps {
		e := &d.eps[i]
		d.push(sepMsg(epDiscovery, 0, 0 /*ADVERTISE*/, e.id, nameU32(e.name)))
		d.push(sepMsg(epDiscovery, 0, 1 /*ADVERTISE_OOL*/, e.id, e.ool))
		e.advOK = true
		d.slog("ADVERTISE id=%d name=%q ool=0x%08x", e.id, e.name, e.ool)
	}
}

// epByID / epByName resolve an endpoint for functional traffic.
func (d *sepDev) epName(id uint8) string {
	for i := range d.eps {
		if d.eps[i].id == id {
			return d.eps[i].name
		}
	}
	return ""
}

// inbox decodes an AP->SEP frame and drives the protocol.
func (d *sepDev) inbox(f uint64) {
	ep := uint8(f)
	tag := uint8(f >> 8)
	op := uint8(f >> 16)
	param := uint8(f >> 24)
	data := uint32(f >> 32)
	d.slog("AP->SEP ep=0x%02x tag=%d op=%d param=0x%x data=0x%x (phase=%d stage=%d)", ep, tag, op, param, data, d.phase, d.stage)

	switch {
	case ep == epControl && d.phase < 2:
		// Phase A: ROM/loader boot handshake. bootSEP sends op2(request stage), op5(load TZ0),
		// op2(request stage 2), op7(ART phys page), op6/op8. Each is gated on a boot-stage reply
		// that _doorbellAction lands in AppleSEPManager+0xb2. Emulate the acks.
		// The AP reply handler (kc FUN_fffffff006532448) REQUIRES frame byte0 == 0xFF (else
		// _panic "SEP Boot failure, op %u"), advances the boot stage mgr+0xb2 = data[15:0] ONLY
		// from an op2 reply encoded op=0x66, and clears the pending flag mgr+0xa9 only for
		// RECOGNIZED reply ops (a raw echo of op5/op7 falls to "unexpected message" -> commandSleep
		// times out -> "ROM failed to ack BootTz0"). So: op2->0x66(data=stage), op5->0x69(accepted
		// Tz0), op7->0x6b(accepted SEPART). (This is the local SEPROM responder; internal/sep boots
		// via a synthesized SEPROM handoff and does not model the ROM's op2/op5/op7 protocol — op5
		// "load TZ0" is a genuine no-op because the TZ0 IS the SEPOS internal/sep already runs.)
		switch op {
		case 0x1e, 0x1f: // SEPROM debug/panic-dump request (FUN_006532a74, sent only if _PE_i_can_has_debugger);
			// reply op 0x68 "SEPROM response data", empty -> the AP's handler clears the pending flag, and
			// because the reply op != 0x82 the AP does NOT enter the op=0x1f streaming loop -> it returns and
			// proceeds to send op2. (The real SEPROM would return its debug/panic bytes here.)
			d.push(sepMsg(0xFF, tag, 0x68, 0, 0))
			d.slog("Phase-A SEPROM debug ack (op 0x%x -> 0x68)", op)
		case 2: // request boot-stage; report stage 1 then 2
			if d.stage < 2 {
				d.stage++
			}
			d.push(sepMsg(0xFF, tag, 0x66, 0, uint32(d.stage)))
			d.slog("Phase-A stage ack -> %d", d.stage)
		case 5: // TZ0 firmware blob accepted
			d.push(sepMsg(0xFF, tag, 0x69, param, data))
		case 7: // xART (SEPART) storage accepted
			d.gotART = true
			d.push(sepMsg(0xFF, tag, 0x6b, param, data))
		case 6: // op6 firmware-page handoff — the FINAL Phase-A step (real bootSEP: op2/op5/op2/op6/loader, NO op7); SEPOS boots after it
			d.gotFW = true
			d.push(sepMsg(0xFF, tag, 0x66, param, data))
		case 8: // L4 info -> recognized status ack
			d.push(sepMsg(0xFF, tag, 0x66, param, data))
		default:
			d.push(sepMsg(0xFF, tag, 0x66, param, data)) // recognized generic ack (clears mgr+0xa9)
		}
		// After stage 2 + ART handed over, SEPOS "boots" -> Phase B. Co-exec: hand Phase B to the
		// REAL SEPOS by forwarding frames to it (it emits its own ADVERTISE). Local: the fakes.
		if d.stage >= 2 && d.gotFW && d.phase < 2 {
			d.phase = 2
			if d.broker != nil {
				d.forwarding = true
				d.slog("Phase A complete -> Phase B via CO-EXEC (forwarding to real SEPOS; no local advertise)")
			} else {
				d.slog("Phase A complete -> Phase B (local); advertising %d endpoints", len(d.eps))
				d.advertiseAll()
			}
		}

	case d.forwarding && ep != epLoader:
		// Phase B served by the real SEP: forward the raw 8-byte frame to its mailbox inbox
		// (W0/W1 = lo/hi split). Its replies come back via drainCoexec -> decodeOutbound -> push.
		d.broker.PostToSEP(uint32(f), uint32(f>>32))
		d.slog("COEXEC AP->SEP forwarded ep=0x%02x op=%d frame=0x%x", ep, op, f)

	case ep == epLoader:
		// EP 0xFE loader sends (SHM buffer setup, status check 1) -> ack.
		d.push(sepMsg(epLoader, tag, op, param, data))
		d.slog("loader(0xFE) ack op=%d", op)

	case ep == epControl && d.phase >= 2:
		// EP_CONTROL after discovery: endpoint-enabled / power notifications -> ack.
		d.push(sepMsg(epControl, tag, op, param, data))
		d.slog("EP0 post-discovery ack op=%d param=0x%x", op, param)

	default:
		// Functional endpoint traffic (sks/scrd/arts/...). Reply generic success with the
		// minimal state boot needs: keybag loaded / device unlocked (sks), empty credential
		// list (scrd), ART ok. Per-op payloads are OPEN (spec §9c) — refine from the trace.
		name := d.epName(ep)
		d.push(sepMsg(ep, tag, op, 0 /*status=OK*/, 0))
		d.slog("endpoint 0x%02x(%q) op=%d -> OK", ep, name, op)
	}
}

// mmio handles the sep@DA00000 aperture. off is relative to sepBase. Syndrome decode matches
// aic.go/gpu.go (write=bit6, rt=bits[20:16]).
func (d *sepDev) mmio(vcpu uint64, off uint64, syndrome uint64) {
	write := (syndrome>>6)&1 == 1
	rt := uint32((syndrome >> 16) & 0x1f)
	var wv, retv uint64
	if write {
		wv, _ = vcpuGetReg(vcpu, rt)
	}
	rd := func(v uint64) { retv = v }

	switch off {
	case sepCpuCtrl: // 0x44
		if write {
			if wv&0x10 != 0 && d.phase == 0 {
				d.phase = 1
				d.slog("CPU_CTRL RUN -> Phase A (CPU started)")
				// NO proactive push here. Unlike the GPU's RTBuddy (gpu.go queues HELLO/EPMAP/power
				// on the IOP-start edge because the GPU firmware self-initiates), the SEP ROM is
				// PURELY REACTIVE in Phase A: the AP's bootSEP (kc FUN_006532d38) drives every frame
				// (op=0x1e debug probe, then op2/op5/op2/op6...) and the SEP only REPLIES. Pushing a
				// frame now would desync — the AP does not poll the outbox (0x4020/0x4038) until it
				// has sent a frame and is waiting for THAT reply. VALIDATED: with the DT sepfw-loaded
				// enablement (+/arm-io/sep, /chosen/memory-map/SEPFW) + VMM_XNU_SEP, bootSEP now runs
				// and reads 0x4038 for every reply (sep_handshake.log 16:40: op2 fires, "SEP status: 1"
				// -> "accepted Tz0" -> "SEP status: 2"). Phase-B endpoint discovery (advertiseAll) is
				// triggered REACTIVELY in inbox() once Phase A completes, never here. VMM_SEP_ADVERTISE
				// only force-starts it early as a bring-up diagnostic (not set on the faithful boot).
				if os.Getenv("VMM_SEP_ADVERTISE") != "" {
					d.phase = 2
					d.advertiseAll()
				}
			}
		} else if d.phase >= 1 {
			rd(0x10) // CPU status: RUN asserted once started
		}
	case sepInboxCtrl: // 0x4008 AP->SEP control: bit17 = empty (always ready to accept)
		if !write {
			rd(1 << 17)
		}
	case sepInboxData: // 0x4010 AP->SEP frame
		if write {
			if d.aic != nil {
				// inbox send-ack is an EDGE (mirrors gpu.go post(gpuIrqInbox)): line 98 means
				// inbox-empty, and the driver keeps its inbox ES DISABLED while sends never block
				// (we always report 0x4008 bit17=1), so this is a masked no-op today. post() (not
				// raise) guarantees that if the driver ever enables 98 it auto-clears on IACK
				// instead of sticking as a level -> interrupt storm.
				d.aic.post(sepIrqInbox)
			}
			d.inbox(wv)
		}
	case sepOutCtrl: // 0x4020 SEP->AP control: bit17 = empty (0 => frame waiting)
		if !write {
			if len(d.outbox) == 0 {
				rd(1 << 17)
			} else {
				rd(0)
			}
		}
	case sepOutData: // 0x4038 SEP->AP frame: pop one, then re-evaluate the level outbox IRQ
		if !write {
			if len(d.outbox) > 0 {
				retv = d.outbox[0]
				d.outbox = d.outbox[1:]
			}
			d.outboxIRQ() // deasserts AIC 101 once the AP has drained the last queued frame
		}
	case sepSubStatus: // 0xb88 bit0 = outbox queued
		if !write {
			if len(d.outbox) > 0 {
				rd(1)
			} else {
				rd(0)
			}
		}
	default:
		// Other mailbox/config regs — incl. the AKF KIC IRQ-config bank 0x4000/0x4004 (+ mirror
		// 0xc00/0xc04, 0xc004/0xc024) and 0x4040 idle: accept writes, read 0 (same as gpu.go). The
		// outbox IRQ is never touched here; it is a pure function of outbox occupancy (outboxIRQ).
		rd(0)
	}

	if !write {
		mmioLoadWriteback(vcpu, rt, retv)
	}
	d.slog("%s off=0x%x rt=%d wv=0x%x ret=0x%x", map[bool]string{true: "W", false: "R"}[write], off, rt, wv, retv)
}
