package vmm

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"log"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	HV_REG_PC   = 31
	HV_REG_CPSR = 34

	RamBase    = 0x4000_0000
	DefaultRam = 1 << 30
	KernelLoad = 0x4008_0000 // RamBase + TEXT_OFFSET (0x80000), like QEMU virt
	DtbOffset  = 0x1_0000

	// catcherAddr = RamBase + 0x17bb800: inside the kernel's swapper-mapped
	// image (2KB aligned, below __bss_start), so the vectors stay fetchable
	// after the guest MMU turns on. Post-MMU, the catcher's VA is
	// catcherVARuntime (the kernel's VA space = link + TEXT_OFFSET).
	// Slots 12-15 (offsets 0x600+) are reserved for patch trampolines.
	catcherAddr  = 0x417bb800
	catcherSlots = 12
	catcherSize  = catcherSlots * 0x80
)

const (
	// exception classes
	ecWFx       = 0x01
	ecSVC       = 0x15
	ecHVC       = 0x16
	ecSMC       = 0x17
	ecSysReg    = 0x18
	ecDataAbort = 0x24
)

// sysreg encodings (instr & 0x001FFFE0)
const (
	sysregCNTFRQ  = 0x1BB000 // op0=3 op1=3 crn=14 crm=0 op2=0
	sysregCNTVCT  = 0x1BB040 // op0=3 op1=3 crn=14 crm=0 op2=2
	sysregCNTPCT  = 0x1BB020 // op0=3 op1=3 crn=14 crm=0 op2=1
	sysregMIDR    = 0x180000 // op0=3 op1=0 crn=0 crm=0 op2=0
	sysregMPIDR   = 0x1800A0 // op0=3 op1=0 crn=0 crm=0 op2=5
	sysregCTR     = 0x1B0020 // op0=3 op1=3 crn=0 crm=0 op2=1
	sysregDCZID   = 0x1B00E0 // op0=3 op1=3 crn=0 crm=0 op2=7
	sysregIDMMFR0 = 0x180020 // op0=3 op1=0 crn=0 crm=7 op2=0
	sysregIDPFR0  = 0x180010 // op0=3 op1=0 crn=0 crm=4 op2=0
	sysregCCSIDR  = 0x190000 // op0=3 op1=1 crn=0 crm=0 op2=0
	sysregCLIDR   = 0x180021 // op0=3 op1=1 crn=0 crm=0 op2=1
	sysregZCR     = 0x181200 // op0=3 op1=0 crn=1 crm=2 op2=0
)

type vcpuSlot struct {
	handle uint64
	ready  int32 // atomic; 1 once vcpuCreate has published handle+exit. NOTE:
	// Apple assigns hv_vcpu_t sequentially from 0, so the primary's handle is
	// literally 0 — it must NOT be used as a "not created" sentinel or the
	// kicker silently skips the primary (which then wedges uncancellably).
	exit     unsafe.Pointer
	released chan struct{} // closed when PSCI CPU_ON starts this vCPU
	bootPC   uint64
	bootX0   uint64
	mu       sync.Mutex
}

type VM struct {
	swapTraceN      [4]int
	lockOwnerSeen   map[uint64]bool // walkKernelStack: IORecursiveLock owners already chased // VMM_DISP_SWAPTRACE stage counters (hvc 0x87..0x8a)
	ram             []byte
	vcpu            uint64
	vcpus           []vcpuSlot
	uart            *uartPL011
	s5l             *s5lUart // Apple S5L UART (XNU serial console)
	bootTime        time.Time
	machBoot        uint64 // host mach time at guest vtimer zero point (right after vmCreate)
	halted          bool
	xnuVecDumped    bool
	smcSeen         map[uint64]int
	socLog          map[uint64]int
	socRegs         map[uint64]uint32
	socReads        map[uint64]int
	bsdBT           map[uint64]int
	csPhase         int32
	ifetchPanic     int32
	ifetchPanicFP   uint64
	svcSeen         int
	xnu             bool
	vtimerTicks     uint64
	vtFiqArmed      bool
	lastFiqNano     int64
	timeJumped      bool
	lastStepPC      uint64
	ilClears        int
	trace           bool
	traps           int
	noGic           bool
	irqSeeded       bool
	exitStats       map[uint32]uint64
	probeHot        uint64
	probeHot2       uint64
	probeHot3       uint64
	probeHot4       uint64
	probeHot5       uint64
	probeHot6       uint64
	probeHot7       uint64
	probeHot8       uint64
	probeHot9       uint64
	probeHot10      uint64
	probeHot11      uint64
	probeHot12      uint64
	probeHot13      uint64
	probeHot14      uint64
	probeHot15      uint64
	probeHot16      uint64
	probeHot17      uint64
	probeHot18      uint64
	probeHot19      uint64
	probeHot20      uint64
	probeHot21      uint64
	probeHot22      uint64
	probeHot23      uint64
	psciLog         uint64
	sample          bool
	sampleCount     int
	walkedStuck     bool
	xnuCPWalks      int
	xnuEL0Samps     int
	initThDumped    bool
	initThread      uint64
	reapTask        uint64
	unparkThread    uint64
	injectTarget    uint64
	unparkStub      uint64
	unparkDone      bool
	unparkFiqN      int
	unparkN         int
	lastUnparkAt    time.Time
	unparkScratch   uint64
	initDumpCtr     int
	reapFixLogged   bool
	reapCapDone     bool
	reapTimerHits   int
	walkCtr         int
	allThreadsDone  bool
	qHeadDumped     bool
	fixcpdCtr       int
	fixcpdDone      bool
	cpu0Data        uint64
	fixcpdThread    uint64
	setrunThread    uint64
	setrunProc      uint64
	setrunStub      uint64
	setrunScratch   uint64
	setrunDone      bool
	setrunCtr       int
	bootfaultDumped bool
	vecspinDumped   int
	pmapChkDone     int
	el0fixDone      bool
	el0fixCtr       int
	panfixLog       int
	md0FixDumped    bool
	md0BackDumped   bool
	md0FixDone      int
	apfsDbgDone     int
	readDbgCtr      int
	md0FixDumped2   bool
	readDbgPolls    int
	readDbgLastOff  uint64
	rdBufVA         uint64            // launchd read: captured iov_base at entry, dumped at return
	md0SizeScanned  bool              // one-shot: scanned guest RAM for the truncated md0 byte-size and fixed it
	md0SizeVA       uint64            // VA of md0's _mediaSize field (captured at dev_init) for the watchpoint
	md0WatchArmed   bool              // hardware read-watchpoint on md0SizeVA is armed
	md0WatchHits    int               // watchpoint hit counter (each is a load of the size; find the 32-bit one)
	retProbes       map[uint64]uint32 // VMM_XNU_RETPROBE: addr -> original instr, full-speed w0 probe
	retProbeHits    map[uint64]int    // per-probe hit counter (rate-limit logging)
	retProbeRepatch uint64            // non-branch probe site awaiting re-patch after its 1-instr single-step
	retForce        map[uint64]bool   // VMM_XNU_RETFORCE: probe sites where w0 is forced to 0 (test success)
	cacheServe      []byte            // dyld cache bytes to service kernel (UIO_SYSSPACE) reads from
	serveFiles      map[uint64][]byte // size -> file bytes, to service kernel reads of launchd/dyld/cache
	cacheServeCount int
	rdAll           int
	srmapCount      int
	openTraceN      int
	csBlobN         int
	dyldReasonN     int
	dyldPatched     bool
	dyldScanN       int
	spinTraceN      int
	slehN           int
	slehTrap        bool
	mmioZero        bool
	md0HitN         int
	msgbufDumped    bool
	lastProcSnap    time.Time
	lastFbDump      time.Time
	dispScanN       int // count of faithful disp0 scanout PNG captures
	fbScanned       bool
	lastMagicScan   time.Time
	aicTested       bool
	// AIC (Apple Interrupt Controller) IACK emulation. AppleInterruptController::
	// handleInterrupt loops reading AIC_EVENT (base+0x2004): the returned word is
	// decoded as vectorType=(evt>>16)&7, irqNum=evt&0x3ff. type 1 = hardware IRQ
	// (dispatch), type 0 = no-more/spurious (exit loop). We queue an IRQ here and
	// hand it back exactly once, then return 0 so the loop terminates cleanly.
	aicIRQPend bool   // an injected hardware IRQ is queued for the next IACK read
	aicIRQNum  uint32 // its AIC IRQ number (low 10 bits)
	aicAcks    int    // count of IACK reads served (diagnostic)
	// SEP mailbox (A7IOP v2 @0x20DA00000) emulation state — VMM_SEP_EMU. The real SEP
	// hardware is absent, so the AP's AppleSEPManager waits forever for the SEP to boot
	// (outbox message + IRQ that never come). We impersonate the SEP: on RUN (0x44=0x10)
	// we queue SEP->AP boot messages in sepOutbox and fire the outbox IRQ so the AP's ISR
	// reads them from 0x4038. AKF msg: [63:60]=endpoint [59:56]=opcode [55:0]=data.
	sepOutbox       []uint64  // queued SEP->AP messages (read via outbox reg 0x4038)
	sepBooted       bool      // RUN seen -> boot messages queued
	sepInboxN       int       // count of AP->SEP messages seen (inbox 0x4010 writes)
	sepIRQ          uint32    // outbox-not-empty AIC IRQ (DT sep interrupts 11-14; default 13)
	lastSepIRQ      time.Time // last time the SEP outbox IRQ was (re)fired
	sepRefires      int       // count of SEP outbox IRQ re-fires (diagnostic)
	lastSepHello    time.Time // last time the RTKit HELLO was (re)queued
	sepHelloRetries int       // count of HELLO re-queues (diagnostic)
	lastVblank      time.Time // last time the display vblank IRQ was injected
	vblankN         int       // count of vblank IRQs injected (diagnostic)
	// Faithful AIC device model (internal/vmm/aic.go) — replaces the aicIRQPend/aicIRQNum
	// single-slot host-clock injection fake above. Delivery is driven by modeled device
	// lines + guest mask writes, never host time. aicVcpu is the current (single-core) vCPU
	// the model asserts/deasserts on; lastVblankTick is the guest-counter timestamp of the
	// last vblank frame (24 MHz, ~60 Hz cadence) so vblank is driven by guest time.
	aic            *aicDev
	aicVcpu        uint64
	lastVblankTick uint64
	// Faithful GPU model (internal/vmm/gpu.go) — the AppleA7IOPV2GFX (RTBuddy) mailbox + AGX Fender
	// power/perf in the sgx apertures; answers the firmware-boot handshake so MTLCreateSystemDefaultDevice
	// succeeds. Shares the AIC for its interrupt delivery (sgx IRQs = AIC 170-174).
	gpu *gpuDev
	// disp is the faithful A9 display controller (ADP2/AppleH7DisplayPipe) at disp0
	// reg[0] (0x206200000): answers the SPDS version gate + int-status so the IOMFB
	// driver starts unpatched, and drives the 60Hz vblank on AIC line 140. See disp0.go.
	disp *dispDev
	sep  *sepDev
	pmgr *pmgrDev

	// VMM_KB_SE_SKIP: physical-RAM signature-patch of keybagd's Secure-Element
	// availability predicate (func_0x10003f8f0) so its --init/seshat skips the
	// blocking [NFHardwareManager embeddedSecureElement] XPC to nfcd (no SE hw).
	kbSePatches       int       // count of predicate copies patched
	lastKbScan        time.Time // throttle for the RAM scan
	lastCmScan        time.Time // gentle throttle for the CM_LEGACY scan
	cmScanCur         int       // incremental-scan cursor into vm.ram (chunked to bound per-tick cost)
	ttepDbgOnce       bool      // one-shot TTEP-FAIL diagnostic
	noTaskDbgOnce     bool      // one-shot NOTASK-DBG diagnostic
	recvDbgOnce       bool      // one-shot RECV-DBG diagnostic
	kbSeDone          bool      // keybagd SE predicate patched -> stop scanning
	cmLegacyDone      bool      // containermanager _lock_resync gate patched -> stop scanning
	scanToggle        bool      // alternates KB_SE/CM_LEGACY scans (one/tick) so both patch early
	cmDecmpfsPatched  int       // count of CM persona-msgSend patches landed via the decmpfs pagein hook
	decmpfsHits       int       // count of decmpfs pagein decompressions observed (hvc #0x76)
	decmpfsArmed      bool      // hvc #0x76 currently installed at 0x735ac34 (armed at runtime post-IOKit)
	cmDecmpfsDone     bool      // CM patched via decmpfs hook -> hook disarmed, do not re-arm
	vtCompTotal       uint64    // total vtimer ticks hidden from the guest (scan halt-compensation)
	vtCompLogged      int       // rate-limit for VTIMER_COMP logs
	cmSigSeenLogged   bool      // one-shot: logged that CM's persona-query sig appeared in RAM
	cspDone           bool      // container_system_path_for_identifier patched (malloc stub)
	csgpDone          bool      // _commonSystemContainerPathOperation patched (system-group path malloc stub)
	csgpLogged        bool      // one-shot CSGP scan diagnostic logged (baseline, at first scan)
	csgpSeenLogged    bool      // one-shot: logged that the CSGP sig first appeared in RAM
	lastCsgpScan      time.Time // throttle for the vcpu-exit-handler CSGP scan
	tileDone          bool      // __isTileDecoderAvailable patched (return NO -> CPU decode)
	tileSeenLogged    bool      // one-shot: logged that the TILE sig first appeared in RAM
	lastTileScan      time.Time // throttle for the vcpu-exit-handler TILE scan
	tileScanCount     int       // diagnostic: number of TILE scans run (to confirm the scan is live)
	lscleanDone       bool      // __LSServerCleanEphemeralMobileContainersForFirstBoot no-op'd (lsd unblocks)
	lscleanSeenLogged bool      // one-shot: LSCLEAN sig first appeared in RAM
	lastLscleanScan   time.Time // throttle for the vcpu-exit-handler LSCLEAN scan
	lscleanScanCount  int       // diagnostic: number of LSCLEAN scans run
	lsnuDone          bool      // _LSDatabaseNeedsUpdate patched -> 0 (LS uses local DB, no lsd deadlock)
	lsnuSeenLogged    bool      // one-shot: LSNU sig first appeared in RAM
	lastLsnuScan      time.Time // throttle for the vcpu-exit-handler LSNU scan
	bksDone           bool      // BKSDisplayGetMainScreenInfo patched (fabricated 640x1136 screen)
	lastBksScan       time.Time
	ctxDone           bool // CAContext-creation MIG stub patched (fabricated render-server reply)
	lastCtxScan       time.Time
	ctx2Done          bool // 0x9d28 render-server MIG stub patched (fabricated simple reply)
	lastCtx2Scan      time.Time
	gpuPollDone       bool // backboardd CARenderServer GPU-wait loop broken
	lastGpuPollScan   time.Time
	qcSoftwareDone    bool // QuartzCore EAGLServer::renderer() forced onto the CPU SWContext (no Metal)
	lastQcSoftScan    time.Time
	qcScanOff         int  // rolling cursor for the incremental (windowed) QuartzCore signature sweep
	fbsScaleDone      bool // FBSDisplayMode scale forced to 2.0
	fbsCfgDone        bool // FBSDisplayMode config validator throws nop'd
	fbsAccDone        bool // -[FBSDisplayMode scale] accessor patched to 2.0
	fbsInitDone       bool // _initWithCADisplayMode:scale: forced scale=2.0
	lastFbsScaleScan  time.Time
	gsScaleDone       bool // GSMainScreenScaleFactor patched to 2.0
	lastGsScaleScan   time.Time
	bbScaleDone       bool // backboardd's own MainScreenScale accessor forced to 2.0
	lastBbScaleScan   time.Time
	bbOverlayDone     bool // backboardd's BKDisplayRenderOverlayPersistenceCoordinator container-XPC hang broken
	lastBbOverlayScan time.Time
	cfPrefsDone       bool // CFPreferences synchronouslySendDaemonMessage neutered -> no block on cfprefsd
	lastCfPrefsScan   time.Time
	lateDumped        bool // one-shot late full-thread backtrace of SpringBoard+backboardd
	avScreenDone      bool // +[AVPlayer registerForScreenConnectionChanges] neutered -> no premature CASGetDisplays
	lastAvScreenScan  time.Time
	avScreenCopies    int
	lastDmSyncScan    time.Time
	dmSyncCopies      int // -[DMXPCConnection sendMessageSync:] neutered -> backboardd migration check no longer blocks the check-in queue
	lastNoDmScan      time.Time
	noDmCopies        int  // -[BKSSystemShellService waitForDataMigration] forced NO -> check-in doesn't wait on the blocked datamigrator
	casgdDone         bool // __CASGetDisplays early-return (0 displays) so backboardd main proceeds to start the render server
	lastCasgdScan     time.Time
	casgdCopies       int    // running count of distinct __CASGetDisplays copies patched (diagnostic: >1 => multi-copy/re-fault)
	mallocVA          uint64 // guest malloc address (from the shim MALLOCVA magic), for the CSP stub
	// AppleH7DisplayPipe interrupt-status emulation. Its interruptFilter reads the
	// W1C interrupt-status reg (reg[0]+0x102c) via readIntStatus, which returns the
	// pending bits and writes them back to ack. The driver tests (status & enabled &
	// 0xa42): any of those error bits (1,6,9,11 = RdErr/PFAlign/PFOver/OutUnder)
	// panics the ISR; bit0 = frame/vblank-done drives the swap/CADisplayLink path.
	// We model it as real W1C: injecting a vblank sets bit0, the driver's write-back
	// clears it. All error bits stay clear so the fatal-error check never trips.
	dispIntStatus   uint32 // reg[0]+0x102c pending interrupt bits (bit0 = vblank)
	dispISRLogged   int
	surfLogged      int  // IOSurface-create probe log budget (VMM_XNU_SURFLOG)
	surfBig         int  // count of screen-sized (>=100k px) surfaces created
	peVideoDumped   bool // one-shot PE_state.video (console FB) dump done
	lastKlog        time.Time
	klogBufx        uint32
	klogInit        bool
	klogCur         []byte
	blockedDumped   bool
	personaChecked  bool
	personaBase     uint64 // first injected persona (for the launchd-cred upgrade)
	personaN        uint64
	personaStride   uint64
	personaCred     uint64 // cred currently stored in the personas (proc0's until upgraded)
	personaCredUpg  bool   // personas' cred upgraded to launchd's userspace cred
	crashDumped     map[uint32]bool
	lastCrashScan   time.Time
	reasonCapN      int
	md1State        int        // VARDISK md1-injection FSM: 0=arm,1=mdevadd-called,2=done
	md1SaveRegs     [31]uint64 // x0-x30 saved across the injected mdevadd for md1
	mountState      int        // VARDISK mount-injection FSM: 0=arm,1=kernel_mount-called,2=done
	mountSaveRegs   [31]uint64 // x0-x30 saved across the injected kernel_mount
	mountSaveSP     uint64     // SP_EL1 saved across the injected kernel_mount
	mountCopyinOrig uint32     // saved insn @0x73290f8 (VFC generic-args copyin gate)
	mountDevvp      uint64     // md1 devvp resolved in the mount FSM (forced into hfs_mount)
	panicLogN       int
	dczvaN          int    // count of emulated DC ZVA traps logged
	gpuAllocHookN   int    // count of GPU_ALLOCHOOK dumps logged
	gpuBlrProbeN    int    // count of GPU_BLR_PROBE dumps logged
	gpuGateN        int    // count of MTL device-creation gate (AGXShared::init +0x90) traces logged
	gpuAccel        uint64 // the published AGXAccelerator instance ptr (for filtering IOServiceOpen traces)
	gpuOpenN        int    // count of AGXAccelerator newUserClient-open traces logged
	gpuExtN         int    // count of IOGPUDeviceUserClient::externalMethod gate traces logged
	gpuUC           uint64 // the GPU IOGPUDeviceUserClient instance (for filtering IOUserClient::externalMethod)
	gpuSel          uint64 // selector of the in-flight GPU external method
	gpuArgs         uint64 // IOExternalMethodArguments* of the in-flight GPU external method
	gpuInExt        bool   // a GPU external method is executing (between IOUserClient::externalMethod entry+ret)
	gpuRetN         int    // count of per-selector result traces logged
	gpuFwN          int    // count of isFirmwareAlive([dev+0xc55]) traces logged
	kextdState      int    // GPU_KEXTD injection chain state
	kextdInst       uint64 // the AGXFirmwareKextG5P instance being constructed
	kextdProvider   uint64 // gIOResources (the provider to attach under)
	gpuPwrState     int    // GPU_PWRON injection chain state (setStatus + startCPU)
	gpuPwrC         uint64 // RTBuddy controller ptr
	gpuPwrN         uint64 // AppleA7IOP nub ptr
	exitRingArmed   bool   // armed by GPU_BLR_PROBE: record exit PCs into the ring below
	exitRingPC      [96]uint64
	exitRingLR      [96]uint64
	exitRingPos     int
	accelWatchArmed bool   // write-watchpoint on accel+0x3f0 armed (GPU_ALLOCHOOK)
	accelWatchVA    uint64 // the watched VA (accel+0x3f0)
	accelWatchHits  int
	s2wpArmed       bool   // stage-2 physical watchpoint armed (RO-trap on accel+0x3f0's page)
	s2wpPageIPA     uint64 // 16KB-aligned guest-physical page under RO-trap
	s2wpDwordIPA    uint64 // the watched 8-byte guest-physical (accel+0x3f0's phys, &^7)
	s2wpStepping    bool   // mid single-step of a trapped write (re-protect on the step)
	s2wpPendWatched bool   // the write being stepped targeted the watched dword
	s2wpPendPC      uint64
	s2wpHits        int
	s2wpCleanVal    uint64 // the clean singleton value stored at accel+0x3f0 (to detect the clobber)
	tlbiNoopN       int    // count of TLBI instructions the VMM no-op'd (TLB-coherency diagnostic)
	gpuAccelPhys    uint64 // guest-physical of accel+0x3f0 captured at the store (passive watch)
	gpuAccelVA      uint64 // VA of accel+0x3f0
	gpuAccelClean   uint64 // clean singleton value stored there
	detMode         bool   // VMM_DETERMINISTIC: guest time is a deterministic per-exit counter (not host clock)
	detTicks        uint64 // the deterministic guest-counter value
	cnthctlSet      bool   // CNTHCTL_EL2.EL1TVCT trap-CNTVCT armed (deterministic mode)
	faultCatchN     int
	vecBase         uint64
	vecOff          uint64
	vecOrig         uint32
	vecPatched      bool
	vecFixN         int
	vecFwdN         int
	bootcapArmed    bool
	bootcapHit      bool
	bootcapOrig     uint32
	bootcapCtr      int
	vecspinCtr      int
	vecspinArmed    bool
	vecspinHit      bool
	psetSpinArmed   bool
	psetCapDone     bool
	pset0           uint64
	psetMaskLogged  bool
	cddumpDone      bool
	vecMapped       bool
	probeHot24      uint64
	probeHot25      uint64
	probeHot26      uint64
	idRegs          map[uint32]uint64
	stepFile        *os.File
	stepCount       uint64
	crcFile         *os.File // VMM_XNU_CRCSTEP: (pc,w0) trace of the failing cluster_read only
	crcStep         bool     // scoped single-step armed (during the failing cluster_read)
	crcStepN        uint64
	crcEINVAL       bool   // logged the w0->22 transition already
	crcEINVALAt     uint64 // step index at which EINVAL was first seen
	crcPrevW0lo     uint64 // previous step's low-32 w0 (for 22-episode edge logging)
	lastTraps       [64]string
	lastTrapN       int
	vtimerArmed     bool
	statsMu         sync.Mutex
	exitMu          sync.Mutex // serializes handleExit across vCPUs (the SoC/diag maps are not concurrent-safe)
	sysregLog       int
	debugExitCt     int
	sampleMs        int
	catcherPA       uint64
	catcherVA       uint64
	bootInit        func(h uint64) error
	kickLog         int
	initrdStart     uint64
	initrdSize      uint64
	initrdHead      []byte
	initrdTail      []byte
	dtbAddr         uint64
	dtbLen          int
	primaryVtOff    uint64

	// per-CPU snapshot for SMP debugging, written only from each vCPU's own
	// OS thread (no cross-thread hv calls, no lock needed since each index is
	// owned by exactly one goroutine). Printed on SIGINT.
	cpuSnap []cpuSnapshot
}

type cpuSnapshot struct {
	pc, lr, sp, elr, esr, far, spsr uint64
	vbar, ttbr1, instr              uint64
	exits                           [8]uint64  // exit-reason histogram
	lastEC                          uint64     // last exception class
	ecHist                          [64]uint64 // exception-class histogram
	updated                         uint64     // mach time of last update
	sampleCtr                       uint64     // exits since start (for snapshot sampling)
	lastRealNano                    int64      // time.Now().UnixNano() of last NON-Canceled exit (activity signal for the smart kicker); atomic
}

func Boot(kernelPath string, ramSize uint64, quiet bool) error {
	return BootWithOptions(BootOptions{KernelPath: kernelPath, RamSize: ramSize, Quiet: quiet})
}

type BootOptions struct {
	KernelPath   string
	RamSize      uint64
	Quiet        bool
	Trace        bool
	NoPatch      bool
	NoGic        bool   // skip the platform VGIC so the vtimer expires as VTIMER_ACTIVATED exits
	NoSS         bool   // step mode: don't arm MDSCR_EL1.SS (IRQ-only sampling)
	StepTrace    string // file path: per-instruction trace via MDSCR_EL1.SS
	DumpKernelTo string // write the patched kernel image to this file and exit
	Sample       bool   // periodically force the vcpu out to sample the PC of native spins
	SampleMs     int    // sampler interval in ms (0 = default 25ms)
	Initrd       string // cpio (newc) initramfs to load into guest RAM
	SMP          int    // number of vCPUs (default 1)
}

func BootWithOptions(opts BootOptions) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	kernel, err := loadKernel(opts.KernelPath)
	if err != nil {
		return err
	}

	ramSize := opts.RamSize
	if ramSize == 0 {
		ramSize = DefaultRam
	}

	if !opts.NoPatch {
		var patchLog []string
		kernel, patchLog, err = patchKernel(kernel, KernelLoad)
		if err != nil {
			return fmt.Errorf("kernel patching: %w", err)
		}
		if len(patchLog) > 0 && !opts.Quiet {
			log.Printf("vmm: applied %d kernel patches:", len(patchLog))
			for _, p := range patchLog {
				log.Printf("vmm:   %s", p)
			}
		}
	}
	if opts.DumpKernelTo != "" {
		if err := os.WriteFile(opts.DumpKernelTo, kernel, 0o644); err != nil {
			return err
		}
		log.Printf("vmm: wrote patched kernel (%d bytes) to %s", len(kernel), opts.DumpKernelTo)
		return nil
	}

	ram, err := syscall.Mmap(-1, 0, int(ramSize), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		return fmt.Errorf("mmap guest ram: %w", err)
	}
	defer syscall.Munmap(ram)

	if err := vmCreate(); err != nil {
		return err
	}
	defer vmDestroy()
	// the guest CNTVCT starts at 0: its vtimer offset is the mach time at
	// vm creation. Capture it now so all rearm math is relative to the
	// same zero point (previously machBoot was captured much later, which
	// made CVAL land in the past and stormed VTIMER_ACTIVATED exits).
	machVmCreate := machTime()

	if !opts.NoGic {
		if err := gicCreate(); err != nil {
			return err
		}
	}

	if err := vmMap(ram, RamBase, MemoryRead|MemoryWrite|MemoryExec); err != nil {
		return err
	}

	if KernelLoad+uint64(len(kernel)) > RamBase+ramSize {
		return fmt.Errorf("kernel (%d bytes) does not fit in %d MB RAM", len(kernel), ramSize>>20)
	}
	copy(ram[KernelLoad-RamBase:], kernel)

	entry := uint64(KernelLoad)
	// apply text_offset only for real arm64 Images (magic "ARM\x64" at 0x38)
	if len(kernel) > 0x40 && binary.LittleEndian.Uint32(kernel[0x38:0x3c]) == 0x644d5241 {
		entry += binary.LittleEndian.Uint64(kernel[0x8:0x10])
	}

	bootargs := "console=ttyAMA0 earlycon=pl011,mmio32,0x09000000 loglevel=9 nokaslr kpti=off mitigations=off"
	var initrdStart, initrdSize uint64
	var initrdHead, initrdTail []byte
	if opts.Initrd != "" {
		data, err := os.ReadFile(opts.Initrd)
		if err != nil {
			return fmt.Errorf("initrd: %w", err)
		}
		// place it well above the kernel image, below the dtb
		initrdStart = RamBase + 0x10000000 // 256MB
		initrdSize = uint64(len(data))
		if initrdStart+initrdSize > RamBase+ramSize-DtbOffset {
			return fmt.Errorf("initrd (%d bytes) does not fit", len(data))
		}
		copy(ram[initrdStart-RamBase:], data)
		initrdHead = append([]byte(nil), data[:64]...)
		initrdTail = append([]byte(nil), data[len(data)-64:]...)
		bootargs += " rdinit=/bin/sh"
		log.Printf("vmm: initrd %d bytes at pa=0x%x", initrdSize, initrdStart)
	}

	numCPUs := opts.SMP
	if numCPUs < 1 {
		numCPUs = 1
	}
	if numCPUs > 8 {
		numCPUs = 8
	}
	dtb := buildDeviceTree(bootargs, RamBase, ramSize, uartBase, initrdStart, initrdSize, numCPUs)
	// the arm64 boot protocol requires the DTB on an 8-byte boundary;
	// fixmap_remap_fdt() rejects misaligned dt_phys with NULL, which makes
	// setup_machine_fdt() print + spin forever before earlycon comes up
	dtbAddr := (RamBase + ramSize - DtbOffset - uint64(len(dtb))) &^ 7
	copy(ram[dtbAddr-RamBase:], dtb)

	// trap catcher: fake EL1 vector table whose entries all hvc into the VMM,
	// so any early EL1 exception becomes visible during bring-up.
	// each entry: movz x10, #slot; hvc #0x11; eret
	for i := 0; i < catcherSlots; i++ {
		off := catcherAddr - RamBase + uint64(i)*0x80
		binary.LittleEndian.PutUint32(ram[off:off+4], 0xd2800000|(uint32(i)<<5)|10) // movz x10, #i
		binary.LittleEndian.PutUint32(ram[off+4:off+8], 0xd4000222)                 // hvc #0x11
		binary.LittleEndian.PutUint32(ram[off+8:off+12], 0xd69f03e0)                // eret
	}

	// create all vCPUs. vcpu[0] is the primary (boots the kernel); the rest
	// park until the kernel's PSCI CPU_ON releases them.
	slots := make([]vcpuSlot, numCPUs)
	for i := range slots {
		slots[i] = vcpuSlot{released: make(chan struct{})}
	}

	vm := &VM{
		ram:         ram,
		vcpus:       slots,
		uart:        &uartPL011{out: os.Stdout},
		bootTime:    time.Now(),
		machBoot:    machVmCreate,
		detMode:     os.Getenv("VMM_DETERMINISTIC") != "",
		trace:       opts.Trace,
		noGic:       opts.NoGic,
		sample:      opts.Sample,
		sampleMs:    opts.SampleMs,
		catcherPA:   catcherAddr,
		catcherVA:   catcherVARuntime,
		exitStats:   make(map[uint32]uint64),
		cpuSnap:     make([]cpuSnapshot, numCPUs),
		idRegs:      make(map[uint32]uint64),
		initrdStart: initrdStart,
		initrdSize:  initrdSize,
		initrdHead:  initrdHead,
		initrdTail:  initrdTail,
		dtbAddr:     dtbAddr,
		dtbLen:      len(dtb),
	}

	if opts.StepTrace != "" {
		f, err := os.Create(opts.StepTrace)
		if err != nil {
			return fmt.Errorf("step trace file: %w", err)
		}
		defer f.Close()
		vm.stepFile = f
	}
	if p := os.Getenv("VMM_XNU_CRCSTEP"); p != "" {
		if f, err := os.Create(p); err == nil {
			vm.crcFile = f
			defer f.Close()
			log.Printf("vmm: CRCSTEP trace file %s — will single-step the failing cluster_read (launchd, filesize 0x6ef80)", p)
		}
	}

	// cache ID register values (Apple's feature config) for trap emulation
	type featID struct{ feature, sysregEnc uint32 }
	for _, f := range []featID{
		{0, 0x300020}, // ID_AA64DFR0_EL1  (3,0,0,1,0)
		{1, 0x300060}, // ID_AA64DFR1_EL1  (3,0,0,1,1)
		{2, 0x300C00}, // ID_AA64ISAR0_EL1 (3,0,0,6,0)
		{3, 0x300E00}, // ID_AA64ISAR1_EL1 (3,0,0,6,1)
		{4, 0x300E20}, // ID_AA64MMFR0_EL1 (3,0,0,7,0)
		{5, 0x301020}, // ID_AA64MMFR1_EL1 (3,0,0,7,1)
		{6, 0x301040}, // ID_AA64MMFR2_EL1 (3,0,0,7,2)
		{7, 0x300820}, // ID_AA64PFR0_EL1  (3,0,0,4,0)
		{8, 0x300840}, // ID_AA64PFR1_EL1  (3,0,0,4,1)
	} {
		if v, err := configFeatureReg(f.feature); err == nil {
			if f.feature == 4 {
				v &= ^uint64(0xf)
				v |= 4
			}
			vm.idRegs[f.sysregEnc] = v
		}
	}

	if !opts.Quiet {
		log.Printf("vmm: kernel %s (%d bytes) entry=0x%x dtb=0x%x ram=%dMB", opts.KernelPath, len(kernel), entry, dtbAddr, ramSize>>20)
	}

	return vm.run(entry, opts)
}

func loadKernel(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	// Alpine zimg wrapper: "MZ" + "zimg" + u32 gzip_offset + u32 size + "gzip" marker
	if len(data) > 0x18 && string(data[4:8]) == "zimg" {
		off := binary.LittleEndian.Uint32(data[8:12])
		if off < uint32(len(data)) {
			return gunzip(data[off:])
		}
	}

	if len(data) > 2 && data[0] == 0x1f && data[1] == 0x8b {
		return gunzip(data)
	}

	if len(data) < 0x100 {
		return nil, fmt.Errorf("kernel image too small")
	}
	return data, nil
}

func gunzip(data []byte) ([]byte, error) {
	if len(data) < 18 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
		return nil, fmt.Errorf("not a gzip stream")
	}
	flg := data[3]
	off := 10
	if flg&0x4 != 0 { // FEXTRA
		if off+2 > len(data) {
			return nil, fmt.Errorf("gzip: truncated extra field")
		}
		xlen := int(binary.LittleEndian.Uint16(data[off:]))
		off += 2 + xlen
	}
	skipNul := func() {
		for off < len(data) && data[off] != 0 {
			off++
		}
		off++
	}
	if flg&0x8 != 0 { // FNAME
		skipNul()
	}
	if flg&0x10 != 0 { // FCOMMENT
		skipNul()
	}
	if flg&0x2 != 0 { // FHCRC
		off += 2
	}
	if off >= len(data) {
		return nil, fmt.Errorf("gzip: truncated header")
	}
	fr := flate.NewReader(bytes.NewReader(data[off:]))
	out, err := io.ReadAll(fr)
	if err != nil {
		return nil, fmt.Errorf("gzip: %w", err)
	}
	if len(out) < 0x100 {
		return nil, fmt.Errorf("decompressed kernel image too small")
	}
	return out, nil
}

// configureVcpu sets up a vCPU the way QEMU-hvf does: guest at EL1
// (AArch64), FP/SIMD enabled, ID registers written (which switches the vCPU
// into full sysreg virtualization mode), EL1h start state, catcher vectors.
// Must be called from the thread that owns the vCPU.
func (vm *VM) configureVcpu(h uint64, cpu int) error {
	if os.Getenv("VMM_EL2") != "" {
		// With EL2 enabled, Apple HV's default CNTHCTL_EL2 TRAPS EL1 timer/counter access to EL2
		// (VBAR_EL2=0 -> 0x400 crash when XNU writes CNTP_CTL_EL0). Allow EL1 physical+virtual
		// counter/timer access natively (EL1PCTEN|EL1PCEN = bits 0,1) so XNU runs transparently;
		// determinism later re-adds the CNTVCT trap bit (EL1TVCT) selectively.
		vcpuSetSysReg(h, 0xe708, 0x3) // CNTHCTL_EL2
	}
	if err := vcpuSetSysReg(h, 0xc080, 0x30900180); err != nil { // SCTLR_EL1
		return err
	}
	if err := vcpuSetSysReg(h, 0xc082, 0x300000); err != nil { // CPACR_EL1: FPEN
		return err
	}
	idRegs := []struct{ feature, sysreg uint32 }{
		{0, 0xc028}, {1, 0xc029}, {2, 0xc030}, {3, 0xc031}, {4, 0xc038},
		{5, 0xc039}, {6, 0xc03a}, {7, 0xc020}, {8, 0xc021},
	}
	for _, r := range idRegs {
		v, err := configFeatureReg(r.feature)
		if err != nil {
			return err
		}
		if r.sysreg == 0xc038 { // clamp PARange to our IPA size (44-bit)
			v &= ^uint64(0xf)
			v |= 4
		}
		if err := vcpuSetSysReg(h, r.sysreg, v); err != nil {
			return err
		}
	}
	if err := vcpuSetSysReg(h, 0xc000, 0x610f0000); err != nil { // MIDR_EL1: Apple
		return err
	}
	// MPIDR_EL1: Aff0 = cpu index (matches the DT cpu@N reg and the
	// per-vCPU redistributor affinity the platform VGIC assigns)
	if err := vcpuSetSysReg(h, 0xc005, 0x80000000|uint64(cpu)); err != nil { // MPIDR_EL1
		return err
	}
	if err := vcpuSetReg(h, HV_REG_CPSR, 0x3c5); err != nil { // EL1h, DAIF masked
		return err
	}
	// The arm64 boot protocol requires a valid stack for secondary CPUs:
	// head.S bl's push to SP_EL1 before the kernel installs its own init
	// stack. Park each CPU's early stack in free RAM above the kernel image.
	if err := vcpuSetSysReg(h, 0xe208, RamBase+0x1e00000+uint64(cpu)*0x10000); err != nil { // SP_EL1
		return err
	}
	return vcpuSetSysReg(h, 0xc600, vm.catcherPA) // VBAR_EL1 -> catcher
}

// bump increments a diagnostic counter under the stats lock so concurrent
// vCPU threads can update the shared counters safely.
func (vm *VM) bump(p *uint64) {
	vm.statsMu.Lock()
	*p++
	vm.statsMu.Unlock()
}

func (vm *VM) run(entry uint64, opts BootOptions) error {
	// debug: dump the guest's printk log buffer on SIGINT
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	go func() {
		for range sig {
			vm.dumpLogBuffer()
		}
	}()
	defer signal.Stop(sig)

	// VMM_SB_SCAN: scan guest RAM for the shim's magic result buffer(s) + rendered
	// image on a fixed timer, INDEPENDENT of VM exits (which become rare once the
	// guest idles ~85s, starving the exit-triggered scan).
	if os.Getenv("VMM_SB_SCAN") != "" {
		go func() {
			// guard the concurrent pixel scanners — a bytes.Index over vm.ram raced
			// a VMM MMIO remap and SIGSEGV'd the whole process at 101 daemons (past the CM
			// unblock), before SURF could log. recover() catches non-fatal panics; the real
			// render signal (SURF) comes from the SURFLOG hvc hooks regardless.
			defer func() {
				if r := recover(); r != nil {
					log.Printf("vmm: SB_SCAN goroutine recovered from %v — pixel scan disabled for this boot", r)
				}
			}()
			for {
				time.Sleep(5 * time.Second)
				if time.Since(vm.bootTime) < 40*time.Second {
					continue
				}
				vm.scanForMagic()
				vm.scanForPixData()
				vm.scanForPixStripes()
				vm.scanForRealDisplay() // iOS's own software-rendered REAL display (marker "RDISP:")
				vm.scanForFullDisplay() // full-res 640x1136 of the same (marker "FDISP:")
				// CSGP is applied from the vcpu-exit handler (guest halted, vtimer-compensated),
				// NOT here: this concurrent goroutine can't reliably scan shared-cache CODE pages
				// while the guest runs (the sig came back 0). See the vcpu-exit CSGP block.
			}
		}()
	}

	// (CM_LEGACY is applied by the cheap task-targeted patchCMTargeted from the vcpu-exit
	// handler — — which scans only containermanagerd's own __text, not all of RAM.)

	// host stdin -> guest UART RX: buffer incoming bytes into the PL011
	// receive FIFO and assert the RX interrupt (SPI 1, level sensitive)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := os.Stdin.Read(buf)
			if n > 0 {
				for _, b := range buf[:n] {
					vm.uart.pushRX(b)
				}
				if err := gicSetSPI(uartIRQIntID, true); err != nil {
					log.Printf("vmm: set spi %d: %v", uartIRQIntID, err)
				}
			}
			if err != nil {
				return
			}
		}
	}()

	// SMP event-stream substitute: arm64 smp_cond_load_acquire / qspinlock
	// slowpaths WFE and rely on the architected event stream (CNTKCTL_EL1.
	// EVNTEN, driven by the virtual counter) to periodically re-poll when the
	// cross-CPU exclusive-monitor event is missed. Apple's HV handles WFE
	// natively and its cross-vCPU event delivery is unreliable (WFE on a
	// secondary can block forever on a store made by another vCPU), which
	// deadlocks the guest in queued_spin_lock_slowpath / sched_ttwu_pending.
	// Force every vCPU out of hv_vcpu_run at a fine interval so each WFE loop
	// re-reads memory and makes progress. The run loop treats the resulting
	// ExitReasonCanceled as a no-op re-entry. Only needed for SMP.
	// A dedicated OS thread busy-waits ~8µs between kicks: Go's timer
	// granularity is too coarse (a 50µs Ticker leaves every WFE blocked for
	// the whole interval, ~1000x slowdown). Busy-waiting on the monotonic
	// clock gives event-stream-like latency at the cost of one host core.
	// Smart kicker (Layer-1 fix). Apple has no WFE trap API — WFx is handled
	// natively (zero EC 0x01 exits), so the arm64 event stream that Linux's
	// queued_spin_lock_slowpath / smp_cond_load_acquire rely on to re-poll is
	// never delivered across vCPUs, and a secondary parked in WFE waits forever.
	// The only lever we have is hv_vcpus_exit(): forcing a parked vCPU out of
	// hv_vcpu_run makes it re-execute the WFE, re-read memory, and observe the
	// released lock. This kicker makes that surgical:
	//
	//   - A WFE waiter is only ever waiting on ANOTHER cpu's progress. If no cpu
	//     is running, none can release a lock, so kicking is pointless burn.
	//   - Every ~100µs: if at least one vCPU is "active" (had a non-cancel exit
	//     in the last 1ms), kick exactly the vCPUs that are parked (no real exit
	//     in the last 1ms). If nobody is active, the whole VM is legitimately
	//     idling in WFI — kick nothing, so an idle shell prompt burns no core
	//     and generates no spurious wakeups (which is what drove RCU stalls with
	//     the old blunt kicker).
	//
	// Pacing is tight (busy-wait ~100µs) only while we're actually kicking; when
	// idle it falls back to a 1ms sleep so the monitor thread is nearly free.
	// Default-on (SMP and single-CPU alike — a lone vCPU can also wedge in
	// queued_spin_lock_slowpath when the same-PE store→WFE wake is lost).
	// VMM_NOKICK=1 disables it (to observe the raw hang);
	// VMM_KICK=blunt restores the old unconditional 8µs kicker for A/B.
	if !vm.sample && os.Getenv("VMM_NOKICK") == "" {
		if os.Getenv("VMM_KICK") == "blunt" {
			go func() {
				runtime.LockOSThread()
				const period = 8 * time.Microsecond
				for !vm.halted {
					start := time.Now()
					for time.Since(start) < period {
						// spin
					}
					for i := range vm.vcpus {
						if atomic.LoadInt32(&vm.vcpus[i].ready) != 0 {
							_ = vcpusExit(vm.vcpus[i].handle)
						}
					}
				}
			}()
		} else {
			go func() {
				runtime.LockOSThread()
				// "parked" == a vCPU that has produced no non-cancel exit for 1ms,
				// i.e. it is sitting in WFI/WFE and not currently making progress.
				const activeWindow = int64(time.Millisecond)
				// Two cadences for kicking a parked vCPU:
				//   active: some vCPU is running, so a parked one is likely a WFE
				//     lock-waiter — poll it fast so it observes the release quickly.
				//   idle: nobody is running. A parked vCPU could still hold a
				//     runnable task whose reschedule IPI (SGI) was dropped by the
				//     native GIC (a lost wakeup: the RCU GP kthread starves exactly
				//     this way). No other vCPU needs to run for it — it just needs a
				//     nudge to re-check its own runqueue. So we never go fully
				//     silent; we fall back to a cheap ~500Hz safety poll instead.
				// Active cadence is deliberately tight: early SMP boot hands locks
				// off thousands of times/ms, so a coarse poll lets WFE lock-waiters
				// miss releases and stall. The old blunt kicker ran at 8µs; 15µs
				// keeps the monitor near that responsiveness while idle stays cheap.
				const activeKick = int64(15 * time.Microsecond)
				const idleKick = int64(2 * time.Millisecond)
				lastKick := make([]int64, len(vm.vcpus))
				for !vm.halted {
					now := time.Now().UnixNano()
					anyActive := false
					for i := range vm.cpuSnap {
						if now-atomic.LoadInt64(&vm.cpuSnap[i].lastRealNano) < activeWindow {
							anyActive = true
							break
						}
					}
					interval := idleKick
					if anyActive {
						interval = activeKick
					}
					for i := range vm.vcpus {
						if atomic.LoadInt32(&vm.vcpus[i].ready) == 0 {
							continue // handle not published yet (NOT the primary; its handle 0 is valid)
						}
						h := vm.vcpus[i].handle
						parked := now-atomic.LoadInt64(&vm.cpuSnap[i].lastRealNano) >= activeWindow
						if parked && now-lastKick[i] >= interval {
							if anyActive {
								// Hand-off nudge: Apple HV delivers no cross-vCPU WFE
								// event, so a bare vcpus_exit re-poll can't break a
								// stalled native MCS qspinlock hand-off. Asserting SGI 0
								// (IPI_RESCHEDULE — its spurious handler, scheduler_ipi,
								// is harmless) wakes the WFE waiter through the interrupt
								// path, which sets the Event Register; the re-read then
								// observes the already-visible predecessor store,
								// converting the lost-event deadlock into a bounded poll.
								// Edge-triggered: auto-clears on the guest's EOI, so no
								// deassert. Active branch only — a settled idle shell
								// takes the idleKick path below and stays ~5%.
								_ = vcpuSetSGIPending(h, 0)
							}
							_ = vcpusExit(h)
							// capture where a parked vCPU was stuck (rate-limited):
							// names the wedge if the poke doesn't free it for good
							if pc, err := vcpuGetReg(h, HV_REG_PC); err == nil && vm.kickLog < 40 {
								if pc >= 0xffff000000000000 || (pc >= RamBase && pc < RamBase+uint64(len(vm.ram))) {
									vm.kickLog++
									log.Printf("vmm: KICK pc=0x%x", pc)
								}
							}
							lastKick[i] = now
						}
					}
					if anyActive {
						start := time.Now()
						for time.Since(start) < 15*time.Microsecond {
							// tight poll while the system is making progress
						}
					} else {
						time.Sleep(2 * time.Millisecond)
					}
				}
			}()
		}
	}

	// PC sampler: periodically force every vCPU out of hv_vcpu_run so the
	// run loop can log where a trap-free native spin is executing.
	if vm.sample {
		interval := 25 * time.Millisecond
		if vm.sampleMs > 0 {
			interval = time.Duration(vm.sampleMs) * time.Millisecond
		}
		go func() {
			for !vm.halted {
				time.Sleep(interval)
				for i := range vm.vcpus {
					if atomic.LoadInt32(&vm.vcpus[i].ready) == 0 {
						continue
					}
					if err := vcpusExit(vm.vcpus[i].handle); err != nil {
						log.Printf("vmm: sample exit cpu%d: %v", i, err)
					}
				}
			}
		}()
	}

	// Each vCPU lives on its own OS thread for its whole life (Apple's
	// hv_vcpu_create binds the vCPU to the calling thread). The primary
	// boots the kernel; secondaries park until PSCI CPU_ON releases them.
	// Serialize hv_vcpu_create in index order. Apple's platform VGIC assigns
	// each vCPU's redistributor (and its affinity routing) in creation order,
	// while we assign MPIDR/affinity by index; if goroutines create out of
	// order the two disagree and SGIs (IPIs) route to the wrong CPU, which
	// shows up as the ttwu "wrong CPU" warning and lost reschedule IPIs.
	// Each goroutine still owns its vCPU for the vCPU's whole life; only the
	// create step is ordered, via a per-index handoff.
	created := make([]chan struct{}, len(vm.vcpus))
	for i := range created {
		created[i] = make(chan struct{})
	}
	results := make(chan error, 2*len(vm.vcpus))
	for i := range vm.vcpus {
		go func(i int) {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			if i > 0 {
				<-created[i-1] // wait for the previous vCPU to be created
			}
			slot := &vm.vcpus[i]
			h := slot.handle
			exitPtr := slot.exit
			preCreated := false
			if h == 0 {
				// Linux path: create + configure this vCPU here
				var err error
				h, exitPtr, err = vcpuCreate()
				if err != nil {
					close(created[i])
					results <- fmt.Errorf("vcpu %d: %w", i, err)
					return
				}
				slot.handle = h
				slot.exit = exitPtr
				if err := vm.configureVcpu(h, i); err != nil {
					results <- fmt.Errorf("vcpu %d config: %w", i, err)
					return
				}
			} else {
				// pre-created: the caller configured it already
				preCreated = true
				exitPtr = slot.exit
			}
			close(created[i])                 // release the next vCPU's create
			atomic.StoreInt32(&slot.ready, 1) // publish handle before the kicker may read it
			if i == 0 {
				vm.vcpu = h
			}
			if i > 0 {
				if typer, err := gicGetRedistributorReg(h, "TYPER"); err == nil {
					log.Printf("vmm: cpu%d GICR_TYPER=0x%x (aff=0x%x)", i, typer, typer>>32)
				}
				if err := gicEnableVtimerPPI(h); err != nil {
					log.Printf("vmm: gic enable vtimer ppi cpu%d: %v", i, err)
				}
				// SMP counter invariant: all vCPUs share one virtual counter.
				// On macOS 26 writing CNTVOFF_EL2 as a sysreg (0xe703) returns
				// HV_UNSUPPORTED — the guest runs at EL1 with no EL2, so the
				// virtual-timer offset must be set through the dedicated HV API
				// (hv_vcpu_set_vtimer_offset), matching how the primary's offset
				// is read back via vcpuGetVtimerOffset. Do NOT pre-arm CTL/CVAL
				// from the host: the guest programs those itself inside hv_vcpu_run.
				if err := vcpuSetVtimerOffset(h, vm.primaryVtOff); err != nil {
					log.Printf("vmm: cpu%d vtimer-offset set: %v", i, err)
					// fall back to the architectural sysreg (older hosts)
					if err2 := vcpuSetSysReg(h, 0xe703, vm.primaryVtOff); err2 != nil {
						log.Printf("vmm: cpu%d cntvoff sysreg fallback: %v", i, err2)
					}
				} else {
					log.Printf("vmm: cpu%d vtimer offset synced to 0x%x", i, vm.primaryVtOff)
				}
				// the vtimer mask gates the interrupt, not the counter, but
				// unmask anyway so the PPI can fire when armed
				if err := vcpuKick(h); err != nil {
					log.Printf("vmm: cpu%d vtimer unmask: %v", i, err)
				}
				// park in the catcher until released (PC swapped on CPU_ON)
				if err := vcpuSetReg(h, HV_REG_PC, vm.catcherPA); err != nil {
					results <- err
					return
				}
			} else if !preCreated {
				if vm.bootInit != nil {
					if err := vm.bootInit(h); err != nil {
						results <- err
						return
					}
				} else {
					if err := vcpuSetReg(h, 0, vm.dtbAddr); err != nil {
						results <- err
						return
					}
					for r := 1; r <= 3; r++ {
						if err := vcpuSetReg(h, uint32(r), 0); err != nil {
							results <- err
							return
						}
					}
					if err := vcpuSetReg(h, HV_REG_PC, entry); err != nil {
						results <- err
						return
					}
				}
				if (opts.StepTrace != "" || vm.crcFile != nil || len(vm.retProbes) > 0 || xnuRootfsBytes > 0xffffffff) && !opts.NoSS {
					if err := vcpuSetTrapDebugExceptions(h, true); err != nil {
						log.Printf("vmm: trap_debug_exceptions: %v", err)
					}
				}
				if opts.StepTrace != "" && !opts.NoSS {
					if err := vcpuSetSysReg(h, 0x8012, 1); err != nil { // MDSCR_EL1.SS (initial, StepTrace only)
						results <- err
						return
					}
				}
				if opts.Trace {
					guestNow := machTime() - vm.machBoot
					if opts.NoGic {
						if err := vtimerWatchdogNoGic(h, guestNow); err != nil {
							results <- err
							return
						}
					} else {
						if err := vtimerWatchdog(h, guestNow); err != nil {
							results <- err
							return
						}
					}
				}
				// capture the primary's vtimer offset before it starts
				// running so secondaries can copy it (the getter rejects
				// a running vCPU with HV_BAD_ARGUMENT)
				if off, err := vcpuGetVtimerOffset(h); err == nil {
					vm.primaryVtOff = off
					log.Printf("vmm: cpu0 vtimer offset = 0x%x", off)
				} else {
					log.Printf("vmm: cpu0 vtimer offset read: %v", err)
				}
			}
			results <- nil // ready

			if i > 0 {
				<-slot.released
				slot.mu.Lock()
				if err := vcpuSetReg(h, 0, slot.bootX0); err != nil {
					log.Printf("vmm: cpu%d release set x0: %v", i, err)
				}
				if err := vcpuSetReg(h, HV_REG_PC, slot.bootPC); err != nil {
					log.Printf("vmm: cpu%d release set pc: %v", i, err)
				}
				slot.mu.Unlock()
				log.Printf("vmm: cpu%d released: pc=0x%x x0=0x%x", i, slot.bootPC, slot.bootX0)
			}

			reassertAIC := os.Getenv("VMM_AIC_NO_REASSERT") == "" // default ON: level-correct AIC delivery (see below)
			for !vm.halted {
				if vm.stepFile != nil && opts.NoSS && i == 0 {
					// force an IRQ every run: with our catcher installed, each
					// delivery gives a PC sample (works even with DAIF masked)
					if err := vcpuSetPendingIRQ(h, true); err != nil {
						log.Printf("vmm: pending irq: %v", err)
					}
				}
				// continuous single-step: re-arm MDSCR_EL1.SS each iteration (the
				// step-exit handler clears it) so we get one step-exit per instr.
				if vm.stepFile != nil && !opts.NoSS && i == 0 {
					if err := vcpuSetSysReg(h, 0x8012, 1); err != nil {
						results <- err
						return
					}
					// also set PSTATE.SS (CPSR bit 21) so the next instruction
					// actually executes before the step exception (else it re-fires
					// at the same PC without advancing).
					if cpsr, e := vcpuGetReg(h, HV_REG_CPSR); e == nil {
						_ = vcpuSetReg(h, HV_REG_CPSR, cpsr|(1<<21))
					}
				}
				// CRCSTEP: continuous re-arm scoped to the failing cluster_read.
				// vm.crcStep is toggled true by the 0x67ceb40 handler only for the
				// launchd (0x6ef80) UIO_SYSSPACE read, so we single-step ONLY that
				// read instead of the whole ~110s boot.
				if vm.crcStep && vm.stepFile == nil && i == 0 {
					if err := vcpuSetSysReg(h, 0x8012, 1); err != nil {
						results <- err
						return
					}
					if cpsr, e := vcpuGetReg(h, HV_REG_CPSR); e == nil {
						_ = vcpuSetReg(h, HV_REG_CPSR, cpsr|(1<<21))
					}
				}
				// Re-assert the AIC IRQ line before EVERY run: hv_vcpu_set_pending_interrupt does
				// not persist across hv_vcpu_run, so a device IRQ raised while the guest had IRQs
				// masked (e.g. SEP outbox AIC 101 during bootSEP's mailbox send) would be set once by
				// the AIC's recompute and then lost on the next masked run, never re-delivered. This
				// gives proper level semantics (the line stays pending until the device lowers it).
				// Polling devices (GPU) mask the bug; bootSEP's pure IRQ wait exposes it.
				if i == 0 && reassertAIC && vm.aic != nil && vm.aic.asserted {
					_ = vcpuSetPendingIRQ(h, true)
				}
				exit, err := vcpuRun(h, exitPtr)
				if err != nil {
					results <- err
					return
				}
				if err := vm.handleExit(h, exit); err != nil {
					results <- err
					return
				}
			}
			results <- nil
		}(i)
	}

	// wait for every vCPU goroutine to report ready + finish
	var firstErr error
	for n := 0; n < 2*len(vm.vcpus); n++ {
		if err := <-results; err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (vm *VM) dumpCPUs() {
	now := machTime()
	log.Printf("vmm: ==== per-CPU snapshot (SMP) ====")
	for i := range vm.cpuSnap {
		s := &vm.cpuSnap[i]
		age := "never"
		if s.updated != 0 {
			age = fmt.Sprintf("%dms", (now-s.updated)/24000) // 24MHz-ish mach ticks->ms approx
		}
		// top exception classes
		ecTop := ""
		for ec := 0; ec < 64; ec++ {
			if s.ecHist[ec] > 0 {
				ecTop += fmt.Sprintf(" ec%02x=%d", ec, s.ecHist[ec])
			}
		}
		log.Printf("vmm: cpu%d pc=0x%x instr=0x%08x vbar=0x%x lr=0x%x sp_el1=0x%x elr=0x%x esr=0x%x far=0x%x spsr=0x%x lastEC=0x%x exits[cancel,exc,vtimer]=%d,%d,%d snap_age=%s ecHist:%s",
			i, s.pc, s.instr, s.vbar, s.lr, s.sp, s.elr, s.esr, s.far, s.spsr, s.lastEC, s.exits[0], s.exits[1], s.exits[2], age, ecTop)
	}
	log.Printf("vmm: ==== end per-CPU snapshot ====")
}

func (vm *VM) dumpLogBuffer() {
	vm.dumpCPUs()
	pc, _ := vcpuGetReg(vm.vcpu, HV_REG_PC)
	ttbr0, _ := vcpuGetSysReg(vm.vcpu, 0xc100)
	ttbr1, _ := vcpuGetSysReg(vm.vcpu, 0xc101)
	tcr, _ := vcpuGetSysReg(vm.vcpu, 0xc102)
	sctlr, _ := vcpuGetSysReg(vm.vcpu, 0xc080)
	elr, _ := vcpuGetSysReg(vm.vcpu, 0xc201)
	esr, _ := vcpuGetSysReg(vm.vcpu, 0xc290)
	far, _ := vcpuGetSysReg(vm.vcpu, 0xc300)
	x30, _ := vcpuGetReg(vm.vcpu, 30)
	log.Printf("vmm: STALLSTATE pc=0x%x lr=0x%x ttbr0=0x%x ttbr1=0x%x tcr=0x%x sctlr=0x%x elr=0x%x esr=0x%x far=0x%x", pc, x30, ttbr0, ttbr1, tcr, sctlr, elr, esr, far)
	vm.statsMu.Lock()
	log.Printf("vmm: exit stats: %v", vm.exitStats)
	vm.statsMu.Unlock()
	vm.dumpPrintkLogs()
	// what does the DTB look like in guest RAM right now?
	if vm.dtbAddr >= RamBase && vm.dtbAddr+0x100 <= RamBase+uint64(len(vm.ram)) {
		log.Printf("vmm: dtb@0x%x len=%d first 256 bytes: %x", vm.dtbAddr, vm.dtbLen, vm.ram[vm.dtbAddr-RamBase:vm.dtbAddr-RamBase+0x100])
	}

	// initrd ground truth: what does guest RAM hold at the initrd load
	// address, and did the "070701" cpio magic survive boot anywhere?
	const initrdPA = 0x50000000
	if initrdPA+0x60 <= RamBase+uint64(len(vm.ram)) {
		log.Printf("vmm: initrd@0x%x first 96 bytes: %x", initrdPA, vm.ram[initrdPA-RamBase:initrdPA-RamBase+0x60])
	}
	// how far does the poison/whatever extend from the initrd base
	cc := 0
	for i := uint64(0); i < 0x100000; i++ {
		if vm.ram[initrdPA-RamBase+i] != 0xcc {
			break
		}
		cc++
	}
	log.Printf("vmm: 0xcc run from 0x%x: %d bytes", initrdPA, cc)
	// where did the initrd archive end up? search for its first and last
	// 64 bytes anywhere in guest RAM
	if len(vm.initrdHead) == 64 {
		headHits, tailHits := 0, 0
		for off := 0; off+64 <= len(vm.ram); off++ {
			if bytes.Equal(vm.ram[off:off+64], vm.initrdHead) {
				headHits++
				if headHits <= 4 {
					log.Printf("vmm: initrd HEAD match at pa=0x%x", RamBase+uint64(off))
				}
			}
			if bytes.Equal(vm.ram[off:off+64], vm.initrdTail) {
				tailHits++
				if tailHits <= 4 {
					log.Printf("vmm: initrd TAIL match at pa=0x%x", RamBase+uint64(off))
				}
			}
		}
		log.Printf("vmm: initrd head/tail matches: %d / %d (loaded at 0x%x, size %d)", headHits, tailHits, vm.initrdStart, vm.initrdSize)
	}
	// hexdump windows at interesting addresses
	for _, w := range []struct {
		name string
		pa   uint64
	}{{"initrd", 0x50000000}, {"magic1", 0x50852150}, {"magic2", 0x40f8a400}, {"magic3", 0x412ef6d0}} {
		if w.pa >= RamBase && w.pa+0x200 <= RamBase+uint64(len(vm.ram)) {
			log.Printf("vmm: %s@0x%x: %x", w.name, w.pa, vm.ram[w.pa-RamBase:w.pa-RamBase+0x200])
		}
	}
	// count cpio magics per 64MB window
	for base := uint64(0); base+0x4000000 <= uint64(len(vm.ram)); base += 0x4000000 {
		n := 0
		for off := base; off+6 <= base+0x4000000 && off+6 <= uint64(len(vm.ram)); off++ {
			if string(vm.ram[off:off+6]) == "070701" {
				n++
			}
		}
		if n > 0 {
			log.Printf("vmm: window pa=0x%x cpio magics: %d", RamBase+base, n)
		}
	}
	cpioHits := 0
	for off := 0; off+6 <= len(vm.ram); off++ {
		b := vm.ram[off : off+6]
		if string(b) == "070701" {
			cpioHits++
			if cpioHits <= 8 {
				log.Printf("vmm: cpio magic at pa=0x%x", RamBase+uint64(off))
			}
		}
	}
	log.Printf("vmm: total cpio magics in ram: %d", cpioHits)
	for _, p := range []struct {
		name string
		off  uint64
	}{{"idmap_pg_dir", 0x10a0000}, {"reserved_pg_dir", 0x10a4000}, {"swapper_pg_dir", 0x10a5000}} {
		pa := 0x40080000 + p.off
		if pa >= RamBase && pa+0x100 <= RamBase+uint64(len(vm.ram)) {
			words := make([]string, 0, 16)
			for i := uint64(0); i < 16; i++ {
				w := binary.LittleEndian.Uint64(vm.ram[pa-RamBase+i*8 : pa-RamBase+i*8+8])
				words = append(words, fmt.Sprintf("%016x", w))
			}
			log.Printf("vmm: %s L0[0..15]: %s", p.name, strings.Join(words, " "))
		}
	}
	// idmap L1 table (referenced by idmap_pg_dir L0[0]): non-zero entries
	if pa := uint64(0x41121000); pa >= RamBase && pa+0x1000 <= RamBase+uint64(len(vm.ram)) {
		nz := []string{}
		for i := uint64(0); i < 512; i++ {
			w := binary.LittleEndian.Uint64(vm.ram[pa-RamBase+i*8 : pa-RamBase+i*8+8])
			if w != 0 {
				nz = append(nz, fmt.Sprintf("[%d]=%016x", i, w))
			}
		}
		log.Printf("vmm: idmap L1@0x41121000 non-zero: %s", strings.Join(nz, " "))
	}
	// new ttbr1 pgd at 0x41dc9000: non-zero L0 entries + walk catcher VA 0xffff80000983b800
	if pa := uint64(0x41dc9000); pa >= RamBase && pa+0x1000 <= RamBase+uint64(len(vm.ram)) {
		nz := []string{}
		for i := uint64(0); i < 512; i++ {
			w := binary.LittleEndian.Uint64(vm.ram[pa-RamBase+i*8 : pa-RamBase+i*8+8])
			if w != 0 {
				nz = append(nz, fmt.Sprintf("[%d]=%016x", i, w))
			}
		}
		log.Printf("vmm: ttbr1-pgd@0x41dc9000 non-zero: %s", strings.Join(nz, " "))
	}
	// idmap L2 (leaf) table @0x41122000: entries around VA 0x40c9b52c (idx 0x206)
	if pa := uint64(0x41122000); pa >= RamBase && pa+0x1000 <= RamBase+uint64(len(vm.ram)) {
		nz := []string{}
		for i := uint64(0); i < 512; i++ {
			w := binary.LittleEndian.Uint64(vm.ram[pa-RamBase+i*8 : pa-RamBase+i*8+8])
			if w != 0 {
				nz = append(nz, fmt.Sprintf("[%d]=%016x", i, w))
			}
		}
		log.Printf("vmm: idmap L2@0x41122000 non-zero: %s", strings.Join(nz, " "))
	}
	// new pgd's L1 @0x41dca000 (kernel image range): non-zero entries
	if pa := uint64(0x41dca000); pa >= RamBase && pa+0x1000 <= RamBase+uint64(len(vm.ram)) {
		nz := []string{}
		for i := uint64(0); i < 512; i++ {
			w := binary.LittleEndian.Uint64(vm.ram[pa-RamBase+i*8 : pa-RamBase+i*8+8])
			if w != 0 {
				nz = append(nz, fmt.Sprintf("[%d]=%016x", i, w))
			}
		}
		log.Printf("vmm: ttbr1-L1@0x41dca000 non-zero: %s", strings.Join(nz, " "))
	}
	log.Printf("vmm: last non-UART traps:")
	n := vm.lastTrapN
	start := 0
	if n > 64 {
		start = n - 64
	}
	for i := start; i < n; i++ {
		log.Printf("vmm:   [%d] %s", i, vm.lastTraps[i%64])
	}
	log.Printf("vmm: exit stats: %v probeHot(fdt_next_node)=%d probeHot2(get_mem_rsv)=%d probeHot3(memblock_reserve)=%d probeHot4(map_kernel_segment)=%d probeHot5(set_fixmap)=%d probeHot6(create_pgd_mapping)=%d probeHot7(apply_alternatives)=%d probeHot8(early_ioremap)=%d probeHot9(ldxr)=%d probeHot10(next_prop)=%d probeHot11(get_name)=%d probeHot12(alloc)=%d probeHot13(2nd_unflatten)=%d probeHot14(find_range)=%d probeHot15(next_mem_range)=%d probeHot16(post_alloc)=%d probeHot17(try_nid)=%d probeHot18(internal)=%d probeHot19(slab_avail)=%d probeHot20(range_nid)=%d probeHot21(kmemleak)=%d probeHot22(getprop)=%d probeHot23(namescan)=%d", vm.exitStats, vm.probeHot, vm.probeHot2, vm.probeHot3, vm.probeHot4, vm.probeHot5, vm.probeHot6, vm.probeHot7, vm.probeHot8, vm.probeHot9, vm.probeHot10, vm.probeHot11, vm.probeHot12, vm.probeHot13, vm.probeHot14, vm.probeHot15, vm.probeHot16, vm.probeHot17, vm.probeHot18, vm.probeHot19, vm.probeHot20, vm.probeHot21, vm.probeHot22, vm.probeHot23)
	// dump the dtb header + reserve area (dtb sits near the top of RAM)
	{
		pa := uint64(0x9ffef900)
		var words []string
		for i := uint64(0); i < 0x80; i += 4 {
			words = append(words, fmt.Sprintf("%08x", binary.BigEndian.Uint32(vm.ram[pa-RamBase+i:pa-RamBase+i+4])))
		}
		log.Printf("vmm: dtb@0x%x: %s", pa, strings.Join(words, " "))
	}
	// boot-progress globals (image offsets, phys_offset=0x40080000)
	for _, pa := range []uint64{0x4183b008, 0x41dd9000, 0x4112a000} {
		var words []string
		for i := uint64(0); i < 0x40; i += 8 {
			words = append(words, fmt.Sprintf("%016x", binary.LittleEndian.Uint64(vm.ram[pa-RamBase+i:pa-RamBase+i+8])))
		}
		log.Printf("vmm: mem@0x%x: %s", pa, strings.Join(words, " "))
	}
	// dump live boot-path code: primary_entry + init_kernel_el
	for _, pa := range []uint64{0x41130000, 0x40c9b000, 0x40c94f00, 0x400be6d0, 0x4183ba00, 0x4183ba80, 0x4183bb00} {
		var words []string
		for i := uint64(0); i < 0x40; i += 4 {
			words = append(words, fmt.Sprintf("%08x", binary.LittleEndian.Uint32(vm.ram[pa-RamBase+i:pa-RamBase+i+4])))
		}
		log.Printf("vmm: code@0x%x: %s", pa, strings.Join(words, " "))
	}
	// walk the kernel's page tables to find the true phys_offset:
	// swapper_pg_dir VA 0xffff8000090a5000 -> PTE for VA 0xffff800009600000
	{
		swapperVA := uint64(0xffff8000090a5000)
		targetVA := uint64(0xffff800009600000)
		for _, cand := range []uint64{0x40000000, 0x40080000, 0x4007c000} {
			// VA -> image offset -> PA candidate
			off := swapperVA - 0xffff800008000000
			pa := cand + off
			if pa < RamBase || pa+0x5000 > RamBase+uint64(len(vm.ram)) {
				continue
			}
			// page table walk: 4K, 4 levels, VA 48-bit
			idx := []int{
				int((targetVA >> 39) & 0x1ff),
				int((targetVA >> 30) & 0x1ff),
				int((targetVA >> 21) & 0x1ff),
				int((targetVA >> 12) & 0x1ff),
			}
			tablePA := pa
			ok := true
			for level := 0; level < 3; level++ {
				entry := binary.LittleEndian.Uint64(vm.ram[tablePA-RamBase+uint64(idx[level])*8 : tablePA-RamBase+uint64(idx[level])*8+8])
				// entry must be a valid table descriptor
				if entry&3 != 3 {
					ok = false
					break
				}
				tablePA = entry & 0x0000fffffffff000
				if tablePA < RamBase || tablePA+0x1000 > RamBase+uint64(len(vm.ram)) {
					ok = false
					break
				}
			}
			if ok {
				entry := binary.LittleEndian.Uint64(vm.ram[tablePA-RamBase+uint64(idx[3])*8 : tablePA-RamBase+uint64(idx[3])*8+8])
				log.Printf("vmm: PTE for VA 0x%x (via swapper candidate 0x%x) = 0x%x -> PA 0x%x", targetVA, cand, entry, entry&0x0000fffffffff000)
			}
		}
	}
	// static early printk buffer: VA 0xffff8000097d2e80 (b __log_buf)
	{
		const bufVA = 0x97d2e80
		for _, cand := range []uint64{0x40000000, 0x40080000} {
			pa := cand + bufVA
			if pa >= RamBase && pa+0x100000 <= RamBase+uint64(len(vm.ram)) {
				buf := vm.ram[pa-RamBase : pa-RamBase+0x100000]
				end := 0
				for i, b := range buf {
					if b == 0 {
						end = i
						break
					}
				}
				if end > 0 {
					log.Printf("vmm: ---- static __log_buf (phys_offset 0x%x, %d bytes) ----", cand, end)
					for _, line := range strings.Split(string(buf[:end]), "\n") {
						if len(line) > 0 {
							log.Printf("vmm: | %s", line)
						}
					}
					log.Printf("vmm: ---- end ----")
				} else {
					log.Printf("vmm: static __log_buf empty at phys_offset 0x%x", cand)
				}
			}
		}
	}
	// read kernel globals to derive the runtime phys_offset:
	// __fdt_pointer, kimage_vaddr, kimage_voffset (VA -> offset in image)
	readVA := func(va uint64) uint64 {
		off := va - 0xffff800008000000
		for _, cand := range []uint64{0x40000000, 0x40080000, 0x4007c000, 0x40000000} {
			pa := cand + off
			if pa >= RamBase && pa+8 <= RamBase+uint64(len(vm.ram)) {
				v := binary.LittleEndian.Uint64(vm.ram[pa-RamBase : pa-RamBase+8])
				if v != 0 && (v > 0x40000000 || v > 0xffff800000000000) {
					log.Printf("vmm: VA 0x%x via phys_offset 0x%x -> 0x%x", va, cand, v)
					return v
				}
			}
		}
		return 0
	}
	readVA(0xffff8000091b1398) // __fdt_pointer
	readVA(0xffff800008c30000) // kimage_vaddr
	readVA(0xffff800008fd6dc0) // kimage_voffset

	// find the real init stack via STACK_END_MAGIC (0x57ac6e9d)
	const magic = 0x57ac6e9d
	foundCount := 0
	for off := 0; off+4 <= len(vm.ram); off += 4 {
		if binary.LittleEndian.Uint32(vm.ram[off:off+4]) == magic {
			foundCount++
			if foundCount <= 8 {
				log.Printf("vmm: STACK_END_MAGIC[%d] at pa=0x%x", foundCount, RamBase+uint64(off))
			}
		}
	}
	log.Printf("vmm: total stack magic occurrences: %d", foundCount)
	if foundCount == 0 {
		log.Printf("vmm: stack magic not found in ram")
		return
	}

	// the magic is at the stack BOTTOM (task->stack + 0); the real stack is
	// the 16KB ABOVE it. dump it and walk frames from the top.
	{
		stackBase := uint64(0x41680000)
		if stackBase >= RamBase && stackBase+0x4000 <= RamBase+uint64(len(vm.ram)) {
			stack := vm.ram[stackBase-RamBase : stackBase-RamBase+0x4000]
			// current SP = first zero from the TOP (stack grows down)
			curSP := 0x4000
			for i := 0x4000 - 8; i >= 0; i -= 8 {
				if binary.LittleEndian.Uint64(stack[i:]) != 0 {
					curSP = i
					break
				}
			}
			log.Printf("vmm: real stack: top=0x%x current SP~=0x%x (%d bytes used)",
				stackBase+0x4000, stackBase+uint64(curSP), 0x4000-curSP)
			for i := curSP; i < 0x4000; i += 8 {
				w := binary.LittleEndian.Uint64(stack[i:])
				log.Printf("vmm: stack[0x%x]: 0x%016x", stackBase+uint64(i), w)
			}
			// frame walk from current SP
			fp := stackBase + uint64(curSP)
			for depth := 0; depth < 24 && fp >= stackBase && fp+16 <= stackBase+0x4000; depth++ {
				nextFP := binary.LittleEndian.Uint64(vm.ram[fp-RamBase : fp-RamBase+8])
				lr := binary.LittleEndian.Uint64(vm.ram[fp-RamBase+8 : fp-RamBase+16])
				log.Printf("vmm: frame %d fp=0x%x lr=0x%x", depth, fp, lr)
				if nextFP <= fp || nextFP >= stackBase+0x4000 {
					break
				}
				fp = nextFP
			}
		}
	}

	// also dump the init task stack (return addresses reveal the call path)
	// init_thread_union VA 0xffff800009600000 -> PA 0x40000000+0x1600000, 16KB
	base := uint64(RamBase) + 0x1600000
	if base >= RamBase && base+0x4000 <= RamBase+uint64(len(vm.ram)) {
		stack := vm.ram[base-RamBase : base-RamBase+0x4000]
		// stack grows down; find the current SP = start of non-zero region
		curSP := 0
		for i := 0; i+8 <= len(stack); i += 8 {
			if binary.LittleEndian.Uint64(stack[i:]) != 0 {
				curSP = i
				break
			}
		}
		log.Printf("vmm: init stack: current SP approx = 0x%x (0x%x bytes used)", base+uint64(curSP), 0x4000-uint64(curSP))
		var addrs []string
		for i := 0; i+8 <= len(stack); i += 8 {
			v := binary.LittleEndian.Uint64(stack[i:])
			if v >= 0xffff800008000000 && v < 0xffff80000a000000 {
				addrs = append(addrs, fmt.Sprintf("%016x", v))
			}
		}
		log.Printf("vmm: init stack kernel-addresses: %d", len(addrs))
		for _, a := range addrs {
			log.Printf("vmm:   %s", a)
		}
	} else {
		log.Printf("vmm: init stack outside ram")
	}

	// log_buf: VA 0xffff8000096353f8 -> offset 0x16353f8. The buffer itself is
	// wherever the pointer points (a VA).
	const logBufVA = 0x16353f8
	pa := uint64(0x40080000) + uint64(logBufVA)
	if pa+8 > RamBase+uint64(len(vm.ram)) {
		log.Printf("vmm: log_buf var outside ram")
		return
	}
	ptr := binary.LittleEndian.Uint64(vm.ram[pa-RamBase : pa-RamBase+8])
	log.Printf("vmm: log_buf pointer: 0x%x", ptr)
	if ptr < 0xffff000000000000 || ptr >= 0xffff800010000000 {
		log.Printf("vmm: log_buf pointer invalid: 0x%x", ptr)
		return
	}
	bufPA := uint64(0x40080000) + (ptr - 0xffff800008000000)
	if bufPA < RamBase || bufPA+0x100000 > RamBase+uint64(len(vm.ram)) {
		log.Printf("vmm: log_buf buffer PA 0x%x outside ram", bufPA)
		return
	}
	buf := vm.ram[bufPA-RamBase : bufPA-RamBase+0x100000]
	end := 0
	for i, b := range buf {
		if b == 0 {
			end = i
			break
		}
	}
	if end == 0 {
		log.Printf("vmm: log buffer empty")
		return
	}
	log.Printf("vmm: ---- printk log buffer (%d bytes) ----", end)
	for _, line := range strings.Split(string(buf[:end]), "\n") {
		if len(line) > 0 {
			log.Printf("vmm: | %s", line)
		}
	}
	log.Printf("vmm: ---- end log buffer ----")
}

// dumpPrintkLogs runs early in dumpLogBuffer so the slow RAM scans that
// follow cannot starve it out.
func (vm *VM) dumpPrintkLogs() {
	// static early printk buffer: VA 0xffff8000097d2e80 (b __log_buf)
	{
		const bufVA = 0x97d2e80
		for _, cand := range []uint64{0x40000000, 0x40080000} {
			pa := cand + bufVA
			if pa >= RamBase && pa+0x100000 <= RamBase+uint64(len(vm.ram)) {
				buf := vm.ram[pa-RamBase : pa-RamBase+0x100000]
				end := 0
				for i, b := range buf {
					if b == 0 {
						end = i
						break
					}
				}
				if end > 0 {
					log.Printf("vmm: ---- static __log_buf (phys_offset 0x%x, %d bytes) ----", cand, end)
					for _, line := range strings.Split(string(buf[:end]), "\n") {
						if len(line) > 0 {
							log.Printf("vmm: | %s", line)
						}
					}
					log.Printf("vmm: ---- end ----")
				} else {
					log.Printf("vmm: static __log_buf empty at phys_offset 0x%x", cand)
				}
			}
		}
	}
	// log_buf: VA 0xffff8000096353f8 -> offset 0x16353f8. The buffer itself is
	// wherever the pointer points (a VA).
	const logBufVA = 0x16353f8
	pa := uint64(0x40080000) + uint64(logBufVA)
	if pa+8 > RamBase+uint64(len(vm.ram)) {
		log.Printf("vmm: log_buf var outside ram")
		return
	}
	ptr := binary.LittleEndian.Uint64(vm.ram[pa-RamBase : pa-RamBase+8])
	log.Printf("vmm: log_buf pointer: 0x%x", ptr)
	if ptr < 0xffff000000000000 || ptr >= 0xffff800010000000 {
		log.Printf("vmm: log_buf pointer invalid: 0x%x", ptr)
		return
	}
	bufPA := uint64(0x40080000) + (ptr - 0xffff800008000000)
	if bufPA < RamBase || bufPA+0x100000 > RamBase+uint64(len(vm.ram)) {
		log.Printf("vmm: log_buf buffer PA 0x%x outside ram", bufPA)
		return
	}
	buf := vm.ram[bufPA-RamBase : bufPA-RamBase+0x100000]
	end := 0
	for i, b := range buf {
		if b == 0 {
			end = i
			break
		}
	}
	if end == 0 {
		log.Printf("vmm: log buffer empty")
		return
	}
	log.Printf("vmm: ---- printk log buffer (%d bytes) ----", end)
	for _, line := range strings.Split(string(buf[:end]), "\n") {
		if len(line) > 0 {
			log.Printf("vmm: | %s", line)
		}
	}
	log.Printf("vmm: ---- end log buffer ----")
}

func (vm *VM) cpuID(vcpu uint64) int {
	for i := range vm.vcpus {
		if vm.vcpus[i].handle == vcpu {
			return i
		}
	}
	return -1
}

// vblankStartSec returns how many seconds into boot the display vblank injector
// should begin. Default 40s — by then launchd has brought up backboardd/Spring-
// Board and the ADBE driver has enabled its vblank IRQ (AIC MASK_CLR). Tunable
// via VMM_DISP_VBLANK_START for experimenting with earlier/later bring-up.
func vblankStartSec() time.Duration {
	if s := os.Getenv("VMM_DISP_VBLANK_START"); s != "" {
		if n, e := strconv.ParseUint(s, 0, 32); e == nil {
			return time.Duration(n)
		}
	}
	return 40
}

// guestTime returns the guest's view of the 24MHz counter. In deterministic mode
// (VMM_DETERMINISTIC) it's a monotonic per-exit counter — a reproducible function of
// guest state, so the boot replays identically across runs (kills the GPU Heisenbug).
// Otherwise it's the host-clock-based value.
func (vm *VM) guestTime() uint64 {
	if vm.detMode {
		return vm.detTicks
	}
	return uint64(time.Since(vm.bootTime).Seconds() * 24000000)
}

func (vm *VM) handleExit(vcpu uint64, exit ExitInfo) error {
	// Serialize exit handling across vCPUs: the SoC/diagnostic maps (socLog,
	// socRegs, smcSeen, bsdBT, exitStats, idRegs, ...) are plain maps read+written
	// throughout this path, and with a real second vCPU two goroutines hit them
	// concurrently → Go "concurrent map read and map write" fatal. The vCPUs still
	// execute in parallel inside hv_vcpu_run; only the post-exit VMM bookkeeping is
	// serialized, which also keeps MMIO stub values consistent between cores.
	vm.exitMu.Lock()
	defer vm.exitMu.Unlock()
	vm.aicVcpu = vcpu     // the faithful AIC asserts/deasserts the IRQ line on the current (single-core) vCPU
	if vm.exitRingArmed { // armed by GPU_BLR_PROBE: ring-buffer the last N exit PCs, dumped at the panic
		tpc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		tx30, _ := vcpuGetReg(vcpu, 30)
		vm.exitRingPC[vm.exitRingPos%len(vm.exitRingPC)] = tpc
		vm.exitRingLR[vm.exitRingPos%len(vm.exitRingLR)] = tx30
		vm.exitRingPos++
		// Freeze the ring at the ONSET of the exception/sleh/panic path (so the panic's own console-MMIO
		// storm does not overwrite the pre-fault GPU trajectory). Vectors @0x7150xxx, sleh @0x72aexxx,
		// panic spin @0x7188514.
		if tpc == 0xfffffff007188514 || (tpc >= 0xfffffff007150000 && tpc < 0xfffffff007150800) || (tpc >= 0xfffffff0072ae000 && tpc < 0xfffffff0072af000) {
			vm.exitRingArmed = false
		}
	}
	if vm.detMode && exit.Reason != ExitReasonCanceled {
		// Advance only on GENUINE guest-caused exits (MMIO/trap/HVC/vtimer) — NOT the
		// host-timed sampler/kicker cancels — so the clock is a deterministic function of
		// guest behavior, not host scheduling.
		vm.detTicks += 2400
	}
	if vm.detMode && !vm.cnthctlSet {
		// Trap the guest's CNTVCT_EL0 reads to EL2 (CNTHCTL_EL2.EL1TVCT bit14, FEAT_ECV) so
		// they route through guestTime() -> deterministic. Without this the guest reads the
		// REAL host counter natively (the dominant non-determinism). Also EL1TVT (bit13) to
		// trap the virtual timer regs. Set once per vcpu.
		vm.cnthctlSet = true
		cur, _ := vcpuGetSysReg(vcpu, 0xe708) // CNTHCTL_EL2
		// Trap both time COUNTERS to EL2 so guestTime() drives them deterministically, while leaving the
		// physical TIMER (CNTP_CTL/TVAL/CVAL, EL1PCEN bit1) passing through natively — EL1PCEN must stay 1
		// or XNU's CNTP_CTL_EL0 write faults (the first 0x400 crash). Clear EL1PCTEN (bit0) to trap the
		// physical counter CNTPCT; set EL1TVCT (bit14) to trap the virtual counter CNTVCT. Both land in
		// handleEL2Trap's ec=0x18 case -> guestTime(). (We do NOT set EL1TVT bit13: trapping the virtual
		// timer would need full timer emulation; counter determinism is the dominant effect.)
		nv := (cur &^ uint64(1)) | (1 << 14)
		if err := vcpuSetSysReg(vcpu, 0xe708, nv); err != nil {
			log.Printf("vmm: DETERMINISTIC: set CNTHCTL_EL2 failed (no FEAT_ECV?): %v — counter stays non-deterministic", err)
		} else {
			log.Printf("vmm: DETERMINISTIC: CNTHCTL_EL2 0x%x -> 0x%x (trap CNTPCT+CNTVCT to guestTime)", cur, nv)
		}
	}
	vm.statsMu.Lock()
	vm.exitStats[exit.Reason]++
	vm.statsMu.Unlock()
	_ = exit
	// per-CPU exit histogram (cheap) + a full state snapshot sampled every
	// snapEvery exits so the SIGINT dump has a recent per-CPU picture without
	// adding hv calls / a page walk to every exit (which would dwarf the
	// guest's own work, especially under the UART data-abort flood). Written
	// from this vCPU's own thread only; each index has a single writer.
	if idx := vm.cpuID(vcpu); idx >= 0 && idx < len(vm.cpuSnap) {
		s := &vm.cpuSnap[idx]
		s.exits[exit.Reason&7]++
		if exit.Reason == ExitReasonException {
			s.lastEC = (exit.Syndrome >> 26) & 0x3f
			s.ecHist[s.lastEC&0x3f]++
		}
		// Activity signal for the smart kicker: record the time of every exit
		// that is NOT one of our own cancels. A vCPU parked in WFI/WFE produces
		// only ExitReasonCanceled (from vcpusExit); a genuinely running vCPU
		// produces Exception/Vtimer exits. Tracking last-real-exit lets the
		// monitor tell "running" from "parked" and go fully quiet at idle.
		if exit.Reason != ExitReasonCanceled {
			atomic.StoreInt64(&s.lastRealNano, time.Now().UnixNano())
		}
		s.sampleCtr++
		// PANFIX (every exit, unconditional): the iPhone8,4 (A9) kernelcache has no PAN
		// management in copyio, but the Apple-Silicon host implements FEAT_PAN. Keep
		// SCTLR_EL1.SPAN=1 so exception entry never auto-sets PSTATE.PAN — otherwise the
		// kernel's post-exec user copyin permission-faults forever and launchd never
		// reaches EL0. (The live-PAN clear stays in the sampler for the in-flight case.)
		if vm.xnu && os.Getenv("VMM_XNU_NOPANFIX") == "" {
			if sctlr, err := vcpuGetSysReg(vcpu, 0xc080); err == nil && sctlr&(1<<23) == 0 {
				_ = vcpuSetSysReg(vcpu, 0xc080, sctlr|(1<<23))
			}
		}
		// Post-AMFI frontier: the "Kernel instruction fetch abort" panic (garbage PC
		// jump, likely through an uninitialized/corrupt function pointer). XNU's own
		// panic text gives pc/lr/fp/sp/x0-x28 directly (parsed from the UART stream
		// into vm.ifetchPanicFP — NOT read live off the vcpu: by the time we'd sample,
		// panic()'s own printf has already reused x29/x30 for its own call frame, so
		// live registers reflect the print routine, not the original fault). Walk the
		// frame chain from that parsed fp through guest RAM (memory content is stable
		// across the panic spin, unlike registers) to surface callers above the
		// dump's single (possibly stale) lr.
		if vm.xnu && atomic.CompareAndSwapInt32(&vm.ifetchPanic, 1, 2) {
			ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
			fp := atomic.LoadUint64(&vm.ifetchPanicFP)
			rd := func(va uint64) (uint64, bool) {
				if pa, _, ok := vm.xnuTranslate(ttbr1, va); ok && pa >= xnuRamBase && pa-xnuRamBase+8 <= uint64(len(vm.ram)) {
					return binary.LittleEndian.Uint64(vm.ram[pa-xnuRamBase:]), true
				}
				return 0, false
			}
			var frames []string
			f := fp
			for i := 0; i < 10 && f != 0; i++ {
				nfp, ok1 := rd(f)
				lr2, ok2 := rd(f + 8)
				if !ok1 || !ok2 {
					break
				}
				frames = append(frames, fmt.Sprintf("0x%x", lr2))
				f = nfp
			}
			log.Printf("vmm: IFETCHPANIC parsed-fp=0x%x chain=%s", fp, strings.Join(frames, " -> "))
		}
		// VMM_XNU_CSBT: once the codesign phase begins (UART printed launchd/adhoc),
		// densely capture PCs whenever execution is in the kext region
		// (__PLK_TEXT_EXEC 0x5b04000..0x6d18000) — this pins the AMFI / CoreTrust
		// signature-validation functions that reject launchd's adhoc signature.
		if vm.xnu && os.Getenv("VMM_XNU_CSBT") != "" && atomic.LoadInt32(&vm.csPhase) == 1 {
			pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
			if pc >= 0xfffffff005b04000 && pc < 0xfffffff006d18000 {
				if vm.bsdBT == nil {
					vm.bsdBT = map[uint64]int{}
				}
				key := pc &^ 0xf
				if vm.bsdBT[0xc0000000|key] < 3 {
					vm.bsdBT[0xc0000000|key]++
					lr, _ := vcpuGetReg(vcpu, 30)
					log.Printf("vmm: CSBT pc=0x%x lr=0x%x", pc, lr)
				}
			}
		}
		// VMM_XNU_BSDBT: whenever the currently-running thread's FP chain passes
		// through bsd_init (0x7561xxx), dump the full backtrace. This catches the
		// kernel_bootstrap thread on the (frequent) occasions it is on-CPU inside
		// thread_block / assert_wait re-checking its wait condition, giving a
		// RELIABLE backtrace of the pre-launchd block (PC sampling alone misses a
		// blocked/off-CPU thread). Deduped by chain signature; fires often but
		// cheaply (a short guest page-walk every 8 exits).
		// VMM_XNU_DUMPX=<hex pc>: when parked at that PC (with a spin probe), dump
		// x0..x9 + the vtable method address, to resolve a virtual-call target.
		if vm.xnu {
			if s := os.Getenv("VMM_XNU_DUMPX"); s != "" {
				if want, e := strconv.ParseUint(s, 0, 64); e == nil {
					pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
					if pc == want {
						if vm.bsdBT == nil {
							vm.bsdBT = map[uint64]int{}
						}
						if vm.bsdBT[0xd00+pc] < 2 {
							vm.bsdBT[0xd00+pc]++
							var r [10]uint64
							for i := 0; i < 10; i++ {
								r[i], _ = vcpuGetReg(vcpu, uint32(i))
							}
							x8, _ := vcpuGetReg(vcpu, 8)
							x22, _ := vcpuGetReg(vcpu, 22)
							// read class name via OSMetaClass: obj->vtable... read *obj (vtable), and obj+0x8? Just log obj+method.
							log.Printf("vmm: DUMPX pc=0x%x x0=0x%x x1=0x%x x2=0x%x x3=0x%x x8(method)=0x%x x22=0x%x", pc, r[0], r[1], r[2], r[3], x8, x22)
						}
					}
				}
			}
		}
		// VMM_XNU_MROOT: catch the bsd_init mountroot retry loop tail
		// (0x75611b4..0x75611c8) and log vfs_mountroot's return (x0) plus the
		// dev_t/oflags it produced, to see WHY the mount is rejected.
		if vm.xnu && os.Getenv("VMM_XNU_MROOT") != "" {
			pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
			if pc >= 0xfffffff0075611b4 && pc <= 0xfffffff0075611c8 {
				if vm.bsdBT == nil {
					vm.bsdBT = map[uint64]int{}
				}
				if vm.bsdBT[pc] < 4 {
					vm.bsdBT[pc]++
					x0, _ := vcpuGetReg(vcpu, 0)
					sp, _ := vcpuGetReg(vcpu, 31)
					ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
					var dev, oflags uint64
					if pa, _, ok := vm.xnuTranslate(ttbr1, sp+0xb0); ok && pa >= xnuRamBase {
						oflags = uint64(binary.LittleEndian.Uint32(vm.ram[pa-xnuRamBase:]))
					}
					log.Printf("vmm: MROOT pc=0x%x x0(ret)=0x%x oflags@sp+0xb0=0x%x sp=0x%x dev=0x%x", pc, x0, oflags, sp, dev)
				}
			}
		}
		if vm.xnu && os.Getenv("VMM_XNU_BSDBT") != "" && s.sampleCtr%8 == 1 {
			ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
			fp, _ := vcpuGetReg(vcpu, 29)
			pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
			rd := func(va uint64) (uint64, bool) {
				if pa, _, ok := vm.xnuTranslate(ttbr1, va); ok && pa >= xnuRamBase && pa-xnuRamBase+8 <= uint64(len(vm.ram)) {
					return binary.LittleEndian.Uint64(vm.ram[pa-xnuRamBase:]), true
				}
				return 0, false
			}
			var lrs []uint64
			f := fp
			for i := 0; i < 24 && f != 0; i++ {
				nfp, ok := rd(f)
				lr2, ok2 := rd(f + 8)
				if !ok || !ok2 {
					break
				}
				lrs = append(lrs, lr2)
				f = nfp
			}
			hasBsd := false
			for _, lr := range lrs {
				if (lr >= 0xfffffff007561000 && lr < 0xfffffff007562000) || // bsd_init
					(lr >= 0xfffffff00777a744 && lr < 0xfffffff00777a900) || // 0x777a744 root-service fn
					(lr >= 0xfffffff005b94000 && lr < 0xfffffff005b95000) { // blocking kext method
					hasBsd = true
					break
				}
			}
			if hasBsd {
				if vm.bsdBT == nil {
					vm.bsdBT = map[uint64]int{}
				}
				var sig uint64
				var parts []string
				for _, lr := range lrs {
					sig = sig*1099511628211 ^ lr
					parts = append(parts, fmt.Sprintf("0x%x", lr))
				}
				if vm.bsdBT[sig] < 2 {
					vm.bsdBT[sig]++
					log.Printf("vmm: BSDBT pc=0x%x | %s", pc, strings.Join(parts, " "))
				}
			}
		}
		if s.sampleCtr%256 == 1 {
			pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
			ins, _ := vm.readInstrAt(vcpu, pc)
			esr, _ := vcpuGetSysReg(vcpu, 0xc290)
			x0, _ := vcpuGetReg(vcpu, 0)
			x19, _ := vcpuGetReg(vcpu, 19)
			x20, _ := vcpuGetReg(vcpu, 20)
			cpsrS, _ := vcpuGetReg(vcpu, HV_REG_CPSR)
			log.Printf("vmm: samp pc=0x%x instr=0x%08x cpsr=0x%x(EL%d) esr=0x%x x0=0x%x x19=0x%x x20=0x%x", pc, ins, cpsrS, (cpsrS>>2)&0x3, esr, x0, x19, x20)
			// PANFIX: the iPhone8,4 (A9) kernelcache has NO PAN management in copyio
			// (copyin just validates + bcopy's from user memory), but the Apple-Silicon
			// HOST implements FEAT_PAN. When exception entry auto-sets PSTATE.PAN
			// (SCTLR_EL1.SPAN=0), the kernel's user copyin faults (ec=0x25 perm L3) and
			// loops forever — THE post-exec EL0 wall. Match real-A9 semantics: keep
			// SPAN=1 (no auto-PAN on exception entry) and clear any live PSTATE.PAN /
			// SPSR_EL1.PAN so the in-flight copyin can read launchd's user stack.
			if vm.xnu && os.Getenv("VMM_XNU_NOPANFIX") == "" {
				sctlr, _ := vcpuGetSysReg(vcpu, 0xc080)
				if sctlr&(1<<23) == 0 {
					_ = vcpuSetSysReg(vcpu, 0xc080, sctlr|(1<<23))
				}
				if cpsrS&(1<<22) != 0 {
					_ = vcpuSetReg(vcpu, HV_REG_CPSR, cpsrS&^uint64(1<<22))
				}
				if sp2, err := vcpuGetSysReg(vcpu, 0xc200); err == nil && sp2&(1<<22) != 0 {
					_ = vcpuSetSysReg(vcpu, 0xc200, sp2&^uint64(1<<22))
				}
				if vm.panfixLog < 5 {
					vm.panfixLog++
					log.Printf("vmm: PANFIX pc=0x%x SCTLR=0x%x(SPAN=%d) cpsr=0x%x(PAN=%d) — normalized", pc, sctlr, (sctlr>>23)&1, cpsrS, (cpsrS>>22)&1)
				}
			}
			// macOS-26 MOUNT-FAULT DIAGNOSTIC: catch the guest fresh inside its EL1
			// exception vector (VBAR..VBAR+0x800) so ELR_EL1 is the REAL faulting PC
			// (the halt-detect elr is the stale MD0FIX spin). Dumps fault PC/FAR/ESR.
			// macOS-26 WRITE-GATE FIXER: XNU maps some writable pages RO with its
			// "intended-writable" software bits, relying on its own fault handler to
			// promote them to RW on first write. macOS 26's HV broke that recovery, so
			// the guest panics. We do what vm_fault should: patch the EL1h sync vector
			// (VBAR+0x200) to a spin, and on a same-EL write permission fault flip the
			// leaf PTE to RW and software-ERET to retry the store. Non-write faults are
			// forwarded to XNU's real vector (emulate the saved first insn + step past).
			if vm.xnu && os.Getenv("VMM_XNU_WGFIX") != "" { // default OFF: native arm_fast_fault handles write-gate faults
				// vector is patched to `b .` at LOAD time (xnu.go); here we detect VBAR once
				// and, on each same-EL fault caught at the trampoline, either promote a
				// write-gate RO page to RW + software-ERET, or emulate the 5-insn trampoline
				// (x18=tpidr_el1; [x18+0x188]; [x18+0xb0]; [x18+0x20]; br x18) to forward it.
				if vm.vecBase == 0 {
					if vbar, e := vcpuGetSysReg(vcpu, 0xc600); e == nil && vbar >= 0xffffff8000000000 {
						vm.vecBase = vbar
						ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
						if pa, _, ok := vm.xnuTranslate(ttbr1, vbar+0x200); ok && pa >= xnuRamBase {
							off := pa - xnuRamBase
							cur := binary.LittleEndian.Uint32(vm.ram[off:])
							log.Printf("vmm: WGFIX VBAR=0x%x vec+0x200 IPA=0x%x ram+0x%x cur=0x%08x (load-patch stuck=%v)", vbar, pa, off, cur, cur == 0x14000000)
							if cur != 0x14000000 {
								vm.vecOrig = cur
								binary.LittleEndian.PutUint32(vm.ram[off:], 0x14000000)
								icacheFlush(unsafe.Pointer(&vm.ram[off]), 4)
								log.Printf("vmm: WGFIX re-patched vector at runtime (was 0x%08x)", cur)
							}
						}
					}
				}
				if vm.vecBase != 0 && (pc == vm.vecBase+0x200 || pc == vm.vecBase) {
					esr1, _ := vcpuGetSysReg(vcpu, 0xc290)
					ec1 := (esr1 >> 26) & 0x3f
					dfsc := esr1 & 0x3f
					wnr := (esr1 >> 6) & 1
					elr1, _ := vcpuGetSysReg(vcpu, 0xc201)
					far1, _ := vcpuGetSysReg(vcpu, 0xc300)
					spsr1, _ := vcpuGetSysReg(vcpu, 0xc200)
					ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
					if (ec1 == 0x24 || ec1 == 0x25) && dfsc >= 0x0c && dfsc <= 0x0f && wnr == 1 {
						if pteOff, desc, ok := vm.xnuLeafPTE(ttbr1, far1); ok && desc&(1<<7) != 0 {
							binary.LittleEndian.PutUint64(vm.ram[pteOff:], desc&^uint64(1<<7)) // AP[2]=0 -> RW
							if vm.vecFixN < 40 {
								vm.vecFixN++
								reread := binary.LittleEndian.Uint64(vm.ram[pteOff:])
								x0v, _ := vcpuGetReg(vcpu, 0)
								log.Printf("vmm: WGFIX #%d far=0x%x elr=0x%x desc=0x%x -> reread=0x%x pteOff=0x%x x0=0x%x", vm.vecFixN, far1, elr1, desc, reread, pteOff, x0v)
							}
						}
						_ = vcpuSetReg(vcpu, HV_REG_PC, elr1) // software ERET to the faulting store
						_ = vcpuSetReg(vcpu, HV_REG_CPSR, spsr1)
					} else {
						x18, _ := vcpuGetSysReg(vcpu, 0xc684) // TPIDR_EL1
						good := true
						for _, o := range []uint64{0x188, 0xb0, 0x20} {
							if v, k := vm.readKmem(vcpu, x18+o); k {
								x18 = v
							} else {
								good = false
								break
							}
						}
						if good {
							_ = vcpuSetReg(vcpu, 18, x18)
							_ = vcpuSetReg(vcpu, HV_REG_PC, x18) // jump to XNU real sync handler
						}
						if vm.vecFwdN < 24 {
							vm.vecFwdN++
							log.Printf("vmm: WGFIX fwd#%d vec+0x%x ec=0x%x dfsc=0x%x wnr=%d elr=0x%x far=0x%x -> handler=0x%x", vm.vecFwdN, pc-vm.vecBase, ec1, dfsc, wnr, elr1, far1, x18)
							if far1 < 0x1000 { // NULL-ptr deref: dump the thread whose PCB is NULL
								thr, _ := vcpuGetSysReg(vcpu, 0xc684) // TPIDR_EL1
								sp0, _ := vcpuGetSysReg(vcpu, 0xe208) // SP_EL0
								pcb, _ := vm.readKmem(vcpu, thr+0xf0)
								cpud, _ := vm.readKmem(vcpu, thr+0x188)
								h0, _ := vm.readKmem(vcpu, thr)
								h20, _ := vm.readKmem(vcpu, thr+0x20)
								log.Printf("vmm: PCBDUMP thread=0x%x [+0]=0x%x [+0x20]=0x%x pcb[+0xf0]=0x%x cpud[+0x188]=0x%x sp_el0=0x%x spsr=0x%x", thr, h0, h20, pcb, cpud, sp0, spsr1)
								// probe cpu_data's first fields for the *real* active thread + its kstackptr
								for _, co := range []uint64{0x0, 0x8, 0x10, 0x18, 0x20, 0x28} {
									if cv, k := vm.readKmem(vcpu, cpud+co); k && cv >= 0xfffffff800000000 {
										kp, _ := vm.readKmem(vcpu, cv+0xf0)
										hh, _ := vm.readKmem(vcpu, cv)
										log.Printf("vmm: PCBDUMP cpud[+0x%x]=0x%x kstack[+0xf0]=0x%x hdr[+0]=0x%x", co, cv, kp, hh)
									}
								}
							}
						}
					}
				}
				// PCBSPIN: caught at 0x71512cc (SP_EL0->kstackptr save-block entry) with
				// the ORIGINATING exception's ELR/SPSR/ESR/FAR still intact.
				if vm.vecBase != 0 && pc == vm.vecBase+0x12cc && vm.faultCatchN < 8 {
					vm.faultCatchN++
					elrA, _ := vcpuGetSysReg(vcpu, 0xc201)
					spsrA, _ := vcpuGetSysReg(vcpu, 0xc200)
					esrA, _ := vcpuGetSysReg(vcpu, 0xc290)
					farA, _ := vcpuGetSysReg(vcpu, 0xc300)
					thrA, _ := vcpuGetSysReg(vcpu, 0xc684)
					sp0A, _ := vcpuGetSysReg(vcpu, 0xe208)
					kp, _ := vm.readKmem(vcpu, thrA+0xf0)
					x0A, _ := vcpuGetReg(vcpu, 0)
					x30A, _ := vcpuGetReg(vcpu, 30)
					log.Printf("vmm: PCBSPIN#%d origEXC elr=0x%x spsr=0x%x(EL%d) esr=0x%x(ec=0x%x) far=0x%x thr=0x%x kstack=0x%x sp0=0x%x x0=0x%x x30=0x%x",
						vm.faultCatchN, elrA, spsrA, (spsrA>>2)&3, esrA, (esrA>>26)&0x3f, farA, thrA, kp, sp0A, x0A, x30A)
				}
			}
			// SPINTRACE: the boot wedges spinning in a thread-wait loop at 0x71b46a0
			// (wait while some thread->state==TH_RUN). Capture WHICH thread it waits
			// on, that thread's state/cpu, and the caller (saved LR at [x29+8]).
			if vm.xnu && pc == 0xfffffff0071b46a0 && vm.spinTraceN < 6 {
				vm.spinTraceN++
				x19v, _ := vcpuGetReg(vcpu, 19)  // waited-on thread
				x21v, _ := vcpuGetReg(vcpu, 21)  // (current thread?)
				x29v, _ := vcpuGetReg(vcpu, 29)  // frame ptr
				st, _ := vm.readKmem(vcpu, x19v) // [thread+0] state
				cpud19, _ := vm.readKmem(vcpu, x19v+0x188)
				ret, _ := vm.readKmem(vcpu, x29v+8) // caller return addr
				log.Printf("vmm: SPINTRACE#%d waited-thread=0x%x state=0x%x [+0x188]=0x%x curthr=0x%x caller=0x%x", vm.spinTraceN, x19v, st&0xffffffff, cpud19, x21v, ret)
			}
			// MSGBUF: once the boot has been idle a while, dump the kernel message
			// buffer (readable runs) to see the kernel's own last progress messages.
			if vm.xnu && !vm.msgbufDumped && os.Getenv("VMM_XNU_MSGBUF") != "" && time.Since(vm.bootTime) > 45*time.Second {
				vm.msgbufDumped = true
				// find the banner occurrence with the MOST printable content following it
				// (the live console ring; other copies are static/empty)
				idx := -1
				bestScore := -1
				for s := 0; ; {
					j := bytes.Index(vm.ram[s:], []byte("Darwin Kernel Version"))
					if j < 0 {
						break
					}
					pos := s + j
					end := pos + 0x8000
					if end > len(vm.ram) {
						end = len(vm.ram)
					}
					score := 0
					for _, b := range vm.ram[pos:end] {
						if (b >= 0x20 && b < 0x7f) || b == '\n' {
							score++
						}
					}
					if score > bestScore {
						bestScore = score
						idx = pos
					}
					s = pos + 1
				}
				if idx >= 0 {
					region := vm.ram[idx:]
					if len(region) > 0x40000 {
						region = region[:0x40000]
					}
					// render as newline-separated log lines; stop after a long run of zeros
					var lines []string
					cur := []byte{}
					zeros := 0
					for _, b := range region {
						if b == 0 {
							zeros++
							if zeros > 512 {
								break
							}
							continue
						}
						zeros = 0
						if b == '\n' {
							if len(cur) > 0 {
								lines = append(lines, string(cur))
								cur = cur[:0]
							}
						} else if b >= 0x20 && b < 0x7f {
							cur = append(cur, b)
						} else {
							cur = append(cur, '.')
						}
					}
					if len(cur) > 0 {
						lines = append(lines, string(cur))
					}
					log.Printf("vmm: MSGBUF @ram+0x%x (%d log lines):", idx, len(lines))
					start := 0
					if len(lines) > 80 {
						start = len(lines) - 80
					}
					for _, r := range lines[start:] {
						log.Printf("vmm: MSGBUF | %s", r)
					}
				} else {
					log.Printf("vmm: MSGBUF banner not found in RAM")
				}
			}
			// EXECMAGIC: dump the Mach-O header bytes the guest read for the init program.
			if vm.xnu && pc == 0xfffffff0077c9abc && os.Getenv("VMM_XNU_EXECMAGIC") != "" {
				x23, _ := vcpuGetReg(vcpu, 23)
				b0, _ := vm.readKmem(vcpu, x23)
				// only log when x23 is OUTSIDE the kernelcache image (a heap exec buffer,
				// i.e. an actual execve of a file like launchd), not kext-parse of __PRELINK.
				if x23 >= 0xfffffff008000000 && vm.slehN < 20 {
					vm.slehN++
					var qs []string
					for off := uint64(0); off < 0x40; off += 8 {
						q, _ := vm.readKmem(vcpu, x23+off)
						qs = append(qs, fmt.Sprintf("[%02x]=%016x", off, q))
					}
					log.Printf("vmm: EXECMAGIC hdr@0x%x %v (real: [00]=0100000cfeedfacf [08]=0000000200000000 [10]=00000bd000000013 [18]=0000000000200085 [20]=0000004800000019)", x23, qs)
				}
				_ = vcpuSetReg(vcpu, 8, b0&0xffffffff) // emulate ldr w8,[x23]
				_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff0077c9ac0)
			}
			// PANICWALK: at the panic spin (0x71887d0), frame-walk to find the panic caller.
			if vm.xnu && pc == 0xfffffff0071887d0 && vm.panicLogN < 2 {
				vm.panicLogN++
				fp, _ := vcpuGetReg(vcpu, 29)
				lr, _ := vcpuGetReg(vcpu, 30)
				stk := []string{fmt.Sprintf("lr=0x%x", lr)}
				for i := 0; i < 18 && fp != 0; i++ {
					ret, ok1 := vm.readKmem(vcpu, fp+8)
					nfp, ok2 := vm.readKmem(vcpu, fp)
					if !ok1 || !ok2 {
						break
					}
					stk = append(stk, fmt.Sprintf("0x%x", ret))
					fp = nfp
				}
				log.Printf("vmm: PANICWALK @0x71887d0 caller stack: %v", stk)
			}
			// MRTRACE: capture apfs_vfsop_mountroot's snapshot-lookup result + live-fs gate.
			if vm.xnu && os.Getenv("VMM_XNU_MRTRACE") != "" {
				switch pc {
				case 0xfffffff0067f8da4: // cbz x9, 0x67f8dd0 (mountroot-entry log guard)
					if vm.md0HitN < 5000 {
						vm.md0HitN += 2000
						x9, _ := vcpuGetReg(vcpu, 9)
						log.Printf("vmm: MRTRACE *** apfs_vfsop_mountroot ENTERED *** (x9=0x%x)", x9)
					}
					x9, _ := vcpuGetReg(vcpu, 9)
					if x9 == 0 {
						_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff0067f8dd0)
					} else {
						_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff0067f8da8)
					}
				case 0xfffffff0067fc060: // cbz w24, 0x67fc0b4  (w24 = snapshot-lookup errno)
					w24, _ := vcpuGetReg(vcpu, 24)
					x23, _ := vcpuGetReg(vcpu, 23)
					log.Printf("vmm: MRTRACE snapshot-lookup DONE: w24(errno)=0x%x x23(xid)=0x%x %s", w24&0xffffffff, x23, map[bool]string{true: "-> FOUND path", false: "-> NOT-FOUND path"}[w24&0xffffffff == 0])
					if w24&0xffffffff == 0 {
						_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff0067fc0b4)
					} else {
						_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff0067fc064)
					}
				case 0xfffffff0067fc1b0: // bl 0x687de98 (the "live-fs not allowed on RELEASE" call)
					x0v, _ := vcpuGetReg(vcpu, 0)
					log.Printf("vmm: MRTRACE reached live-fs-not-allowed gate (0x67fc1b0), x0=0x%x — HALTING here", x0v)
					// leave it spinning (b .) so the sampler/halt dump shows we got here
				}
			}
			// APFSTRACE: trace the APFS checkpoint-mount path (emulate the trapped
			// bl/blr + advance so the boot continues; the last one logged = the block).
			if vm.xnu && os.Getenv("VMM_XNU_APFSTRACE") != "" {
				switch pc {
				case 0xfffffff00685b984:
					log.Printf("vmm: APFSTRACE reached 0x685b984 -> bl 0x6819bfc")
					_ = vcpuSetReg(vcpu, 30, 0xfffffff00685b988)
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006819bfc)
				case 0xfffffff00685b998:
					if vm.spinTraceN == 0 {
						vm.spinTraceN = 1
						fp, _ := vcpuGetReg(vcpu, 29)
						lr, _ := vcpuGetReg(vcpu, 30)
						var stk []string
						stk = append(stk, fmt.Sprintf("lr=0x%x", lr))
						for i := 0; i < 16 && fp != 0; i++ {
							ret, ok1 := vm.readKmem(vcpu, fp+8)
							nfp, ok2 := vm.readKmem(vcpu, fp)
							if !ok1 || !ok2 {
								break
							}
							stk = append(stk, fmt.Sprintf("0x%x", ret))
							fp = nfp
						}
						log.Printf("vmm: APFSTRACE checkpoint-read CALL STACK: %v", stk)
					}
					_ = vcpuSetReg(vcpu, 30, 0xfffffff00685b99c)
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff00687d190)
				case 0xfffffff00685b9a4:
					tgt, _ := vm.readKmem(vcpu, 0xfffffff006f5a478) // stub 0x687d1e4 target
					x0v, _ := vcpuGetReg(vcpu, 0)
					log.Printf("vmm: APFSTRACE reached 0x685b9a4 -> bl 0x6819588 (-> stub 0x687d1e4 -> 0x%x) x0=0x%x", tgt, x0v)
					_ = vcpuSetReg(vcpu, 30, 0xfffffff00685b9a8)
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006819588)
				case 0xfffffff00685b9a8:
					x19v, _ := vcpuGetReg(vcpu, 19)
					log.Printf("vmm: APFSTRACE reached 0x685b9a8 (0x6819588 RETURNED) x19=0x%x -> cbz x19,0x685bae0", x19v)
					if x19v == 0 {
						_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff00685bae0)
					} else {
						_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff00685b9ac)
					}
				case 0xfffffff00685b9cc:
					x8v, _ := vcpuGetReg(vcpu, 8)
					log.Printf("vmm: APFSTRACE reached 0x685b9cc -> blr x8=0x%x (the read?)", x8v)
					_ = vcpuSetReg(vcpu, 30, 0xfffffff00685b9d0)
					_ = vcpuSetReg(vcpu, HV_REG_PC, x8v)
				}
			}
			// PANICTRAP: caught spinning at panic() entry — dump the reason string.
			if vm.xnu && pc == 0xfffffff007188514 && vm.panicLogN < 3 {
				vm.panicLogN++
				x0v, _ := vcpuGetReg(vcpu, 0)
				x1v, _ := vcpuGetReg(vcpu, 1)
				x6v, _ := vcpuGetReg(vcpu, 6) // panic() passes caller LR in x6
				lr, _ := vcpuGetReg(vcpu, 30)
				log.Printf("vmm: PANIC fmt=%q (x0=0x%x x1=0x%x caller(x6)=0x%x lr=0x%x)", vm.readKStr(vcpu, x0v, 200), x0v, x1v, x6v, lr)
				// x1 -> packed varargs; dump the first entries as strings/ints
				var argv [16]uint64
				for k := 0; k < 16; k++ {
					av, _ := vm.readKmem(vcpu, x1v+uint64(k*8))
					argv[k] = av
					if k < 8 {
						s := ""
						if av >= 0xfffffff000000000 {
							s = vm.readKStr(vcpu, av, 100)
						}
						log.Printf("vmm: PANIC   arg[%d]=0x%x %q", k, av, s)
					}
				}
				// The exception-panic va_list buffer is argv[0]: [str, pc, lr, saved_state
				// @+0x18, "", x0..]. Read the saved state and dump the crash object's
				// registers + the vtable/field that was garbage.
				buf := argv[0]
				if buf >= 0xfffffff000000000 {
					ss, _ := vm.readKmem(vcpu, buf+0x18)
					cpc, _ := vm.readKmem(vcpu, buf+0x8)
					if ss >= 0xfffffff000000000 {
						x19, _ := vm.readKmem(vcpu, ss+0x8+19*8)
						x0s, _ := vm.readKmem(vcpu, ss+0x8)
						vt19, _ := vm.readKmem(vcpu, x19)
						f2d00, _ := vm.readKmem(vcpu, x19+0x2d00)
						f2cf8, _ := vm.readKmem(vcpu, x19+0x2cf8)
						log.Printf("vmm: PANIC   crashPC=0x%x ss=0x%x x0=0x%x x19=0x%x [x19]=0x%x [x19+0x2cf8]=0x%x [x19+0x2d00]=0x%x", cpc, ss, x0s, x19, vt19, f2cf8, f2d00)
						if vm.exitRingPos > 0 { // dump the last ~96 exit PCs (trajectory into the 0x4 crash; ring frozen at sleh onset)
							n := vm.exitRingPos
							start := n - len(vm.exitRingPC)
							if start < 0 {
								start = 0
							}
							for i := start; i < n; i++ {
								idx := i % len(vm.exitRingPC)
								log.Printf("vmm: PANIC   EXITRING[%d] pc=0x%x lr=0x%x", i-start, vm.exitRingPC[idx], vm.exitRingLR[idx])
							}
						}
						// Full saved-state GPR dump: arm_saved_state64 has x0..x29 at ss+0x8+n*8, then
						// fp=x29, lr=x30 at ss+0x8+30*8, sp at +0xf8, pc at +0x100, cpsr at +0x108.
						// crashPC=0x4 means SOME register (br/blr/ret target) held 0x4 — find which.
						var gpr [32]uint64
						for n := uint64(0); n <= 30; n++ {
							gpr[n], _ = vm.readKmem(vcpu, ss+0x8+n*8)
						}
						// correct arm_saved_state64 tail: fp@+0xf0, lr@+0xf8, sp@+0x100, pc@+0x108, cpsr@+0x110, far@+0x118
						lrv, _ := vm.readKmem(vcpu, ss+0xf8)
						spv, _ := vm.readKmem(vcpu, ss+0x100)
						pcv, _ := vm.readKmem(vcpu, ss+0x108)
						farv, _ := vm.readKmem(vcpu, ss+0x118)
						blr, _ := vm.readKmem(vcpu, buf+0x10) // panic va_list buf[2] = lr reported by the fault
						log.Printf("vmm: PANIC   SS pc=0x%x lr=0x%x sp=0x%x fp=0x%x far=0x%x | panic-lr(buf[2])=0x%x", pcv, lrv, spv, gpr[29], farv, blr)
						// disassemble the call site: the branch that set lr landed at lr, so its instr is lr-4
						if lrv >= 0xfffffff000000000 {
							if iw, ok := vm.readKmem(vcpu, (lrv-4)&^uint64(3)); ok {
								log.Printf("vmm: PANIC   call-site insn @0x%x = 0x%08x (branch that led to pc=0x%x)", lrv-4, uint32(iw), pcv)
							}
						}
						for n := 0; n <= 28; n += 4 {
							log.Printf("vmm: PANIC   SS x%d=0x%x x%d=0x%x x%d=0x%x x%d=0x%x", n, gpr[n], n+1, gpr[n+1], n+2, gpr[n+2], n+3, gpr[n+3])
						}
						// AGX Z_ZERO-zeroing probe: x20 = M (AGXMetaFirmwareG5, Z_ZERO); [M+0x178]
						// must be 0 on A9 (dead PATH B). Scan M[0..0x400] to see if M is wholly
						// un-zeroed (allocator never zeroed it) vs only +0x178 corrupt (targeted).
						x20m, _ := vm.readKmem(vcpu, ss+0x8+20*8)
						o178, _ := vm.readKmem(vcpu, x20m+0x178)
						nz, firstnz := 0, int64(-1)
						for q := uint64(0); q < 0x400; q += 8 {
							if w, _ := vm.readKmem(vcpu, x20m+q); w != 0 {
								nz++
								if firstnz < 0 {
									firstnz = int64(q)
								}
							}
						}
						log.Printf("vmm: PANIC   M(x20)=0x%x [M+0x178]=0x%x  M[0..0x400]=%d/128 words nonzero (first@+0x%x)", x20m, o178, nz, firstnz)
						// Walk the EXACT crash chain at 0x6ced7c4 (blr x8): x0=[M+0x178]=obj;
						// x8=[obj] (C++ vtable); x8=[vtable+0x20] (the virtual method that blr'd to 0x4).
						// This shows which of the three links is the corrupt one.
						if o178 >= 0xfffffff000000000 {
							vtbl, vok := vm.readKmem(vcpu, o178)
							method, mok := vm.readKmem(vcpu, vtbl+0x20)
							log.Printf("vmm: PANIC   AGX-vcall: obj([M+0x178])=0x%x -> [obj]=vtbl=0x%x(ok=%v) -> [vtbl+0x20]=x8=0x%x(ok=%v)  (blr x8 -> 0x4)", o178, vtbl, vok, method, mok)
							// dump the first few vtable slots to see if the whole vtable is garbage or just +0x20
							if vtbl >= 0xfffffff000000000 {
								for so := uint64(0); so <= 0x30; so += 8 {
									mv, _ := vm.readKmem(vcpu, vtbl+so)
									log.Printf("vmm: PANIC     vtbl+0x%02x = 0x%x", so, mv)
								}
							}
						}
						// Translate M -> guest-physical to map it against the VMM's load layout
						// (is M's page in a VMM-loaded region the loader dirtied, or pure heap?).
						ttbr1pa, _ := vcpuGetSysReg(vcpu, 0xc101)
						if mpa, _, mok := vm.xnuTranslate(ttbr1pa, x20m); mok {
							log.Printf("vmm: PANIC   M phys=0x%x (off into ram=0x%x) xnuRamBase=0x%x ramSize=0x%x", mpa, mpa-xnuRamBase, uint64(xnuRamBase), uint64(len(vm.ram)))
						}
					}
				}
				// PASSIVE Heisenbug probe (non-perturbing): the store captured accel+0x3f0's
				// physical (gpuAccelPhys) + clean value. At the crash, read that physical
				// DIRECTLY from host RAM + RE-TRANSLATE the same VA at crash-time. Clean phys +
				// garbage read => TRANSLATION DRIFT (VA now maps elsewhere); changed phys =>
				// a real clobber the watchpoints missed.
				if vm.gpuAccelPhys != 0 {
					ttx, _ := vcpuGetSysReg(vcpu, 0xc101)
					var physNow uint64
					if off := vm.gpuAccelPhys - xnuRamBase; off+8 <= uint64(len(vm.ram)) {
						physNow = binary.LittleEndian.Uint64(vm.ram[off : off+8])
					}
					reX, _, rok := vm.xnuTranslate(ttx, vm.gpuAccelVA)
					verdict := "<< PHYS CHANGED => real clobber at this physical"
					if physNow == vm.gpuAccelClean {
						verdict = "<< PHYS STILL CLEAN => translation drift (VA now maps elsewhere)"
					}
					log.Printf("vmm: PANIC   HEISEN accel+0x3f0 VA 0x%x storePhys=0x%x clean=0x%x vm.ram[storePhys]=0x%x reXlate@crash=0x%x(ok=%v) %s",
						vm.gpuAccelVA, vm.gpuAccelPhys, vm.gpuAccelClean, physNow, reX, rok, verdict)
				}
				// fp-walk to recover the panic call path (who computed the bad value)
				fp, _ := vcpuGetReg(vcpu, 29)
				for k := 0; k < 12 && fp >= 0xfffffff000000000; k++ {
					ret, ok := vm.readKmem(vcpu, fp+8)
					nxt, ok2 := vm.readKmem(vcpu, fp)
					if !ok || !ok2 {
						break
					}
					log.Printf("vmm: PANIC   frame[%d] ret=0x%x", k, ret)
					if nxt <= fp {
						break
					}
					fp = nxt
				}
			}
			// VARDISK md1: at IOFindBSDRoot's md0-mdevadd return (spin-patched to b . at
			// 0x7779bc4), inject a SECOND mdevadd(-1, xnuVarDiskIPA>>12, xnuVarDiskPages, 0)
			// to create /dev/md1 from the mapped var.raw. Two-phase FSM: (0) save x0-x30,
			// set the mdevadd args + LR back to the spin, jump to mdevadd (0x72f971c);
			// (1) on return, restore x0-x30, restore the original insn at 0x7779bc4, and
			// continue IOFindBSDRoot as if md0's mdevadd had just returned (now md1 exists).
			if vm.xnu && xnuVarDiskIPA != 0 && pc == 0xfffffff007779bc4 {
				if vm.md1State == 0 {
					for i := 0; i < 31; i++ {
						vm.md1SaveRegs[i], _ = vcpuGetReg(vcpu, uint32(i))
					}
					// md0's mdBase (mdev[0]@0x7838ef0 +0) is a KERNEL-VA page, not a physical
					// page — the md driver reads via mdBase<<12 as a KVA. var.raw is physmap-
					// contiguous right after the rootfs, so its KVA page = md0.mdBase +
					// (xnuVarDiskIPA - xnuRootfsIPA)>>12. (Passing the raw IPA page made md1
					// read invalid memory.)
					mdev0base, _ := vm.readKmem(vcpu, 0xfffffff007838ef0)
					deltaPages := (xnuVarDiskIPA - uint64(xnuRootfsIPA)) >> 12
					md1base := mdev0base + deltaPages
					_ = vcpuSetReg(vcpu, 0, ^uint64(0)) // devid = -1 (auto-assign -> md1)
					_ = vcpuSetReg(vcpu, 1, md1base)    // KVA page of var.raw (physmap-contiguous)
					_ = vcpuSetReg(vcpu, 2, xnuVarDiskPages)
					_ = vcpuSetReg(vcpu, 3, 0)
					_ = vcpuSetReg(vcpu, 30, 0xfffffff007779bc4)        // LR -> the spin (re-trap on return)
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff0072f971c) // mdevadd
					vm.md1State = 1
					log.Printf("vmm: MD1 injecting mdevadd(-1, kva-page=0x%x [md0base=0x%x +delta=0x%x], 0x%x, 0) for /var md1", md1base, mdev0base, deltaPages, xnuVarDiskPages)
				} else if vm.md1State == 1 {
					dev, _ := vcpuGetReg(vcpu, 0)
					for i := 0; i < 31; i++ {
						_ = vcpuSetReg(vcpu, uint32(i), vm.md1SaveRegs[i])
					}
					binary.LittleEndian.PutUint32(vm.ram[vaOff(0xfffffff007779bc4):], xnuVarDiskOrigInsn)
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff007779bc4)
					vm.md1State = 2
					log.Printf("vmm: MD1 mdevadd returned dev=0x%x; restored regs+insn, continuing IOFindBSDRoot", dev)
					// DIAG: dump mdev[0] and mdev[1] (base 0x7838ef0, 0x30/entry: +0=base,+8=size,+0x14=dev).
					for m := uint64(0); m <= 1; m++ {
						b := 0xfffffff007838ef0 + m*0x30
						mb, _ := vm.readKmem(vcpu, b)
						ms, _ := vm.readKmem(vcpu, b+8)
						md, _ := vm.readKmem(vcpu, b+0x10)
						log.Printf("vmm: MD1 mdev[%d]@0x%x base=0x%x size=0x%x [+0x10]=0x%x", m, b, mb, ms, md)
					}
				}
			}
			// VARDISK mount: piggyback the REASONCAP spin (b . at 0x7624a40, first hit when a
			// daemon crashes -> / is already mounted so /private/var exists). Inject
			// kernel_mount("hfs", NULL, NULL, "/private/var", &hfs_mount_args{fspec="/dev/md1"},
			// 0x30, 0, 0, vfs_context_kernel) — all KERNEL pointers, no copyin (RE-verified).
			// Args + strings staged on the current thread's kernel stack below a lowered SP;
			// ctx pointer at [SP] (kernel_mount reads it via [x29+0x10]==[entry_sp]). After the
			// mount returns, restore + fall through to REASONCAP so this crash proceeds; the
			// crashing daemon's next respawn then sees a writable /var.
			// DBG: mount_common VFS_MOUNT dispatch (0x73297cc mov x0,x19; ldp x1,x2,[sp,#0x68]).
			// Read the device/data stack slots + mp fields, then emulate mov x0,x19 + advance.
			if vm.xnu && pc == 0xfffffff0073297cc {
				sp, _ := vcpuGetSysReg(vcpu, 0xc208)
				x19, _ := vcpuGetReg(vcpu, 19)
				s60, _ := vm.readKmem(vcpu, sp+0x60)
				s68, _ := vm.readKmem(vcpu, sp+0x68)
				s70, _ := vm.readKmem(vcpu, sp+0x70)
				mpDev, _ := vm.readKmem(vcpu, x19+0x38)
				log.Printf("vmm: HFSDBG VFS_MOUNT mp=0x%x [sp+0x60]=0x%x [sp+0x68]devvp=0x%x [sp+0x70]data=0x%x mp+0x38=0x%x (mountState=%d)", x19, s60, s68, s70, mpDev, vm.mountState)
				_ = vcpuSetReg(vcpu, 0, x19)
				_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff0073297d0)
			}
			// DBG: hfs_mount entry — see if our mount reaches it + its args. Emulate the
			// entry `sub sp,sp,#0xb0` and advance.
			if vm.xnu && pc == 0xfffffff006c4f970 {
				x0, _ := vcpuGetReg(vcpu, 0)
				x1, _ := vcpuGetReg(vcpu, 1)
				x2, _ := vcpuGetReg(vcpu, 2)
				sp, _ := vcpuGetSysReg(vcpu, 0xc208)
				// mount_common drops our fresh-md1 devvp before the VFS_MOUNT dispatch
				// ([sp+0x68]=0), so hfs_mount arrives with devvp=0. Force our resolved md1
				// devvp back into x1 for our mount.
				if vm.mountState == 4 && x1 == 0 && vm.mountDevvp != 0 {
					_ = vcpuSetReg(vcpu, 1, vm.mountDevvp)
					log.Printf("vmm: HFSDBG hfs_mount ENTRY FORCING devvp x1=0 -> 0x%x", vm.mountDevvp)
					x1 = vm.mountDevvp
				}
				log.Printf("vmm: HFSDBG hfs_mount ENTRY mp=0x%x devvp=0x%x data=0x%x (mountState=%d)", x0, x1, x2, vm.mountState)
				_ = vcpuSetSysReg(vcpu, 0xc208, sp-0xb0)
				_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006c4f974)
			}
			// DBG: mdevadd's block devfs_make_node(dev, chr, uid, gid, perm, "md%d", minor).
			// Emulate the bl (LR=+4, PC=devfs_make_node 0x7356958) after logging dev + vararg.
			if vm.xnu && pc == 0xfffffff0072f98a0 {
				dev, _ := vcpuGetReg(vcpu, 0)
				sp, _ := vcpuGetSysReg(vcpu, 0xc208)
				minor, _ := vm.readKmem(vcpu, sp)
				log.Printf("vmm: HFSDBG mdevadd devfs_make_node dev=0x%x name-minor=%d (md1State=%d)", dev, minor, vm.md1State)
				_ = vcpuSetReg(vcpu, 30, 0xfffffff0072f98a4)
				_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff007356958)
			}
			// DBG: hfs_mountfs geometry/VHB bisect (VMM_XNU_HFSDBG).
			if vm.xnu && pc == 0xfffffff006c550f8 { // after DKIOCGETBLOCKCOUNT
				r0, _ := vcpuGetReg(vcpu, 0)
				fp, _ := vcpuGetReg(vcpu, 29)
				cnt, _ := vm.readKmem(vcpu, fp-0x68)
				dv, _ := vcpuGetReg(vcpu, 23) // devvp used by hfs_mountfs
				si, _ := vm.readKmem(vcpu, dv+0x78)
				rdev1, _ := vm.readKmem(vcpu, si+0x10)
				rdev2, _ := vm.readKmem(vcpu, si+0x18)
				log.Printf("vmm: HFSDBG devvp=0x%x specinfo=0x%x si+0x10=0x%x si+0x18=0x%x (md0=0x3000000 md1=0x3000001)", dv, si, rdev1, rdev2)
				log.Printf("vmm: HFSDBG DKIOCGETBLOCKCOUNT ret=%d blockcount=0x%x", int32(uint32(r0)), cnt)
				if uint32(r0) == 0 {
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006c55214)
				} else {
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006c550fc)
				}
			}
			if vm.xnu && pc == 0xfffffff006c55318 { // after VHB read (0x6c6ca60)
				r0, _ := vcpuGetReg(vcpu, 0)
				log.Printf("vmm: HFSDBG VHB-read(0x6c6ca60) ret=%d (0=ok)", int32(uint32(r0)))
				if uint32(r0) == 0 {
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006c5533c)
				} else {
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006c5532c)
				}
			}
			// DBG: hfs_mountfs return capture (VMM_XNU_HFSDBG spins 0x6c4fa1c).
			if vm.xnu && pc == 0xfffffff006c4fa1c {
				r0, _ := vcpuGetReg(vcpu, 0)
				log.Printf("vmm: HFSDBG hfs_mountfs returned x0=%d (0x%x)", int32(uint32(r0)), r0)
				if uint32(r0) == 0 {
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006c4fb50) // cbz taken
				} else {
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006c4fa20) // fall through
				}
			}
			mountBusy := false
			if vm.xnu && xnuVarDiskIPA != 0 && pc == 0xfffffff007624a40 && vm.mountState < 5 {
				if vm.mountState == 0 {
					// Phase-mdev: create md1 LATE (devfs mounted => /dev/md1 -> minor 1).
					// Save regs/SP (restored in the final phase), then inject
					// mdevadd(-1, var.raw KVA page, pages, 0). md1 base must be a KERNEL-VA
					// page (md driver reads mdBase<<12 as a KVA); var.raw is physmap-contiguous
					// after the rootfs, so its KVA = md0.mdBase(@0x7838ef0) + rootfs-page-delta.
					for i := 0; i < 31; i++ {
						vm.mountSaveRegs[i], _ = vcpuGetReg(vcpu, uint32(i))
					}
					sp0, _ := vcpuGetSysReg(vcpu, 0xc208)
					vm.mountSaveSP = sp0
					mdev0base, _ := vm.readKmem(vcpu, 0xfffffff007838ef0)
					deltaPages := (xnuVarDiskIPA - uint64(xnuRootfsIPA)) >> 12
					md1base := mdev0base + deltaPages
					_ = vcpuSetReg(vcpu, 0, ^uint64(0)) // devid=-1 (auto -> md1)
					_ = vcpuSetReg(vcpu, 1, md1base)    // var.raw KVA page
					_ = vcpuSetReg(vcpu, 2, xnuVarDiskPages)
					_ = vcpuSetReg(vcpu, 3, 0)
					_ = vcpuSetReg(vcpu, 30, 0xfffffff007624a40)        // LR -> spin (re-trap)
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff0072f971c) // mdevadd
					vm.mountState = 1
					mountBusy = true
					log.Printf("vmm: MOUNT phase-mdev mdevadd(-1, kva=0x%x, 0x%x, 0) [md0base=0x%x delta=0x%x]", md1base, xnuVarDiskPages, mdev0base, deltaPages)
				} else if vm.mountState == 1 {
					dev, _ := vcpuGetReg(vcpu, 0)
					log.Printf("vmm: MOUNT phase-mdev mdevadd returned dev=0x%x", dev)
					sp := vm.mountSaveSP
					// DIAG: ctx global content + current thread (namei uses ctx->vc_thread, else
					// current thread; a null vc_thread -> the crashing daemon's proc).
					ctxT, _ := vm.readKmem(vcpu, 0xfffffff0070ff300)
					ctxC, _ := vm.readKmem(vcpu, 0xfffffff0070ff308)
					curT, _ := vcpuGetSysReg(vcpu, 0xc684) // TPIDR_EL1 = current thread
					log.Printf("vmm: MOUNT diag ctx@0x70ff300 vc_thread=0x%x vc_ucred=0x%x curThread=0x%x", ctxT, ctxC, curT)
					spn := (sp - 0x80) &^ uint64(0xf)
					vm.writeKmem(vcpu, spn, 0xfffffff0070ff300, 8)      // [sp]   = vfs_context_kernel
					vm.writeKmem(vcpu, spn+0x08, 0, 8)                  // vp_out (vnode_lookup writes the resolved vnode here)
					vm.writeKmem(vcpu, spn+0x10, 0x736668, 8)           // "hfs\0"
					vm.writeKmem(vcpu, spn+0x20, 0x657461766972702f, 8) // "/private"
					vm.writeKmem(vcpu, spn+0x28, 0x7261762f, 8)         // "/var\0"
					vm.writeKmem(vcpu, spn+0x30, 0x31646d2f7665642f, 8) // "/dev/md1"
					vm.writeKmem(vcpu, spn+0x38, 0, 8)                  // "/dev/md1" null term
					vm.writeKmem(vcpu, spn+0x40, spn+0x30, 8)           // hfs_mount_args.fspec -> "/dev/md1"
					vm.writeKmem(vcpu, spn+0x48, 0, 8)
					vm.writeKmem(vcpu, spn+0x50, 0, 8)
					vm.writeKmem(vcpu, spn+0x58, 0, 8)
					vm.writeKmem(vcpu, spn+0x60, 0, 8)
					vm.writeKmem(vcpu, spn+0x68, 0, 8)
					rbCtx, _ := vm.readKmem(vcpu, spn)
					rbHfs, _ := vm.readKmem(vcpu, spn+0x10)
					rbPath, _ := vm.readKmem(vcpu, spn+0x20)
					rbFspecStruct, _ := vm.readKmem(vcpu, spn+0x40)
					rbDev, _ := vm.readKmem(vcpu, spn+0x30)
					log.Printf("vmm: MOUNT scratch rb [sp]=0x%x hfs=0x%x path=0x%x args.fspec=0x%x dev=0x%x (want fspec=0x%x)", rbCtx, rbHfs, rbPath, rbFspecStruct, rbDev, spn+0x30)
					// mount_common's kernel-mount path (0x7328d80+) takes the DEVICE vnode from
					// pvp (x1), stored at [sp+0x60] then reloaded at 0x7328e58 into the mount
					// worker 0x730c320. Passing pvp=0 => NULL devvp => EFAULT(14) in hfs_mount.
					// So phase0 must resolve /dev/md1 to a vnode and pass it as pvp.
					// _vnode_lookup("/dev/md1", 0, &vp_out, ctx).
					_ = vcpuSetReg(vcpu, 0, spn+0x30)                   // path "/dev/md1"
					_ = vcpuSetReg(vcpu, 1, 0)                          // flags
					_ = vcpuSetReg(vcpu, 2, spn+0x08)                   // &vp_out
					_ = vcpuSetReg(vcpu, 3, 0xfffffff0070ff300)         // ctx = vfs_context_kernel
					_ = vcpuSetReg(vcpu, 30, 0xfffffff007624a40)        // LR -> REASONCAP spin (re-trap)
					_ = vcpuSetSysReg(vcpu, 0xc208, spn)                // SP_EL1 = lowered sp
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff007321970) // vnode_lookup
					vm.mountState = 2
					mountBusy = true
					log.Printf("vmm: MOUNT phase0 vnode_lookup(/dev/md1) sp=0x%x", spn)
				} else if vm.mountState == 2 {
					// Got devvp for /dev/md1. Save it, then resolve the mountpoint /private/var.
					res, _ := vcpuGetReg(vcpu, 0)
					spn := (vm.mountSaveSP - 0x80) &^ uint64(0xf)
					devvp, _ := vm.readKmem(vcpu, spn+0x08)
					si, _ := vm.readKmem(vcpu, devvp+0x78)
					rdev, _ := vm.readKmem(vcpu, si+0x18)
					log.Printf("vmm: MOUNT phase1 vnode_lookup(/dev/md1) ret=%d devvp=0x%x si_rdev=0x%x (md0=0x3000000 md1=0x3000001)", int32(uint32(res)), devvp, rdev)
					if res == 0 && devvp != 0 {
						vm.writeKmem(vcpu, spn+0x50, devvp, 8) // stash devvp (pvp)
						vm.writeKmem(vcpu, spn+0x08, 0, 8)     // clear vp_out for reuse
						_ = vcpuSetReg(vcpu, 0, spn+0x20)      // path "/private/var"
						_ = vcpuSetReg(vcpu, 1, 0)             // flags
						_ = vcpuSetReg(vcpu, 2, spn+0x08)      // &vp_out
						_ = vcpuSetReg(vcpu, 3, 0xfffffff0070ff300)
						_ = vcpuSetReg(vcpu, 30, 0xfffffff007624a40)
						_ = vcpuSetSysReg(vcpu, 0xc208, spn)
						_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff007321970) // vnode_lookup
						vm.mountState = 3
						mountBusy = true
						log.Printf("vmm: MOUNT phase1 -> vnode_lookup(/private/var)")
					} else {
						for i := 0; i < 31; i++ {
							_ = vcpuSetReg(vcpu, uint32(i), vm.mountSaveRegs[i])
						}
						_ = vcpuSetSysReg(vcpu, 0xc208, vm.mountSaveSP)
						vm.mountState = 5
						log.Printf("vmm: MOUNT vnode_lookup(/dev/md1) FAILED (%d); aborting", int32(uint32(res)))
					}
				} else if vm.mountState == 3 {
					// Got mountpoint vp. Fire kernel_mount(hfs, pvp=devvp, vp, ...).
					res, _ := vcpuGetReg(vcpu, 0)
					spn := (vm.mountSaveSP - 0x80) &^ uint64(0xf)
					vp, _ := vm.readKmem(vcpu, spn+0x08)
					devvp, _ := vm.readKmem(vcpu, spn+0x50)
					log.Printf("vmm: MOUNT phase2 vnode_lookup(/private/var) ret=%d vp=0x%x devvp=0x%x", int32(uint32(res)), vp, devvp)
					if res == 0 && vp != 0 {
						// (copyin gate 0x73290f8 is patched COLD at boot in xnu.go so HFS is
						// treated as native-args; our kernel hfs_mount_args reach hfs_mount.)
						vm.mountDevvp = devvp             // stash for the hfs_mount-entry devvp force
						_ = vcpuSetReg(vcpu, 0, spn+0x10) // fstype "hfs"
						_ = vcpuSetReg(vcpu, 1, devvp)    // pvp = /dev/md1 device vnode
						_ = vcpuSetReg(vcpu, 2, vp)       // vp = pre-resolved /private/var
						_ = vcpuSetReg(vcpu, 3, spn+0x20) // path (mntonname / getattr)
						_ = vcpuSetReg(vcpu, 4, spn+0x40) // data = hfs_mount_args (native, used directly)
						_ = vcpuSetReg(vcpu, 5, 0x30)     // datalen = sizeof(hfs_mount_args)
						_ = vcpuSetReg(vcpu, 6, 0)        // MNT flags (0 = RW)
						_ = vcpuSetReg(vcpu, 7, 0x80)     // kern_flags bit7: pass VFC gate, non-ioctl path
						_ = vcpuSetReg(vcpu, 30, 0xfffffff007624a40)
						_ = vcpuSetSysReg(vcpu, 0xc208, spn)
						_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff007328a34) // kernel_mount
						vm.mountState = 4
						mountBusy = true
						log.Printf("vmm: MOUNT phase2 -> kernel_mount(hfs, dev=0x%x -> /private/var vp=0x%x)", devvp, vp)
					} else {
						for i := 0; i < 31; i++ {
							_ = vcpuSetReg(vcpu, uint32(i), vm.mountSaveRegs[i])
						}
						_ = vcpuSetSysReg(vcpu, 0xc208, vm.mountSaveSP)
						vm.mountState = 5
						log.Printf("vmm: MOUNT vnode_lookup(/private/var) FAILED (%d); aborting", int32(uint32(res)))
					}
				} else if vm.mountState == 4 {
					res, _ := vcpuGetReg(vcpu, 0)
					for i := 0; i < 31; i++ {
						_ = vcpuSetReg(vcpu, uint32(i), vm.mountSaveRegs[i])
					}
					_ = vcpuSetSysReg(vcpu, 0xc208, vm.mountSaveSP)
					vm.mountState = 5
					log.Printf("vmm: MOUNT kernel_mount(dev,vp) returned %d (0=success); REASONCAP will emulate+advance", int32(uint32(res)))
					// DIAG: walk the vfsconf list (*0x77e87d0; +8=name, +0x30=next, +0x40=flags)
					// to find the "hfs" entry, then dump its struct so vfc_vfsops -> hfs_mount
					// can be identified (to patch hfs_mount's arg copyin/copyinstr next).
					e, _ := vm.readKmem(vcpu, 0xfffffff0077e87d0)
					for hop := 0; e != 0 && hop < 40; hop++ {
						nm0, _ := vm.readKmem(vcpu, e+8)
						// "hfs\0" little-endian in the first 4 bytes = 0x00736668
						if uint32(nm0) == 0x00736668 {
							log.Printf("vmm: HFSVFC entry=0x%x name0=0x%x", e, nm0)
							for off := uint64(0); off <= 0x48; off += 8 {
								fv, _ := vm.readKmem(vcpu, e+off)
								log.Printf("vmm: HFSVFC  +0x%02x = 0x%016x", off, fv)
							}
							vfsops, _ := vm.readKmem(vcpu, e) // vfc_vfsops at +0x00 (guess)
							op0, _ := vm.readKmem(vcpu, vfsops)
							log.Printf("vmm: HFSVFC vfc_vfsops=0x%x vfsops[0]=0x%x (=hfs_mount?)", vfsops, op0)
							break
						}
						e, _ = vm.readKmem(vcpu, e+0x30)
					}
				}
			}
			// REASONCAP: caught at _os_reason_create entry. Log namespace/code/caller —
			// the crash CATEGORY (codesign=1, jetsam, sandbox, dyld, exec, DP, ...) and
			// the caller subsystem — then emulate the trapped `stp x20,x19,[sp,#-0x20]!`
			// (word 0xa9be4ff4) and advance to +4 so the reason is created normally.
			if !mountBusy && vm.xnu && pc == 0xfffffff007624a40 && vm.reasonCapN < 60 {
				vm.reasonCapN++
				ns, _ := vcpuGetReg(vcpu, 0)
				code, _ := vcpuGetReg(vcpu, 1)
				lr, _ := vcpuGetReg(vcpu, 30)
				x19, _ := vcpuGetReg(vcpu, 19)
				x20, _ := vcpuGetReg(vcpu, 20)
				if sp, e := vcpuGetSysReg(vcpu, 0xc208); e == nil { // SP_EL1
					nsp := sp - 0x20
					vm.writeKmem(vcpu, nsp, x20, 8)
					vm.writeKmem(vcpu, nsp+8, x19, 8)
					_ = vcpuSetSysReg(vcpu, 0xc208, nsp)
				}
				_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff007624a44)
				log.Printf("vmm: REASONCAP os_reason_create namespace=%d code=0x%x caller=0x%x", uint32(ns), code, lr)
				// OPTION B: for a SIGTRAP (namespace SIGNAL=2, signal 5) dump the crashing
				// thread's USERSPACE state — the brk PC/LR and, crucially, any register that
				// is a userspace pointer to the daemon's error string (translated via TTBR0).
				// Names the exact failing precondition with no symbolication. The user
				// arm_saved_state (hdr@+0, x_i@+0x8+i*8, sp@+0x100, pc@+0x108) is found
				// empirically by scanning the current thread's fields for a saved-state whose
				// pc is a userspace address.
				if uint32(ns) == 2 && code == 5 && vm.reasonCapN <= 3 {
					thread, _ := vcpuGetSysReg(vcpu, 0xc684) // TPIDR_EL1
					ttbr0, _ := vcpuGetSysReg(vcpu, 0xc100)
					// a real userspace CODE address (binary/shared-cache), NOT the 0x100000000 constant
					isCode := func(a uint64) bool { return a > 0x100000000 && a < 0x280000000 }
					isUser := func(a uint64) bool { return a >= 0x100000000 && a < 0x800000000 }
					readUsr := func(va uint64, n int) string {
						var b []byte
						for len(b) < n {
							pa, ok := vm.xnuTranslateUser(ttbr0, va)
							if !ok || pa < xnuRamBase || pa-xnuRamBase >= uint64(len(vm.ram)) {
								break
							}
							c := vm.ram[pa-xnuRamBase]
							if c < 0x20 || c >= 0x7f {
								break
							}
							b = append(b, c)
							va++
						}
						return string(b)
					}
					dumpCode := func(va uint64, label string) {
						var ins []uint32
						for k := uint64(0); k < 20; k++ {
							pa, ok := vm.xnuTranslateUser(ttbr0, (va-0x20)+k*4)
							if !ok || pa < xnuRamBase || pa-xnuRamBase+4 > uint64(len(vm.ram)) {
								ins = append(ins, 0xdeaddead)
								continue
							}
							ins = append(ins, binary.LittleEndian.Uint32(vm.ram[pa-xnuRamBase:]))
						}
						log.Printf("vmm: REASONCAP-USR   code@%s(0x%x-0x20): %08x", label, va, ins)
					}
					log.Printf("vmm: REASONCAP-USR thr=0x%x ttbr0=0x%x", thread, ttbr0)
					dumps := 0
					for off := uint64(0x0); off <= 0x800 && dumps < 2; off += 8 {
						ss, ok := vm.readKmem(vcpu, thread+off)
						if !ok || ss < 0xfffffff200000000 || ss >= 0xfffffffe00000000 {
							continue
						}
						// a saved state has a userspace CODE addr in its pc slot (0xf8/0x100/0x108)
						a0, _ := vm.readKmem(vcpu, ss+0xf8)
						a1, _ := vm.readKmem(vcpu, ss+0x100)
						a2, _ := vm.readKmem(vcpu, ss+0x108)
						if !(isCode(a0) || isCode(a1) || isCode(a2)) {
							continue
						}
						dumps++
						// raw context window 0xe0..0x118 (fp/lr/sp/pc/cpsr region)
						var w [9]uint64
						for i := range w {
							w[i], _ = vm.readKmem(vcpu, ss+0xe0+uint64(i)*8)
						}
						log.Printf("vmm: REASONCAP-USR ss@thr+0x%x raw[0xe0..0x120]= %#x %#x %#x %#x %#x %#x %#x %#x %#x", off, w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8])
						// registers x0..x28 at +0x8+i*8 (x20 often holds the crash-log message)
						var xr [29]uint64
						for i := range xr {
							xr[i], _ = vm.readKmem(vcpu, ss+0x8+uint64(i)*8)
						}
						log.Printf("vmm: REASONCAP-USR   x0-5= %#x %#x %#x %#x %#x %#x", xr[0], xr[1], xr[2], xr[3], xr[4], xr[5])
						log.Printf("vmm: REASONCAP-USR   x6-11= %#x %#x %#x %#x %#x %#x", xr[6], xr[7], xr[8], xr[9], xr[10], xr[11])
						// string-translate every userspace-looking value in regs + raw window
						for i, xv := range xr {
							if isUser(xv) {
								if s := readUsr(xv, 100); len(s) >= 3 {
									log.Printf("vmm: REASONCAP-USR   x%d=0x%x -> %q", i, xv, s)
								}
							}
						}
						dumpCode(w[3], "lr") // raw window: w[3]=ss+0xf8=lr
						dumpCode(w[5], "pc") // w[5]=ss+0x108=pc
					}
				}
			}
			// MMIOSPIN: a driver spins waiting for a status field to match a target.
			// Capture the register IPA + target so we can identify the device/poll.
			// SLEHFAULT: catch the kernel synchronous-exception handler with the
			// arm_saved_state (x0) so we can log the FAULTING pc/far/esr — to locate
			// the NULL-deref (far=0x63) that panics the storage/mount path.
			if vm.xnu && pc == 0xfffffff0072a6d24 && os.Getenv("VMM_XNU_SLEHTRAP") != "" {
				x0v, _ := vcpuGetReg(vcpu, 0)
				fpc, _ := vm.readKmem(vcpu, x0v+0x108)  // saved pc
				ffar, _ := vm.readKmem(vcpu, x0v+0x118) // far
				fesr, _ := vm.readKmem(vcpu, x0v+0x120) // esr
				ec := (fesr >> 26) & 0x3f
				if vm.slehN < 12 && (ec == 0x22 || ec == 0x24 || ec == 0x25 || ec == 0x21) {
					vm.slehN++
					x30, _ := vm.readKmem(vcpu, x0v+0xf8)     // lr
					x19, _ := vm.readKmem(vcpu, x0v+0x8+19*8) // saved x19 (the crash object)
					vt, _ := vm.readKmem(vcpu, x19)           // its vtable ptr
					m, _ := vm.readKmem(vcpu, vt+0x6c0)       // the method
					h0, _ := vm.readKmem(vcpu, x19)           // header word
					log.Printf("vmm: SLEHFAULT ec=0x%x pc=0x%x far=0x%x lr=0x%x | x19=0x%x [x19]=0x%x vt[0x6c0]=0x%x hdr=0x%x", ec, fpc, ffar, x30, x19, vt, m, h0)
				}
				// emulate the spun `sub sp,sp,#0x70` and step past so boot continues
				if sp, e := vcpuGetSysReg(vcpu, 0xc208); e == nil {
					_ = vcpuSetSysReg(vcpu, 0xc208, sp-0x70)
				}
				_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff0072a6d28)
			}
			// DMAOFF: the 0x667cexx loop writes str [x11, w14] where w14=w13*w24+.. .
			// If w14 is large, x11+w14 overshoots the device mapping into kernel memory
			// (corruption). Capture w13/w14/x11 and flag out-of-range writes.
			if vm.xnu && pc == 0xfffffff00667cdfc && vm.slehN < 30 {
				w14, _ := vcpuGetReg(vcpu, 14)
				x10v, _ := vcpuGetReg(vcpu, 10)
				x11v, _ := vcpuGetReg(vcpu, 11)
				w14m := w14 & 0xffffffff
				dst := x11v + w14m
				oob := w14m > 0x100000 // > 1MB past the device base is surely off-device
				if oob && vm.slehN < 12 {
					vm.slehN++
					ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
					ipaBase, _, _ := vm.xnuTranslate(ttbr1, x11v)
					ipaDst, _, okD := vm.xnuTranslate(ttbr1, dst)
					isDev := ipaDst >= 0x200000000 && ipaDst < 0x300000000
					log.Printf("vmm: DMAOFF w14=0x%x x11=0x%x(ipa 0x%x) dst=0x%x -> ipaDst=0x%x ok=%v isDevMMIO=%v [x10=0x%x]", w14m, x11v, ipaBase, dst, ipaDst, okD, isDev, x10v)
				}
			}
			// EL0 PROBE: a sample taken while the core is at EL0 (cpsr M[3:0]==0) is
			// genuine userspace (dyld/launchd) execution. With readInstrAt fixed to
			// use xnuTranslate, its PC now disassembles. Log it distinctly with the
			// TTBR0-resolved instruction + LR/SP so we can see WHERE userspace is
			// (and whether it is looping pre-syscall) rather than lumping it into the
			// EL1 idle noise. Capped so a busy userspace can't flood the log.
			if vm.xnu && cpsrS&0xf == 0 && vm.xnuEL0Samps < 200 {
				vm.xnuEL0Samps++
				lr, _ := vcpuGetReg(vcpu, 30)
				sp, _ := vcpuGetSysReg(vcpu, 0xc208) // SP_EL0
				log.Printf("vmm: EL0SAMP #%d pc=0x%x instr=0x%08x lr=0x%x sp_el0=0x%x x0=0x%x x19=0x%x", vm.xnuEL0Samps, pc, ins, lr, sp, x0, x19)
			}
			// MD0FIX: the guest is spun (b .) at dev_init's block-count log so we can
			// repair XNU's 32-bit truncation of the md0 memory-disk size. x19 =
			// dev_handle; find the field holding the truncated 512-byte block count and
			// rewrite it to the true 64-bit count, then emulate the spun adrp
			// (x0=0xfffffff0058a6000) and step to the next instruction so dev_init
			// finishes with the correct size and APFS can mount the full 7.4GB device.
			// DEVINITRET: capture dev_init's return value at its caller. If it's 0,
			// the md0 media-publish is skipped (cbz w0,0x685b914) -> md0 never becomes
			// the boot device and bsd_init waits forever.
			if vm.xnu && pc == 0xfffffff006792c00 && os.Getenv("VMM_XNU_DEVGEO") != "" {
				w8, _ := vcpuGetReg(vcpu, 8)
				w9, _ := vcpuGetReg(vcpu, 9)
				x19, _ := vcpuGetReg(vcpu, 19)
				bc, _ := vm.readKmem(vcpu, x19+0x500)
				o4c8, _ := vm.readKmem(vcpu, x19+0x4c8)
				if vm.md0HitN < 900 {
					vm.md0HitN += 500
					log.Printf("vmm: DEVGEO w8=0x%x w9=0x%x blockcount[+0x500]=0x%x backing[+0x4c8]=0x%x", w8&0xffffffff, w9&0xffffffff, bc, o4c8)
				}
				if w8&0xffffffff == 0 {
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006792c78)
				} else if os.Getenv("VMM_XNU_DEVGEO_FORCE") != "" {
					// force flags bit 4 set so the tbz at 0x6792c04 takes the normal path
					_ = vcpuSetReg(vcpu, 9, (w9&0xffffffff)|0x10)
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006792c04)
				} else {
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006792c04)
				}
			}
			if vm.xnu && pc == 0xfffffff00685b8e0 && os.Getenv("VMM_XNU_DEVINITRET") != "" {
				w0v, _ := vcpuGetReg(vcpu, 0)
				if vm.md0HitN < 1000 {
					log.Printf("vmm: DEVINITRET dev_init returned w0=0x%x (0 => media publish SKIPPED)", w0v&0xffffffff)
					vm.md0HitN += 1000
				}
				// emulate `cbz w0, 0x685b914` + step past the b. patch
				if w0v&0xffffffff == 0 {
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff00685b914)
				} else {
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff00685b8e4)
				}
			}
			if vm.xnu && xnuRootfsBlocks != 0 && pc == 0xfffffff006792bc0 {
				x19, _ := vcpuGetReg(vcpu, 19)
				if x19 >= 0xfffffff000000000 && !vm.md0BackDumped {
					// Unconditional one-shot: find the memory-disk BACKING VA (a ptr in
					// the device object that translates to the ramdisk IPA base) and
					// measure how far its mapping extends. Fires regardless of the block
					// count (the getBlockCount override makes bc0 full).
					vm.md0BackDumped = true
					// Recursively walk the device object graph (up to 3 pointer levels)
					// and report every field holding a truncated (0xba600000) or full
					// (0x1ba600000) md0 byte-size, or the truncated/full 512-block count
					// (0x5d3000/0xdd3000). This pins _mediaSize wherever the read's cap
					// reads it, with the pointer path to reach it for a targeted patch.
					trunc := xnuRootfsBytes & 0xffffffff
					full := xnuRootfsBytes
					tb, fb := trunc/512, full/512
					seen := map[uint64]bool{}
					var walk func(path string, base uint64, depth int)
					walk = func(path string, base uint64, depth int) {
						if depth > 3 || seen[base] {
							return
						}
						seen[base] = true
						for off := uint64(0); off <= 0x600; off += 8 {
							v, ok := vm.readKmem(vcpu, base+off)
							if !ok {
								continue
							}
							switch v {
							case trunc, full, tb, fb:
								log.Printf("vmm: MD0SZ %s+0x%x = 0x%x <<SIZE", path, off, v)
							}
							if v >= 0xfffffff000000000 && v < 0xfffffffe00000000 && depth < 3 {
								walk(fmt.Sprintf("%s+0x%x->", path, off), v, depth+1)
							}
						}
					}
					walk("dev", x19, 0)
					// Patch the truncated _mediaSize (dev+0x0->+0x38->+0x48->+0x30) to the
					// full byte size NOW, at dev_init — before apfs mounts md0 and caches
					// the size. The read-time sweep was too late (the mount already cached
					// the 3.13GB value). Follow the pointer chain and widen it.
					if p1, o1 := vm.readKmem(vcpu, x19+0x0); o1 {
						if p2, o2 := vm.readKmem(vcpu, p1+0x38); o2 {
							if p3, o3 := vm.readKmem(vcpu, p2+0x48); o3 {
								// Log the class vtable of the object holding _mediaSize
								// (and its parents) so we can find the read method that
								// loads +0x30 with a 32-bit ldr (the real truncation).
								vt3, _ := vm.readKmem(vcpu, p3)
								vt2, _ := vm.readKmem(vcpu, p2)
								log.Printf("vmm: MD0SZ mediaObj p3=0x%x vtable=0x%x; p2=0x%x vtable=0x%x; mediaSize@p3+0x30", p3, vt3, p2, vt2)
								if cur, oc := vm.readKmem(vcpu, p3+0x30); oc && cur == trunc {
									vm.md0SizeVA = p3 + 0x30 // for the hardware watchpoint (find the 32-bit load)
									vm.writeKmem(vcpu, p3+0x30, full, 8)
									log.Printf("vmm: MD0SZ patched _mediaSize @0x%x: 0x%x -> 0x%x (before mount); watch VA set", p3+0x30, cur, full)
									// Arm the read-watchpoint NOW (at dev_init, before mount) so
									// the mount's caching load of the size traps to us — that is
									// the truncating 32-bit load. Arming at the read was too late
									// (the read uses a cache).
									if !vm.md0WatchArmed {
										vm.md0WatchArmed = true
										watchVA := vm.md0SizeVA
										if os.Getenv("VMM_XNU_WPTEST") != "" {
											watchVA = x19 // functionality test: [x19]=vtable, read on every virtual call
										}
										_ = vcpuSetSysReg(vcpu, 0x8084, 0) // OSLAR_EL1=0
										if e := vcpuSetSysReg(vcpu, 0x8006, watchVA&^uint64(0x7)); e != nil {
											log.Printf("vmm: MD0WATCH DBGWVR0 set failed: %v", e)
										}
										if e := vcpuSetSysReg(vcpu, 0x8007, 0x1fef); e != nil {
											log.Printf("vmm: MD0WATCH DBGWCR0 set failed: %v", e)
										}
										if md, e := vcpuGetSysReg(vcpu, 0x8012); e == nil {
											_ = vcpuSetSysReg(vcpu, 0x8012, md|(1<<15))
										}
										log.Printf("vmm: MD0WATCH armed at dev_init on _mediaSize VA 0x%x", vm.md0SizeVA)
									}
								}
							}
						}
					}
				}
				if x19 >= 0xfffffff000000000 {
					bc0, _ := vm.readKmem(vcpu, x19+0x500) // md0's truncated 512-block count
					if bc0 > 0 && bc0 < xnuRootfsBlocks {
						truncBytes := bc0 * 512
						// Use the EXACT image size (not the reconstructed one): the memory
						// disk's block count is rounded up, so bc0*512|4GB over-reports md0
						// by up to ~576KB, which makes APFS read the backup NXSB PAST the
						// end of the file (garbage != "NXSB" => EFTYPE). xnuRootfsBytes is
						// the true file size.
						fullBytes := xnuRootfsBytes
						fullBlocks := xnuRootfsBlocks
						isKptr := func(v uint64) bool { return v >= 0xfffffff000000000 && v < 0xfffffffe00000000 }
						patchObj := func(base, lo, hi uint64) int {
							n := 0
							for off := lo; off <= hi; off += 4 {
								v, ok := vm.readKmem(vcpu, base+off)
								if !ok {
									continue
								}
								if v == truncBytes {
									vm.writeKmem(vcpu, base+off, fullBytes, 8)
									n++
								} else if v == bc0 {
									vm.writeKmem(vcpu, base+off, fullBlocks, 8)
									n++
								}
							}
							return n
						}
						if !vm.md0FixDumped {
							vm.md0FixDumped = true
							log.Printf("vmm: MD0FIX dev_handle=0x%x bc0=%d truncBytes=0x%x fullBytes=0x%x fullBlocks=%d", x19, bc0, truncBytes, fullBytes, fullBlocks)
							// Dump the memory-disk vtable + getBlockCount/getBlockSize
							// methods (dev_init calls [[x19+0x4c8]+8] to get the count) so
							// we can disassemble the concrete impl and find the >4GB
							// truncation at its source. Also scan x19 for any field
							// holding the truncated byte-size (0xba600000).
							vt, _ := vm.readKmem(vcpu, x19+0x4c8)
							m8, _ := vm.readKmem(vcpu, vt+0x8)
							m10, _ := vm.readKmem(vcpu, vt+0x10)
							log.Printf("vmm: MD0FIX vtable@0x%x getBlockCount=[vt+8]=0x%x [vt+0x10]=0x%x", vt, m8, m10)
							// Find the memory-disk BACKING VA: a pointer in the device
							// object (or 1-level deep) that translates to the ramdisk IPA
							// base (0x7084000000). Then measure how far its mapping
							// extends — that is the real cap on md0 reads.
							ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
							inRD := func(pa uint64) bool { return pa >= 0x7084000000 && pa < 0x7084000000+0x2000 }
							check := func(name string, base uint64) {
								for off := uint64(0); off <= 0x600; off += 8 {
									v, ok := vm.readKmem(vcpu, base+off)
									if !ok || v < 0xfffffff000000000 {
										continue
									}
									if pa, _, o := vm.xnuTranslate(ttbr1, v); o && inRD(pa) {
										_, _, oTr := vm.xnuTranslate(ttbr1, v+0xba500000)  // ~ truncated end
										pL, _, oL := vm.xnuTranslate(ttbr1, v+0x1b8ef9000) // launchd offset
										log.Printf("vmm: MD0FIX BACKING %s+0x%x=0x%x -> ramdisk IPA 0x%x; +3.09GB mapped=%v; +launchd(7.4GB) mapped=%v (IPA 0x%x)", name, off, v, pa, oTr, oL, pL)
									}
								}
							}
							check("dev", x19)
							for off := uint64(0); off <= 0x520; off += 8 {
								if pp, ok := vm.readKmem(vcpu, x19+off); ok && pp >= 0xfffffff000000000 {
									check(fmt.Sprintf("dev+0x%x->", off), pp)
								}
							}
							for off := uint64(0x480); off <= 0x520; off += 8 {
								v, _ := vm.readKmem(vcpu, x19+off)
								if v == truncBytes || v == fullBytes || v == bc0 || v == fullBlocks || v&0xffffffff == truncBytes {
									log.Printf("vmm: MD0FIX  x19+0x%x = 0x%x %s", off, v, map[bool]string{true: "<<SIZE-like"}[true])
								}
							}
						}
						np := patchObj(x19, 0x40, 0x600)
						if os.Getenv("VMM_XNU_MD0FIX_NARROW") == "" {
							for off := uint64(0x40); off <= 0x520; off += 8 {
								if pp, _ := vm.readKmem(vcpu, x19+off); isKptr(pp) {
									np += patchObj(pp, 0x0, 0x220)
								}
							}
						}
						if np > 0 {
							vm.md0FixDone++
							if vm.md0FixDone <= 8 {
								log.Printf("vmm: MD0FIX patched %d truncated field(s) -> full (fullBlocks=%d)", np, fullBlocks)
							}
						}
					}
				}
				vm.md0HitN++
				if vm.md0HitN <= 4 || vm.md0HitN%25 == 0 {
					x29v, _ := vcpuGetReg(vcpu, 29)
					var chain []uint64
					fp := x29v
					for k := 0; k < 6 && fp >= 0xfffffff000000000; k++ {
						r, ok := vm.readKmem(vcpu, fp+8)
						n, ok2 := vm.readKmem(vcpu, fp)
						if !ok || !ok2 || n <= fp {
							break
						}
						chain = append(chain, r)
						fp = n
					}
					log.Printf("vmm: MD0FIX hit#%d dev_init caller-chain=%x", vm.md0HitN, chain)
				}
				_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006792bc4) // cbz x0 not-taken (x0!=0): fall through past the spin
			}
			// READDBG: poll the cluster_read cave's scratch. When the cave records an
			// EINVAL(22) return it stamps 0xCAFE at scratch+0x38; dump the saved args
			// (ubc, uio, filesize, flags, inode-flags, retval) and clear the marker.
			// READDBG: spin at the two w19-setters (mov x19,x0). When x0==EINVAL(22)
			// (the failing read), dump the read state (x0..x3 usually gone by here, but
			// x19/x20=inode/x22 area survive); then emulate mov x19,x0 and step past.
			if vm.xnu && pc == 0xfffffff0067ceb40 {
				x0v, _ := vcpuGetReg(vcpu, 0) // ubc/vnode
				x1v, _ := vcpuGetReg(vcpu, 1) // uio
				x2v, _ := vcpuGetReg(vcpu, 2) // filesize
				x3v, _ := vcpuGetReg(vcpu, 3) // flags
				// MD0SIZEFIX: md0's read-time byte-size is truncated to 32 bits
				// (7.42GB -> 0xba600000 / 3.13GB), so any file-data read past 3.13GB
				// (e.g. launchd at 7.1GB) is rejected. The dev_init MD0FIX only fixed
				// the dev_handle's block count; the read bounds-check uses a stored
				// byte-size elsewhere. Just before the first big file read, sweep guest
				// RAM for the exact truncated 8-byte value and widen it to the true
				// size. Exact-value + 8-byte alignment makes false positives negligible.
				if xnuRootfsBytes > 0xffffffff && x2v == 0x6ef80 && !vm.md0SizeScanned {
					vm.md0SizeScanned = true
					// Widen every 8-byte-aligned occurrence of a 32-bit-truncated md0
					// size in guest RAM. Cover BOTH the byte-size and its 512-byte and
					// 4096-byte block-count forms — the read-time bounds check may use
					// any of them. Exact value + 8-byte alignment => negligible false hits.
					type pair struct {
						name        string
						trunc, full uint64
					}
					fullBytes := xnuRootfsBytes
					truncBytes := fullBytes & 0xffffffff // driver narrows BYTES to 32 bits, then derives counts
					pairs := []pair{
						{"byteSize", truncBytes, fullBytes},
						{"blocks512", truncBytes / 512, fullBytes / 512},
						{"blocks4096", truncBytes / 4096, fullBytes / 4096},
					}
					for _, p := range pairs {
						if p.trunc == p.full || p.trunc == 0 {
							continue // no truncation for this form
						}
						var tb, fb [8]byte
						binary.LittleEndian.PutUint64(tb[:], p.trunc)
						binary.LittleEndian.PutUint64(fb[:], p.full)
						n := 0
						var firstIPA uint64
						for off := 0; off+8 <= len(vm.ram); off += 8 {
							if vm.ram[off] == tb[0] && vm.ram[off+1] == tb[1] && vm.ram[off+2] == tb[2] &&
								vm.ram[off+3] == tb[3] && vm.ram[off+4] == tb[4] && vm.ram[off+5] == tb[5] &&
								vm.ram[off+6] == tb[6] && vm.ram[off+7] == tb[7] {
								if n == 0 {
									firstIPA = RamBase + uint64(off)
								}
								copy(vm.ram[off:off+8], fb[:])
								n++
							}
						}
						log.Printf("vmm: MD0SIZEFIX[%s] patched %d occ of 0x%x -> 0x%x (first IPA 0x%x)", p.name, n, p.trunc, p.full, firstIPA)
					}
					// OVERWRITE CHECK: is launchd's data (container offset 0x1b8ef9000,
					// i.e. beyond the 3.13GB truncated md0 reservation) still intact in
					// the ramdisk mmap, or has the guest zeroed it by using the region as
					// general RAM? Magic 0xfeedfacf => intact; else overwritten.
					const launchdOff = 0x1b8ef9000
					if xnuRootfsMem != nil && launchdOff+16 <= len(xnuRootfsMem) {
						m := binary.LittleEndian.Uint32(xnuRootfsMem[launchdOff:])
						log.Printf("vmm: RAMDISKCHK launchd@0x%x magic=0x%08x %s (first16=%x)", uint64(launchdOff), m,
							map[bool]string{true: "INTACT", false: "OVERWRITTEN by guest (truncated reservation!)"}[m == 0xfeedfacf],
							xnuRootfsMem[launchdOff:launchdOff+16])
					}
				}
				// Arm a hardware READ-watchpoint on md0's _mediaSize (VA captured at
				// dev_init) so the instruction that loads it to cap the read traps to us
				// with its PC — pinning the exact 32-bit `ldr w` to patch. Encodings:
				// DBGWVR0_EL1=0x8006, DBGWCR0_EL1=0x8007, OSLAR_EL1=0x8084, MDSCR=0x8012.
				if vm.md0SizeVA != 0 && !vm.md0WatchArmed && x2v == 0x6ef80 {
					vm.md0WatchArmed = true
					_ = vcpuSetSysReg(vcpu, 0x8084, 0) // OSLAR_EL1=0 (unlock debug)
					if e := vcpuSetSysReg(vcpu, 0x8006, vm.md0SizeVA&^uint64(0x7)); e != nil {
						log.Printf("vmm: MD0WATCH DBGWVR0 set failed: %v", e)
					}
					if e := vcpuSetSysReg(vcpu, 0x8007, 0x1fef); e != nil { // E|PAC(EL1&0)|LSC=load|BAS=0xff
						log.Printf("vmm: MD0WATCH DBGWCR0 set failed: %v", e)
					}
					if md, e := vcpuGetSysReg(vcpu, 0x8012); e == nil {
						_ = vcpuSetSysReg(vcpu, 0x8012, md|(1<<15)) // MDSCR_EL1.MDE
					}
					log.Printf("vmm: MD0WATCH armed read-watchpoint on _mediaSize VA 0x%x (dblword 0x%x)", vm.md0SizeVA, vm.md0SizeVA&^uint64(0x7))
				}
				cacheServed := false
				if vm.rdAll < 250 { // broad: every cluster_read call (file, offset, segflg, len)
					vm.rdAll++
					sf, _ := vm.readKmem(vcpu, x1v+0x20)
					of, _ := vm.readKmem(vcpu, x1v+0x18)
					il, _ := vm.readKmem(vcpu, x1v+0x40)
					log.Printf("vmm: RDALL#%d proc=%s filesize=0x%x off=0x%x segflg=%d ivlen=0x%x", vm.rdAll, vm.currentProcName(vcpu), x2v, of, sf, il)
				}
				// BUFDUMP: for the launchd read (filesize 0x6ef80, UIO_SYSSPACE, off 0),
				// capture the destination kernel buffer (iov_base = *(*(uio+0)+0)) so we
				// can dump what the guest actually read at the return (0x67ceb48).
				if os.Getenv("VMM_XNU_BUFDUMP") != "" && x2v == 0x6ef80 && vm.rdBufVA == 0 {
					if sf, ok := vm.readKmem(vcpu, x1v+0x20); ok && sf == 2 { // UIO_SYSSPACE
						if of, ok2 := vm.readKmem(vcpu, x1v+0x18); ok2 && of == 0 {
							if iovs, ok3 := vm.readKmem(vcpu, x1v+0x0); ok3 {
								if ivb, ok4 := vm.readKmem(vcpu, iovs+0x0); ok4 {
									vm.rdBufVA = ivb
									log.Printf("vmm: BUFDUMP launchd read: iov_base=0x%x (iovs=0x%x) — will dump buffer after read", ivb, iovs)
								}
							}
						}
					}
				}
				// CRCSTEP: single-step ONLY the failing launchd read (filesize 0x6ef80)
				// to pin the exact instruction where cluster_read's w0 becomes EINVAL(22).
				// Arm on entry and let the REAL cluster_read run (do not serve), so the
				// reject is observed. Disarmed in the step handler once EINVAL is caught.
				if vm.crcFile != nil && x2v == 0x6ef80 && !vm.crcStep {
					vm.crcStep = true
					if err := vcpuSetSysReg(vcpu, 0x8012, 1); err == nil {
						if cpsr, e := vcpuGetReg(vcpu, HV_REG_CPSR); e == nil {
							_ = vcpuSetReg(vcpu, HV_REG_CPSR, cpsr|(1<<21))
						}
					}
					log.Printf("vmm: CRCSTEP ARMED at cluster_read entry (filesize=0x%x uio=0x%x pc=0x%x) — single-stepping to find EINVAL origin", x2v, x1v, pc)
				}
				// VMM-SIDE CACHE SERVE: XNU cluster_read EINVALs on the large UIO_SYSSPACE
				// (kernel-buffer) reads of the dyld cache tail. Service such reads of that
				// file (matched by size) directly: fill the buffer, advance the uio, return 0.
				serveData := vm.cacheServe
				if vm.serveFiles != nil {
					if d, ok := vm.serveFiles[x2v]; ok {
						serveData = d
					}
				}
				if serveData != nil && x2v == uint64(len(serveData)) && vm.crcFile == nil {
					if segflg, ok := vm.readKmem(vcpu, x1v+0x20); ok && segflg == 2 { // UIO_SYSSPACE
						off, _ := vm.readKmem(vcpu, x1v+0x18)
						ivbase, _ := vm.readKmem(vcpu, x1v+0x38)
						ivlen, _ := vm.readKmem(vcpu, x1v+0x40)
						resid, _ := vm.readKmem(vcpu, x1v+0x28)
						sz := uint64(len(serveData))
						if off <= sz && ivlen > 0 {
							n := ivlen
							if off+n > sz {
								n = sz - off
							}
							if vm.writeKmemBuf(vcpu, ivbase, serveData[off:off+n]) {
								a1 := vm.writeKmem(vcpu, x1v+0x18, off+n, 8)
								a2 := vm.writeKmem(vcpu, x1v+0x28, resid-n, 8)
								a3 := vm.writeKmem(vcpu, x1v+0x38, ivbase+n, 8)
								a4 := vm.writeKmem(vcpu, x1v+0x40, ivlen-n, 8)
								if ivlen-n == 0 {
									vm.writeKmem(vcpu, x1v+0x30, 0, 8)
								}
								_ = vcpuSetReg(vcpu, 0, 0)
								_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff0067ceb48)
								if vm.cacheServeCount < 40 {
									vm.cacheServeCount++
									log.Printf("vmm: CACHESERVE #%d uio=0x%x off=0x%x len=0x%x -> buf=0x%x advOK=%v,%v,%v,%v", vm.cacheServeCount, x1v, off, n, ivbase, a1, a2, a3, a4)
									// One-shot FP backtrace: read#8 is called from the F_ADDFILESIGS
									// fcntl handler down through vn_rdwr. Walk x29 to find that handler
									// (the frame in the fcntl/kern_descrip range) so we can patch it.
									fp, _ := vcpuGetReg(vcpu, 29)
									var bt []string
									for k := 0; k < 24 && fp >= 0xfffffff000000000; k++ {
										nfp, ok1 := vm.readKmem(vcpu, fp)
										lr, ok2 := vm.readKmem(vcpu, fp+8)
										if !ok1 || !ok2 {
											break
										}
										bt = append(bt, fmt.Sprintf("0x%x", lr))
										fp = nfp
									}
									log.Printf("vmm: CACHESERVE read#8 backtrace (LRs): %s", strings.Join(bt, " <- "))
								}
								cacheServed = true
							}
							if !cacheServed {
								log.Printf("vmm: CACHESERVE writeKmemBuf FAILED off=0x%x len=0x%x buf=0x%x", off, n, ivbase)
							}
						}
					}
				}
				if !cacheServed && x2v == 541868032 && vm.readDbgCtr < 12 { // the main dyld cache reads
					iovs, _ := vm.readKmem(vcpu, x1v+0x0)
					iovBase, _ := vm.readKmem(vcpu, iovs+0x0)
					iovLen, _ := vm.readKmem(vcpu, iovs+0x8)
					uoff, _ := vm.readKmem(vcpu, x1v+0x18)
					vm.readDbgLastOff = uoff
					log.Printf("vmm: READDBG cluster_read#%d.CALL vp=0x%x uio=0x%x filesize=0x%x flags=0x%x offset=0x%x iov_base=0x%x iov_len=0x%x",
						vm.readDbgCtr, x0v, x1v, x2v, x3v, uoff, iovBase, iovLen)
					if uoff == 0x200c0000 && !vm.md0FixDumped2 { // the failing read — scan for the sizes
						vm.md0FixDumped2 = true
						// full uio layout so we can advance it during VMM-side emulation
						iovsp, _ := vm.readKmem(vcpu, x1v+0x0)
						for i := 0; i < 8; i++ {
							v, _ := vm.readKmem(vcpu, x1v+uint64(i*8))
							log.Printf("vmm: READDBG uio+0x%02x = 0x%x", i*8, v)
						}
						for i := 0; i < 3; i++ {
							v, _ := vm.readKmem(vcpu, iovsp+uint64(i*8))
							log.Printf("vmm: READDBG iov+0x%02x = 0x%x", i*8, v)
						}
						// scan vnode (x0) and apfs inode (x20) for 0x200c0000 (mapping end)
						// vs 0x204c4000 (file EOF) — whichever field cluster_read trips on.
						scan := func(name string, base uint64, n int) {
							for i := 0; i < n; i++ {
								if v, ok := vm.readKmem(vcpu, base+uint64(i*8)); ok && (v == 0x200c0000 || v == 0x204c4000 || v == 0x204c4000/0x4000 || v&0xffffffff == 0x200c0000 || v&0xffffffff == 0x204c4000) {
									log.Printf("vmm: READDBG %s+0x%x = 0x%x %s", name, i*8, v, map[uint64]string{0x200c0000: "<<MAPPING-END", 0x204c4000: "<<FILE-EOF"}[v&0xffffffff])
								}
							}
						}
						scan("vnode", x0v, 40)
						scan("inode", func() uint64 { v, _ := vcpuGetReg(vcpu, 20); return v }(), 80)
						// also follow vnode->v_ubcinfo (common offsets) and scan it
						for _, uo := range []uint64{0x78, 0x80, 0x88, 0x90, 0x98, 0xa0} {
							if ubc, ok := vm.readKmem(vcpu, x0v+uo); ok && ubc > 0xfffffff000000000 && ubc < 0xfffffffe00000000 {
								scan(fmt.Sprintf("ubc(vp+0x%x)", uo), ubc, 24)
							}
						}
					}
				}
				// TEST FIX: the apfs inode carries a stale 0x200c0000 (mapping end) at
				// +0x18/+0x198 while the real EOF (+0x180) is 0x204c4000. If the blockmap
				// uses +0x18 as the readable size, reads past it EINVAL. Patch it to EOF.
				if !cacheServed && x2v == 541868032 && os.Getenv("VMM_XNU_INODEFIX") != "" {
					x20v, _ := vcpuGetReg(vcpu, 20)
					if v, ok := vm.readKmem(vcpu, x20v+0x18); ok && v == 0x200c0000 {
						vm.writeKmem(vcpu, x20v+0x18, 0x204c4000, 8)
					}
					if v, ok := vm.readKmem(vcpu, x20v+0x198); ok && v == 0x200c0000 {
						vm.writeKmem(vcpu, x20v+0x198, 0x204c4000, 8)
					}
				}
				if !cacheServed {
					_ = vcpuSetReg(vcpu, 30, 0xfffffff0067ceb44)
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff00687d8d4)
				}
			}
			if vm.xnu && (pc&0x3fff) == 0x2c48 && vm.dyldReasonN < 4 { // EL0 dyld spin at 0x16c48 (cache-reject)
				if cpsr, _ := vcpuGetReg(vcpu, HV_REG_CPSR); (cpsr & 0xf) == 0 { // EL0t
					x9, _ := vcpuGetReg(vcpu, 9)
					dyldBase := pc - 0x16c48
					roff := x9 - dyldBase
					names := map[uint64]string{0x4d713: "different platform", 0x4d741: "mappings invalid", 0x4d768: "data mapping was expected", 0x4d7b8: "code sig size invalid", 0x4d83c: "mappings overlap", 0x4d88c: "code sig registration failed", 0x4d8c0: "code sig does not cover entire file", 0x4d921: "first page not valid"}
					if nm, ok := names[roff]; ok || (roff > 0x4d000 && roff < 0x4e000) {
						vm.dyldReasonN++
						log.Printf("vmm: DYLDREASON cache NOT loaded: reason_off=0x%x %q (x9=0x%x dyldBase=0x%x)", roff, nm, x9, dyldBase)
					}
				}
			}
			// VMM-side runtime dyld cache-accept patch (reproducible; no container/dyld edit).
			// The dyld cache-map routine calls fcntl(F_ADDFILESIGS_RETURN) to register the
			// cache's code signature; in this hardware-less VMM that fcntl returns -1, so dyld
			// rejects with "code signature registration for shared cache failed" and unmaps the
			// cache. Since cs_enforcement is OFF, the cache's RX mmap succeeds without a
			// registered signature, so we force dyld past the post-fcntl checks:
			//   dyld off 0x29714  b.eq 0x29734 (reject on fcntl==-1)      -> NOP
			//   dyld off 0x29724  b.hs 0x2974c (accept-if-covers)         -> b 0x2974c (always)
			// When dyld is running (EL0), scan guest RAM for the 16-byte post-fcntl pattern
			// (0x29710: cmn w0,#1; b.eq; ldr x8,[sp,#0xa0]; ldr x9,[sp,#0x100]) and patch it
			// in place before dyld executes 0x29724.
			if vm.xnu && !vm.dyldPatched && os.Getenv("VMM_XNU_NO_DYLDPATCH") == "" {
				if cpsr, _ := vcpuGetReg(vcpu, HV_REG_CPSR); (cpsr & 0xf) == 0 { // EL0t
					vm.dyldScanN++
					if vm.dyldScanN%4 == 1 {
						pat := []byte{0x1f, 0x04, 0x00, 0x31, 0x00, 0x01, 0x00, 0x54, 0xe8, 0x53, 0x40, 0xf9, 0xe9, 0x8b, 0x40, 0xf9}
						hits := 0
						for base := 0; base < len(vm.ram); {
							r := bytes.Index(vm.ram[base:], pat)
							if r < 0 {
								break
							}
							off := base + r
							if off+0x18 <= len(vm.ram) && binary.LittleEndian.Uint32(vm.ram[off+0x14:]) == 0x54000142 {
								binary.LittleEndian.PutUint32(vm.ram[off+0x04:], 0xd503201f) // 0x29714 -> NOP
								binary.LittleEndian.PutUint32(vm.ram[off+0x14:], 0x1400000a) // 0x29724 -> b 0x2974c
								icacheFlush(unsafe.Pointer(&vm.ram[off+0x04]), 0x14)
								hits++
								log.Printf("vmm: DYLDPATCH forced dyld cache-accept at ram off 0x%x (EL0 scan #%d)", off, vm.dyldScanN)
							}
							base = off + 16
						}
						if hits > 0 || vm.dyldScanN > 1000 {
							vm.dyldPatched = true
						}
					}
				}
			}
			if vm.xnu && pc == 0xfffffff0075e0b78 { // cs_blob_create_validated: is the cache sig validated here?
				x1v, _ := vcpuGetReg(vcpu, 1)         // length
				if x1v > 0x40000 && vm.csBlobN < 20 { // >256KB catches the ~660KB cache CS blob
					vm.csBlobN++
					x0v, _ := vcpuGetReg(vcpu, 0)
					x2v, _ := vcpuGetReg(vcpu, 2)
					x3v, _ := vcpuGetReg(vcpu, 3)
					log.Printf("vmm: CSBLOB cs_blob_create_validated addr=0x%x len=0x%x x2=0x%x x3=0x%x (cache sig ~660KB?)", x0v, x1v, x2v, x3v)
				}
				x2v, _ := vcpuGetReg(vcpu, 2)
				if x2v == 0 {
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff0075e0bc4)
				} else {
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff0075e0b7c)
				}
			}
			if vm.xnu && pc == 0xfffffff00730d8c0 { // cache_lookup: trace cache/dylib name lookups
				x0v, _ := vcpuGetReg(vcpu, 0)  // dvp
				cnp, _ := vcpuGetReg(vcpu, 20) // x20 = cnp (set just above)
				if vm.openTraceN < 300 {
					if nameptr, ok := vm.readKmem(vcpu, cnp+0x28); ok && nameptr > 0xffff {
						name := vm.readKStr(vcpu, nameptr, 48)
						if strings.Contains(name, "dyld_shared") || strings.Contains(name, "libSystem") || strings.Contains(name, "libdyld") {
							vm.openTraceN++
							log.Printf("vmm: OPENTRACE lookup %q dvp=0x%x", name, x0v)
						}
					}
				}
				_ = vcpuSetReg(vcpu, 21, x0v) // emulate `mov x21, x0`
				_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff00730d8c4)
			}
			if vm.xnu && pc == 0xfffffff007267c70 { // shared-region map setup fn entry
				x0v, _ := vcpuGetReg(vcpu, 0)
				x1v, _ := vcpuGetReg(vcpu, 1)
				x2v, _ := vcpuGetReg(vcpu, 2)
				if vm.srmapCount < 10 {
					vm.srmapCount++
					log.Printf("vmm: SRMAP entry #%d x0=0x%x x1=0x%x(nmappings?) x2=0x%x", vm.srmapCount, x0v, x1v, x2v)
				}
				_ = vcpuSetReg(vcpu, 22, x0v) // emulate `mov x22, x0`
				_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff007267c74)
			}
			if vm.xnu && pc == 0xfffffff0073144ec {
				w0v, _ := vcpuGetReg(vcpu, 0)  // retval-so-far from the last handler
				x9, _ := vcpuGetReg(vcpu, 9)   // uio_offset
				x21, _ := vcpuGetReg(vcpu, 21) // size limit
				if uint32(w0v) != 0 && vm.readDbgPolls < 6 {
					vm.readDbgPolls++
					x30, _ := vcpuGetReg(vcpu, 30) // just AFTER the failing bl
					x22, _ := vcpuGetReg(vcpu, 22)
					off, _ := vm.readKmem(vcpu, x22+0x18)
					insn, _ := vm.readKmem(vcpu, x30-4) // the failing `bl` (or its low word)
					log.Printf("vmm: CRINNER handler set w0=%d(0x%x) for offset=0x%x — failing call-site x30=0x%x (bl-insn@x30-4=0x%x) x9=0x%x x21=0x%x",
						int64(int32(uint32(w0v))), w0v, off, x30, uint32(insn), x9, x21)
				}
				// emulate `ccmp w0,#0,#0,lt` + `b.ne 0x7314590`: branch to error exit iff
				// (offset >= limit) OR (w0 != 0); else fall through to 0x73144f4.
				if int64(x9) < int64(x21) && uint32(w0v) == 0 {
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff0073144f4)
				} else {
					_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff007314590)
				}
			}
			if vm.xnu && pc == 0xfffffff0067ceb48 {
				w0v, _ := vcpuGetReg(vcpu, 0) // retval
				if vm.rdBufVA != 0 {          // BUFDUMP: dump what the guest read into launchd's buffer
					var b [64]byte
					ok := true
					for i := 0; i < 8; i++ {
						if v, o := vm.readKmem(vcpu, vm.rdBufVA+uint64(i*8)); o {
							binary.LittleEndian.PutUint64(b[i*8:], v)
						} else {
							ok = false
						}
					}
					log.Printf("vmm: BUFDUMP launchd buffer @0x%x retval=%d readOK=%v first64=%x", vm.rdBufVA, int64(int32(uint32(w0v))), ok, b)
					magic := binary.LittleEndian.Uint32(b[:4])
					log.Printf("vmm: BUFDUMP magic=0x%08x %s", magic, map[bool]string{true: "<<< VALID Mach-O (data is correct!)", false: "<<< NOT Mach-O (guest read wrong data)"}[magic == 0xfeedfacf])
					vm.rdBufVA = 0
				}
				if vm.readDbgCtr < 12 && vm.readDbgLastOff != 0 || uint32(w0v) == 0x16 {
					if uint32(w0v) != 0 {
						log.Printf("vmm: READDBG cluster_read.RET offset=0x%x -> retval=%d", vm.readDbgLastOff, int64(int32(uint32(w0v))))
					}
					vm.readDbgCtr++
				}
				// VMM_XNU_RETFORCE including 0x67ceb48: force the whole cluster_read to
				// succeed (test whether the data is actually in the buffer despite the
				// spurious EINVAL — if exec then proceeds, the read itself is fine).
				if vm.retForce[0xfffffff0067ceb48] && uint32(w0v) == 0x16 {
					log.Printf("vmm: RETFORCE@0x67ceb48 cluster_read retval 22 -> 0")
					w0v = 0
					_ = vcpuSetReg(vcpu, 0, 0)
				}
				_ = vcpuSetReg(vcpu, 8, w0v) // emulate mov w8, w0
				_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff0067ceb4c)
			}
			// VMM_XNU_RETPROBE: full-speed return-value probes. Each armed site was
			// patched with `b .`; when the sampler catches the spin, log w0 (the
			// just-returned callee's result) and emulate the original unconditional
			// branch so control flow is unchanged. Pins which callee injects
			// EINVAL(22) without single-stepping the whole read.
			if orig, ok := vm.retProbes[pc]; vm.xnu && ok {
				w0v, _ := vcpuGetReg(vcpu, 0)
				if vm.retForce[pc] { // VMM_XNU_RETFORCE: overwrite the callee result with success
					if uint32(w0v) != 0 {
						log.Printf("vmm: RETFORCE@0x%x w0 %d -> 0", pc, int64(int32(uint32(w0v))))
					}
					_ = vcpuSetReg(vcpu, 0, 0)
					w0v = 0
				}
				vm.retProbeHits[pc]++
				x19v, _ := vcpuGetReg(vcpu, 19)
				x21v, _ := vcpuGetReg(vcpu, 21)
				x22v, _ := vcpuGetReg(vcpu, 22)
				w22is22 := uint32(x22v) == 0x16
				if uint32(w0v) == 0x16 || w22is22 || vm.retProbeHits[pc] <= 2 {
					x8v, _ := vcpuGetReg(vcpu, 8)
					tag := ""
					if uint32(w0v) == 0x16 {
						tag += "  <<< w0=EINVAL!"
					}
					if w22is22 {
						tag += "  <<< w22=EINVAL!"
					}
					log.Printf("vmm: RETPROBE@0x%x hit#%d w0=%d w19=0x%x w21=0x%x w22=0x%x x8=0x%x%s", pc, vm.retProbeHits[pc], int64(int32(uint32(w0v))), uint32(x19v), uint32(x21v), uint32(x22v), x8v, tag)
				}
				if orig>>26 == 0x05 { // b <imm26>: emulate the branch directly
					imm := int64(orig & 0x03ffffff)
					if imm&0x02000000 != 0 {
						imm |= ^int64(0x03ffffff)
					}
					_ = vcpuSetReg(vcpu, HV_REG_PC, pc+uint64(imm*4))
				} else {
					// Arbitrary return-site instruction: restore it, single-step it
					// once (leaving PC in place), then re-patch `b .` in the step
					// handler. Requires trap_debug + MDSCR_EL1.SS.
					off := vaOff(pc)
					binary.LittleEndian.PutUint32(vm.ram[off:], orig)
					icacheFlush(unsafe.Pointer(&vm.ram[off]), 4)
					vm.retProbeRepatch = pc
					_ = vcpuSetSysReg(vcpu, 0x8012, 1) // MDSCR_EL1.SS
					if cpsr, e := vcpuGetReg(vcpu, HV_REG_CPSR); e == nil {
						_ = vcpuSetReg(vcpu, HV_REG_CPSR, cpsr|(1<<21)) // PSTATE.SS
					}
				}
			}
			apfsEftype := map[uint64]uint32{0xfffffff0067a2358: 0, 0xfffffff0067b3cac: 8, 0xfffffff0067b4484: 20, 0xfffffff0067d729c: 25, 0xfffffff0067d7c68: 21, 0xfffffff006808140: 9, 0xfffffff00680b6a8: 23, 0xfffffff00680d004: 0}
			if rd, ok := apfsEftype[pc]; vm.xnu && ok {
				if vm.apfsDbgDone < 3 {
					vm.apfsDbgDone++
					var gs []string
					for r := 0; r <= 28; r++ {
						if v, _ := vcpuGetReg(vcpu, uint32(r)); v != 0 {
							gs = append(gs, fmt.Sprintf("x%d=0x%x", r, v))
						}
					}
					log.Printf("vmm: APFSDBG@0x%x GPRs: %s", pc, strings.Join(gs, " "))
					for _, o := range []struct {
						n string
						r uint32
					}{{"x19", 19}, {"x21", 21}, {"x22", 22}} {
						v, _ := vcpuGetReg(vcpu, o.r)
						if v >= 0xfffffff000000000 && v < 0xfffffffe00000000 {
							vt, _ := vm.readKmem(vcpu, v)
							f178, _ := vm.readKmem(vcpu, v+0x178)
							log.Printf("vmm: APFSDBG %s=0x%x [vtable]=0x%x [+0x178]=0x%x", o.n, v, vt, f178)
						}
					}
				}
				_ = vcpuSetReg(vcpu, rd, 0x4f)
				_ = vcpuSetReg(vcpu, HV_REG_PC, pc+4)
			}
			// VECSPIN: ungated one-shot dumps whenever the guest is caught IN an
			// exception vector (low-mapped 0xffffffc00000_0000/0100/0200/0400 or the
			// real 0x7150000/0200/0400). Reveals the fault being taken: ELR=faulting
			// PC, ESR=class, FAR=fault addr, plus current-thread CpuDatap (the null
			// deref suspected in the EL1t-vector spin). Independent of any injection.
			if vm.xnu && vm.vecspinDumped < 12 &&
				(pc == 0xffffffc000000000 || pc == 0xffffffc000000100 || pc == 0xffffffc000000200 || pc == 0xffffffc000000400 ||
					pc == 0xfffffff007150000 || pc == 0xfffffff007150200 || pc == 0xfffffff007150400) {
				vm.vecspinDumped++
				elr, _ := vcpuGetSysReg(vcpu, 0xc201)
				esrV, _ := vcpuGetSysReg(vcpu, 0xc290)
				far, _ := vcpuGetSysReg(vcpu, 0xc300)
				spsr, _ := vcpuGetSysReg(vcpu, 0xc200)
				tp, _ := vcpuGetSysReg(vcpu, 0xc684)
				fi, _ := vm.readInstrAt(vcpu, elr)
				cpd, _ := vm.readKmem(vcpu, tp+0x188)
				ttbr0, _ := vcpuGetSysReg(vcpu, 0xc100)
				ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
				pst, _ := vcpuGetReg(vcpu, HV_REG_CPSR)
				gx0, _ := vcpuGetReg(vcpu, 0)
				gx1, _ := vcpuGetReg(vcpu, 1)
				glr, _ := vcpuGetReg(vcpu, 30)
				log.Printf("vmm: VECSPIN@0x%x ELR=0x%x ESR=0x%x(ec=0x%x) FAR=0x%x SPSR=0x%x instr@elr=0x%08x TPIDR=0x%x CpuDatap=0x%x", pc, elr, esrV, (esrV>>26)&0x3f, far, spsr, fi, tp, cpd)
				log.Printf("vmm:   VECSPIN+ PSTATE=0x%x TTBR0=0x%x TTBR1=0x%x x0=0x%x x1=0x%x LR=0x%x", pst, ttbr0, ttbr1, gx0, gx1, glr)
				// Is the faulting operand (x0) mapped? Try user (TTBR0) and kernel (TTBR1).
				if pa, d, ok := vm.xnuTranslate(ttbr0, gx0); ok {
					log.Printf("vmm:   VECSPIN+ x0=0x%x MAPS under TTBR0 -> pa=0x%x desc=0x%x", gx0, pa, d)
				} else if pa, d, ok := vm.xnuTranslate(ttbr1, gx0); ok {
					log.Printf("vmm:   VECSPIN+ x0=0x%x MAPS under TTBR1 -> pa=0x%x desc=0x%x", gx0, pa, d)
				} else {
					log.Printf("vmm:   VECSPIN+ x0=0x%x UNMAPPED under both TTBR0/TTBR1 (desc0=0x%x)", gx0, d)
				}
				var ib []string
				for k := uint64(0); k < 5; k++ {
					iv, _ := vm.readInstrAt(vcpu, elr+k*4)
					ib = append(ib, fmt.Sprintf("0x%08x", iv))
				}
				log.Printf("vmm:   VECSPIN+ instrs@ELR: %s", strings.Join(ib, " "))
			}
			// PMAPCHK: after reapTask is known (post-capture), when caught at the
			// copyin fault vector, test whether the faulting user addr maps under
			// LAUNCHD'S REAL pmap ttep. If it maps there but not under the live TTBR0,
			// the bug is pmap-activation (TTBR0 stale/wrong) — fix = load launchd ttep.
			if vm.xnu && vm.reapTask != 0 && vm.pmapChkDone < 4 &&
				(pc == 0xffffffc000000000 || pc == 0xfffffff007150000) {
				gx0, _ := vcpuGetReg(vcpu, 0)
				elr, _ := vcpuGetSysReg(vcpu, 0xc201)
				ttbr0, _ := vcpuGetSysReg(vcpu, 0xc100)
				if elr >= 0xfffffff007000000 && gx0 >= 0x100000000 && gx0 < 0x1000000000 {
					vm.pmapChkDone++
					vmap, _ := vm.readKmem(vcpu, vm.reapTask+0x28)
					pmap, _ := vm.readKmem(vcpu, vmap+0x40)
					log.Printf("vmm: PMAPCHK launchd pmap=0x%x x0=0x%x liveTTBR0=0x%x", pmap, gx0, ttbr0)
					found := false
					if pmap >= 0xfffffff000000000 && pmap < 0xfffffffe00000000 {
						for off := uint64(0); off <= 0x48 && !found; off += 8 {
							cand, _ := vm.readKmem(vcpu, pmap+off)
							if cand == 0 {
								continue
							}
							for _, t := range []uint64{cand, cand & 0x0000ffffffffffff, cand &^ uint64(0x3fff)} {
								if pa, _, ok := vm.xnuTranslate(t, gx0); ok {
									log.Printf("vmm: PMAPCHK *** x0 MAPS under launchd ttep=0x%x (pmap+0x%x raw=0x%x) pa=0x%x — live TTBR0 0x%x is WRONG", t, off, cand, pa, ttbr0)
									found = true
									break
								}
							}
						}
					}
					if !found {
						log.Printf("vmm: PMAPCHK x0=0x%x does NOT map under launchd's real pmap either — page genuinely unbacked (VM/exec incomplete)", gx0)
					}
				}
			}
			// EL0FIX: launchd's post-exec return-to-user is stuck because its
			// arm_saved_state SPSR (+0x110) has bit2 (M[2]=return-to-EL1) SET. At
			// 0x715189c the kernel does `tbnz w1,#2` on that SPSR and, bit2 set,
			// branches to the EL1-return path (0x71518c8) -> `msr spsr_el1` +eret ->
			// returns to EL1t AT THE USER PC -> illegal-execution-state (ESR ec=0)
			// loop, forever (the "EL0 wall"). Fix: when we catch launchd's thread in
			// that path (x0=saved-state after `mov x0,sp`@0x71518c8), clear bit2 (force
			// EL0t), then re-enter at 0x7151894 so `tbnz` falls through to the EL0
			// return TRAMPOLINE (0x71518a0), which does the TTBR0 user-swizzle + erets
			// to EL0 the normal way. Guarded: only when saved PC & SP are user VAs.
			if vm.xnu && os.Getenv("VMM_XNU_EL0FIX") != "" && !vm.el0fixDone &&
				pc >= 0xfffffff0071518cc && pc <= 0xfffffff0071518f8 {
				tp, _ := vcpuGetSysReg(vcpu, 0xc684)
				if vm.setrunThread == 0 || tp == vm.setrunThread {
					sst, _ := vcpuGetReg(vcpu, 0) // x0 = saved-state (mov x0,sp @0x71518c8)
					userVA := func(v uint64) bool { return v >= 0x100000000 && v < 0x800000000 }
					if sst >= 0xfffffff000000000 && sst < 0xfffffffe00000000 {
						usp, _ := vm.readKmem(vcpu, sst+0x100)
						upc, _ := vm.readKmem(vcpu, sst+0x108)
						uspsr, _ := vm.readKmem(vcpu, sst+0x110)
						vm.el0fixCtr++
						if vm.el0fixCtr <= 3 {
							log.Printf("vmm: EL0FIX cand pc=0x%x tp=0x%x sst=0x%x SP=0x%x PC=0x%x SPSR=0x%x", pc, tp, sst, usp, upc, uspsr)
						}
						if userVA(usp) && userVA(upc) && (uspsr&0x4) != 0 {
							newspsr := uspsr &^ uint64(0x1f) // M[4:0]=0 -> EL0t (keep DAIF/NZCV)
							vm.writeKmem(vcpu, sst+0x110, newspsr, 8)
							_ = vcpuSetReg(vcpu, 21, sst)                       // x21 = saved-state for re-entry
							_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff007151894) // re-do return -> EL0 trampoline
							vm.el0fixDone = true
							vm.lastUnparkAt = time.Now()
							log.Printf("vmm: *** EL0FIX APPLIED *** launchd thr=0x%x sst=0x%x SPSR 0x%x->0x%x (EL0t); PC->0x7151894 user PC=0x%x SP=0x%x", tp, sst, uspsr, newspsr, upc, usp)
						}
					}
				}
			}
			// THREADDUMP: when the init thread is held at the exec-finalization spin PC
			// (VMM_XNU_SPIN=0x...758ec78), TPIDR_EL1 is its thread_t. Dump the struct so
			// we can learn the wait_event/waitq/state offsets, and remember it as the
			// init thread for the free-run wait probe.
			if vm.xnu && os.Getenv("VMM_XNU_THREADDUMP") != "" {
				capPC := uint64(0xfffffff00758ec78)
				if s := os.Getenv("VMM_XNU_CAPPC"); s != "" {
					if v, e := strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 64); e == nil {
						capPC = v
					}
				}
				if pc == capPC {
					if !vm.initThDumped {
						vm.initThDumped = true
						tpidr, _ := vcpuGetSysReg(vcpu, 0xc684) // TPIDR_EL1 (S3_0_C13_C0_4)
						vm.initThread = tpidr
						log.Printf("vmm: THREADDUMP init thread_t (TPIDR_EL1) = 0x%x  (x19=0x%x x20=0x%x)", tpidr, x19, x20)
						vm.dumpKStruct(vcpu, "thread-RUNNING", tpidr, 0x400)
						log.Printf("vmm: THREADDUMP releasing init thread past the spin; will re-dump when blocked")
					}
					// Release WITHOUT perturbing: 0x758ec78 is `bl 0x71c1dd0`; EMULATE it
					// (LR=return, PC=target) so the thread executes that call normally and
					// reaches its TRUE natural block — skipping the call routed it wrongly.
					if capPC == 0xfffffff00758ec78 {
						_ = vcpuSetReg(vcpu, 30, capPC+4)
						_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff0071c1dd0)
					} else {
						_ = vcpuSetReg(vcpu, HV_REG_PC, capPC+4)
					}
				}
			}
			// REAPCAP: spin at the task_deallocate reaper-wait call site (0x71cab14,
			// `bl 0x71bb360` with x0 = the object being torn down). Read x0 LIVE (the
			// reliable object, not a frame heuristic), dump it + the calling thread, log
			// all regs. Then we know exactly what the reap wait polls.
			// WALK: enumerate all threads once, well after mount, to find the exec
			// thread / stuck terminating thread / reaper.
			if vm.xnu && os.Getenv("VMM_XNU_WALK") != "" {
				vm.walkCtr++
				if vm.walkCtr >= 150 && vm.walkCtr%100 == 0 {
					vm.findProc1(vcpu)
				}
			}
			// PSETCAP: spin at choose_processor entry (0x71a85bc) and read x0 =
			// the default pset (pset0, a static global) so we can clear CPU1 from
			// its schedulable cpu-bitmask ([pset+0x30]) and stop CPU1 commitment.
			if vm.xnu && os.Getenv("VMM_XNU_PSETMASK") != "" {
				// pset0 is recorded by the boot-time trampoline (xnu.go) into
				// psetScratchVA — read it (no halt). Then clear CPU1 (bit1) from
				// every small mask field of pset0 that has it set, so
				// choose_processor never routes to phantom CPU1.
				if !vm.cddumpDone {
					vm.cddumpDone = true
					// guest's-eye view of the cave (through the MMU) vs what we wrote
					var gv []string
					for o := uint64(0); o < 0x20; o += 4 {
						if w, ok := vm.readKmem32(vcpu, 0xfffffff00714d814+o); ok {
							gv = append(gv, fmt.Sprintf("0x%08x", w))
						}
					}
					log.Printf("vmm: PSETMASK cave guest-view @0x714d814: %v", gv)
				}
				if vm.pset0 == 0 {
					if p, ok := vm.readKmem(vcpu, psetScratchVA); ok && p >= 0xfffffff200000000 && p < 0xfffffffe00000000 {
						vm.pset0 = p
						// Immediately REMOVE the trampoline: restore choose_processor's
						// original prologue + flush the guest I-cache, so no later call
						// re-enters the (buggy last-instruction) cave and panics.
						eoff := vaOff(0xfffffff0071a85bc)
						binary.LittleEndian.PutUint32(vm.ram[eoff:], 0xf657bda9) // stp x22,x21,[sp,#-0x30]!
						icacheFlush(unsafe.Pointer(&vm.ram[eoff]), 8)
						log.Printf("vmm: PSETMASK captured pset0=0x%x; trampoline removed (choose_processor restored)", p)
					}
				}
				if vm.pset0 != 0 {
					vm.fixcpdCtr++
					if vm.fixcpdCtr%150 == 0 {
						var fs []string
						for off := uint64(0x18); off < 0x90; off += 8 {
							if v, ok := vm.readKmem(vcpu, vm.pset0+off); ok && v != 0 && v < 0x100 {
								fs = append(fs, fmt.Sprintf("+0x%x=0x%x", off, v))
							}
						}
						log.Printf("vmm: PSETMASK pset0=0x%x small-fields: %s", vm.pset0, strings.Join(fs, " "))
					}
					for _, off := range []uint64{0x18, 0x20, 0x28, 0x30, 0x38, 0x40, 0x48, 0x50, 0x58, 0x60, 0x68, 0x70} {
						if m, ok := vm.readKmem(vcpu, vm.pset0+off); ok && m > 0 && m < 0x100 && (m&2) != 0 {
							vm.writeKmem(vcpu, vm.pset0+off, m&^2, 8)
							if !vm.psetMaskLogged {
								vm.psetMaskLogged = true
								log.Printf("vmm: PSETMASK cleared CPU1 bit at pset0+0x%x (0x%x -> 0x%x)", off, m, m&^2)
							}
						}
					}
				}
			}
			// VECSPIN: capture the 1PROC secondary fault cleanly. Arm a spin at the
			// sync-EL1h exception vector (0xfffffff007150200) once boot is deep
			// (past the flaky driver-init window); the NEXT kernel data abort then
			// halts AT the vector with FRESH ESR/FAR/ELR, which the sampler dumps +
			// walks TTBR0 for the FAR (to tell wrong-pmap from unmapped-page).
			// CDDUMP: dump CPU0's cpu_data (0x780bd80, populated at runtime) once,
			// late, to find its cpu_processor pointer -> pset0 (heap). Pure data
			// reads (no I-cache issue). Look for heap pointers (0xfffffff2..7).
			// BOOTCAP: capture a REAL context-switch resume into the new-thread
			// bootstrap (0x71bb27c) to learn Switch_context's frame layout — SP vs
			// kstackptr, x0 (continuation arg), and the restored callee regs — which
			// cannot be pinned statically (0x71bb27c is a runtime-set-up continuation).
			// Patch 0x71bb27c to spin; the first fresh thread that arrives halts there
			// with the switch's register state intact; dump it (the vCPU then stays
			// spinning — this is a one-shot capture run).
			if vm.xnu && os.Getenv("VMM_XNU_BOOTCAP") != "" {
				vm.bootcapCtr++
				if !vm.bootcapArmed && vm.bootcapCtr == 200 {
					vm.bootcapArmed = true
					vm.bootcapOrig = binary.LittleEndian.Uint32(vm.ram[vaOff(0xfffffff0071bb27c):])
					binary.LittleEndian.PutUint32(vm.ram[vaOff(0xfffffff0071bb27c):], 0x14000000) // b .
					log.Printf("vmm: BOOTCAP armed spin at 0x71bb27c (orig=0x%08x)", vm.bootcapOrig)
				}
				if vm.bootcapArmed && !vm.bootcapHit && pc == 0xfffffff0071bb27c {
					vm.bootcapHit = true
					sp, _ := vcpuGetSysReg(vcpu, 0xe208) // SP_EL1
					tpidr, _ := vcpuGetSysReg(vcpu, 0xc684)
					ksp, _ := vm.readKmem(vcpu, tpidr+0x1d8)
					var regs []string
					for r := 0; r < 31; r++ {
						v, _ := vcpuGetReg(vcpu, uint32(r))
						regs = append(regs, fmt.Sprintf("x%d=0x%x", r, v))
					}
					log.Printf("vmm: BOOTCAP @0x71bb27c thread(tpidr)=0x%x kstackptr[+0x1d8]=0x%x SP_EL1=0x%x (SP-ksp=0x%x) cont[+0xd0]=0x%x GPRs: %s", tpidr, ksp, sp, int64(sp)-int64(ksp), func() uint64 { v, _ := vm.readKmem(vcpu, tpidr+0xd0); return v }(), strings.Join(regs, " "))
					var fr []string
					for off := int64(-0x20); off < 0x60; off += 8 {
						v, _ := vm.readKmem(vcpu, uint64(int64(sp)+off))
						fr = append(fr, fmt.Sprintf("sp%+d=0x%x", off, v))
					}
					log.Printf("vmm: BOOTCAP frame@SP: %s", strings.Join(fr, " "))
					var fk []string
					for off := int64(-0x20); off < 0x80; off += 8 {
						v, _ := vm.readKmem(vcpu, uint64(int64(ksp)+off))
						fk = append(fk, fmt.Sprintf("ksp%+d=0x%x", off, v))
					}
					log.Printf("vmm: BOOTCAP frame@kstackptr: %s", strings.Join(fk, " "))
				}
			}
			if vm.xnu && os.Getenv("VMM_XNU_CDDUMP") != "" && !vm.cddumpDone {
				vm.fixcpdCtr++
				if vm.fixcpdCtr == 100 {
					vm.cddumpDone = true
					var fs []string
					for off := uint64(0); off < 0x260; off += 8 {
						if v, ok := vm.readKmem(vcpu, 0xfffffff00780bd80+off); ok && v >= 0xfffffff200000000 && v < 0xfffffffe00000000 {
							// for each heap ptr, show [v+0x30] (cpu-bitmask candidate:
							// pset0's is 0x3 with both cores online) to spot the pset.
							m30, _ := vm.readKmem(vcpu, v+0x30)
							fs = append(fs, fmt.Sprintf("+0x%x=0x%x([+0x30]=0x%x)", off, v, m30))
						}
					}
					log.Printf("vmm: CDDUMP cpu_data@0x780bd80 heap-ptrs: %s", strings.Join(fs, " "))
				}
			}
			if vm.xnu && os.Getenv("VMM_XNU_VECSPIN") != "" {
				vm.vecspinCtr++
				if vm.vecspinCtr == 60 && !vm.vecspinArmed {
					vm.vecspinArmed = true
					binary.LittleEndian.PutUint32(vm.ram[vaOff(0xfffffff007150200):], 0x14000000) // b . (sync EL1h)
					binary.LittleEndian.PutUint32(vm.ram[vaOff(0xfffffff007150000):], 0x14000000) // b . (sync EL1t)
					log.Printf("vmm: VECSPIN armed spins at sync-EL1t 0x7150000 + sync-EL1h 0x7150200")
				}
				pcNow, _ := vcpuGetReg(vcpu, HV_REG_PC)
				if vm.vecspinArmed && (pcNow == 0xffffffc000000000 || pcNow == 0xffffffc000000200 || pcNow == 0xfffffff007150000 || pcNow == 0xfffffff007150200) && !vm.vecspinHit {
					vm.vecspinHit = true
					esr, _ := vcpuGetSysReg(vcpu, 0xc290)
					far, _ := vcpuGetSysReg(vcpu, 0xc300)
					elr, _ := vcpuGetSysReg(vcpu, 0xc201)
					spsr, _ := vcpuGetSysReg(vcpu, 0xc200)
					ttbr0, _ := vcpuGetSysReg(vcpu, 0xc100)
					tpidr, _ := vcpuGetSysReg(vcpu, 0xc684)
					fi, _ := vm.readInstrAt(vcpu, elr)
					spEl1, _ := vcpuGetSysReg(vcpu, 0xe208)
					spEl0, _ := vcpuGetSysReg(vcpu, 0xc208)
					log.Printf("vmm: VECSPIN FAULT@0x%x ESR=0x%x(ec=0x%x) FAR=0x%x ELR=0x%x instr@elr=0x%08x SPSR=0x%x SP_EL1=0x%x SP_EL0=0x%x TTBR0=0x%x thread=0x%x", pcNow, esr, (esr>>26)&0x3f, far, elr, fi, spsr, spEl1, spEl0, ttbr0, tpidr)
					// walk TTBR0 for the FAR: is the user page mapped?
					if pa, _, ok := vm.xnuTranslate(ttbr0, far); ok {
						log.Printf("vmm: VECSPIN FAR 0x%x -> pa 0x%x (MAPPED in TTBR0)", far, pa)
					} else {
						log.Printf("vmm: VECSPIN FAR 0x%x UNMAPPED in TTBR0=0x%x (wrong/stale pmap or missing page)", far, ttbr0)
					}
					// DEEP CAPTURE: dump ALL GPRs (intact at the vector) for ANY caught
					// scheduler fault, so the exact faulting chain can be reconstructed.
					var gpr [31]uint64
					var gs []string
					for r := 0; r < 31; r++ {
						gpr[r], _ = vcpuGetReg(vcpu, uint32(r))
						gs = append(gs, fmt.Sprintf("x%d=0x%x", r, gpr[r]))
					}
					log.Printf("vmm: DEEPFAULT@0x%x far=0x%x GPRs: %s", elr, far, strings.Join(gs, " "))
					// pset max-priority scan (0x71a8964..0x71a8ab4): walk from x0(pset).
					if elr >= 0xfffffff0071a8964 && elr <= 0xfffffff0071a8ab4 {
						pset := gpr[0]
						for idx := uint64(0); idx < 2; idx++ {
							b := pset + idx*0x458
							v78, ok78 := vm.readKmem(vcpu, b+0x78)
							idxv := int64(int32(uint32(v78)))
							elem := b + 0x78 + uint64(idxv)*8
							p18, okp := vm.readKmem(vcpu, elem+0x18)
							log.Printf("vmm: SCANFAULT walk idx=%d base=0x%x [+0x78]=0x%x(ok=%v) idxv=%d elem=0x%x [elem+0x18]=0x%x(ok=%v)%s",
								idx, b, v78, ok78, idxv, elem, p18, okp, map[bool]string{true: "  <== NULL (fault)", false: ""}[!okp || p18 == 0])
						}
					}
					// thread-validation fault (0x71b68dc region): x0 is a thread; dump its
					// t_tro (thread+0x3b8) + the zone-map bounds so we see why validation
					// derefs bad memory (far).
					if elr >= 0xfffffff0071b68dc && elr <= 0xfffffff0071b6a00 {
						for _, rr := range []int{0, 8, 24} {
							thr := gpr[rr]
							if thr >= 0xfffffff000000000 && thr < 0xfffffffe00000000 {
								tro, _ := vm.readKmem(vcpu, thr+0x3b8)
								log.Printf("vmm: TVFAULT x%d=thread?0x%x t_tro(+0x3b8)=0x%x (far=0x%x is the zone-meta deref of a bad t_tro)", rr, thr, tro, far)
							}
						}
					}
				}
			}
			// FIXCPD: patch the stuck thread's bad CpuDatap (thread+0x188) as early
			// and often as possible, so 1PROC can run it on CPU0 without the EL1
			// data abort. Poll frequently (every ~15 samples) starting early.
			if vm.xnu && os.Getenv("VMM_XNU_FIXCPD") != "" {
				vm.fixcpdCtr++
				// Capture CPU0's cpu_data every sample: whenever the running thread
				// has a valid CpuDatap (thread+0x188), remember it.
				if tid, e := vcpuGetSysReg(vcpu, 0xc684); e == nil {
					// cpu_data lives in the kernel map at ~0xfffffff0dexxxxxx (above
					// the kernel image, below the zone heap). Accept >0x…08000000
					// so it's captured but the bad waitq value 0x…0780bd80 is not.
					cd, ok := vm.readKmem(vcpu, tid+0x188)
					if ok && cd >= 0xfffffff008000000 && cd < 0xfffffffe00000000 {
						vm.cpu0Data = cd
					}
					if vm.fixcpdCtr%40 == 0 || (vm.cpu0Data != 0 && vm.fixcpdCtr < 3) {
						log.Printf("vmm: FIXCPD cap cur-thread=0x%x [+0x188]=0x%x ok=%v -> cpu0Data=0x%x cachedThr=0x%x", tid, cd, ok, vm.cpu0Data, vm.fixcpdThread)
					}
				}
				// Once launchd's thread is cached, fix its garbage CpuDatap EVERY
				// sample (cheap, race-proof) so it's valid before CPU0 runs it and
				// the exception vector derefs it.
				if vm.fixcpdThread != 0 && vm.cpu0Data != 0 {
					if cpd, ok := vm.readKmem(vcpu, vm.fixcpdThread+0x188); ok && cpd != vm.cpu0Data {
						if vm.writeKmem(vcpu, vm.fixcpdThread+0x188, vm.cpu0Data, 8) && !vm.fixcpdDone {
							log.Printf("vmm: FIXCPD patched thread 0x%x CpuDatap 0x%x -> 0x%x", vm.fixcpdThread, cpd, vm.cpu0Data)
							vm.fixcpdDone = true
						}
					}
				}
				// Locate launchd's thread (cache it) — poll findProc1 until found.
				if vm.fixcpdThread == 0 && vm.fixcpdCtr%3 == 0 {
					vm.qHeadDumped = true // suppress the verbose one-time struct dump
					vm.findProc1(vcpu)
				}
			}
			// ALLTHREADS: walk the GLOBAL threads list (head 0x7838898, link at
			// thread+0x398, count at 0x7850e44 — offsets recovered from
			// thread_create_internal 0x71cbc58's tail enqueue) and dump every
			// thread's disposition once, well after mount. Finds the reaper /
			// any runnable-but-unscheduled / hardware-stuck thread that would
			// explain why launchd's sole thread never wakes.
			if vm.xnu && os.Getenv("VMM_XNU_ALLTHREADS") != "" {
				vm.walkCtr++
				if vm.walkCtr >= 150 && !vm.allThreadsDone && vm.walkCtr%50 == 0 {
					if vm.reapTask == 0 {
						vm.findProc1(vcpu) // populate vm.reapTask so launchd threads are flagged
					}
					// Only do the (one-shot) full walk once launchd's task is known, so
					// its threads get flagged + their sched-fields dumped. Retry until then.
					if vm.reapTask != 0 {
						vm.findAllThreads(vcpu)
						vm.allThreadsDone = true
					}
				}
			}
			// DEPRESSTYPE: at the terminal park (spin at 0x71cafa8), read the parking
			// thread's task + its per-page TYPE (depress_abandon's gate: type==3) to
			// tell whether depress_abandon would release it.
			if vm.xnu && os.Getenv("VMM_XNU_DEPRESSTYPE") != "" && pc == 0xfffffff0071cafa8 {
				tpidr, _ := vcpuGetSysReg(vcpu, 0xc684)
				if vm.bsdBT == nil {
					vm.bsdBT = map[uint64]int{}
				}
				if vm.bsdBT[0xd50] < 2 {
					vm.bsdBT[0xd50]++
					task, _ := vm.readKmem(vcpu, tpidr+0x3b8)
					var typ uint64
					if task >= 0xfffffff000000000 {
						idx := ((task >> 14) & 0xfffff) * 16
						tbl, _ := vm.readKmem(vcpu, 0xfffffff070c40eb8)
						if tbl >= 0xfffffff000000000 {
							w, _ := vm.readKmem(vcpu, tbl+idx)
							typ = w & 0x3ff
						}
					}
					d0, _ := vm.readKmem(vcpu, tpidr+0xd0)
					b3db, _ := vm.readKmem(vcpu, tpidr+0x3db)
					log.Printf("vmm: DEPRESSTYPE thread=0x%x task=0x%x task_type=0x%x cont=0x%x [3db]=0x%x", tpidr, task, typ, d0, b3db)
				}
			}
			// REAP2: satisfy the task teardown count-polls of launchd's task. The
			// exec thread is parked at the terminal park (thread_block with
			// continuation=thread_terminate_continue) and the reaper chain
			// (task_deallocate) polls the task's thread counts; the parked main
			// thread never completes termination, so the counts never drain.
			// Zero the observed count fields ([task+0x20]=thread_count and the
			// +0x80/+0x84 counters the activation flow increments) every sample so
			// the polls exit through their own lock-balanced paths.
			if vm.xnu && os.Getenv("VMM_XNU_REAP2") != "" {
				if vm.reapTask == 0 {
					vm.findProc1(vcpu)
				}
				if vm.reapTask != 0 {
					for _, off := range []uint64{0x20, 0x80, 0x84} {
						if v, ok := vm.readKmem(vcpu, vm.reapTask+off); ok && v != 0 {
							vm.writeKmem(vcpu, vm.reapTask+off, 0, 8)
							log.Printf("vmm: REAP2 task=0x%x [task+0x%x] 0x%x -> 0", vm.reapTask, off, v)
						}
					}
				}
			}
			// UNPARK: direct thread_go of the parked launchd thread. The parked
			// threads sit on NO waitq (empty queue heads), so only a direct GO can
			// resume them; the kernel's own releaser (0x71cea9c) is gated on fields
			// that are already drained. thread_go = 0x71abf4c (the per-thread GO in
			// the waitq wake walk at 0x71deb6c, called with the interlock held —
			// it takes (thread, wait_result, options) and its first callee 0x71aa160
			// handles the depress/invoke bookkeeping). We build a register-preserving
			// stub in the __TEXT_EXEC pad (0x714d814) that calls
			// thread_go(parked_thread, 0, 0), and INJECT it by swapping the vCPU's
			// PC/LR at a sample whose PC is in a safe zone (temp-sensor poll /
			// vector page / scheduler idle — no sched locks held there). The parked
			// thread then becomes runnable and resumes in F2 (its armed kstackptr
			// context) to complete the timer-inactivate; the reap chain should
			// unwind to exec completion -> EL0.
			if vm.xnu && (os.Getenv("VMM_XNU_UNPARK") != "" || os.Getenv("VMM_XNU_KILLSENSOR") != "" || os.Getenv("VMM_XNU_DEPRESS") != "") {
				if vm.unparkThread == 0 {
					vm.walkCtr++
					if vm.walkCtr%100 == 0 {
						// The pidhash (proc_find) reliably locates LAUNCHD's task
						// (zone gates widened to 0xfffffffA — the zone map varies per
						// boot). The queue-head capture inside dumpProc1 then grabs
						// the task's lone live thread — the sensor watchdog whose
						// non-termination stalls the reap chain. The tpidr-anchor
						// shortcut was removed: the current thread can belong to a
						// DIFFERENT task (IOKit), which mis-targeted the injection.
						vm.findProc1(vcpu)
					}
				}
				if vm.unparkStub == 0 && vm.unparkThread != 0 {
					// Validate the captured thread before arming: state TH_WAIT,
					// cont NULL, kstackptr + recover ctx in the kernel-stack range.
					st, _ := vm.readKmem(vcpu, vm.unparkThread+0xb8)
					ct, _ := vm.readKmem(vcpu, vm.unparkThread+0xd0)
					ksp2, _ := vm.readKmem(vcpu, vm.unparkThread+0x1d8)
					if st != 0x2 || ct != 0 || ksp2 < 0xfffffff000000000 {
						log.Printf("vmm: UNPARK stale thread 0x%x (state=0x%x cont=0x%x ksp=0x%x); re-capturing", vm.unparkThread, st, ct, ksp2)
						vm.unparkThread = 0
					}
				}
				if vm.unparkStub == 0 && vm.unparkThread != 0 {
					const caveVA = uint64(0xfffffff00714d814)
					th := vm.unparkThread
					// Scratch stack: the boot-CPU-table page (physBase+0x8300000) is
					// BELOW topOfKernelData, so kernel_pmap maps its KVA RW (the kernel
					// dereferences ipaToVA(xnuBootCpuTblIPA) with the MMU on). Use a
					// page well past the 32-byte table for the injected call's stack.
					scratch := ipaToVA(xnuBootCpuTblIPA) + 0x2000
					// Full register preservation with MINIMAL original-stack use (the
					// interrupted sensor thread's kernel stack is nearly full): 32
					// bytes on the original stack ({x4,x5},{x3}), the rest of the
					// save area + the injected call on the scratch stack.
					stpPre := func(rt, rt2, rn uint32, off int) uint32 {
						return 0xa9800000 | (uint32(off/8)&0x7f)<<15 | rt2<<10 | rn<<5 | rt
					}
					stpOff := func(rt, rt2, rn uint32, off int) uint32 {
						return 0xa9000000 | (uint32(off/8)&0x7f)<<15 | rt2<<10 | rn<<5 | rt
					}
					ldpOff := func(rt, rt2, rn uint32, off int) uint32 {
						return 0xa9400000 | (uint32(off/8)&0x7f)<<15 | rt2<<10 | rn<<5 | rt
					}
					ldpPost := func(rt, rt2, rn uint32, off int) uint32 {
						return 0xa8c10000 | (uint32(off/8)&0x7f)<<15 | rt2<<10 | rn<<5 | rt
					}
					insns := []uint32{
						stpPre(4, 5, 31, -0x10),  // stp x4, x5, [sp, #-0x10]!
						stpPre(3, 31, 31, -0x10), // stp x3, xzr, [sp, #-0x10]!
						0x910003e3,               // mov x3, sp (x3 = orig sp - 0x20)
						0xd2800000 | (uint32(scratch&0xffff) << 5) | 4,     // movz x4, #lo16
						0xf2a00000 | (uint32(scratch>>16&0xffff) << 5) | 4, // movk x4, #mid16, lsl #16
						0xf2c00000 | (uint32(scratch>>32&0xffff) << 5) | 4, // movk x4, #hi16, lsl #32
						0xf2e00000 | (uint32(scratch>>48&0xffff) << 5) | 4, // movk x4, #top16, lsl #48
						0x9100009f, // mov sp, x4 (switch to the scratch stack)
						0xd10283ff, // sub sp, sp, #0xa0 (the save area)
						stpOff(0, 1, 31, 0x00), stpOff(2, 6, 31, 0x10), stpOff(7, 8, 31, 0x20), stpOff(9, 10, 31, 0x30),
						stpOff(11, 12, 31, 0x40), stpOff(13, 14, 31, 0x50), stpOff(15, 16, 31, 0x60), stpOff(17, 18, 31, 0x70),
						stpOff(29, 30, 31, 0x80), stpOff(28, 31, 31, 0x90),
						0xaa0303fc,                                // mov x28, x3 (orig sp - 0x20 in a callee-saved register)
						0xd2800000 | (uint32(th&0xffff) << 5),     // movz x0, #lo16
						0xf2a00000 | (uint32(th>>16&0xffff) << 5), // movk x0, #mid16, lsl #16
						0xf2c00000 | (uint32(th>>32&0xffff) << 5), // movk x0, #hi16, lsl #32
						0xf2e00000 | (uint32(th>>48&0xffff) << 5), // movk x0, #top16, lsl #48
						0xd2800001, // mov x1, #0 (THREAD_AWAKENED)
						0xd2800002, // mov x2, #0
					}
					// The injected call target: VMM_XNU_KILLSENSOR -> _thread_terminate
					// (0x71ce50c) so the kernel terminates the sensor watchdog itself
					// (AST/flags/locks handled in-guest); VMM_XNU_UNPARK -> thread_go
					// (0x71abf4c); VMM_XNU_DEPRESS -> depress_abandon (0x71cea9c, the
					// reap-release fn) to release the terminal-parked exec thread.
					target := uint64(0xfffffff0071abf4c)
					if os.Getenv("VMM_XNU_KILLSENSOR") != "" {
						target = 0xfffffff0071ce50c
					}
					if os.Getenv("VMM_XNU_DEPRESS") != "" {
						target = 0xfffffff0071cea9c
					}
					if os.Getenv("VMM_XNU_GO") != "" {
						target = 0xfffffff0071abf4c // force thread_go even with KILLSENSOR
					}
					useGo := target == 0xfffffff0071abf4c
					delta := (target - (caveVA + uint64(len(insns))*4)) >> 2
					insns = append(insns, 0x94000000|uint32(delta&0x3ffffff))
					// Store the call's return value (x0) at [scratch-0x20] — a slot
					// the epilogue does not read — so the VMM can inspect whether
					// thread_terminate/thread_go accepted the target.
					insns = append(insns,
						0xd2800000|(uint32(scratch&0xffff)<<5)|4,
						0xf2a00000|(uint32(scratch>>16&0xffff)<<5)|4,
						0xf2c00000|(uint32(scratch>>32&0xffff)<<5)|4,
						0xf2e00000|(uint32(scratch>>48&0xffff)<<5)|4,
						0xd1008084, // sub x4, x4, #0x20
						0xf9000080, // str x0, [x4]
					)
					// Epilogue: re-materialize the scratch address (SP may drift
					// across the call), restore every register from the fixed-offset
					// save area, restore SP from x28 (callee-saved — immune to
					// whatever the injected call left on the scratch stack).
					insns = append(insns,
						0xd2800000|(uint32(scratch&0xffff)<<5)|4,
						0xf2a00000|(uint32(scratch>>16&0xffff)<<5)|4,
						0xf2c00000|(uint32(scratch>>32&0xffff)<<5)|4,
						0xf2e00000|(uint32(scratch>>48&0xffff)<<5)|4,
						0xd1028084, // sub x4, x4, #0xa0 (x4 = the save area)
						ldpOff(0, 1, 4, 0x00), ldpOff(2, 6, 4, 0x10), ldpOff(7, 8, 4, 0x20), ldpOff(9, 10, 4, 0x30),
						ldpOff(11, 12, 4, 0x40), ldpOff(13, 14, 4, 0x50), ldpOff(15, 16, 4, 0x60), ldpOff(17, 18, 4, 0x70),
						ldpOff(29, 30, 4, 0x80),
						0x9100039f,               // mov sp, x28 (sp = orig sp - 0x20)
						0xf940489c,               // ldr x28, [x4, #0x90] (x28's live value)
						ldpPost(3, 31, 31, 0x10), // ldp x3, xzr, [sp], #0x10
						ldpPost(4, 5, 31, 0x10),  // ldp x4, x5, [sp], #0x10
						0xd65f03c0,               // ret (to the entry x30 = the interrupted PC)
					)
					for i, w := range insns {
						binary.LittleEndian.PutUint32(vm.ram[vaOff(caveVA)+uint64(i*4):], w)
					}
					if os.Getenv("VMM_XNU_STUBDUMP") != "" {
						var sb []byte
						for _, w := range insns {
							var b [4]byte
							binary.LittleEndian.PutUint32(b[:], w)
							sb = append(sb, b[:]...)
						}
						if err := os.WriteFile(os.Getenv("VMM_XNU_STUBDUMP"), sb, 0644); err == nil {
							log.Printf("vmm: UNPARK stub dumped to %s", os.Getenv("VMM_XNU_STUBDUMP"))
						}
					}
					vm.unparkStub = caveVA
					vm.unparkScratch = scratch
					// Clear [thread+0x198] bit2 (the cancel-pending flag): with it set,
					// the GO chain (0x71aa160) returns 0 and thread_go no-ops by
					// design (the thread is supposed to run its F2 continuation first).
					// Only for the thread_go path — thread_terminate/depress_abandon
					// don't want it.
					if useGo {
						if f198, ok := vm.readKmem(vcpu, th+0x198); ok && f198&0x4 != 0 {
							vm.writeKmem(vcpu, th+0x198, f198&^uint64(0x4), 4)
							log.Printf("vmm: UNPARK cleared [thread+0x198] bit2: 0x%x -> 0x%x", f198, f198&^uint64(0x4))
						}
					}
					log.Printf("vmm: UNPARK stub built at 0x%x for thread 0x%x (scratch sp=0x%x, %d insns)", caveVA, th, scratch, len(insns))
				}
				if vm.unparkStub != 0 && !vm.unparkDone {
					// Only inject at NORMAL-code samples (driver poll / scheduler
					// idle / switch-context) — never at the exception vector page
					// (mid-exception-entry state is not a safe injection context).
					safe := (pc >= 0xfffffff0077a1900 && pc < 0xfffffff0077a1a80) ||
						(pc >= 0xfffffff0071b4600 && pc < 0xfffffff0071b4b00) ||
						(pc >= 0xfffffff0071514e0 && pc < 0xfffffff0071518e0) ||
						(pc >= 0xfffffff007157900 && pc < 0xfffffff007157a80)
					if safe {
						_ = vcpuSetReg(vcpu, 30, pc)
						_ = vcpuSetReg(vcpu, HV_REG_PC, vm.unparkStub)
						vm.unparkDone = true
						vm.lastUnparkAt = time.Now()
						log.Printf("vmm: UNPARK injected thread_go(0x%x) at sample pc=0x%x", vm.unparkThread, pc)
					}
				}
				// Repeat the terminate injection every ~30s while the last thread
				// is still un-reaped: the first marking may be partially consumed
				// by the gated poll; re-posting the AST keeps driving it.
				if vm.unparkDone && os.Getenv("VMM_XNU_REINJECT") != "" &&
					time.Since(vm.lastUnparkAt).Seconds() >= 30 {
					if tc, ok := vm.readKmem(vcpu, vm.reapTask+0x20); ok && tc != 0 {
						pc2, _ := vcpuGetReg(vcpu, HV_REG_PC)
						safe2 := (pc2 >= 0xfffffff0077a1900 && pc2 < 0xfffffff0077a1a80) ||
							(pc2 >= 0xfffffff0071b4600 && pc2 < 0xfffffff0071b4b00) ||
							(pc2 >= 0xfffffff0071514e0 && pc2 < 0xfffffff0071518e0) ||
							(pc2 >= 0xfffffff007157900 && pc2 < 0xfffffff007157a80)
						if safe2 {
							_ = vcpuSetReg(vcpu, 30, pc2)
							_ = vcpuSetReg(vcpu, HV_REG_PC, vm.unparkStub)
							vm.lastUnparkAt = time.Now()
							vm.unparkN++
							log.Printf("vmm: UNPARK re-injected #%d thread_terminate(0x%x) at pc=0x%x", vm.unparkN, vm.unparkThread, pc2)
						}
					}
				}
				if vm.unparkDone && vm.walkCtr%50 == 0 {
					st2, _ := vm.readKmem(vcpu, vm.unparkThread+0xb8)
					ct2, _ := vm.readKmem(vcpu, vm.unparkThread+0xd0)
					tc2, _ := vm.readKmem(vcpu, vm.reapTask+0x20)
					f198b, _ := vm.readKmem(vcpu, vm.unparkThread+0x198)
					c0, _ := vm.readKmem(vcpu, vm.unparkThread+0xc0)
					retv, _ := vm.readKmem(vcpu, vm.unparkScratch-0x20)
					log.Printf("vmm: UNPARK post-state thread=0x%x state=0x%x cont=0x%x task+0x20=%d [198]=0x%x [c0]=0x%x callret=0x%x", vm.unparkThread, st2, ct2, tc2, f198b, c0, retv)
					vm.findProc1(vcpu)
				}
				// The terminated sensor thread's poll runs with FIQ masked
				// (cpsr F=1), so the injected thread_terminate's AST never
				// processes: no exception return ever happens on it. When the
				// marked thread is on-CPU in its poll, clear the F bit and
				// inject a pending FIQ so the interrupt path delivers and the
				// AST check runs.
				if vm.unparkDone && os.Getenv("VMM_XNU_KILLSENSOR") != "" {
					tpidr2, _ := vcpuGetSysReg(vcpu, 0xc684)
					if tpidr2 == vm.unparkThread {
						cpsrN, _ := vcpuGetReg(vcpu, HV_REG_CPSR)
						if cpsrN&(1<<6) != 0 {
							_ = vcpuSetReg(vcpu, HV_REG_CPSR, cpsrN&^(1<<6))
							_ = vcpuSetPendingFIQ(vcpu, true)
							if vm.unparkFiqN < 5 {
								vm.unparkFiqN++
								log.Printf("vmm: UNPARK cleared F on sensor thread 0x%x (cpsr 0x%x -> 0x%x) + pending FIQ", vm.unparkThread, cpsrN, cpsrN&^(1<<6))
							}
						}
					}
				}
			}
			// ===== SETRUN: enqueue launchd's orphaned TH_RUN main thread onto cpu0 =====
			// Reframed diagnosis (el0-wall-reframed): launchd's post-exec main thread
			// is RUNNABLE (TH_RUN) and bound to cpu0 but was never enqueued on cpu0's
			// runq — the old bootstrap thread parked in the terminal park instead of
			// completing the thread_setrun hand-off. Fix: call
			// thread_setrun(cpu0_processor, thread, SCHED_TAILQ) via the
			// register-preserving cave; with the pset now cpu0-only, choose_processor
			// enqueues it on cpu0 and the idle loop switches to it -> eret to EL0.
			//   thread_setrun  = 0x71a74f4  (ABI: x0=processor, x1=thread, x2=options)
			//   SCHED_TAILQ    = 1          (bit0 set; bit1 clear = tail enqueue)
			//   cpu0 processor = [cpu0Data + 0xe0]
			if vm.xnu && os.Getenv("VMM_XNU_SETRUN") != "" {
				// Capture cpu0's cpu_data from the current (idle) thread's CpuDatap
				// for diagnostics. At this deadlock it is the STATIC boot cpu_data
				// (0x780bd80), NOT a high dynamic one, so accept the kernel-image range.
				if tid, e := vcpuGetSysReg(vcpu, 0xc684); e == nil {
					if cd, ok := vm.readKmem(vcpu, tid+0x188); ok && cd >= 0xfffffff007000000 && cd < 0xfffffffe00000000 {
						vm.cpu0Data = cd
					}
				}
				// Locate launchd's TH_RUN main thread via the GLOBAL threads list —
				// it is floating (absent from its task's empty thread list).
				if vm.setrunThread == 0 {
					vm.setrunCtr++
					if vm.setrunCtr%80 == 0 {
						if vm.reapTask == 0 {
							vm.qHeadDumped = true
							vm.findProc1(vcpu) // populate reapTask (its task thread-scan finds 0 — the thread is floating)
						}
						vm.captureSetrunThread(vcpu)
					}
				}
				if !vm.setrunDone && vm.setrunThread != 0 {
					act := os.Getenv("VMM_XNU_SETRUN_ACT")
					if act == "cswitch" {
						// MANUAL context-switch to EL0 (bypass the scheduler entirely) —
						// needs NO cpu0proc. Do it at a normal-code sample (not mid-
						// exception) so hijacking the vCPU context is clean.
						safe := (pc >= 0xfffffff0077a1900 && pc < 0xfffffff0077a1a80) ||
							(pc >= 0xfffffff0071b4600 && pc < 0xfffffff0071b4b00)
						if safe && vm.cswitchSetrunThread(vcpu, vm.setrunThread) {
							vm.setrunDone = true
							vm.lastUnparkAt = time.Now()
							log.Printf("vmm: SETRUN done (manual cswitch->EL0) thr=0x%x at pc=0x%x", vm.setrunThread, pc)
						}
					} else if act == "kresume" {
						// KERNEL-CONTEXT resume: replicate Switch_context so launchd's
						// thread runs its bootstrap continuation (0x71bb27c) and the
						// KERNEL sets up + erets to EL0. Hijack the vCPU wholesale (any
						// sample) with the thread's kstack frame + TPIDR.
						safe := (pc >= 0xfffffff0077a1900 && pc < 0xfffffff0077a1a80) ||
							(pc >= 0xfffffff0071b4600 && pc < 0xfffffff0071b4b00)
						if safe && vm.kresumeSetrunThread(vcpu, vm.setrunThread) {
							vm.setrunDone = true
							vm.lastUnparkAt = time.Now()
							log.Printf("vmm: SETRUN done (kresume->bootstrap) thr=0x%x at pc=0x%x", vm.setrunThread, pc)
						}
					} else if act == "cbuild" {
						// BUILD an EL0 eret from launchd's loose user-context fields
						// (exec stuck before packing the saved-state). Direct drop to
						// EL0 — do it at a normal-code sample so the hijack is clean.
						safe := (pc >= 0xfffffff0077a1900 && pc < 0xfffffff0077a1a80) ||
							(pc >= 0xfffffff0071b4600 && pc < 0xfffffff0071b4b00)
						if safe && vm.cbuildSetrunThread(vcpu, vm.setrunThread) {
							vm.setrunDone = true
							vm.lastUnparkAt = time.Now()
							log.Printf("vmm: SETRUN done (cbuild->EL0) thr=0x%x at pc=0x%x", vm.setrunThread, pc)
						}
					} else {
						// enqueue / diagnostic: derive cpu0's processor from launchd's
						// CpuDatap (thread+0x188 -> cpu_data -> +0xe0).
						thrCpd, ok0 := vm.readKmem(vcpu, vm.setrunThread+0x188)
						cpu0proc, ok := uint64(0), false
						if ok0 && thrCpd >= 0xfffffff007000000 && thrCpd < 0xfffffffe00000000 {
							cpu0proc, ok = vm.readKmem(vcpu, thrCpd+0xe0)
						}
						if ok && cpu0proc >= 0xfffffff007000000 && cpu0proc < 0xfffffffe00000000 {
							vm.setrunProc = cpu0proc
							if act == "enqueue" {
								if vm.enqueueSetrunThread(vcpu, vm.setrunThread, cpu0proc) {
									vm.setrunDone = true
									vm.lastUnparkAt = time.Now()
									log.Printf("vmm: SETRUN done (direct enqueue) thr=0x%x cpu0proc=0x%x", vm.setrunThread, cpu0proc)
								}
							} else {
								vm.setrunDone = true
								log.Printf("vmm: SETRUN captured+dumped only (cpu0proc=0x%x cpu_data=0x%x); set VMM_XNU_SETRUN_ACT=enqueue|cswitch", cpu0proc, thrCpd)
							}
						} else if vm.setrunCtr%200 == 0 {
							log.Printf("vmm: SETRUN cpu0proc unresolved: thrCpd=0x%x ok0=%v cpu0proc=0x%x ok=%v", thrCpd, ok0, cpu0proc, ok)
						}
					}
				}
				// Post-injection: watch whether cpu0 context-switches to the enqueued
				// thread. proc+0x170 = the bound run_queue we enqueued to; proc+0x4a0/
				// +0x4a8 = the diag "runq head/tail". Log both so we can tell whether
				// thread_select dequeues from where we enqueued.
				if vm.setrunDone {
					vm.setrunCtr++
					if !vm.bootfaultDumped && (pc == 0xffffffc000000000 || pc == 0xffffffc000000200 || pc == 0xfffffff007150000 || pc == 0xfffffff007150200) {
						vm.bootfaultDumped = true
						elrB, _ := vcpuGetSysReg(vcpu, 0xc201)
						esrB, _ := vcpuGetSysReg(vcpu, 0xc290)
						farB, _ := vcpuGetSysReg(vcpu, 0xc300)
						spsrB, _ := vcpuGetSysReg(vcpu, 0xc200)
						spE1B, _ := vcpuGetSysReg(vcpu, 0xe208)
						fiB, _ := vm.readInstrAt(vcpu, elrB)
						var gsB []string
						for r := 0; r < 24; r++ {
							v, _ := vcpuGetReg(vcpu, uint32(r))
							gsB = append(gsB, fmt.Sprintf("x%d=0x%x", r, v))
						}
						log.Printf("vmm: BOOTFAULT@vec=0x%x ELR=0x%x ESR=0x%x(ec=0x%x) FAR=0x%x instr@elr=0x%08x SP_EL1=0x%x SPSR=0x%x GPRs: %s", pc, elrB, esrB, (esrB>>26)&0x3f, farB, fiB, spE1B, spsrB, strings.Join(gsB, " "))
					}
					if vm.setrunCtr%40 == 0 {
						tpidrNow, _ := vcpuGetSysReg(vcpu, 0xc684)
						elr, _ := vcpuGetSysReg(vcpu, 0xc201)
						esr, _ := vcpuGetSysReg(vcpu, 0xc290)
						far, _ := vcpuGetSysReg(vcpu, 0xc300)
						spsr, _ := vcpuGetSysReg(vcpu, 0xc200)
						fi, _ := vm.readInstrAt(vcpu, elr)
						st2, _ := vm.readKmem(vcpu, vm.setrunThread+0x198)
						onCPU := ""
						if pc >= 0x100000000 && pc < 0x1000000000 {
							onCPU = "  <-- AT EL0!"
						}
						log.Printf("vmm: SETRUN post-state thr=0x%x state198=0x%x cur-thread=0x%x pc=0x%x ELR=0x%x ESR=0x%x(ec=0x%x) FAR=0x%x SPSR=0x%x instr@elr=0x%08x%s", vm.setrunThread, st2, tpidrNow, pc, elr, esr, (esr>>26)&0x3f, far, spsr, fi, onCPU)
						if pc == 0xffffffc000000200 || pc == 0xffffffc000000000 || pc == 0xfffffff007150200 || pc == 0xfffffff007150000 {
							// Bootstrap fault halted at the spun vector: ELR=faulting PC,
							// ESR=class. Dump GPRs + SPs for the full picture.
							spE1, _ := vcpuGetSysReg(vcpu, 0xe208)
							spE0, _ := vcpuGetSysReg(vcpu, 0xc208)
							ttbr0v, _ := vcpuGetSysReg(vcpu, 0xc100)
							finstr, _ := vm.readInstrAt(vcpu, elr)
							var gs []string
							for r := 0; r < 24; r++ {
								v, _ := vcpuGetReg(vcpu, uint32(r))
								gs = append(gs, fmt.Sprintf("x%d=0x%x", r, v))
							}
							log.Printf("vmm: BOOTFAULT ELR=0x%x ESR=0x%x(ec=0x%x) FAR=0x%x instr@elr=0x%08x SP_EL1=0x%x SP_EL0=0x%x TTBR0=0x%x fromEL=%d GPRs: %s", elr, esr, (esr>>26)&0x3f, far, finstr, spE1, spE0, ttbr0v, (spsr>>2)&3, strings.Join(gs, " "))
						}
						if pc == 0xfffffff0072a79ec { // spun "Invalid kernel stack pointer" check
							x0c, _ := vcpuGetReg(vcpu, 0)
							x1c, _ := vcpuGetReg(vcpu, 1)
							x8c, _ := vcpuGetReg(vcpu, 8)
							ss100, _ := vm.readKmem(vcpu, x1c+0x100)
							ss3c, _ := vm.readKmem(vcpu, x1c+0x3c)
							ss0, _ := vm.readKmem(vcpu, x1c)
							kstk, _ := vm.readKmem(vcpu, tpidrNow+0x130)
							log.Printf("vmm: KSTKCHK x0(type-ptr)=0x%x x1(saved-state)=0x%x x8(rejected-SP)=0x%x [x1+0]=0x%x [x1+0x3c]=0x%x [x1+0x100]=0x%x kernel_stack[thr+0x130]=0x%x", x0c, x1c, x8c, ss0, ss3c, ss100, kstk)
						}
					}
				}
			}
			// REAPTIMER: thread_deallocate (0x71c9fb8) spins in two delay loops waiting
			// for a dying thread's wait/depress timer-active counts to drain
			// ([thread+0x1d4] signed, [thread+0x3d8] u16). On this stubbed-timer VM a
			// terminating thread's timer_call never inactivates, so a count sticks
			// nonzero and the teardown (and launchd's exec, which reaps the old task's
			// threads) hangs. Fix: at the reaper wait call site (0x71cab14, spun),
			// x0 = the dying thread — drain any stuck timer-active count to 0, then
			// EMULATE the `bl 0x71bb360` so it proceeds through its OWN lock-balanced
			// path. The dying thread's timers are meant to be inactive anyway.
			if vm.xnu && pc == 0xfffffff0071cab14 {
				th, _ := vcpuGetReg(vcpu, 0) // x0 = thread being deallocated
				if th >= 0xfffffff200000000 && th < 0xfffffffe00000000 {
					wa, _ := vm.readKmem(vcpu, th+0x1d0) // [th+0x1d4] is the high word
					da, _ := vm.readKmem(vcpu, th+0x3d8)
					waCount := uint32(wa >> 32) // [th+0x1d4]
					daCount := uint16(da)       // [th+0x3d8]
					if waCount != 0 || daCount != 0 {
						if int32(waCount) > 0 {
							vm.writeKmem(vcpu, th+0x1d4, 0, 4)
						}
						if daCount != 0 {
							vm.writeKmem(vcpu, th+0x3d8, 0, 2)
						}
						if vm.reapTimerHits < 40 {
							vm.reapTimerHits++
							log.Printf("vmm: REAPTIMER thread=0x%x wait_active[+0x1d4]=0x%x depress_active[+0x3d8]=0x%x -> drained", th, waCount, daCount)
						}
					}
				}
				// emulate the patched `bl 0x71bb360` (lock-balanced normal path)
				_ = vcpuSetReg(vcpu, 30, pc+4)
				_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff0071bb360)
			}
			// REAPFIX: lock-safe condition-satisfaction for the task_deallocate reaper
			// wait. Once the init thread is captured, on every sample zero the drain
			// count (task+0x3d8) and clear the waiting flag (task+0x198 bit4) on the
			// task being deallocated, so the next deadline-poll of delay_for_interval
			// returns "clean" and task_deallocate unwinds its own locks. The task is
			// found by scanning the parked thread's saved switch-frame for a heap
			// pointer whose [+0x198] has bit4 set (the flag task_deallocate sets before
			// sleeping). Applied repeatedly since the poll re-checks each wake.
			if vm.xnu && vm.initThread != 0 && os.Getenv("VMM_XNU_REAPFIX") != "" {
				vm.reapFix(vcpu)
			}
			// After capture+release, periodically re-dump the init thread struct to
			// catch its BLOCKED state (wait_event/waitq populate on thread_block).
			if vm.xnu && vm.initThread != 0 && os.Getenv("VMM_XNU_THREADDUMP") != "" {
				vm.initDumpCtr++
				if vm.initDumpCtr == 60 || vm.initDumpCtr == 200 {
					log.Printf("vmm: THREADDUMP re-dump #%d (init thread now blocked?)", vm.initDumpCtr)
					vm.dumpKStruct(vcpu, "thread-BLOCKED", vm.initThread, 0x400)
					// Offsets from kernel accessors: thread->task=[+0x3b8] (current_task),
					// task->proc=[+0x378] (get_bsdtask_info).
					if task, ok := vm.readKmem(vcpu, vm.initThread+0x3b8); ok && task >= 0xfffffff200000000 && task < 0xfffffffe00000000 {
						log.Printf("vmm: THREADDUMP blocked-thread task=0x%x", task)
						vm.dumpKStruct(vcpu, "task", task, 0x400)
						if proc, ok := vm.readKmem(vcpu, task+0x378); ok && proc >= 0xfffffff200000000 && proc < 0xfffffffe00000000 {
							log.Printf("vmm: THREADDUMP task->proc=0x%x", proc)
							vm.dumpKStruct(vcpu, "proc", proc, 0xd0)
						}
					}
					// kstackptr (thread+0x1d8) points at the saved switch-frame when the
					// thread is blocked. Its stored LRs are the exact sleep call stack —
					// walk them to name the blocking call precisely.
					if ksp, ok := vm.readKmem(vcpu, vm.initThread+0x1d8); ok && ksp >= 0xfffffff000000000 {
						log.Printf("vmm: THREADDUMP kstackptr=0x%x — proper fp-chain walk:", ksp)
						stackPage := ksp &^ 0x3fff
						var fp uint64
						for off := uint64(0); off < 0x80; off += 8 {
							v, ok := vm.readKmem(vcpu, ksp+off)
							if !ok || v <= ksp || v&^0x3fff != stackPage {
								continue
							}
							if lr, ok2 := vm.readKmem(vcpu, v+8); ok2 && lr >= 0xfffffff007148000 && lr < 0xfffffff0077d4000 {
								fp = v
								break
							}
						}
						if fp == 0 {
							log.Printf("vmm: THREADDUMP   no fp found; raw text values:")
							for off := uint64(0); off < 0x200; off += 8 {
								v, _ := vm.readKmem(vcpu, ksp+off)
								if v >= 0xfffffff007148000 && v < 0xfffffff0077d4000 {
									log.Printf("vmm: THREADDUMP   frame+0x%03x = 0x%x LR?", off, v)
								}
							}
						}
						for i := 0; i < 16 && fp != 0 && fp&^0x3fff == stackPage; i++ {
							nfp, ok1 := vm.readKmem(vcpu, fp)
							lr, ok2 := vm.readKmem(vcpu, fp+8)
							if !ok1 || !ok2 {
								break
							}
							log.Printf("vmm: THREADDUMP   #%d fp=0x%x lr=0x%x", i, fp, lr)
							if nfp <= fp {
								break
							}
							fp = nfp
						}
						// the waitq the thread is parked on (thread+0x398) + read its owner
						// if it looks like an rw-lock (owner field commonly near the head)
						if wq, ok := vm.readKmem(vcpu, vm.initThread+0x398); ok && wq >= 0xfffffff007000000 {
							log.Printf("vmm: THREADDUMP waitq/global @thread+0x398 = 0x%x", wq)
							vm.dumpKStruct(vcpu, "waitq", wq&^0xf, 0x40)
						}
					}
				}
			}
			// COMMPAGE PROBE: when a sample lands in the Darwin commpage range
			// (0xffffffc000000000+, the bottom of the 39-bit TTBR1 half) dump the
			// full page-table walk with the CORRECT XNU 16KB walker. The ambient
			// readInstrAt above uses vm.translate (the 4KB-granule / RamBase Linux
			// walker) for high VAs < xnuVirtBase, which is why these samples always
			// showed instr=0. Dump for BOTH the live TTBR1 and TTBR0 (EL0 uses the
			// EL1&0 regime = both tables), several times across the run so a
			// TRANSIENT absence is distinguishable from a persistent one. CPSR tells
			// EL0 vs EL1 at the sample; LR/SP give the caller context.
			if vm.xnu && pc >= 0xffffffc000000000 && pc < 0xffffffc000100000 && vm.xnuCPWalks < 12 {
				vm.xnuCPWalks++
				ttbr1cp, _ := vcpuGetSysReg(vcpu, 0xc101)
				ttbr0, _ := vcpuGetSysReg(vcpu, 0xc100)
				cpsr, _ := vcpuGetReg(vcpu, HV_REG_CPSR)
				lr, _ := vcpuGetReg(vcpu, 30)
				sp, _ := vcpuGetSysReg(vcpu, 0xc208)   // SP_EL0
				esr, _ := vcpuGetSysReg(vcpu, 0xc290)  // ESR_EL1
				elr, _ := vcpuGetSysReg(vcpu, 0xc201)  // ELR_EL1
				far, _ := vcpuGetSysReg(vcpu, 0xc300)  // FAR_EL1
				vbar, _ := vcpuGetSysReg(vcpu, 0xc600) // VBAR_EL1
				spsr, _ := vcpuGetSysReg(vcpu, 0xc200) // SPSR_EL1 (state at the exception)
				log.Printf("vmm: CPWALK #%d pc=0x%x cpsr=0x%x (M=0x%x EL=%d) lr=0x%x sp_el0=0x%x ttbr0=0x%x ttbr1=0x%x mach=%d",
					vm.xnuCPWalks, pc, cpsr, cpsr&0xf, (cpsr>>2)&0x3, lr, sp, ttbr0, ttbr1cp, machTime()-vm.machBoot)
				// If pc is a VBAR-relative vector entry, the exception syndrome that
				// brought us here is still live in ESR/ELR/FAR/SPSR_EL1. This names
				// WHY the kernel keeps landing at the vector (the fault the handler
				// is looping on), which is the real frontier behind the "commpage".
				log.Printf("vmm: CPWALK #%d vbar=0x%x vec-off=0x%x esr=0x%x (ec=0x%x) elr=0x%x far=0x%x spsr=0x%x",
					vm.xnuCPWalks, vbar, pc-vbar, esr, (esr>>26)&0x3f, elr, far, spsr)
				vm.xnuWalkDump("ttbr1", ttbr1cp, pc)
				vm.xnuWalkDump("ttbr0", ttbr0, pc)
			}
			if vm.xnu {
				vctl, _ := vcpuGetSysReg(vcpu, 0xdf19)  // CNTV_CTL_EL0
				vcval, _ := vcpuGetSysReg(vcpu, 0xdf1a) // CNTV_CVAL_EL0
				voff, _ := vcpuGetVtimerOffset(vcpu)
				spsr, _ := vcpuGetSysReg(vcpu, 0xc200)
				log.Printf("vmm: samp-timer CNTV_CTL=0x%x CNTV_CVAL=0x%x vtimerOff=0x%x guestNow=0x%x spsr(DAIF)=0x%x ticks=%d",
					vctl, vcval, voff, machTime()-vm.machBoot, spsr, vm.vtimerTicks)
				// Periodic PROCS snapshot (time-throttled; this is the hot sampler
				// path). A healthy daemon fleet shows many distinct persistent names;
				// a crash-loop shows launchd alone with a max-pid that climbs.
				if os.Getenv("VMM_XNU_PROCS") != "" && time.Since(vm.bootTime) > 25*time.Second && time.Since(vm.lastProcSnap) > 15*time.Second {
					vm.lastProcSnap = time.Now()
					vm.findAllProcs(vcpu)
				}
				// Fast crash-reason hunt: catch a zombie tccd/containermanagerd's abort
				// string (they live ~1s, so poll ~1.2s, far tighter than PROCS' 15s).
				if os.Getenv("VMM_XNU_CRASHSCAN") != "" && time.Since(vm.bootTime) > 25*time.Second && time.Since(vm.lastCrashScan) > 1200*time.Millisecond {
					vm.lastCrashScan = time.Now()
					vm.scanExitReasons(vcpu)
				}
				// Periodic boot-framebuffer capture -> PNG, so we can watch what the
				// kernel console paints across the boot.
				if os.Getenv("VMM_XNU_FB") != "" && time.Since(vm.bootTime) > 6*time.Second && time.Since(vm.lastFbDump) > 8*time.Second {
					vm.lastFbDump = time.Now()
					// Faithful scanout: if the disp0 model captured the IOMFB fetch descriptor,
					// walk dart-disp0 to the BGRA8888 surface and save it as a PNG (first REAL
					// faithful pixels — the CPU-composited home screen the display scans out).
					if vm.disp != nil {
						if pix, w, h := vm.disp.scanout(); pix != nil {
							out := os.Getenv("VMM_XNU_FBOUT")
							if out == "" {
								out = "/tmp/disp0_scanout.png"
							}
							img := image.NewRGBA(image.Rect(0, 0, w, h))
							for i := 0; i+3 < len(pix) && i+3 < len(img.Pix); i += 4 {
								img.Pix[i+0], img.Pix[i+1], img.Pix[i+2], img.Pix[i+3] = pix[i+2], pix[i+1], pix[i+0], 0xff // BGRA->RGBA
							}
							if f, e := os.Create(out); e == nil {
								png.Encode(f, img)
								f.Close()
								vm.dispScanN++
								if vm.dispScanN <= 3 || vm.dispScanN%20 == 0 {
									log.Printf("vmm: disp0 FAITHFUL SCANOUT #%d -> %s (%dx%d, IOVA=0x%x stride=%d)", vm.dispScanN, out, w, h, vm.disp.scanIOVA, vm.disp.scanStride)
								}
							}
						}
					}
					// One-shot: dump the kernel's runtime console framebuffer descriptor,
					// PE_state.video @0xfffffff00712dcc8 (read by IOPlatformExpert::getConsoleInfo).
					// Layout: v_baseAddr@+0, v_display@+8, v_rowBytes@+0x10, v_width@+0x18,
					// v_height@+0x20, v_depth@+0x28. Tells us whether the console actually holds
					// OUR boot FB (== xnuFramebufferIPA) or the kernel swapped/zeroed it.
					if !vm.peVideoDumped && time.Since(vm.bootTime) > 20*time.Second {
						vm.peVideoDumped = true
						const pv = 0xfffffff00712dcc8
						ba, _ := vm.readKmem(vcpu, pv)
						disp, _ := vm.readKmem(vcpu, pv+8)
						rb, _ := vm.readKmem(vcpu, pv+0x10)
						wv, _ := vm.readKmem(vcpu, pv+0x18)
						hv, _ := vm.readKmem(vcpu, pv+0x20)
						dv, _ := vm.readKmem(vcpu, pv+0x28)
						log.Printf("vmm: PE_state.video base=0x%x display=0x%x rowBytes=%d %dx%d depth=%d (ourFB ipa=0x%x)",
							ba, disp, rb, wv, hv, dv, uint64(xnuFramebufferIPA))
					}
					if os.Getenv("VMM_XNU_VFB") != "" {
						// Rasterize iOS's REAL kernel log as the verbose (-v) boot screen.
						vm.renderVerboseScreen(vcpu)
					} else if os.Getenv("VMM_XNU_RAWFB") != "" {
						// Capture iOS's ACTUAL boot framebuffer (no VMM overlay drawn).
						vm.dumpFramebuffer("vmfb.png")
					} else {
						vm.renderBootScreen(vcpu)
					}
					if os.Getenv("VMM_XNU_SCANFB") != "" && !vm.fbScanned && time.Since(vm.bootTime) > 90*time.Second {
						vm.fbScanned = true
						vm.scanForSurfaces()
					}
					// (VMM_SB_SCAN now runs on a fixed-timer goroutine in run(), not here.)
				}
				// VMM_KB_SE_SKIP: race keybagd's --init by scanning guest RAM for its
				// Secure-Element predicate the moment its decompressed __text page is
				// resident, and NOP it to "no SE" so keybagd skips the nfcd SE XPC that
				// otherwise hangs. Runs in the vcpu-exit handler (guest halted =
				// safe RAM write); frequent + idempotent until it lands before execution.
				// Userspace RAM-patches (KB_SE_SKIP, CM_LEGACY): at most ONE full-RAM scan
				// per tick, and STOP each once its target is patched. Two concurrent scans
				// per tick stalled the guest enough to trip ApplePMGR's _syncDeviceStatusChange
				// timing watchdog ( regression); one scan/tick matches the proven-safe
				// KB_SE-alone cost. keybagd is patched first (priority), then containermanager.
				if os.Getenv("VMM_KB_SE_SKIP") != "" && time.Since(vm.bootTime) > 12*time.Second &&
					!vm.kbSeDone && time.Since(vm.lastKbScan) >= 15*time.Millisecond {
					vm.lastKbScan = time.Now()
					// the KB_SE full-RAM scan runs every 15ms from t>12s until keybagd's
					// page appears+patches; if keybagd is slow to launch (timing variance) that is
					// tens of seconds of full-RAM scanning -> the SAME ApplePMGR perf-state watchdog
					// that broke the CM scan (real "takes too long" panics observed at t~62s while
					// KB_SE was still searching). Compensate the scan halt so it never inflates the
					// guest perf-state execTime.
					vtStart := machTime()
					got := vm.scanPatchKeybagdSE()
					vm.compensateVtimer(vcpu, vtStart)
					if got > 0 {
						vm.kbSePatches += got
						vm.kbSeDone = true
					}
				}
				// CM_LEGACY: binary-confirmed patch of containermanagerd's _lock_resync
				// early-exit gate (0x100007718 cbz->b 0x100007ba8) so it skips the blocking
				// listAllPersonaAttributes XPC. GENTLE keep-scanning (150ms, own throttle) so it
				// catches containermanagerd's LIVE __text page (the first match can be a transient
				// exec-setup copy) WITHOUT the PMGR-tripping cost of 15ms scanning. Bounded to
				// t<120s (the daemon+request happen by then). One scan/tick, never with KB_SE.
				// CM_LEGACY: cheap TASK-TARGETED patch — scans only containermanagerd's
				// own __text (via its page-table root), so it does not saturate a host core or
				// halt the guest long enough to trip ApplePMGR's perf-state watchdog (unlike the
				// full-RAM scan). Runs periodically until it lands the patch on the live page.
				// CM_LEGACY: run the full-RAM persona-msgSend scan EXACTLY like the
				// proven-safe KB_SE scan — same exit-handler, same 15ms, ONE scan/tick — but
				// ONLY after keybagd is patched (kbSeDone) so the two never overlap (double
				// scanning per tick is what tripped ApplePMGR). Keep-scanning (patch
				// ALL copies each pass, no cmLegacyDone stop) so the LIVE decompressed page is
				// caught the instant it appears in the cache — BEFORE it's mapped/executed (the
				// pre-exec window; the task-targeted patch missed it because
				// it only sees already-mapped pages). Bounded t<120s.
				if os.Getenv("VMM_CM_LEGACY") != "" && vm.kbSeDone && !vm.cmLegacyDone &&
					time.Since(vm.bootTime) < 600*time.Second && time.Since(vm.lastCmScan) >= 50*time.Millisecond {
					vm.lastCmScan = time.Now()
					// KEEP patching every decompressed cache copy each pass (defeats the
					// transient-exec-copy vs live-request-copy race — whichever appears, it gets
					// patched in its pre-exec window), and STOP only when the LIVE mapped page
					// (via containermanager's page tables) actually shows the patch. The reason
					// this kept-scan is now safe: compensateVtimer hides each scan's guest-halt
					// from the virtual counter, so no matter how long we scan waiting for the live
					// page, the ApplePMGR perf-state execTime never inflates -> no watchdog panic
					// (the ONLY thing that broke's proven-working patch, frames 21->18).
					vtStart := machTime()
					patched := vm.scanPatchCMLegacyFull()
					confirmed := vm.patchCMTargeted(vcpu)
					vm.compensateVtimer(vcpu, vtStart)
					// STOP as soon as the bg scan patches a copy (n>0) OR the live page
					// is confirmed. Empirically one bg-patch of CM's persona-query page unblocks
					// CM (daemons 64->101), so waiting for patchCMTargeted's live-confirm (which
					// often never fires) just keeps the expensive scan running for the whole boot
					// -> ~14s of accumulated vtimer skew -> guest instability (IABT). Bounding the
					// scan to the pre-patch window keeps the skew small and lets the guest run at
					// full speed once CM is unblocked.
					if patched > 0 || confirmed {
						vm.cmLegacyDone = true
						log.Printf("vmm: CM_LEGACY stopping scan — bg-patched=%d live-confirmed=%v (vtimer-comp hid %.1fms total)", patched, confirmed, float64(vm.vtCompTotal)/24000.0)
					}
				}
				// CSP_NULL: patch container_system_path_for_identifier (shared cache) to
				// return NULL, so backboardd's sync XPC to the stuck containermanagerd is skipped.
				// Runs EARLY (t>5s) so it lands before backboardd's call (~t20s); the shared cache
				// is resident from early boot. vtimer-comp hides the scan halt (no PMGR). One-shot.
				// EARLY (t>5s): the slide-independent stub needs no runtime address, and the
				// unique 64-byte sig has no false positives — so patch before backboardd's
				// container_system_path call (which happens during its early init).
				if os.Getenv("VMM_CSP_NULL") != "" && !vm.cspDone &&
					time.Since(vm.bootTime) > 5*time.Second && time.Since(vm.lastCmScan) >= 50*time.Millisecond {
					vm.lastCmScan = time.Now()
					vtS := machTime()
					got := vm.scanPatchCSP()
					vm.compensateVtimer(vcpu, vtS)
					if got > 0 {
						vm.cspDone = true
						log.Printf("vmm: CSP done — container_system_path returns malloc'd path (vtimer-comp %.1fms)", float64(vm.vtCompTotal)/24000.0)
					}
				}
				// CSGP: patch _commonSystemContainerPathOperation (the shared-cache impl
				// behind container_system_group_path_for_identifier) the SAME way as CSP — from the
				// vcpu-exit handler (guest halted, vtimer-compensated). The concurrent SB_SCAN
				// goroutine can't reliably scan shared-cache CODE pages while the guest runs, so it
				// found the sig 0 times; here it lands. SpringBoard's MAIN thread hits this during
				// home-screen setup (~t170s) and blocks in a sync XPC to the unresponsive
				// containermanagerd; returning a malloc'd "/var/tmp" unblocks main -> SBHomeScreen
				// populates (wallpaper+icons, all CPU-drawable) -> GPU-free renderInContext.
				if os.Getenv("VMM_CSGP") != "" && !vm.csgpDone &&
					time.Since(vm.bootTime) > 5*time.Second && time.Since(vm.lastCsgpScan) >= 50*time.Millisecond {
					vm.lastCsgpScan = time.Now()
					vtS := machTime()
					got := vm.scanPatchCSGP()
					vm.compensateVtimer(vcpu, vtS)
					if got > 0 {
						vm.csgpDone = true
						log.Printf("vmm: CSGP done — _commonSystemContainerPathOperation returns /var/tmp (SpringBoard main unblocks from system-group container sync-XPC)")
					}
				}
				// TILE_NULL: patch CMPhoto's __isTileDecoderAvailable to return NO. Its
				// dispatch_once probe creates a VTTileDecompressionSessionRemote (FigRPC sync mach_msg
				// to the dead videotoolbox/mediaserverd) to test the HW tile decoder, blocking
				// SpringBoard's MAIN thread while decoding the wallpaper. Returning NO -> non-tiled CPU
				// decode. Patched from the vcpu-exit handler (guest halted, vtimer-comp); persists in
				// the shared cache across SpringBoard relaunches, so the next launch never blocks here.
				if os.Getenv("VMM_TILE_NULL") != "" && !vm.tileDone &&
					time.Since(vm.bootTime) > 5*time.Second && time.Since(vm.lastTileScan) >= 50*time.Millisecond {
					vm.lastTileScan = time.Now()
					vtS := machTime()
					got := vm.scanPatchTile()
					vm.compensateVtimer(vcpu, vtS)
					if got > 0 {
						vm.tileDone = true
						log.Printf("vmm: TILE done — __isTileDecoderAvailable returns NO (CMPhoto wallpaper decode uses CPU, no VT-remote block)")
					}
				}
				// LSCLEAN: no-op CoreServices __LSServerCleanEphemeralMobileContainersForFirstBoot so
				// lsd's MAIN finishes _performFirstBootWorkIfNecessary (it blocks there in a sync XPC to the
				// unresponsive containermanagerd via container_create_or_lookup_path) and SERVES LaunchServices
				// -> SpringBoard's LS queries return real apps -> home-screen icons. Shared-cache patch, lands
				// before lsd runs the cleanup (an in-process shim hook loses the CoreServices-init race).
				if os.Getenv("VMM_LSCLEAN") != "" && !vm.lscleanDone &&
					time.Since(vm.bootTime) > 5*time.Second && time.Since(vm.lastLscleanScan) >= 50*time.Millisecond {
					vm.lastLscleanScan = time.Now()
					vtS := machTime()
					got := vm.scanPatchLSClean()
					vm.compensateVtimer(vcpu, vtS)
					if got > 0 {
						vm.lscleanDone = true
						log.Printf("vmm: LSCLEAN done — lsd first-boot ephemeral cleanup no-op'd (lsd serves LaunchServices, no containermanagerd block)")
					}
				}
				// LSNU: force _LSDatabaseNeedsUpdate -> 0 so every LaunchServices context-init in
				// SpringBoard takes the LOCAL on-disk-DB path instead of __LSCopyServerStore -> the dead lsd.
				// This breaks the recurring LS os_unfair_lock deadlock (addObserver / _load / UTType folder-name
				// lookup during icon-model unarchive) at its source, for all callers. Must land before SB's first
				// LS context-init; the shared cache is resident early. Env VMM_LSNU.
				if os.Getenv("VMM_LSNU") != "" && !vm.lsnuDone &&
					time.Since(vm.bootTime) > 5*time.Second && time.Since(vm.lastLsnuScan) >= 50*time.Millisecond {
					vm.lastLsnuScan = time.Now()
					vtS := machTime()
					got := vm.scanPatchLSNU()
					vm.compensateVtimer(vcpu, vtS)
					if got > 0 {
						vm.lsnuDone = true
						log.Printf("vmm: LSNU done — _LSDatabaseNeedsUpdate returns 0 (LaunchServices resolves locally, no lsd deadlock)")
					}
				}
				// BKS_BYPASS: patch BKSDisplayGetMainScreenInfo to hand SpringBoard a
				// fabricated 640x1136@2x screen without the mach msg to the stuck backboardd
				// display service, so SpringBoard builds its home-screen UI for CPU rendering.
				if os.Getenv("VMM_BKS_BYPASS") != "" && !vm.bksDone &&
					time.Since(vm.bootTime) > 5*time.Second && time.Since(vm.lastBksScan) >= 60*time.Millisecond {
					vm.lastBksScan = time.Now()
					vtS := machTime()
					got := vm.scanPatchBKS()
					vm.compensateVtimer(vcpu, vtS)
					if got > 0 {
						vm.bksDone = true
						log.Printf("vmm: BKS done — SpringBoard main screen fabricated 640x1136 (no display-service XPC)")
					}
				}
				// CTX_BYPASS: patch the CAContext-creation MIG stub (QuartzCore shared
				// cache) to fabricate the render-server reply in place — SpringBoard gets a
				// CAContext without the (GPU-blocked) render server, so it can build its home
				// screen layer tree for renderInContext. Make-or-break: does SB advance past
				// context creation, or block on the next render RPC?
				if os.Getenv("VMM_CTX_BYPASS") != "" && !vm.ctxDone &&
					time.Since(vm.bootTime) > 5*time.Second && time.Since(vm.lastCtxScan) >= 60*time.Millisecond {
					vm.lastCtxScan = time.Now()
					vtS := machTime()
					got := vm.scanPatchCTX()
					vm.compensateVtimer(vcpu, vtS)
					if got > 0 {
						vm.ctxDone = true
						log.Printf("vmm: CTX done — CAContext-creation reply fabricated in-place (no render server)")
					}
				}
				// CTX2: fabricate the NEXT render-server RPC (0x9d28) FrontBoard shell-init
				// blocks on, with a simple reply (id 0x9d8c). Same gate/technique as CTX.
				if os.Getenv("VMM_CTX_BYPASS") != "" && !vm.ctx2Done &&
					time.Since(vm.bootTime) > 5*time.Second && time.Since(vm.lastCtx2Scan) >= 60*time.Millisecond {
					vm.lastCtx2Scan = time.Now()
					vtS := machTime()
					got := vm.scanPatchCTX2()
					vm.compensateVtimer(vcpu, vtS)
					if got > 0 {
						vm.ctx2Done = true
						log.Printf("vmm: CTX2 done — 0x9d28 render-server reply fabricated in-place")
					}
				}
				// GPU_POLLBREAK: break backboardd's CARenderServer IOAcceleratorES
				// wait so its render server initializes — reconnaissance for where a real GPU is needed.
				if os.Getenv("VMM_GPU_POLLBREAK") != "" && !vm.gpuPollDone &&
					time.Since(vm.bootTime) > 5*time.Second && time.Since(vm.lastGpuPollScan) >= 60*time.Millisecond {
					vm.lastGpuPollScan = time.Now()
					vtS := machTime()
					got := vm.scanPatchGPUPoll()
					vm.compensateVtimer(vcpu, vtS)
					if got > 0 {
						vm.gpuPollDone = true
						log.Printf("vmm: GPU_POLLBREAK done — backboardd render server released from GPU wait")
					}
				}
				// QC_SOFTWARE (reference-exact, no GPU): force CA::WindowServer::EAGLServer::renderer()
				// onto Apple's REAL software renderer (SWContext) so backboardd composites SpringBoard
				// on the CPU with no Metal. Keep scanning until the QuartzCore page faults in + is patched.
				if os.Getenv("VMM_QC_SOFTWARE") != "" && !vm.qcSoftwareDone &&
					time.Since(vm.bootTime) > 10*time.Second && time.Since(vm.lastQcSoftScan) >= 150*time.Millisecond {
					vm.lastQcSoftScan = time.Now()
					const qcWin = 64 << 20 // 64 MiB window/tick — bounded freeze, no vCPU starvation
					start := vm.qcScanOff
					end := start + qcWin
					if end > len(vm.ram) {
						end = len(vm.ram)
					}
					vtS := machTime()
					got := vm.scanPatchQCSoftware(start, end)
					vm.compensateVtimer(vcpu, vtS)
					if end >= len(vm.ram) {
						vm.qcScanOff = 0 // wrap
					} else {
						vm.qcScanOff = end - 32 // overlap so a boundary-spanning signature isn't missed
					}
					if got > 0 {
						vm.qcSoftwareDone = true
						log.Printf("vmm: QC_SOFTWARE done — QuartzCore compositor forced onto CPU software renderer")
					}
				}
				// GS_SCALE: patch GSMainScreenScaleFactor()->2.0, the system-wide
				// main-screen scale source (surfaces as MG main-screen-scale=0 / FBSDisplayMode scale=0).
				if os.Getenv("VMM_GS_SCALE") != "" && !vm.gsScaleDone &&
					time.Since(vm.bootTime) > 5*time.Second && time.Since(vm.lastGsScaleScan) >= 60*time.Millisecond {
					vm.lastGsScaleScan = time.Now()
					vtS := machTime()
					got := vm.scanPatchGSScale()
					vm.compensateVtimer(vcpu, vtS)
					if got > 0 {
						vm.gsScaleDone = true
						log.Printf("vmm: GS_SCALE done — GSMainScreenScaleFactor -> 2.0")
					}
				}
				// FBS_SCALE: force the FBSDisplayMode scale to 2.0 so the empty
				// CADisplayMode's scale=0 doesn't throw "cannot be configured"/"MainScreenScale invalid".
				if os.Getenv("VMM_FBS_SCALE") != "" && !(vm.fbsCfgDone && vm.fbsAccDone && vm.fbsInitDone) &&
					time.Since(vm.bootTime) > 5*time.Second && time.Since(vm.lastFbsScaleScan) >= 60*time.Millisecond {
					vm.lastFbsScaleScan = time.Now()
					vtS := machTime()
					vm.scanPatchScale()
					vm.compensateVtimer(vcpu, vtS)
					if vm.fbsCfgDone && vm.fbsAccDone && vm.fbsInitDone && !vm.fbsScaleDone {
						vm.fbsScaleDone = true
						log.Printf("vmm: FBS_SCALE done — FBSDisplayMode config forced + scale accessor -> 2.0")
					}
				}
				// BB_SCALE: backboardd (the render-server HOST) reads its OWN cached
				// main-screen scale from a __DATA global (ldr d0,[x22,#0xe0] @ +0x1e19c) and raises
				// "MainScreenScale is not valid: 0.0" when it's 0 — crashing the render server so
				// SpringBoard's CAContext comes back contextId=0/renderServerPort=0 -> SIGSEGV. Force
				// that load to fmov d0,#2.0 so backboardd keeps a valid scale and hosts contexts.
				if os.Getenv("VMM_BB_SCALE") != "" &&
					time.Since(vm.bootTime) > 5*time.Second && time.Since(vm.lastBbScaleScan) >= 200*time.Millisecond {
					vm.lastBbScaleScan = time.Now()
					vtS := machTime()
					got := vm.scanPatchBBScale()
					vm.compensateVtimer(vcpu, vtS)
					if got > 0 {
						vm.bbScaleDone = true
						log.Printf("vmm: BB_SCALE patched %d new copy(ies) — MainScreenScale -> 2.0 (continuous+icache)", got)
					}
				}
				// BB_OVERLAY: break backboardd's main-thread container-XPC hang in
				// BKDisplayRenderOverlayPersistenceCoordinator init so main reaches the "system shell
				// servers" phase and stands up the system-app-server listener.
				if os.Getenv("VMM_BB_NOCONTAINER") != "" && !vm.bbOverlayDone &&
					time.Since(vm.bootTime) > 5*time.Second && time.Since(vm.lastBbOverlayScan) >= 60*time.Millisecond {
					vm.lastBbOverlayScan = time.Now()
					vtS := machTime()
					got := vm.scanPatchBBOverlay()
					vm.compensateVtimer(vcpu, vtS)
					if got > 0 {
						vm.bbOverlayDone = true
						log.Printf("vmm: BB_OVERLAY done — backboardd render-overlay container-XPC hang broken")
					}
				}
				// CFPREFS_BYPASS: break the SYSTEMIC CFPreferences->cfprefsd deadlock that
				// hangs backboardd's main thread in +[EXConcreteExtension initialize]. Neuter the CF
				// daemon-send to tail-call the replyHandler with nil -> disk-plist fallback, no block.
				if os.Getenv("VMM_CFPREFS_BYPASS") != "" && !vm.cfPrefsDone &&
					time.Since(vm.bootTime) > 5*time.Second && time.Since(vm.lastCfPrefsScan) >= 60*time.Millisecond {
					vm.lastCfPrefsScan = time.Now()
					vtS := machTime()
					got := vm.scanPatchCFPrefs()
					vm.compensateVtimer(vcpu, vtS)
					if got > 0 {
						vm.cfPrefsDone = true
						log.Printf("vmm: CFPREFS_BYPASS done — CFPreferences daemon-send neutered (disk fallback)")
					}
				}
				// AV_NOSCREEN: break backboardd's main-thread CASGetDisplays deadlock (via AVPlayer
				// +initialize) so main reaches render-server start; that unblocks SpringBoard's CADisplay query too.
				if os.Getenv("VMM_AV_NOSCREEN") != "" &&
					time.Since(vm.bootTime) > 5*time.Second && time.Since(vm.lastAvScreenScan) >= 300*time.Millisecond {
					vm.lastAvScreenScan = time.Now()
					vtS := machTime()
					got := vm.scanPatchAVScreen()
					vm.compensateVtimer(vcpu, vtS)
					if got > 0 {
						vm.avScreenCopies += got
						log.Printf("vmm: AV_NOSCREEN patched %d new copy(ies); total=%d", got, vm.avScreenCopies)
					}
				}
				// CASGD_EMPTY: make __CASGetDisplays early-return 0 displays. Scan CONTINUOUSLY
				// (not one-shot) and patch EVERY copy — diagnostic for why a one-shot patch didn't take
				// (multi-copy / page re-fault / COW). Logs a running copy count.
				if os.Getenv("VMM_CASGD_EMPTY") != "" &&
					time.Since(vm.bootTime) > 5*time.Second && time.Since(vm.lastCasgdScan) >= 300*time.Millisecond {
					vm.lastCasgdScan = time.Now()
					vtS := machTime()
					got := vm.scanPatchCASGD()
					vm.compensateVtimer(vcpu, vtS)
					if got > 0 {
						vm.casgdCopies += got
						log.Printf("vmm: CASGD_EMPTY patched %d new copy(ies); total=%d", got, vm.casgdCopies)
					}
				}
				// DM_NOSYNC: neuter DataMigration's sendMessageSync so backboardd's migration check
				// doesn't stall its queue -> the system-app check-in handler replies -> SpringBoard proceeds.
				if os.Getenv("VMM_DM_NOSYNC") != "" &&
					time.Since(vm.bootTime) > 5*time.Second && time.Since(vm.lastDmSyncScan) >= 300*time.Millisecond {
					vm.lastDmSyncScan = time.Now()
					vtS := machTime()
					got := vm.scanPatchDMSync()
					vm.compensateVtimer(vcpu, vtS)
					if got > 0 {
						vm.dmSyncCopies += got
						log.Printf("vmm: DM_NOSYNC patched %d new copy(ies); total=%d", got, vm.dmSyncCopies)
					}
				}
				// NO_DATAMIG: force BKSSystemShellService waitForDataMigration -> NO so the
				// system-app check-in doesn't wait on the blocked datamigrator, and backboardd replies.
				if os.Getenv("VMM_NO_DATAMIG") != "" &&
					time.Since(vm.bootTime) > 5*time.Second && time.Since(vm.lastNoDmScan) >= 300*time.Millisecond {
					vm.lastNoDmScan = time.Now()
					vtS := machTime()
					got := vm.scanPatchNoDataMig()
					vm.compensateVtimer(vcpu, vtS)
					if got > 0 {
						vm.noDmCopies += got
						log.Printf("vmm: NO_DATAMIG patched %d new copy(ies); total=%d", got, vm.noDmCopies)
					}
				}
				// CM_DECMPFS: the decmpfs decompress hook (hvc #0x76 at 0x735ac34) is
				// COLD-patched in xnu.go (I-cache-safe, no runtime-arm latency). It is self-gating
				// in handlePSCI case 0x76: inert (emulate-only) until kbSeDone, then it scans the
				// decompressed buffer for containermanagerd's persona-query bl and disarms after
				// patching. No runtime arming step needed here.
				// DISP_VBLANK: inject the display vblank IRQ (disp0 "interrupts"[0] =
				// AIC IRQ 140 on adbe0,s8000; enabled via MASK_CLR reg4 bit12=0x4190/0x1000
				// during boot) at ~60Hz. This drives the ADBE frame ISR -> IOMobileFrame-
				// buffer vblank -> CADisplayLink -> the render server composites a frame.
				// Queue the AIC IACK payload AND assert the CPU IRQ; the IACK handler in
				// socStub hands back (type1|irq) once, then 0 so the handler loop exits.
				// DISP_VBLANK (faithful): drive display vblank (disp0 AIC line 140) off the GUEST
				// counter (CNTVCT, 24 MHz) at ~60 Hz, raising it as a LEVEL line THROUGH the AIC
				// model — gated by the guest's own MASK_CLR(140), deasserted when the driver W1C-clears
				// disp0 status (reg[0]+0x102c) in socStub. No host wall clock, no single slot.
				// Faithful path: when the disp0 model is active, it owns the vblank — drive it
				// off the guest counter so the IOMFB driver's frame-IRQ wait (IOLockSleepDeadline,
				// "no packet IRQ received after N VBIs") is satisfied through the AIC.
				if vm.disp != nil {
					vm.disp.vblankTick(machTime() - vm.machBoot)
				}
				if os.Getenv("VMM_DISP_VBLANK") != "" && vm.disp == nil && vm.aic != nil && time.Since(vm.bootTime) > vblankStartSec()*time.Second {
					irq := uint32(140)
					if s := os.Getenv("VMM_DISP_VBLANK_IRQ"); s != "" {
						if n, e := strconv.ParseUint(s, 0, 32); e == nil {
							irq = uint32(n)
						}
					}
					gnow := machTime() - vm.machBoot                                // guest virtual-counter ticks (24 MHz) since vtimer zero
					if vm.lastVblankTick == 0 || gnow-vm.lastVblankTick >= 400000 { // 24e6/60 ≈ 400000 ticks/frame
						if vm.lastVblankTick == 0 {
							log.Printf("vmm: DISP_VBLANK (faithful) armed: AIC line %d at ~60Hz, guest-time driven", irq)
						}
						vm.lastVblankTick = gnow
						vm.dispIntStatus |= 1 // disp0 reg[0]+0x102c bit0 = frame/vblank-done (device status)
						vm.aic.raise(irq)     // model delivers iff the guest has MASK_CLR'd line 140
						vm.vblankN++
						if vm.vblankN <= 5 || vm.vblankN%300 == 0 {
							log.Printf("vmm: DISP_VBLANK (faithful) frame #%d line=%d deliverable=%v", vm.vblankN, irq, vm.aic.pending(0) >= 0)
						}
					}
				}
				// SEP co-exec (VMM_SEP_COEXEC): move any SEP->AP frames the real SEPOS emitted into
				// the AP outbox. No-op unless the co-exec broker is running; the push()/AIC raise it
				// performs stays on this (vcpu) thread as the transport model requires.
				if vm.sep != nil {
					vm.sep.drainCoexec()
				}
				// SEP_EMU: re-fire the SEP outbox IRQ on a timer while messages are queued
				// (the ISR handler may not be registered when RUN fires; keep asserting it
				// ~every 250ms until the AP's ISR reads the outbox and drains the queue).
				// Re-queue the RTKit HELLO until the AP acks (writes its inbox): the HELLO
				// handler gates on state [obj+0x148]==4/0x8000, which the AP sets slightly after
				// RUN, so the first HELLO can race ahead of that state.
				if os.Getenv("VMM_SEP_EMU") != "" && vm.sepBooted && vm.sepInboxN == 0 &&
					len(vm.sepOutbox) == 0 && time.Since(vm.lastSepHello) >= 500*time.Millisecond {
					vm.lastSepHello = time.Now()
					vm.sepOutbox = append(vm.sepOutbox, (uint64(1)<<52)|(uint64(0xc)<<16)|uint64(0xc))
					vm.sepHelloRetries++
					if vm.sepHelloRetries <= 6 || vm.sepHelloRetries%20 == 0 {
						log.Printf("vmm: SEP_EMU re-queued HELLO (retry #%d, awaiting AP ack)", vm.sepHelloRetries)
					}
				}
				if os.Getenv("VMM_SEP_EMU") != "" && vm.sepBooted && len(vm.sepOutbox) > 0 &&
					time.Since(vm.lastSepIRQ) >= 200*time.Millisecond {
					vm.lastSepIRQ = time.Now()
					// Rotate through the 4 DT sep interrupts [12,11,14,13] — we don't yet know
					// which is outbox-not-empty; whichever handler reads 0x4038 wins. Overridable
					// with VMM_SEP_IRQ (fixes it once identified).
					cands := []uint32{100, 98, 101, 99} // DT sep interrupts = u32[99,98,101,100]
					// (ASCII 'c','b','e','d'; the DT->json tool dropped the zero padding). outbox-
					// not-empty ~= the 4th (100) or 2nd (98); rotate all. VMM_SEP_IRQ pins one.
					if s := os.Getenv("VMM_SEP_IRQ"); s != "" {
						if n, e := strconv.ParseUint(s, 0, 32); e == nil {
							cands = []uint32{uint32(n)}
						}
					}
					irq := cands[vm.sepRefires%len(cands)]
					if vm.aic != nil {
						vm.aic.post(irq) // SEP outbox IRQ via the faithful AIC (edge-posted, mask-gated, dequeued on IACK)
					}
					vm.sepRefires++
					if vm.sepRefires <= 12 || vm.sepRefires%40 == 0 {
						log.Printf("vmm: SEP_EMU re-fire outbox IRQ %d #%d (queue=%d)", irq, vm.sepRefires, len(vm.sepOutbox))
					}
				}
				// AIC_TEST (spurious wall-clock CPU-IRQ injection) REMOVED — superseded by the
				// faithful AIC model (aic.go), which delivers only real modeled device lines.
				if os.Getenv("VMM_XNU_KLOG") != "" && time.Since(vm.bootTime) > 3*time.Second && time.Since(vm.lastKlog) > 3*time.Second {
					vm.lastKlog = time.Now()
					vm.dumpKernelLog(vcpu)
				}
				// When parked at waitForService (spin probe), dump the matching
				// dictionary (x0) and follow its pointers to surface the OSString
				// resource/class name it's waiting for.
				if os.Getenv("VMM_XNU_DICTDUMP") != "" && (pc == 0xfffffff00770b364 || pc == 0xfffffff00770bbe4 || pc == 0xfffffff00770b3d8) {
					ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
					x0v, _ := vcpuGetReg(vcpu, 0)
					rdb := func(va uint64, n int) []byte {
						if pa, _, ok := vm.xnuTranslate(ttbr1, va); ok && pa >= xnuRamBase && pa-xnuRamBase+uint64(n) <= uint64(len(vm.ram)) {
							return vm.ram[pa-xnuRamBase : pa-xnuRamBase+uint64(n)]
						}
						return nil
					}
					var strs []string
					seen := map[uint64]bool{}
					var follow func(va uint64, depth int)
					follow = func(va uint64, depth int) {
						if depth > 4 || va < 0xfffffff000000000 || seen[va] {
							return
						}
						seen[va] = true
						b := rdb(va, 64)
						if b == nil {
							return
						}
						// printable ASCII run?
						if s := printableRun(b); len(s) >= 3 {
							strs = append(strs, s)
						}
						for i := 0; i+8 <= len(b); i += 8 {
							follow(binary.LittleEndian.Uint64(b[i:]), depth+1)
						}
					}
					follow(x0v, 0)
					log.Printf("vmm: DICTDUMP x0=0x%x strings=%q", x0v, strs)
				}
				// Dump the FP chain so we can see WHICH function is blocked in
				// thread_block (the bsd_init step waiting pre-launchd).
				if os.Getenv("VMM_XNU_FPCHAIN") != "" {
					ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
					fp, _ := vcpuGetReg(vcpu, 29)
					rd := func(va uint64) (uint64, bool) {
						if pa, _, ok := vm.xnuTranslate(ttbr1, va); ok && pa >= xnuRamBase && pa-xnuRamBase+8 <= uint64(len(vm.ram)) {
							return binary.LittleEndian.Uint64(vm.ram[pa-xnuRamBase:]), true
						}
						return 0, false
					}
					var fr []string
					for i := 0; i < 12 && fp != 0; i++ {
						nfp, ok := rd(fp)
						lr2, ok2 := rd(fp + 8)
						if !ok || !ok2 {
							break
						}
						fr = append(fr, fmt.Sprintf("0x%x", lr2))
						fp = nfp
					}
					log.Printf("vmm: samp-fpchain pc=0x%x %s", pc, strings.Join(fr, " "))
				}
			}
			// XNU: if parked at the real EL1 vectors, dump the fault regs (the
			// handler is stuck at its first instruction, so ESR/ELR/FAR still
			// describe the original fault).
			if pc >= 0xfffffff007150000 && pc < 0xfffffff007150800 && !vm.xnuVecDumped {
				vm.xnuVecDumped = true
				elr, _ := vcpuGetSysReg(vcpu, 0xc201)
				far, _ := vcpuGetSysReg(vcpu, 0xc300)
				spsr, _ := vcpuGetSysReg(vcpu, 0xc200)
				fi, _ := vm.readInstrAt(vcpu, elr)
				log.Printf("vmm: XNU FAULT@vector: ec=0x%x elr=0x%x instr@elr=0x%08x far=0x%x spsr=0x%x", (esr>>26)&0x3f, elr, fi, far, spsr)
			}
			// Low-VBAR mrs-capture stub: parked at slotN+0x10 (the b .), with
			// x10=ESR_EL1 x11=FAR_EL1 x12=ELR_EL1 x13=SPSR_EL1 of the original
			// fault.
			if xnuLowVec != 0 && pc >= xnuLowVec && pc < xnuLowVec+0x800 && (pc-xnuLowVec)%0x80 == 0 && !vm.xnuVecDumped {
				vm.xnuVecDumped = true
				esrf, _ := vcpuGetSysReg(vcpu, 0xc290) // ESR_EL1
				farf, _ := vcpuGetSysReg(vcpu, 0xc300) // FAR_EL1
				elrf, _ := vcpuGetSysReg(vcpu, 0xc201) // ELR_EL1
				spsrf, _ := vcpuGetSysReg(vcpu, 0xc200)
				fi, _ := vm.readInstrAt(vcpu, elrf)
				slot := (pc - xnuLowVec) / 0x80
				log.Printf("vmm: XNU VFAULT slot=%d(%s) esr=0x%x(ec=0x%x) far=0x%x elr=0x%x instr@elr=0x%08x spsr=0x%x",
					slot, vecName(slot), esrf, (esrf>>26)&0x3f, farf, elrf, fi, spsrf)
			}
			// PANICCAP: stub at panic() spins at 0xfffffff0077c8408 after storing
			// x0..x7 to ram[0x3a000000]. Dump the captured panic args.
			if pc == 0xfffffff0077c83ec && !vm.xnuVecDumped {
				vm.xnuVecDumped = true
				var xs [8]uint64
				for i := 0; i < 8; i++ {
					xs[i], _ = vcpuGetReg(vcpu, uint32(i))
				}
				log.Printf("vmm: XNU PANICCAP fmt=0x%x x1=0x%x x2=0x%x x3=0x%x x4=0x%x x5=0x%x x6=0x%x x7=0x%x", xs[0], xs[1], xs[2], xs[3], xs[4], xs[5], xs[6], xs[7])
				pcEsr, _ := vcpuGetSysReg(vcpu, 0xc290)  // ESR_EL1
				pcElr, _ := vcpuGetSysReg(vcpu, 0xc201)  // ELR_EL1
				pcFar, _ := vcpuGetSysReg(vcpu, 0xc300)  // FAR_EL1
				pcSpsr, _ := vcpuGetSysReg(vcpu, 0xc200) // SPSR_EL1
				ec := (pcEsr >> 26) & 0x3f
				fromEL := (pcSpsr >> 2) & 3
				log.Printf("vmm: XNU PANICCAP EXC ESR=0x%x EC=0x%x FAR=0x%x ELR=0x%x SPSR=0x%x from-EL=%d (%s)", pcEsr, ec, pcFar, pcElr, pcSpsr, fromEL, map[bool]string{true: "EL0-USERSPACE!", false: "EL1-kernel"}[fromEL == 0])
				pcTtbr0, _ := vcpuGetSysReg(vcpu, 0xc100)
				pcTtbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
				pcSctlr, _ := vcpuGetSysReg(vcpu, 0xc080)
				pcTpidr, _ := vcpuGetSysReg(vcpu, 0xc684)
				pcCpd, _ := vm.readKmem(vcpu, pcTpidr+0x188)
				log.Printf("vmm: XNU PANICCAP MMU TTBR0=0x%x TTBR1=0x%x SCTLR=0x%x cur-thread=0x%x CpuDatap=0x%x", pcTtbr0, pcTtbr1, pcSctlr, pcTpidr, pcCpd)
				// The sleh panic is variadic; args live on the stack. Dump it and
				// scan for the fault PC (a 0xfffffff0... code addr) and any ESR.
				spA, _ := vcpuGetSysReg(vcpu, 0xc208)
				spB, _ := vcpuGetSysReg(vcpu, 0xe208)
				for _, sp := range []uint64{spA, spB} {
					if sp < xnuVirtBase {
						continue
					}
					base := (xnuPhysBase - xnuRamBase) + (sp - xnuVirtBase)
					// The panic's stack lives on the thread's kernel stack (a heap
					// VA outside the linear region) — read it through the live
					// page tables (readKmem) instead of the linear offset.
					if base+0x80 > uint64(len(vm.ram)) {
						var parts []string
						for i := uint64(0); i < 0x80; i += 8 {
							if sv, ok := vm.readKmem(vcpu, sp+i); ok {
								parts = append(parts, fmt.Sprintf("+0x%x=0x%x", i, sv))
							}
						}
						log.Printf("vmm: XNU PANICCAP sp=0x%x stack: %s", sp, strings.Join(parts, " "))
						// stack+0x18 is the saved_state pointer; dump its fault fields.
						if ss, ok := vm.readKmem(vcpu, sp+0x18); ok && ss >= xnuVirtBase {
							var raw []string
							for i := uint64(0); i < 0x120; i += 8 {
								if sv, ok2 := vm.readKmem(vcpu, ss+i); ok2 {
									raw = append(raw, fmt.Sprintf("+0x%x=0x%x", i, sv))
								}
							}
							log.Printf("vmm: XNU SAVEDSTATE@0x%x raw: %s", ss, strings.Join(raw, " "))
						}
						continue
					}
					var parts []string
					for i := uint64(0); i < 0x80 && base+i+8 <= uint64(len(vm.ram)); i += 8 {
						parts = append(parts, fmt.Sprintf("+0x%x=0x%x", i, binary.LittleEndian.Uint64(vm.ram[base+i:])))
					}
					log.Printf("vmm: XNU PANICCAP sp=0x%x stack: %s", sp, strings.Join(parts, " "))
					// stack+0x18 is the saved_state pointer; dump its fault fields.
					ss := binary.LittleEndian.Uint64(vm.ram[base+0x18:])
					if ss >= xnuVirtBase {
						sb := (xnuPhysBase - xnuRamBase) + (ss - xnuVirtBase)
						if sb+0x120 <= uint64(len(vm.ram)) {
							var raw []string
							for i := uint64(0); i < 0x120; i += 8 {
								raw = append(raw, fmt.Sprintf("+0x%x=0x%x", i, binary.LittleEndian.Uint64(vm.ram[sb+i:])))
							}
							log.Printf("vmm: XNU SAVEDSTATE@0x%x raw: %s", ss, strings.Join(raw, " "))
						}
					}
				}
			}
			// PANICCAP follow-up: identify the faulting thread by scanning the
			// panic stack + saved state for zone pointers (thread/task zones
			// live in 0xfffffff3-0xfffffff7) and dump each candidate's reap
			// fields: continuation (+0xd0), param (+0xd8), thread_count-ish
			// (+0x20), queue head (+0x58), AST (+0x198), sched state (+0x1c0),
			// tro/task (+0x3b8), wait counts (+0x378/+0x1c2), active (+0x3db).
			if vm.xnu && pc == 0xfffffff0077c83ec {
				var cands []uint64
				seen := map[uint64]bool{}
				add := func(v uint64) {
					if v >= 0xfffffff300000000 && v < 0xfffffff800000000 && !seen[v] {
						seen[v] = true
						cands = append(cands, v)
					}
				}
				if tpidr, err := vcpuGetSysReg(vcpu, 0xc684); err == nil {
					log.Printf("vmm: PANICCAP current-thread (tpidr_el1) = 0x%x", tpidr)
					add(tpidr)
				}
				spA, _ := vcpuGetSysReg(vcpu, 0xc208)
				spB, _ := vcpuGetSysReg(vcpu, 0xe208)
				for _, sp := range []uint64{spA, spB} {
					for i := uint64(0); i < 0x200; i += 8 {
						if sv, ok := vm.readKmem(vcpu, sp+i); ok {
							add(sv)
						}
					}
				}
				for _, c := range cands {
					offs := []uint64{0xd0, 0xd8, 0x20, 0x58, 0x198, 0x1c0, 0x3b8, 0x378, 0x1c2, 0x3db, 0x98, 0x1d0, 0x1d4, 0x1b4, 0x190, 0x1d8, 0x3d0, 0x200}
					var f [18]uint64
					ok := true
					for i, off := range offs {
						var v uint64
						if v, ok = vm.readKmem(vcpu, c+off); !ok {
							break
						}
						f[i] = v
					}
					if !ok {
						continue
					}
					log.Printf("vmm: PANICCAP cand=0x%x cont=0x%x param=0x%x cnt20=0x%x q58=0x%x ast198=0x%x st1c0=0x%x tro3b8=0x%x w378=0x%x pc1c2=0x%x a3db=0x%x i98=0x%x p1d0=0x%x w1d4=0x%x s1b4=0x%x c190=0x%x ksp1d8=0x%x x3d0=0x%x d200=0x%x",
						c, f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7], f[8], f[9], f[10], f[11], f[12], f[13], f[14], f[15], f[16], f[17])
				}
			}
			// namei probe: at exec_activate_image's main-exec namei (0x58da1c ->
			// namei, return captured at 0x58da20) and load_dylinker's dyld namei
			// (0x613160 -> namei, return at 0x613164), capture namei's return (w0)
			// plus the path string. For the main namei the path lives at ndp->ni_dirp
			// (x21+0 = nameidata, its +0x0 field is the dirp pointer); for the dyld
			// namei x20 holds the path directly.
			if vm.xnu && (pc == 0xfffffff00758da20 || pc == 0xfffffff007613164 || pc == 0xfffffff007613160) {
				if vm.bsdBT == nil {
					vm.bsdBT = map[uint64]int{}
				}
				if vm.bsdBT[0xe00+pc] < 3 {
					vm.bsdBT[0xe00+pc]++
					w0, _ := vcpuGetReg(vcpu, 0)
					x20, _ := vcpuGetReg(vcpu, 20)
					x21, _ := vcpuGetReg(vcpu, 21)
					pathPtr := x20
					if pc == 0xfffffff00758da20 {
						if p, ok := vm.readKmem(vcpu, x21); ok {
							pathPtr = p
						}
					}
					// Read the path string byte-accurately: readKmem returns a u64,
					// so fetch aligned 8-byte words and decode each byte in order.
					readStr := func(va uint64) (string, string) {
						var b []byte
						var hx string
						for i := uint64(0); i < 64 && len(b) < 64; i += 8 {
							w, ok := vm.readKmem(vcpu, va+i)
							if !ok {
								break
							}
							for k := 0; k < 8; k++ {
								c := byte(w >> (8 * k))
								hx += fmt.Sprintf("%02x", c)
								if c == 0 {
									return string(b), hx
								}
								b = append(b, c)
							}
						}
						return string(b), hx
					}
					s, rawHex := readStr(pathPtr)
					var fnameStr, fnameHex string
					if pc == 0xfffffff00758da20 {
						if fname, ok := vm.readKmem(vcpu, x19); ok { // imgp->ip_user_fname
							fnameStr, fnameHex = readStr(fname)
							log.Printf("vmm: NAMEIPROBE ip_user_fname=0x%x fname=%q hex=%s", fname, fnameStr, fnameHex)
						}
					}
					log.Printf("vmm: NAMEIPROBE pc=0x%x w0(namei_ret)=0x%x ndp=0x%x path_ptr=0x%x path=%q hex=%s", pc, w0, x21, pathPtr, s, rawHex)
				}
			}
			// RAMDisk integrity check at panic: dump sample pages of the HFSX
			// ramdisk (guest PA xnuRamdiskIPA) so we can diff against the dmg and
			// tell whether the exec-time namei(ENOENT) is RAMDisk corruption
			// (region not reserved from the VM) vs. a deeper catalog/B-tree issue.
			if vm.xnu && pc == 0xfffffff0077c83ec {
				rdBase := uint64(xnuRamdiskIPA)
				for _, off := range []uint64{0x0, 0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000, 0x100000, 0x4000000} {
					pa := rdBase + off
					if pa >= xnuRamBase && pa+0x20 <= xnuRamBase+uint64(len(vm.ram)) {
						idx := pa - xnuRamBase
						log.Printf("vmm: RDDUMP off=0x%x pa=0x%x: %x", off, pa, vm.ram[idx:idx+0x20])
					}
				}
			}
			// RAM-wide boot-log search at the namei spin: surface whether the root
			// mount actually happened ("hfs: mounted"), how far IOKit matching got,
			// and any HFS/root errors, by scanning all of guest RAM for key strings.
			if vm.xnu && pc == 0xfffffff00758da20 && vm.bsdBT != nil && vm.bsdBT[0xf00] < 1 {
				vm.bsdBT[0xf00]++
				for _, key := range []string{"hfs: mounted", "mounted", "Waiting on", "Waiting for root", "load_init_program", "IOSecureBSDRoot", "SecureRoot", "com.apple.AppleFSCompression", "root device", "not found", "errno"} {
					var hits []uint64
					for s := 0; ; {
						j := bytes.Index(vm.ram[s:], []byte(key))
						if j < 0 {
							break
						}
						hits = append(hits, uint64(s+j))
						s = s + j + 1
						if len(hits) > 6 {
							break
						}
					}
					if len(hits) > 0 {
						log.Printf("vmm: BOOTLOG %q hits at ram+%v", key, hits)
					}
				}
			}
			// Stuck at a "b ." halt: dump lr + the frame-pointer (x29) chain to
			// recover the call path into the panic/halt.
			if ins == 0x14000000 && pc != 0xfffffff006792bc0 && pc != 0xfffffff007188514 && !vm.xnuVecDumped {
				vm.xnuVecDumped = true
				lr, _ := vcpuGetReg(vcpu, 30)
				fp, _ := vcpuGetReg(vcpu, 29)
				hesr, _ := vcpuGetSysReg(vcpu, 0xc290)
				hfar, _ := vcpuGetSysReg(vcpu, 0xc300)
				helr, _ := vcpuGetSysReg(vcpu, 0xc201)
				log.Printf("vmm: XNU HALT@0x%x lr=0x%x fp=0x%x esr_el1=0x%x(ec=0x%x) far_el1=0x%x elr_el1=0x%x", pc, lr, fp, hesr, (hesr>>26)&0x3f, hfar, helr)
				// Walk the frame-pointer chain to recover the panic call path.
				{
					wfp := fp
					for i := 0; i < 14 && wfp >= 0xfffffff000000000; i++ {
						ret, ok := vm.readKmem(vcpu, wfp+8)
						nxt, ok2 := vm.readKmem(vcpu, wfp)
						if !ok || !ok2 {
							break
						}
						log.Printf("vmm: XNU HALT frame[%d] ret=0x%x", i, ret)
						if nxt <= wfp {
							break
						}
						wfp = nxt
					}
				}
				// Scan RAM for the kernel message buffer (version banner) to confirm
				// how far boot logging progressed even without a live serial console.
				{
					needle := []byte("Darwin Kernel Version")
					cstr := uint64((xnuPhysBase - xnuRamBase) + (0xfffffff00703c420 - xnuVirtBase))
					var offs []uint64
					for s := 0; ; {
						j := bytes.Index(vm.ram[s:], needle)
						if j < 0 {
							break
						}
						offs = append(offs, uint64(s+j))
						s = s + j + 1
						if len(offs) > 20 {
							break
						}
					}
					for _, of := range offs {
						sect := "dynamic/msgbuf"
						if of >= cstr-0x40000 && of <= cstr+0x100000 {
							sect = "__cstring(static)"
						}
						log.Printf("vmm: XNU banner occurrence @ram+0x%x (%s)", of, sect)
					}
				}
				// Prefer the dynamic msgbuf copy (outside the kernel image) so we dump
				// the actual printed boot log, not the static __cstring literal.
				idx := -1
				cstr2 := uint64((xnuPhysBase - xnuRamBase) + (0xfffffff00703c420 - xnuVirtBase))
				for s := 0; ; {
					j := bytes.Index(vm.ram[s:], []byte("Darwin Kernel Version"))
					if j < 0 {
						break
					}
					off := uint64(s + j)
					if off < cstr2-0x40000 || off > cstr2+0x100000 {
						idx = int(off) // dynamic/msgbuf copy
						break
					}
					s = s + j + 1
				}
				if idx >= 0 {
					// Dump a window of the message buffer, turning the ring's NULs and
					// control bytes into readable separators.
					end := idx + 0x4000
					if end > len(vm.ram) {
						end = len(vm.ram)
					}
					buf := make([]byte, 0, end-idx)
					for i := idx; i < end; i++ {
						c := vm.ram[i]
						if c == 0 {
							continue
						}
						if c == '\n' || (c >= 0x20 && c < 0x7f) {
							buf = append(buf, c)
						}
					}
					log.Printf("vmm: XNU MSGBUF @ram+0x%x:\n%s", idx, string(buf))
				} else {
					log.Printf("vmm: XNU MSGBUF: 'Darwin Kernel Version' not found in RAM yet")
				}
				// Walk TTBR1 for the __BOOTDATA FAR to see if kernel_pmap maps it.
				ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
				far := uint64(0xfffffff0078a1768)
				v := far & 0x7fffffffff
				rd := func(pa uint64) (uint64, bool) {
					if pa >= 0x7000000000 && pa-0x7000000000+8 <= uint64(len(vm.ram)) {
						return binary.LittleEndian.Uint64(vm.ram[pa-0x7000000000:]), true
					}
					return 0, false
				}
				d1, ok1 := rd((ttbr1 & 0x0000ffffffffc000) + ((v>>36)&0x7)*8)
				res := "L1-miss"
				if ok1 && d1&1 == 1 && d1&2 == 2 {
					if d2, ok2 := rd((d1 & 0x0000ffffffffc000) + ((v>>25)&0x7ff)*8); ok2 {
						if d2&1 == 1 {
							res = fmt.Sprintf("mapped d2=0x%x", d2)
						} else {
							res = "L2-invalid"
						}
					}
				} else if ok1 && d1&1 == 1 {
					res = fmt.Sprintf("L1-block d1=0x%x", d1)
				}
				log.Printf("vmm: XNU HALT ttbr1=0x%x walk(0x%x)=%s", ttbr1, far, res)
				// Reverse-walk kernel_pmap (TTBR1, 16KB granule) to find which KVA
				// maps to the DT's physical page (its physmap address).
				vm.xnuFindKVA(ttbr1, 0x700b004000)
				rdVA := func(va uint64) (uint64, bool) {
					if va >= xnuVirtBase {
						if off := (xnuPhysBase - xnuRamBase) + (va - xnuVirtBase); off+8 <= uint64(len(vm.ram)) {
							return binary.LittleEndian.Uint64(vm.ram[off:]), true
						}
					}
					return 0, false
				}
				for i := 0; i < 12 && fp != 0; i++ {
					savedFp, ok1 := rdVA(fp)
					savedLr, ok2 := rdVA(fp + 8)
					if !ok1 || !ok2 {
						break
					}
					log.Printf("vmm:   frame[%d] lr=0x%x", i, savedLr)
					fp = savedFp
				}
			}
		}
		const snapEvery = 4096
		if s.sampleCtr%snapEvery == 0 {
			if pc, err := vcpuGetReg(vcpu, HV_REG_PC); err == nil {
				s.pc = pc
				s.updated = machTime()
				s.lr, _ = vcpuGetReg(vcpu, 30)
				s.vbar, _ = vcpuGetSysReg(vcpu, 0xc600)
				s.ttbr1, _ = vcpuGetSysReg(vcpu, 0xc101)
				s.elr, _ = vcpuGetSysReg(vcpu, 0xc201)
				s.esr, _ = vcpuGetSysReg(vcpu, 0xc290)
				s.far, _ = vcpuGetSysReg(vcpu, 0xc300)
				s.spsr, _ = vcpuGetSysReg(vcpu, 0xc200)
				s.sp, _ = vcpuGetSysReg(vcpu, 0xc208)
				if pa, ok := vm.translate(s.ttbr1, pc); ok && pa >= RamBase && pa+4 <= RamBase+uint64(len(vm.ram)) {
					s.instr = uint64(binary.LittleEndian.Uint32(vm.ram[pa-RamBase:]))
				}
			}
		}
	}
	if !vm.vecMapped {
		vm.vecMapped = vm.installVectorMap()
	}
	if vm.debugExitCt < 16 && exit.Reason != ExitReasonCanceled {
		vm.debugExitCt++
		pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		elr, _ := vcpuGetSysReg(vcpu, 0xc201)
		spsr, _ := vcpuGetSysReg(vcpu, 0xc200)
		log.Printf("vmm: dbgexit[%d] reason=%d ec=0x%x pc=0x%x elr=0x%x spsr=0x%x ipa=0x%x",
			vm.debugExitCt, exit.Reason, (exit.Syndrome>>26)&0x3f, pc, elr, spsr, exit.PhysicalAddress)
	}
	// XNU generic-timer service: hv doesn't raise VTIMER_ACTIVATED for us here, so
	// poll the guest's virtual timer on every exit (the kicker cancels keep this
	// running even while the guest idles in WFI) and inject the FIQ XNU expects
	// whenever the timer has fired (CNTV_CTL = ENABLE|ISTATUS, IMASK=0 => 0b101).
	if vm.xnu {
		// VMM_XNU_TIMEJUMP=<wall-seconds>: one-shot jump of the guest's virtual
		// clock forward ~90h. The launchd reaping deadlock parks the task's threads
		// with their timer-cancel continuations (F2/X at 0x71bb27c/0x71aa070) armed
		// and their wait-timer entries still queued with a far-future deadline
		// (~84h out — the guest's CNTV_CVAL sits there). The wake that resumes them
		// comes only from the timer firing; without the jump it fires in ~84h.
		// Jumping CNTVOFF forward makes CNTVCT pass the queued deadlines so the next
		// injected FIQ drives the timer_call processing that wakes the threads and
		// lets the reap chain (and exec) complete.
		if !vm.timeJumped {
			if s := os.Getenv("VMM_XNU_TIMEJUMP"); s != "" {
				if at, err := strconv.ParseFloat(s, 64); err == nil && time.Since(vm.bootTime).Seconds() >= at {
					off, err := vcpuGetVtimerOffset(vcpu)
					if err != nil {
						log.Printf("vmm: TIMEJUMP offset read: %v", err)
					} else {
						const jumpTicks = uint64(90*3600) * 24000000 // 90h @ 24MHz
						newOff := off + jumpTicks
						if err := vcpuSetVtimerOffset(vcpu, newOff); err != nil {
							log.Printf("vmm: TIMEJUMP offset set: %v", err)
						} else {
							vm.timeJumped = true
							log.Printf("vmm: TIMEJUMP guest clock +90h: offset 0x%x -> 0x%x", off, newOff)
							if err := vcpuSetPendingFIQ(vcpu, true); err != nil {
								log.Printf("vmm: TIMEJUMP fiq: %v", err)
							}
						}
					}
				}
			}
		}
		// Rate-limited generic-timer tick. CNTV_CTL&7==5 means ENABLE|ISTATUS,
		// IMASK=0 (the guest's virtual timer has fired). Because emulation runs far
		// slower than the 24MHz counter, the guest can never program a deadline in
		// the future — ISTATUS is essentially always set — so edge-triggering
		// stalls (one tick ever) while injecting on every exit storms the handler
		// and livelocks the kernel's seqlock timebase readers. Injecting a fresh
		// FIQ at most once per ~1ms of wall time gives a steady ~1kHz decrementer
		// the scheduler can consume without a storm.
		// Cheap wall-clock gate FIRST so we only do the CNTV_CTL hypercall ~4kHz
		// instead of on every exit (which, under a fast kicker, is a huge per-exit
		// overhead that slows the guest).
		if now := time.Now().UnixNano(); now-vm.lastFiqNano >= 250_000 {
			vm.lastFiqNano = now
			if ctl, err := vcpuGetSysReg(vcpu, 0xdf19); err == nil && ctl&0x5 == 0x5 {
				vm.vtimerTicks++
				if err := vcpuSetPendingFIQ(vcpu, true); err != nil {
					log.Printf("vmm: xnu timer FIQ: %v", err)
				}
			}
		}
	}
	switch exit.Reason {
	case ExitReasonException:
		if vm.stepFile != nil && ((exit.Syndrome>>26)&0x3f == 0x32 || (exit.Syndrome>>26)&0x3f == 0x33) && vm.stepCount < 5 {
			pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
			log.Printf("vmm: step exit: pc=0x%x exitvaddr=0x%x exitpaddr=0x%x", pc, exit.VirtualAddress, exit.PhysicalAddress)
		}
		return vm.handleException(vcpu, exit.Syndrome, exit.PhysicalAddress)
	case ExitReasonVtimerActivated:
		if vm.xnu {
			// The guest's virtual timer fired. XNU takes the generic-timer
			// interrupt as an FIQ (fleh_fiq checks CNTV_CTL_EL0 directly, no AIC),
			// so inject a pending FIQ and clear the hv auto-mask so the next
			// deadline the guest programs can fire again. This is what drives the
			// scheduler (timed waits, driver-matching threads) forward.
			vm.vtimerTicks++
			if err := vcpuSetPendingFIQ(vcpu, true); err != nil {
				log.Printf("vmm: vtimer FIQ inject: %v", err)
			}
			if err := vcpuSetVtimerMask(vcpu, false); err != nil {
				log.Printf("vmm: vtimer unmask: %v", err)
			}
			return nil
		}
		if vm.trace {
			pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
			vm.traps++
			if vm.traps <= 400 {
				log.Printf("vmm[%d]: pc=0x%x", vm.traps, pc)
			}
			guestNow := machTime() - vm.machBoot
			if vm.noGic {
				if vm.vtimerArmed {
					pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
					elr, _ := vcpuGetSysReg(vcpu, 0xc201)
					spsr, _ := vcpuGetSysReg(vcpu, 0xc200)
					ttbr0, _ := vcpuGetSysReg(vcpu, 0xc100)
					ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
					tcr, _ := vcpuGetSysReg(vcpu, 0xc102)
					lr, _ := vcpuGetReg(vcpu, 30)
					log.Printf("vmm: VT-SNAPSHOT pc=0x%x lr=0x%x elr=0x%x spsr=0x%x ttbr0=0x%x ttbr1=0x%x tcr=0x%x", pc, lr, elr, spsr, ttbr0, ttbr1, tcr)
					vm.vtimerArmed = false
					return nil // one-shot: don't re-arm
				}
				return nil // no sampling requested: run free
			}
			return vtimerWatchdog(vcpu, guestNow) // reprogram + unmask (debug sampling)
		}
		// the exit auto-set the vtimer mask: clear it so the timer can
		// fire again (per the header doc the VMM clears it at the EOI;
		// without it the PPI stays latched and wfi wakes instantly)
		if err := vcpuSetVtimerMask(vcpu, false); err != nil {
			log.Printf("vmm: vtimer unmask: %v", err)
		}
		// also deassert the PPI source so the guest's EOI doesn't fight a
		// still-asserted level interrupt
		if err := gicClearVtimerPending(vcpu); err != nil {
			log.Printf("vmm: vtimer pending clear: %v", err)
		}
		return nil
	case ExitReasonCanceled:
		if vm.sample && vm.sampleCount < 20000 {
			pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
			ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
			instr := "?"
			if pa, ok := vm.translate(ttbr1, pc); ok && pa >= RamBase && pa+16 <= RamBase+uint64(len(vm.ram)) {
				var w []string
				for i := uint64(0); i < 4; i++ {
					w = append(w, fmt.Sprintf("%08x", binary.LittleEndian.Uint32(vm.ram[pa-RamBase+i*4:])))
				}
				instr = fmt.Sprintf("PA=0x%x [%s]", pa, strings.Join(w, " "))
			}
			if true {
				off, err := vcpuGetVtimerOffset(vcpu)
				masked := true
				_ = vcpuGetVtimerMask(vcpu, &masked)
				ctl, _ := vcpuGetSysReg(vcpu, 0xdf19)
				cval, _ := vcpuGetSysReg(vcpu, 0xdf1a)
				log.Printf("vmm: SAMPLE cpu%d pc=0x%x vtoff=0x%x(err=%v) mask=%v ctl=0x%x cval=0x%x mach=%d %s", vm.cpuID(vcpu), pc, off, err, masked, ctl, cval, machTime(), instr)
				// Clear the mask during a trap if it is set
				if masked {
					if err := vcpuSetVtimerMask(vcpu, false); err != nil {
						log.Printf("vmm: cpu%d unmask: %v", vm.cpuID(vcpu), err)
					}
				}
			}
			if instr == "?" && !vm.walkedStuck {
				vm.walkPT("stuck-vector", ttbr1&0x0000fffffffff000, pc)
				vm.walkPT("vbar-base", ttbr1&0x0000fffffffff000, vm.catcherVA)
				vm.walkedStuck = true
			}
			// Periodic RAMDISKCHK: watch launchd's data (container off 0x1b8ef9000,
			// beyond the 3.13GB truncated reservation) in the md0 mmap. INTACT
			// throughout => read failure is a read-path bounds bug, not an overwrite.
			if os.Getenv("VMM_XNU_RAMCHK") != "" && xnuRootfsMem != nil && vm.sampleCount%3000 == 0 {
				const lo = 0x1b8ef9000
				if lo+4 <= len(xnuRootfsMem) {
					m := binary.LittleEndian.Uint32(xnuRootfsMem[lo:])
					log.Printf("vmm: RAMCHK[samp=%d] launchd@0x%x magic=0x%08x %s", vm.sampleCount, uint64(lo), m,
						map[bool]string{true: "INTACT", false: "ZEROED/overwritten"}[m == 0xfeedfacf])
				}
			}
			vm.sampleCount++
		}
		return nil
	default:
		return fmt.Errorf("unexpected exit reason %d", exit.Reason)
	}
}

func (vm *VM) handleException(vcpu uint64, syndrome, ipa uint64) error {
	ec := (syndrome >> 26) & 0x3f

	// ACCELWATCH (GPU_ALLOCHOOK): WRITE-watchpoint on accel+0x3f0 hit — log WHO writes it
	// (the clobber that turns the clean singleton into garbage), then disarm + re-execute.
	if ec == 0x34 && vm.accelWatchArmed {
		pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		far, _ := vcpuGetSysReg(vcpu, 0xc300) // FAR_EL2 = watched addr
		instr, _ := vm.readInstrAt(vcpu, pc)
		rt := instr & 0x1f
		val, _ := vcpuGetReg(vcpu, uint32(rt))
		lr, _ := vcpuGetReg(vcpu, 30)
		vm.accelWatchHits++
		log.Printf("vmm: ACCELWATCH hit#%d WRITE to accel+0x3f0: PC=0x%x instr=0x%08x FAR=0x%x srcRt=%d val=0x%x lr=0x%x", vm.accelWatchHits, pc, instr, far, rt, val, lr)
		_ = vcpuSetSysReg(vcpu, 0x8007, 0) // disarm DBGWCR0 (one-shot)
		vm.accelWatchArmed = false
		return nil // do NOT advance PC: the store re-executes with the wp disarmed
	}

	// S2WP step completion: the trapped write was allowed (page temporarily RW) and
	// single-stepped; re-protect RO, clear SS, and if it hit the watched dword log the
	// writer + the new value (the clobber).
	if (ec == 0x32 || ec == 0x33) && vm.s2wpStepping {
		vm.s2wpStepping = false
		_ = vmProtect(vm.s2wpPageIPA, 0x4000, MemoryRead|MemoryExec)
		if md, e := vcpuGetSysReg(vcpu, 0x8012); e == nil {
			_ = vcpuSetSysReg(vcpu, 0x8012, md&^uint64(1)) // clear MDSCR.SS
		}
		if vm.s2wpPendWatched {
			vm.s2wpPendWatched = false
			var nv uint64
			if off := vm.s2wpDwordIPA - xnuRamBase; off+8 <= uint64(len(vm.ram)) {
				nv = binary.LittleEndian.Uint64(vm.ram[off : off+8])
			}
			if nv != vm.s2wpCleanVal {
				log.Printf("vmm: S2WP *** CLOBBER of accel+0x3f0: writer PC=0x%x  cleanVal=0x%x -> new=0x%x *** (disarming)", vm.s2wpPendPC, vm.s2wpCleanVal, nv)
				_ = vmProtect(vm.s2wpPageIPA, 0x4000, MemoryRead|MemoryWrite|MemoryExec)
				vm.s2wpArmed = false // one-shot once the garbage write is caught
			} else {
				log.Printf("vmm: S2WP watched-dword write PC=0x%x kept cleanVal 0x%x (legit; still watching)", vm.s2wpPendPC, nv)
			}
		}
		return nil
	}

	// S2WP: stage-2 write-permission fault on the RO-trapped accel+0x3f0 page. Log the
	// writer, then allow+single-step the write (re-protect on the step).
	if vm.s2wpArmed && !vm.s2wpStepping && (ec == 0x24 || ec == 0x25) && ((syndrome>>6)&1) == 1 &&
		ipa >= vm.s2wpPageIPA && ipa < vm.s2wpPageIPA+0x4000 {
		pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		far, _ := vcpuGetSysReg(vcpu, 0xc300)
		instr, _ := vm.readInstrAt(vcpu, pc)
		watched := (ipa &^ uint64(7)) == vm.s2wpDwordIPA
		vm.s2wpHits++
		if watched || vm.s2wpHits <= 40 {
			log.Printf("vmm: S2WP hit#%d ipa=0x%x WATCHED=%v pc=0x%x instr=0x%08x far=0x%x", vm.s2wpHits, ipa, watched, pc, instr, far)
		}
		_ = vmProtect(vm.s2wpPageIPA, 0x4000, MemoryRead|MemoryWrite|MemoryExec) // allow the write
		if md, e := vcpuGetSysReg(vcpu, 0x8012); e == nil {
			_ = vcpuSetSysReg(vcpu, 0x8012, md|1) // MDSCR.SS: step the store
		}
		vm.s2wpStepping = true
		vm.s2wpPendWatched = watched
		vm.s2wpPendPC = pc
		return nil // resume: the store executes, then the SS trap re-protects
	}

	// MD0WATCH: hardware read-watchpoint on md0's _mediaSize hit (EC 0x34 = watchpoint
	// from a lower EL). Capture the load PC (the read's size-cap load), emulate the
	// load faithfully so the boot proceeds, and continue. The 32-bit `ldr w` among the
	// hits is the truncating cap to patch w->x.
	if ec == 0x34 && vm.md0WatchArmed {
		pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		instr, _ := vm.readInstrAt(vcpu, pc)
		size := (instr >> 30) & 3
		rt := instr & 0x1f
		rn := (instr >> 5) & 0x1f
		op := (instr >> 24) & 0xff
		var base uint64
		if rn == 31 {
			base, _ = vcpuGetSysReg(vcpu, 0xc208) // SP_EL1
		} else {
			base, _ = vcpuGetReg(vcpu, rn)
		}
		var addr uint64
		switch op {
		case 0xf9, 0xb9: // ldr Xt/Wt, [Xn, #imm] (unsigned offset)
			addr = base + (uint64((instr>>10)&0xfff) << size)
		case 0xf8, 0xb8: // ldur Xt/Wt, [Xn, #simm9]
			imm := int64((instr >> 12) & 0x1ff)
			if imm&0x100 != 0 {
				imm |= ^int64(0x1ff)
			}
			addr = base + uint64(imm)
		default:
			addr = vm.md0SizeVA
		}
		vm.md0WatchHits++
		if vm.md0WatchHits <= 24 {
			kind := "ldr-X(64)"
			if size == 2 {
				kind = "ldr-W(32bit!)"
			}
			log.Printf("vmm: MD0WATCH hit#%d PC=0x%x instr=0x%08x %s Rt=%d addr=0x%x", vm.md0WatchHits, pc, instr, kind, rt, addr)
		}
		v, _ := vm.readKmem(vcpu, addr)
		if rt != 31 {
			if size == 2 {
				_ = vcpuSetReg(vcpu, uint32(rt), v&0xffffffff)
			} else {
				_ = vcpuSetReg(vcpu, uint32(rt), v)
			}
		}
		_ = vm.advancePC(vcpu, 4)
		if vm.md0WatchHits >= 24 {
			_ = vcpuSetSysReg(vcpu, 0x8007, 0) // disable DBGWCR0
			vm.md0WatchArmed = false
			log.Printf("vmm: MD0WATCH disabled after %d hits", vm.md0WatchHits)
		}
		return nil
	}

	// RETPROBE re-patch: a non-branch probe site was restored+single-stepped; the
	// original instruction has now executed, so re-arm `b .` there and clear SS.
	if (ec == 0x32 || ec == 0x33) && vm.retProbeRepatch != 0 {
		addr := vm.retProbeRepatch
		vm.retProbeRepatch = 0
		off := vaOff(addr)
		binary.LittleEndian.PutUint32(vm.ram[off:], 0x14000000) // b .
		icacheFlush(unsafe.Pointer(&vm.ram[off]), 4)
		_ = vcpuSetSysReg(vcpu, 0x8012, 0) // clear SS
		return nil
	}

	// software step exit: record current PC, clear SS, continue (run loop re-arms)
	if (ec == 0x32 || ec == 0x33) && (vm.stepFile != nil || vm.crcStep) {
		if vm.stepCount < 10 && vm.stepFile != nil {
			pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
			log.Printf("vmm: step exit: pc=0x%x vaddr=0x%x paddr=0x%x synd=0x%x", pc, syndrome, ipa, syndrome)
		}
		pc, err := vcpuGetReg(vcpu, HV_REG_PC)
		if err != nil {
			return err
		}
		// Single-step clears the exclusive monitor between ldxr and stxr, so
		// every stxr fails and LL/SC loops spin forever. PC here points at the
		// NEXT instruction to execute; if it's an stxr/stlxr, emulate it (write
		// the value, report success, skip it) so atomics make progress.
		if instr, e := vm.readInstrAt(vcpu, pc); e == nil {
			fam := (instr >> 24) & 0xff
			isStore := (instr>>22)&1 == 0
			// store-exclusive family: byte 0x08, half 0x48, word 0x88, dword 0xc8
			if isStore && (fam == 0x08 || fam == 0x48 || fam == 0x88 || fam == 0xc8) {
				sz := fam >> 6 // 0,1,2,3 -> 1,2,4,8 bytes
				rs := (instr >> 16) & 0x1f
				rn := (instr >> 5) & 0x1f
				rt := instr & 0x1f
				var addr uint64
				if rn == 31 {
					addr, _ = vcpuGetSysReg(vcpu, 0xc208) // SP_EL1
				} else {
					addr, _ = vcpuGetReg(vcpu, rn)
				}
				var val uint64
				if rt != 31 {
					val, _ = vcpuGetReg(vcpu, rt)
				}
				wrote := false
				if off, ok := vm.guestRamOff(addr); ok { // fast path: kernel image / linear map
					switch sz {
					case 0:
						vm.ram[off] = byte(val)
					case 1:
						binary.LittleEndian.PutUint16(vm.ram[off:], uint16(val))
					case 2:
						binary.LittleEndian.PutUint32(vm.ram[off:], uint32(val))
					default:
						binary.LittleEndian.PutUint64(vm.ram[off:], val)
					}
					wrote = true
				} else if vm.writeKmem(vcpu, addr, val, 1<<sz) {
					// heap/zone lock word: guestRamOff can't map dynamically-allocated
					// kernel VAs, so walk the page tables. Without this, LL/SC spinlocks
					// on heap objects (e.g. lck_mtx) never acquire under single-step and
					// spin forever — which is exactly what stalled the cluster_read trace.
					wrote = true
				}
				if wrote {
					if rs != 31 {
						_ = vcpuSetReg(vcpu, uint32(rs), 0) // exclusive store succeeded
					}
					_ = vcpuSetReg(vcpu, HV_REG_PC, pc+4)
					pc += 4
				}
			}
		}
		// A step exit whose PC didn't move means the instruction there
		// sysreg-traps (e.g. OSLAR) and races the step; force it forward so the
		// trace makes progress.
		if pc == vm.lastStepPC {
			if instr, e := vm.readInstrAt(vcpu, pc); e == nil {
				top := instr & 0xfff00000
				if top == 0xd5300000 || top == 0xd5100000 { // mrs/msr sysreg
					_ = vm.advancePC(vcpu, 4)
					pc += 4
				}
			}
		}
		vm.lastStepPC = pc
		if pc == 0xfffffff00779ea58 && !vm.xnuVecDumped {
			vm.xnuVecDumped = true
			x23, _ := vcpuGetReg(vcpu, 23)
			dstart, dend := uint64(0), uint64(0)
			if o, ok := vm.guestRamOff(0xfffffff00712dbe8); ok {
				dstart = binary.LittleEndian.Uint64(vm.ram[o:])
			}
			if o, ok := vm.guestRamOff(0xfffffff00712dbf8); ok {
				dend = binary.LittleEndian.Uint64(vm.ram[o:])
			}
			log.Printf("vmm: XNU DTSTART x23=0x%x DTstart=0x%x DTend=0x%x", x23, dstart, dend)
		}
		if vm.stepFile != nil {
			var b [8]byte
			binary.LittleEndian.PutUint64(b[:], pc)
			vm.stepFile.Write(b[:])
			vm.stepCount++
			if vm.stepCount%100000 == 0 {
				log.Printf("vmm: stepped %d instructions, last pc=0x%x", vm.stepCount, pc)
			}
		}
		// CRCSTEP: trace the failing cluster_read only. Log (pc, w0) each step and
		// watch for the first time w0 (low 32 bits) becomes EINVAL(22) — that is the
		// exact instruction/call-site that injects the error. Disarm on: EINVAL
		// caught, leaving the apfs read range, or a step budget (crcStepN) exceeded.
		if vm.crcStep && vm.crcFile != nil {
			w0, _ := vcpuGetReg(vcpu, 0)
			lw := w0 & 0xffffffff
			// Focused logging: the read spends millions of steps in osfmk pmap/UPL
			// machinery we don't care about. Log a line only when (a) w0 is or just
			// was EINVAL(22) — the reject we hunt and its propagation — or (b) we're
			// executing inside cluster_read_ext (0x7313000-0x7317000), the function
			// that receives and propagates the callee's error. This keeps the trace
			// tiny even across a 20M+ step read and shows exactly where 22 enters.
			inCluster := pc >= 0xfffffff007313000 && pc < 0xfffffff007317000
			if lw == 22 || vm.crcPrevW0lo == 22 || inCluster {
				lr, _ := vcpuGetReg(vcpu, 30)
				fmt.Fprintf(vm.crcFile, "%d pc=0x%x w0=0x%x lr=0x%x\n", vm.crcStepN, pc, w0, lr)
			}
			vm.crcPrevW0lo = lw
			vm.crcStepN++
			if lw == 22 && !vm.crcEINVAL {
				vm.crcEINVAL = true
				vm.crcEINVALAt = vm.crcStepN
				lr, _ := vcpuGetReg(vcpu, 30)
				x1, _ := vcpuGetReg(vcpu, 1)
				fmt.Fprintf(vm.crcFile, "*** EINVAL FIRST at pc=0x%x lr=0x%x x1=0x%x (step %d) ***\n", pc, lr, x1, vm.crcStepN)
				log.Printf("vmm: *** CRCSTEP EINVAL FIRST at pc=0x%x lr=0x%x (step %d) *** — first w0==22 seen", pc, lr, vm.crcStepN)
			}
			if vm.crcStepN%3_000_000 == 0 {
				log.Printf("vmm: CRCSTEP progress: %d steps, pc=0x%x (%s)", vm.crcStepN, pc, map[bool]string{true: "in cluster_read_ext", false: "in machinery"}[inCluster])
			}
			// Disarm when cluster_read RETURNS to its call site (LR we set =
			// 0x67ceb44) — that bounds the trace to exactly one full invocation.
			// The final w0 at that point is the read's actual return value; the
			// last transition to 22 in the trace is the true reject. Budget guard
			// prevents an unbounded crawl if it never returns.
			if pc == 0xfffffff0067ceb44 || vm.crcStepN > 30_000_000 {
				w0ret, _ := vcpuGetReg(vcpu, 0)
				fmt.Fprintf(vm.crcFile, "*** cluster_read RETURNED w0=0x%x after %d steps (firstEINVAL@%d) ***\n", w0ret, vm.crcStepN, vm.crcEINVALAt)
				vm.crcStep = false
				vm.crcFile.Sync()
				log.Printf("vmm: CRCSTEP disarmed: cluster_read returned w0=0x%x after %d steps (firstEINVAL@%d, sawEINVAL=%v)", w0ret, vm.crcStepN, vm.crcEINVALAt, vm.crcEINVAL)
			}
		}
		if err := vcpuSetSysReg(vcpu, 0x8012, 0); err != nil { // clear SS
			return err
		}
		return nil
	}

	if vm.trace {
		pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		vm.traps++
		if vm.traps <= 400 {
			log.Printf("vmm[%d]: trap ec=0x%02x ipa=0x%x pc=0x%x iss=0x%x", vm.traps, ec, ipa, pc, syndrome&0xffffff)
		}
	}
	if ec != 0x24 { // skip UART data aborts (the flood)
		pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		vm.lastTraps[vm.lastTrapN%64] = fmt.Sprintf("ec=0x%02x pc=0x%x ipa=0x%x", ec, pc, ipa)
		vm.lastTrapN++
	}

	switch ec {
	case ecDataAbort:
		if ipa >= uartBase && ipa < uartBase+uartSize {
			vm.uartAccess(vcpu, ipa-uartBase, syndrome)
			return vm.advancePC(vcpu, 4)
		}
		if vm.s5l != nil && ipa >= s5lUartBase && ipa < s5lUartBase+s5lUartSize {
			vm.mmioAccess(vcpu, ipa-s5lUartBase, syndrome, vm.s5l.read, vm.s5l.write)
			return vm.advancePC(vcpu, 4)
		}
		if vm.aic != nil && ipa >= aicBase && ipa < aicBase+aicApSize {
			// Faithful AIC (aic.go) owns the whole interrupt-controller aperture, BEFORE the
			// socStub catch-all. This replaces the ad-hoc AIC_INFO/IACK serves inside socStub.
			vm.aic.mmio(vcpu, ipa-aicBase, syndrome)
			return vm.advancePC(vcpu, 4)
		}
		if vm.gpu != nil && ipa >= gpuFenderBase && ipa < gpuFenderBase+gpuFenderSize {
			// Faithful GPU (gpu.go): the RTBuddy/AKF mailbox + AGX Fender power/perf aperture.
			vm.gpu.mmioFender(vcpu, ipa-gpuFenderBase, syndrome)
			return vm.advancePC(vcpu, 4)
		}
		if vm.gpu != nil && ipa >= gpuRegBase && ipa < gpuRegBase+gpuRegSize {
			// Faithful GPU: the AGX register aperture (sgx reg[0]).
			vm.gpu.mmioReg(vcpu, ipa-gpuRegBase, syndrome)
			return vm.advancePC(vcpu, 4)
		}
		if vm.disp != nil && vm.s5l != nil {
			if win, off := dispAuxWin(ipa); win == 5 {
				// disp0 reg[5] = AppleParameterBuffer: modeled (ParamFIFO kick + completion).
				vm.disp.mmioAPB(vcpu, off, syndrome)
				return vm.advancePC(vcpu, 4)
			} else if win != 0 {
				// disp0 reg[1..5] (ADBE/APB/...): still socStub-served, but recorded in the
				// disp0 traffic histogram so the APB ParamFIFO protocol is visible.
				write := (syndrome>>6)&1 == 1
				rt := uint32((syndrome >> 16) & 0x1f)
				var wv uint64
				if write {
					wv, _ = vcpuGetReg(vcpu, rt)
				}
				vm.socStub(vcpu, ipa, syndrome)
				if !write {
					wv, _ = vcpuGetReg(vcpu, rt)
				}
				vm.disp.auxNote(win, off, write, wv)
				return vm.advancePC(vcpu, 4)
			}
		}
		if vm.disp != nil && ipa >= dispBase && ipa < dispBase+dispSize {
			// Faithful display controller (disp0.go): SPDS gate + int-status + vblank ack.
			vm.disp.mmio(vcpu, ipa-dispBase, syndrome)
			return vm.advancePC(vcpu, 4)
		}
		if vm.sep != nil && ipa >= sepBase && ipa < sepBase+sepSize {
			// Faithful SEP (sep.go): AppleA7IOP V2 mailbox + the SEP two-phase protocol.
			// Supersedes the VMM_SEP_EMU/LOG blocks below.
			vm.sep.mmio(vcpu, ipa-sepBase, syndrome)
			return vm.advancePC(vcpu, 4)
		}
		if vm.pmgr != nil && ipa >= pmgrBase && ipa < pmgrBase+pmgrSize {
			// Faithful PMGR (pmgr.go): power-state convergence (actual[7:4] := requested[3:0]).
			vm.pmgr.mmio(vcpu, ipa-pmgrBase, syndrome)
			return vm.advancePC(vcpu, 4)
		}
		if vm.pmgr != nil && ipa >= pmgrPLLBase && ipa < pmgrPLLBase+pmgrPLLSize {
			// Faithful PMGR PLL/clk-gen: enable=bit31, lock-pending[30] clears on write.
			vm.pmgr.mmioPLL(vcpu, ipa-pmgrPLLBase, syndrome)
			return vm.advancePC(vcpu, 4)
		}
		if vm.s5l != nil && ipa >= socMmioBase && ipa < socMmioBase+socMmioSize {
			vm.socStub(vcpu, ipa, syndrome)
			return vm.advancePC(vcpu, 4)
		}
		pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		x1, _ := vcpuGetReg(vcpu, 1)
		x19, _ := vcpuGetReg(vcpu, 19)
		x21, _ := vcpuGetReg(vcpu, 21)
		elr, _ := vcpuGetSysReg(vcpu, 0xc201)
		far, _ := vcpuGetSysReg(vcpu, 0xc300)
		x22, _ := vcpuGetReg(vcpu, 22)
		x23, _ := vcpuGetReg(vcpu, 23)
		x24, _ := vcpuGetReg(vcpu, 24)
		log.Printf("vmm: DABT pc=0x%x ipa=0x%x far=0x%x elr=0x%x x1=0x%x x19=0x%x x21=0x%x x22=0x%x x23=0x%x x24=0x%x", pc, ipa, far, elr, x1, x19, x21, x22, x23, x24)
		if ttbr1, e := vcpuGetSysReg(vcpu, 0xc101); e == nil {
			ttbr0, _ := vcpuGetSysReg(vcpu, 0xc100)
			log.Printf("vmm: DABT ttbr1=0x%x ttbr0=0x%x", ttbr1, ttbr0)
			for _, va := range []uint64{0xfffffff0054c4000, 0xfffffff005b04000, 0xfffffff006000000, 0xfffffff006d18000, 0xfffffff007004000, 0xfffffff007148000} {
				pa, desc, ok := vm.xnuTranslate(ttbr1, va)
				log.Printf("vmm:   walk va=0x%x -> pa=0x%x desc=0x%x ok=%v (my vaToIPA=0x%x)", va, pa, desc, ok, xnuPhysBase+(va-xnuVirtBase))
			}
		}
		return fmt.Errorf("unhandled data abort: ipa=0x%x syndrome=0x%x pc=0x%x", ipa, syndrome, pc)

	case 0x20: // instruction abort
		pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		elr, _ := vcpuGetSysReg(vcpu, 0xc201)
		spsr, _ := vcpuGetSysReg(vcpu, 0xc200)
		far, _ := vcpuGetSysReg(vcpu, 0xc300)
		// EL2 harness: with EL2 enabled, an EL1 operation trapped to EL2 vectors to VBAR_EL2+offset.
		// VBAR_EL2 is 0, so a lower-EL exception lands in the unmapped low page (0x400 = lower-EL-sync) and
		// surfaces as this IABT. If the guest is at EL2, decode ESR_EL2 and emulate the EL2 handler, then
		// eret back to EL1 — this is how the VMM's hvc hooks (and any other EL1->EL2 trap) are serviced.
		if cpsr, _ := vcpuGetReg(vcpu, HV_REG_CPSR); os.Getenv("VMM_EL2") != "" && (cpsr>>2)&3 == 2 && ipa < 0x800 {
			return vm.handleEL2Trap(vcpu, ipa)
		}
		log.Printf("vmm: IABT ipa=0x%x syndrome=0x%x pc=0x%x elr=0x%x spsr=0x%x far=0x%x", ipa, syndrome, pc, elr, spsr, far)
		return fmt.Errorf("instruction abort: ipa=0x%x syndrome=0x%x pc=0x%x", ipa, syndrome, pc)

	case ecHVC:
		if len(sepTraceOrig) > 0 {
			if handled := vm.sepTraceHVC(vcpu); handled {
				return nil
			}
		}
		return vm.handlePSCI(vcpu, syndrome)

	case ecSMC:
		return vm.handleSMC(vcpu, syndrome)

	case ecSysReg:
		return vm.handleSysRegTrap(vcpu)

	case ecWFx:
		time.Sleep(100 * time.Microsecond)
		return vm.advancePC(vcpu, 4)

	case ecSVC:
		// Diagnostic only (not real syscall emulation): a genuine userspace SVC has
		// never been observed yet in the post-AMFI/commpage frontier (previously
		// this class fell to the `default` unhandled-exception error, which would
		// have crashed the run — silence so far is not proof of absence, since we
		// hadn't verified this). Log the Darwin syscall number (x16, BSD convention)
		// + first args (rate-limited) and just advance PC, so a future run SURFACES
		// exactly when/whether userspace starts issuing syscalls instead of an
		// opaque hang or an unexplained crash the first time it happens.
		if vm.svcSeen < 40 {
			vm.svcSeen++
			pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
			x16, _ := vcpuGetReg(vcpu, 16)
			x0, _ := vcpuGetReg(vcpu, 0)
			x1, _ := vcpuGetReg(vcpu, 1)
			x2, _ := vcpuGetReg(vcpu, 2)
			log.Printf("vmm: SVC#%d pc=0x%x syscall#=%d(0x%x) x0=0x%x x1=0x%x x2=0x%x", vm.svcSeen, pc, int64(x16), x16, x0, x1, x2)
		}
		return vm.advancePC(vcpu, 4)

	default:
		return fmt.Errorf("unhandled exception class 0x%x syndrome=0x%x", ec, syndrome)
	}
}

func (vm *VM) uartAccess(vcpu uint64, offset uint64, syndrome uint64) {
	write := (syndrome>>6)&1 == 1
	size := 1 << ((syndrome >> 22) & 0x3)
	if size > 8 {
		size = 8
	}
	rt := (syndrome >> 16) & 0x1f
	val, err := vcpuGetReg(vcpu, uint32(rt))
	if err != nil {
		log.Printf("vmm: get reg x%d: %v", rt, err)
		return
	}
	if write {
		vm.uart.write(offset, uint32(val))
	} else {
		v := vm.uart.read(offset)
		if size < 4 {
			mask := uint64(1)<<(size*8) - 1
			val = (val &^ mask) | uint64(v)&mask
		} else {
			val = uint64(v)
		}
		if err := vcpuSetReg(vcpu, uint32(rt), val); err != nil {
			log.Printf("vmm: set reg x%d: %v", rt, err)
		}
	}
}

// socStub is a permissive catch-all for the SoC peripheral MMIO window: reads
// return 0, writes are dropped. It logs the first couple of accesses per
// 4KB-page region so spin-loops or devices that need real emulation are visible.
func (vm *VM) socStub(vcpu uint64, ipa uint64, syndrome uint64) {
	if vm.socLog == nil {
		vm.socLog = make(map[uint64]int)
	}
	// AIC_INFO (base+0x4): the AppleInterruptController driver derives the
	// expected ipid-mask length from the NR_IRQS field here; the DT ipid-mask is
	// 9 words, so report NR_IRQS in [257,288] (default 288). Tunable for probing.
	// AIC_LOG: trace AIC register traffic (0x20e100000-0x20e110000) with PC to find the
	// display IRQ enable (AIC_MASK_CLR) and the kernel's ACK/EOI protocol.
	if os.Getenv("VMM_AIC_LOG") != "" && ipa >= 0x20e100000 && ipa < 0x20e130000 {
		off := ipa - 0x20e100000
		// The dispatch/ack registers — WHOAMI(0x2000), IACK(0x2004), IPI
		// SET/CLR(0x2008/0x200c), and the EOI region — are the ones that reveal
		// IRQ *delivery*. Boot-time mask/config traffic (0x4100+) is noisy and
		// exhausts a shared budget long before any test window, which was hiding
		// the IACK read entirely. Give the dispatch region its own generous
		// budget so an IACK read during an injection test is never starved.
		dispatch := off >= 0x2000 && off < 0x2020
		var ok bool
		if dispatch {
			ok = vm.socLog[0xac2] < 4000
		} else {
			ok = vm.socLog[0xa1c] < 900
		}
		if ok {
			pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
			rtl := (syndrome >> 16) & 0x1f
			wv := uint64(0)
			rw := "R"
			if (syndrome>>6)&1 == 1 {
				wv, _ = vcpuGetReg(vcpu, uint32(rtl))
				rw = "W"
			}
			log.Printf("vmm: AIC %s off=0x%x pc=0x%x wval=0x%x", rw, off, pc, wv)
			if dispatch {
				vm.socLog[0xac2]++
			} else {
				vm.socLog[0xa1c]++
			}
		}
	}
	if !((syndrome>>6)&1 == 1) && ipa == 0x20e100004 {
		v := uint64(0x120)
		if s := os.Getenv("VMM_AIC_INFO"); s != "" {
			if n, e := strconv.ParseUint(s, 0, 64); e == nil {
				v = n
			}
		}
		rt := (syndrome >> 16) & 0x1f
		vcpuSetReg(vcpu, uint32(rt), v)
		if vm.socLog[ipa&^0xfff] < 3 {
			log.Printf("vmm: AIC_INFO read -> 0x%x", v)
		}
		vm.socLog[ipa&^0xfff]++
		return
	}
	// AIC_EVENT / IACK (base+0x2004): AppleInterruptController::handleInterrupt
	// loops reading this until it returns a "no more interrupts" word. The word is
	// decoded vectorType=(evt>>16)&7, irqNum=evt&0x3ff. type 1 = hardware IRQ
	// (dispatch to the registered handler + loop again); type 0 = spurious/none
	// (exit loop cleanly). The generic poll-terminating read machine below would
	// cycle 0/0xffffffff here — 0xffffffff decodes to vectorType 7 and panics the
	// handler. So serve IACK explicitly: hand back one queued hardware IRQ, then 0.
	if !((syndrome>>6)&1 == 1) && ipa == 0x20e102004 {
		rt := (syndrome >> 16) & 0x1f
		var evt uint64
		if vm.aicIRQPend {
			vm.aicIRQPend = false
			evt = (uint64(1) << 16) | uint64(vm.aicIRQNum&0x3ff) // type 1 = HW IRQ
			vm.aicAcks++
			if vm.aicAcks <= 20 || vm.aicAcks%240 == 0 {
				pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
				log.Printf("vmm: AIC IACK serve #%d irq=%d evt=0x%x pc=0x%x", vm.aicAcks, vm.aicIRQNum, evt, pc)
			}
		} else {
			evt = 0 // no more pending -> handler loop exits
		}
		vcpuSetReg(vcpu, uint32(rt), evt)
		return
	}
	write := (syndrome>>6)&1 == 1
	// SEP_LOG: trace the SEP A7IOP mailbox (0x20DA00000-0x20DA10000, "iop,s8000") so the
	// mailbox register layout + message protocol can be learned empirically, then emulated
	// (answer inbox writes with outbox replies + fire the outbox IRQ). keybagd's
	// IOServiceOpen(AppleKeyStore) blocks in a commandGate waiting for a SEP reply that
	// socStub currently never sends.
	if os.Getenv("VMM_SEP_LOG") != "" && ipa >= 0x20DA00000 && ipa < 0x20DA10000 {
		off := ipa - 0x20DA00000
		rt := (syndrome >> 16) & 0x1f
		var wv uint64
		if write {
			wv, _ = vcpuGetReg(vcpu, uint32(rt))
		}
		if vm.socLog[0x5e|off<<8] < 200 {
			pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
			log.Printf("vmm: SEP %s off=0x%x val=0x%x pc=0x%x", map[bool]string{true: "WR", false: "RD"}[write], off, wv, pc)
			vm.socLog[0x5e|off<<8]++
		}
	}
	// VMM_SEP_EMU: impersonate the SEP so AppleSEPManager boots + endpoints come up.
	// A7IOP v2 mailbox @0x20DA00000: inbox(0x4010) AP->SEP, outbox(0x4038) SEP->AP (64-bit),
	// CPU_CTRL 0x44 (RUN=0x10). AKF msg [63:60]=endpoint [59:56]=opcode [55:0]=data. On RUN we
	// queue SEP boot msgs into sepOutbox + fire the outbox IRQ so the AP ISR reads them.
	if os.Getenv("VMM_SEP_EMU") != "" && ipa >= 0x20DA00000 && ipa < 0x20DA10000 {
		off := ipa - 0x20DA00000
		rt := (syndrome >> 16) & 0x1f
		if vm.sepIRQ == 0 {
			vm.sepIRQ = 100 // DT sep interrupts u32[99,98,101,100]; outbox-not-empty ~= 100; tunable
			if s := os.Getenv("VMM_SEP_IRQ"); s != "" {
				if n, e := strconv.ParseUint(s, 0, 32); e == nil {
					vm.sepIRQ = uint32(n)
				}
			}
		}
		fireOutbox := func() {
			if len(vm.sepOutbox) > 0 {
				vm.aicIRQPend = true
				vm.aicIRQNum = vm.sepIRQ
				vcpuSetPendingIRQ(vcpu, true)
			}
		}
		if write {
			val, _ := vcpuGetReg(vcpu, uint32(rt))
			switch {
			case off == 0x44 && val&0x10 != 0 && !vm.sepBooted:
				vm.sepBooted = true
				// This SEP uses Apple RTKit (endpoints Management/OSLog/Syslog/Kdebug...). The
				// Management handler (0x5c87ee0) wants msg TYPE at bits[55:52]; type1=HELLO with
				// version [min=bits15:0, max=bits31:16] spanning 0xc. Send HELLO first; the AP
				// replies HELLO_ACK (type2) via the inbox 0x4010. (ep byte bits[39:32]=0=Management.)
				hello := (uint64(1) << 52) | (uint64(0xc) << 16) | uint64(0xc)
				vm.sepOutbox = append(vm.sepOutbox, hello)
				log.Printf("vmm: SEP_EMU RUN -> queued RTKit HELLO 0x%x; firing outbox IRQ %d", hello, vm.sepIRQ)
				fireOutbox()
			case off == 0x4010: // AP->SEP inbox message (64-bit)
				vm.sepInboxN++
				if vm.sepInboxN <= 40 {
					pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
					log.Printf("vmm: SEP_EMU inbox#%d msg=0x%x (ep=%d op=%d) pc=0x%x", vm.sepInboxN, val, (val>>60)&0xf, (val>>56)&0xf, pc)
				}
			}
			return // swallow all SEP-region writes
		}
		// reads
		var v uint64
		switch off {
		case 0x4038: // outbox data — pop next queued SEP->AP message
			if len(vm.sepOutbox) > 0 {
				v = vm.sepOutbox[0]
				vm.sepOutbox = vm.sepOutbox[1:]
				log.Printf("vmm: SEP_EMU outbox read -> 0x%x (%d left)", v, len(vm.sepOutbox))
				if len(vm.sepOutbox) > 0 {
					fireOutbox()
				}
			}
		case 0x44: // CPU status — report RUN once booted
			if vm.sepBooted {
				v = 0x10
			}
		case 0x4008, 0x4040: // I2A (outbox) status — bit16 = "outbox not empty" (gate at
			// get-0x4008a @0x5c66510 checks bit16). Signal a queued SEP->AP message here.
			if len(vm.sepOutbox) > 0 {
				v = 0x10000 // bit16
			}
		case 0x4020: // A2I (AP->SEP inbox) control/status — report EMPTY/ready (bit17 clear) so
			// the AP's send completes instead of looping waiting for the SEP to consume. Do NOT
			// key this to our outbox (that conflation caused the 167-poll loop).
			v = 0
		case 0xb88: // status accessor @0x5c664c0 returns bit0
			if len(vm.sepOutbox) > 0 {
				v = 0x1
			}
		}
		vcpuSetReg(vcpu, uint32(rt), v)
		return
	}
	// DISP_LOG: log display-block MMIO (scaler/ADBE/IOMFB/D5500 area, 0x204-0x20b) with
	// PC so the display bring-up stall register can be located + emulated.
	if os.Getenv("VMM_DISP_LOG") != "" && ipa >= 0x204000000 && ipa < 0x20b000000 && vm.socLog[0xd15c] < 500 {
		pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		rtl := (syndrome >> 16) & 0x1f
		wv := uint64(0)
		rw := "R"
		if write {
			wv, _ = vcpuGetReg(vcpu, uint32(rtl))
			rw = "W"
		}
		log.Printf("vmm: DISP %s ipa=0x%x pc=0x%x wval=0x%x", rw, ipa, pc, wv)
		vm.socLog[0xd15c]++
	}
	// Scaler (AppleM2ScalerCSC) version register @0x207900000 (regBase[0]): the
	// driver matches (SOC id, version) against a table; s8000 = SOC 0x3 expects
	// version 0x50000 (RE'd from the version table in the KLOG). The stub otherwise
	// returns garbage -> "Failed to find scaler version" -> start returns 0.
	if !write && ipa == 0x207900000 {
		rt := (syndrome >> 16) & 0x1f
		vcpuSetReg(vcpu, uint32(rt), 0x50000)
		if vm.socLog[ipa] < 2 {
			log.Printf("vmm: SCALER version read -> 0x50000 (s8000 SOC 0x3)")
		}
		vm.socLog[ipa]++
		return
	}
	// VMM_SOC_SENSOR=<hex>: return a STABLE value for the temp-sensor status
	// registers (0x2102bc014 / 0x2102b4004 / 0x202220068 — the T700X sensor's
	// poll reads, observed via VMM_SOC_TS). The default cycling 0/-1 starves a
	// stability-checking poll; a stable "ready" value lets the gated poll exit,
	// which lets the marked-terminating sensor thread process its AST and the
	// reap chain complete.
	if !write && os.Getenv("VMM_SOC_SENSOR") != "" &&
		(ipa == 0x2102bc014 || ipa == 0x2102b4004 || ipa == 0x202220068 ||
			(ipa >= 0x202230000 && ipa < 0x202230100)) {
		var v uint64
		var e error
		if os.Getenv("VMM_SOC_SENSOR_ROT") != "" {
			// Rotate through candidate "ready" patterns every 20s so a single
			// boot shows which one stops the driver's timeout spam. The last
			// entries are temperature-plausible ADC readings (a range check is
			// likely, e.g. 0 < value < 0xFFFF with a valid temp encoding).
			rots := []uint64{0x1, 0x3, 0x7, 0xffffffff, 0x80000000, 0x1000001,
				0x6db6, 0x36b0, 0x1b58, 0x4000, 0x2000, 0x1234}
			idx := int(time.Since(vm.bootTime).Seconds()/20) % len(rots)
			v = rots[idx]
		} else {
			v, e = strconv.ParseUint(os.Getenv("VMM_SOC_SENSOR"), 0, 64)
			if e != nil {
				return
			}
		}
		rt := (syndrome >> 16) & 0x1f
		vcpuSetReg(vcpu, uint32(rt), v)
		if vm.socLog[ipa|0x1<<62] < 3 {
			log.Printf("vmm: SENSOR stable read ipa=0x%x -> 0x%x", ipa, v)
		}
		vm.socLog[ipa|0x1<<62]++
		return
	}
	// PMGR PLL area: log every access with PC so the freq-computing vmethod can be
	// located, and (optionally) return a crafted PLL register value.
	pll := (ipa >= 0x20e080000 && ipa < 0x20e089000) || (ipa >= 0x210280000 && ipa < 0x210281000)
	if pll && os.Getenv("VMM_PLL_LOG") != "" && vm.socLog[ipa] < 4 {
		pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		lr, _ := vcpuGetReg(vcpu, 30)
		ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
		fp, _ := vcpuGetReg(vcpu, 29)
		rd := func(va uint64) (uint64, bool) {
			if pa, _, ok := vm.xnuTranslate(ttbr1, va); ok && pa >= xnuRamBase && pa-xnuRamBase+8 <= uint64(len(vm.ram)) {
				return binary.LittleEndian.Uint64(vm.ram[pa-xnuRamBase:]), true
			}
			return 0, false
		}
		var frames []string
		for i := 0; i < 8 && fp != 0; i++ {
			nfp, ok := rd(fp)
			lr2, ok2 := rd(fp + 8)
			if !ok || !ok2 {
				break
			}
			frames = append(frames, fmt.Sprintf("0x%x", lr2))
			fp = nfp
		}
		log.Printf("vmm: PLL %s ipa=0x%x pc=0x%x lr=0x%x fpchain=%s", map[bool]string{true: "wr", false: "rd"}[write], ipa, pc, lr, strings.Join(frames, " -> "))
		vm.socLog[ipa]++
	}
	// PLL config: the SoC stub returns 0, so ApplePMGR computes a 0 CPU frequency
	// and REQUIRE(frequencyMHzRequested) panics. Return a non-zero config (two
	// 16-bit M fields) so the derived frequency is non-zero. Tunable via VMM_PLL_VAL.
	if !write && pll && os.Getenv("VMM_PLL_VAL") != "" {
		v := uint64(0x007d007d)
		if s := os.Getenv("VMM_PLL_VAL"); s != "" {
			if n, e := strconv.ParseUint(s, 0, 64); e == nil {
				v = n
			}
		}
		rt := (syndrome >> 16) & 0x1f
		vcpuSetReg(vcpu, uint32(rt), v)
		if vm.socLog[ipa|1<<58] < 3 {
			log.Printf("vmm: PLL-val rd ipa=0x%x -> 0x%x", ipa, v)
			vm.socLog[ipa|1<<58]++
		}
		return
	}
	page := ipa &^ 0xfff
	// CPUSTART: unthrottled PC-tagged trace of the CPU-management regions
	// (cpu-impl-reg 0x2021xxxxx, acc-impl-reg 0x2022xxxxx, PMGR 0x20e0xxxxx,
	// reg-private 0x2020/0x2021) so the exact CPU1 reset/start sequence is visible.
	if os.Getenv("VMM_XNU_CPUSTART") != "" &&
		((ipa >= 0x202100000 && ipa < 0x202300000) || (ipa >= 0x20e000000 && ipa < 0x20e100000)) {
		rt := (syndrome >> 16) & 0x1f
		var val uint64
		if write {
			val, _ = vcpuGetReg(vcpu, uint32(rt))
		}
		pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		lr, _ := vcpuGetReg(vcpu, 30)
		if vm.socLog[ipa|0x1<<58] < 4 {
			log.Printf("vmm: CPUSTART %s ipa=0x%x val=0x%x pc=0x%x lr=0x%x", map[bool]string{true: "wr", false: "rd"}[write], ipa, val, pc, lr)
			vm.socLog[ipa|0x1<<58]++
		}
	}
	if vm.socLog[page] < 3 {
		rt := (syndrome >> 16) & 0x1f
		var val uint64
		if write {
			val, _ = vcpuGetReg(vcpu, uint32(rt))
		}
		log.Printf("vmm: SOC-MMIO %s ipa=0x%x rt=x%d val=0x%x (stub)", map[bool]string{true: "wr", false: "rd"}[write], ipa, rt, val)
	}
	vm.socLog[page]++
	if os.Getenv("VMM_PLL_RV") != "" && pll {
		if n, e := strconv.ParseUint(os.Getenv("VMM_PLL_RV"), 0, 64); e == nil {
			rt := (syndrome >> 16) & 0x1f
			if write {
				return
			}
			vcpuSetReg(vcpu, uint32(rt), n)
			return
		}
	}
	if vm.socRegs == nil {
		vm.socRegs = make(map[uint64]uint32)
		vm.socReads = make(map[uint64]int)
	}
	// PMGR/clock power-state MIRROR: drivers write a target PS field into a control
	// register and then poll the adjacent status register until its "actual state"
	// fields reflect the target (write-control / poll-status handshake). The cycling
	// stub never produces the exact target, so the poll spins forever. Model the
	// hardware by mirroring the control register's low state field into the status
	// register's actual-state fields. Observed pair (device @IPA 0x200000000):
	//   control 0x798 low[4:0] -> status 0x79c bits[9:5] and bits[25:21].
	if !write && (ipa&0xfff) == 0x79c {
		ctrl := vm.socRegs[(ipa&^0xfff)|0x798]
		st := ctrl & 0x1f
		v := uint64(st<<5 | st<<21)
		rt := (syndrome >> 16) & 0x1f
		vcpuSetReg(vcpu, uint32(rt), v)
		if vm.socLog[ipa|0x1<<61] < 3 {
			log.Printf("vmm: PMGR-mirror rd ipa=0x%x ctrl(0x798)=0x%x -> status=0x%x", ipa, ctrl, v)
		}
		vm.socLog[ipa|0x1<<61]++
		return
	}
	// Poll-terminating register file. Writes are stored; the FIRST read after a
	// write returns the stored value (correct for data reads and read-modify-write).
	// REPEATED reads of the same register (i.e. a poll loop waiting for a status
	// bit) cycle 0 / all-ones so that any "wait for bit set" OR "wait for bit
	// clear" spin terminates within a couple of iterations — we don't model real
	// device timing, so completions are treated as instantaneous.
	// VMM_SOC_TS: log SoC reads issued from the temp-sensor code range
	// (0x77a0000..0x77a2000) with the value returned, rate-limited, so we can see
	// the exact register + value the sensor rejects as "off".
	tsWatch := os.Getenv("VMM_SOC_TS") != ""
	vm.mmioAccess(vcpu, ipa, syndrome,
		func(a uint64) uint32 {
			rc := vm.socReads[a]
			vm.socReads[a] = rc + 1
			var v uint32
			// First read returns the stored value (read-after-write correctness).
			// The next few reads CYCLE 0 / all-ones so a "wait for bit set" OR "wait
			// for bit clear" spin terminates within a couple iterations. After that we
			// SETTLE to a stable value, so a "read the register twice until two reads
			// are EQUAL" poll (a consistency/stability check, e.g. a split 64-bit
			// counter or a state latch) also terminates instead of alternating
			// forever. Real device completions are treated as instantaneous.
			switch {
			case rc == 0:
				v = vm.socRegs[a]
			case rc <= 4 && rc%2 == 1:
				v = 0
			case rc <= 4:
				v = 0xffffffff
			default:
				v = 0 // settled stable value
			}
			if vm.mmioZero && rc > 0 {
				v = 0 // NULL-safe mode: never hand drivers 0xffffffff (used as ptr/size)
			}
			if os.Getenv("VMM_PMGR_LOG") != "" && a >= 0x20e000000 && a < 0x20e100000 && vm.socLog[a|1<<59] < 6 {
				log.Printf("vmm: PMGR-rd ipa=0x%x rc=%d stored=0x%x -> 0x%x", a, rc, vm.socRegs[a], v)
				vm.socLog[a|1<<59]++
			}
			if tsWatch && rc >= 2 && rc <= 5 {
				pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
				lr, _ := vcpuGetReg(vcpu, 30)
				// The trap PC is the readReg ldr; the wrapper's saved LR (in its
				// stack frame, [sp+0x18] after its prologue) is the POLL's call
				// site — read it to locate the poll loop's code.
				spx, _ := vcpuGetSysReg(vcpu, 0xe208) // SP_EL1
				x29r, _ := vcpuGetReg(vcpu, 29)
				savedLr, _ := vm.readKmem(vcpu, x29r+8)
				upLr := uint64(0)
				if upFp, ok := vm.readKmem(vcpu, x29r); ok {
					upLr, _ = vm.readKmem(vcpu, upFp+8)
				}
				if vm.socLog[a|0x1<<60] < 8 {
					var stk []string
					for fo := uint64(0); fo < 0x60; fo += 8 {
						if sv, ok := vm.readKmem(vcpu, spx+fo); ok {
							stk = append(stk, fmt.Sprintf("+0x%x=0x%x", fo, sv))
						}
					}
					log.Printf("vmm: SOC-TS poll ipa=0x%x -> 0x%x (rc=%d) pc=0x%x lr=0x%x x29=0x%x savedLR=0x%x upLR=0x%x", a, v, rc, pc, lr, x29r, savedLr, upLr)
					vm.socLog[a|0x1<<60]++
				}
			}
			// AppleH7DisplayPipe interrupt-status registers (disp0 reg[0] @0x206200000):
			// override the generic 0/0xffffffff cycling with a deterministic clean value
			// so the ISR never sees phantom error bits. off 0x1038 = main status (bit0 =
			// frame/vblank pending); off 0x4030..0x404c = per-pipe detail/error status.
			if a >= 0x206200000 && a < 0x206300000 {
				off := a & 0xfffff
				switch {
				case off == 0x102c:
					// W1C interrupt status: hand back the pending bits (bit0 = vblank);
					// the driver's write-back (handled below) clears them. Never expose
					// an error bit (0xa42) so the fatal-error check can't trip.
					v = vm.dispIntStatus &^ 0xa42
				case off == 0x1014:
					// SPDS version register: IOMFB checks (val & 0xffff) == 0x13, else
					// "SPDS version mismatch. Read 0000, expected 0013" and stalls.
					v = 0x13
				case off >= 0x4030 && off <= 0x404c:
					v = 0 // per-pipe detail/error status: no errors
				}
				if os.Getenv("VMM_DISP_LOG") != "" && vm.dispISRLogged < 200 {
					pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
					if pc >= 0xfffffff005f00000 && pc < 0xfffffff005f40000 {
						log.Printf("vmm: DISP-ISR rd off=0x%x -> 0x%x pc=0x%x", off, v, pc)
						vm.dispISRLogged++
					}
				}
			}
			// STEADY-STATE display+DSI read trace (0x206000000-0x207000000): after the
			// 62s init burst, log distinct registers read (with value+PC) to reveal any
			// poll-for-connect loop or a stuck "display ready" gate. Rate-limited per
			// unique address so distinct registers surface without a flood.
			if os.Getenv("VMM_DISP_STEADY") != "" && a >= 0x206000000 && a < 0x207000000 &&
				time.Since(vm.bootTime) > 70*time.Second && vm.socLog[a|1<<57] < 3 {
				pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
				log.Printf("vmm: DISP-STEADY rd a=0x%x -> 0x%x pc=0x%x", a, v, pc)
				vm.socLog[a|1<<57]++
			}
			return v
		},
		func(a uint64, val uint32) {
			// AppleH7DisplayPipe interrupt-status reg[0]+0x102c is write-1-to-clear:
			// the driver acks by writing back the bits it handled. Clear those from
			// our pending set so a serviced vblank doesn't re-fire.
			if a == 0x20620102c {
				vm.dispIntStatus &^= uint32(val)
				// Level-correct the AIC: when the driver clears the vblank-done bit (device
				// quiesced), deassert AIC line 140 so it is not re-presented (storm-guard fix).
				if vm.aic != nil && vm.dispIntStatus&1 == 0 {
					vm.aic.lower(140)
				}
			}
			vm.socRegs[a] = val
			vm.socReads[a] = 0
		})
}

// mmioAccess decodes a trapped load/store to an MMIO register and dispatches to
// the device's read/write emulation (generic version of uartAccess).
func (vm *VM) mmioAccess(vcpu uint64, offset uint64, syndrome uint64, rd func(uint64) uint32, wr func(uint64, uint32)) {
	write := (syndrome>>6)&1 == 1
	size := 1 << ((syndrome >> 22) & 0x3)
	rt := (syndrome >> 16) & 0x1f
	if write {
		val, err := vcpuGetReg(vcpu, uint32(rt))
		if err != nil {
			log.Printf("vmm: mmio get reg x%d: %v", rt, err)
			return
		}
		wr(offset, uint32(val))
		return
	}
	v := rd(offset)
	val, _ := vcpuGetReg(vcpu, uint32(rt))
	if size < 4 {
		mask := uint64(1)<<(uint(size)*8) - 1
		val = (val &^ mask) | uint64(v)&mask
	} else {
		val = uint64(v)
	}
	if err := vcpuSetReg(vcpu, uint32(rt), val); err != nil {
		log.Printf("vmm: mmio set reg x%d: %v", rt, err)
	}
}

// printableRun returns the leading run of printable ASCII in b (for dumping
// OSString/OSSymbol contents found while walking a matching dictionary).
func printableRun(b []byte) string {
	n := 0
	for n < len(b) && b[n] >= 0x20 && b[n] < 0x7f {
		n++
	}
	return string(b[:n])
}

func (vm *VM) advancePC(vcpu uint64, n uint64) error {
	pc, err := vcpuGetReg(vcpu, HV_REG_PC)
	if err != nil {
		return err
	}
	return vcpuSetReg(vcpu, HV_REG_PC, pc+n)
}

// readInstrAt reads the 4-byte instruction at guest PC, treating pc as a PA
// when the MMU is off (pc in RAM range) or translating it through TTBR1/TTBR0
// when the MMU is on (high/low VA).
func (vm *VM) readInstrAt(vcpu uint64, pc uint64) (uint32, error) {
	if pc >= RamBase && pc+4 <= RamBase+uint64(len(vm.ram)) {
		return binary.LittleEndian.Uint32(vm.ram[pc-RamBase:]), nil
	}
	// XNU: pre-MMU the guest runs at physical IPAs in [xnuRamBase, +ramSize);
	// post-MMU it runs at real high VAs in [xnuVirtBase, +ramSize) which the
	// guest's TTBR maps back to those same IPAs (physBase==xnuRamBase, slide 0).
	if pc >= xnuRamBase && pc+4 <= xnuRamBase+uint64(len(vm.ram)) {
		return binary.LittleEndian.Uint32(vm.ram[pc-xnuRamBase:]), nil
	}
	// high VA: ram offset = physBase-relative = (physBase-ramBase) + (pc-virtBase)
	if pc >= xnuVirtBase {
		if off := (xnuPhysBase - xnuRamBase) + (pc - xnuVirtBase); off+4 <= uint64(len(vm.ram)) {
			return binary.LittleEndian.Uint32(vm.ram[off:]), nil
		}
	}
	ttbr, _ := vcpuGetSysReg(vcpu, 0xc101) // TTBR1_EL1 (high VAs)
	if pc>>55 == 0 {
		ttbr, _ = vcpuGetSysReg(vcpu, 0xc100) // TTBR0_EL1 (low VAs)
	}
	// XNU uses a 16KB granule / 39-bit VA table over RAM at xnuRamBase; the Linux
	// vm.translate walker (4KB granule, RamBase-rooted) cannot resolve it. This
	// path is hit for high VAs BELOW xnuVirtBase — e.g. the exception-vector alias
	// at 0xffffffc000000000 — which the linear branches above skip. Using the wrong
	// walker here is exactly why those samples always disassembled as instr=0.
	if vm.xnu {
		if pa, _, ok := vm.xnuTranslate(ttbr, pc); ok && pa >= xnuRamBase && pa-xnuRamBase+4 <= uint64(len(vm.ram)) {
			return binary.LittleEndian.Uint32(vm.ram[pa-xnuRamBase:]), nil
		}
		return 0, fmt.Errorf("pc 0x%x not translatable via xnuTranslate(ttbr=0x%x)", pc, ttbr)
	}
	pa, ok := vm.translate(ttbr, pc)
	if !ok || pa < RamBase || pa+4 > RamBase+uint64(len(vm.ram)) {
		return 0, fmt.Errorf("pc 0x%x (pa 0x%x ok=%v) not translatable", pc, pa, ok)
	}
	return binary.LittleEndian.Uint32(vm.ram[pa-RamBase:]), nil
}

// guestRamOff maps a guest kernel VA (high) or physical IPA to a RAM offset in
// the linear/identity region (for step-time atomic emulation).
func (vm *VM) guestRamOff(addr uint64) (uint64, bool) {
	if addr >= xnuVirtBase {
		if off := (xnuPhysBase - xnuRamBase) + (addr - xnuVirtBase); off+8 <= uint64(len(vm.ram)) {
			return off, true
		}
	}
	if addr >= xnuRamBase && addr+8 <= xnuRamBase+uint64(len(vm.ram)) {
		return addr - xnuRamBase, true
	}
	return 0, false
}

func (vm *VM) readInstr(pc uint64) (uint32, error) {
	if pc < RamBase || pc+4 > RamBase+uint64(len(vm.ram)) {
		return 0, fmt.Errorf("pc 0x%x outside guest ram", pc)
	}
	return binary.LittleEndian.Uint32(vm.ram[pc-RamBase:]), nil
}

func (vm *VM) handleSysRegTrap(vcpu uint64) error {
	pc, err := vcpuGetReg(vcpu, HV_REG_PC)
	if err != nil {
		return err
	}
	instr, err := vm.readInstrAt(vcpu, pc)
	if err != nil {
		return err
	}

	// VECTRAP: a sysreg-trap planted at the guest's EL1 vectors. It fires on the
	// FIRST fault (before the handler recurses), and the sysreg trap goes to the
	// hypervisor without touching EL1's banked regs, so ELR/ESR/FAR still hold
	// the ORIGINAL fault.
	if pc >= 0xfffffff007150000 && pc < 0xfffffff007156800 && !vm.xnuVecDumped {
		vm.xnuVecDumped = true
		elr, _ := vcpuGetSysReg(vcpu, 0xc201)
		esr, _ := vcpuGetSysReg(vcpu, 0xc290)
		far, _ := vcpuGetSysReg(vcpu, 0xc300)
		spsr, _ := vcpuGetSysReg(vcpu, 0xc200)
		fi, _ := vm.readInstrAt(vcpu, elr)
		slot := (pc - 0xfffffff007150000) / 0x80
		var regs []string
		for r := 0; r <= 30; r++ {
			if v, e := vcpuGetReg(vcpu, uint32(r)); e == nil {
				regs = append(regs, fmt.Sprintf("x%d=0x%x", r, v))
			}
		}
		log.Printf("vmm: XNU VECTRAP slot=%d ec=0x%x elr=0x%x instr@elr=0x%08x far=0x%x spsr=0x%x",
			slot, (esr>>26)&0x3f, elr, fi, far, spsr)
		log.Printf("vmm: XNU VECTRAP regs: %s", strings.Join(regs, " "))
		vm.halted = true
		return nil
	}

	isMRS := (instr>>20)&0xfff == 0xd53
	isMSR := (instr>>20)&0xfff == 0xd51
	if !isMRS && !isMSR {
		return fmt.Errorf("sysreg trap at pc=0x%x but instruction 0x%08x is not mrs/msr", pc, instr)
	}

	rt := uint32(instr & 0x1f)
	sysreg := instr & 0x001FFFE0

	if vm.sysregLog < 200 {
		vm.sysregLog++
		kind := "mrs"
		if isMSR {
			kind = "msr"
		}
		val, _ := vcpuGetReg(vcpu, rt)
		log.Printf("vmm[cpu%d]: SYSRTC %s sysreg=0x%x pc=0x%x val=0x%x", vm.cpuID(vcpu), kind, sysreg, pc, val)
	}

	if err := vm.advancePC(vcpu, 4); err != nil {
		return err
	}

	if isMSR {
		// forward the MMU/vector config writes to the real registers: XNU's
		// common_start programs TCR/TTBR/MAIR/SCTLR via MSRs before enabling
		// the MMU — dropping them leaves the MMU off and the ret to the KVA
		// faults (address-size) forever
		val, _ := vcpuGetReg(vcpu, rt)
		var hvEnc uint32
		switch sysreg {
		case 0x301000: // SCTLR_EL1
			hvEnc = 0xc080
		case 0x182040: // TCR_EL1
			hvEnc = 0xc102
		case 0x182000: // TTBR0_EL1
			hvEnc = 0xc100
		case 0x182020: // TTBR1_EL1
			hvEnc = 0xc101
		case 0x18a200: // MAIR_EL1
			hvEnc = 0xc510
		case 0x18c000: // VBAR_EL1
			hvEnc = 0xc600
		case 0x181040: // CPACR_EL1
			hvEnc = 0xc082
		case 0x183040: // MDSCR_EL1
			hvEnc = 0x8012
		}
		if hvEnc != 0 {
			if err := vcpuSetSysReg(vcpu, hvEnc, val); err != nil {
				log.Printf("vmm: msr emu 0x%x: %v", sysreg, err)
			}
			return nil
		}
		if vm.sysregLog < 200 {
			vm.sysregLog++
			log.Printf("vmm: dropped msr sysreg=0x%x pc=0x%x val=0x%x", sysreg, pc, val)
		}
		return nil
	}

	var value uint64
	switch sysreg {
	case sysregCNTFRQ:
		value = 24000000
	case sysregCNTVCT, sysregCNTPCT:
		value = vm.guestTime()
	case sysregMIDR:
		value = 0x611F0200
	case sysregMPIDR:
		value = 0x80000000
	case sysregCTR:
		value = 0x8444C004
	case sysregDCZID:
		value = 0x10 // DZP=1 (baseline; real A9 is DZP=0/BS=4=0x4 — faithful but unvalidated vs app=1 boot, revisit)
	case sysregIDMMFR0:
		value = 0x10000004 // TGran4=4k, PA range 44-bit
	case sysregIDPFR0:
		value = 0x11 // EL0+EL1, AArch64 only
	case sysregCCSIDR, sysregCLIDR:
		value = 0
	case sysregZCR:
		value = 0 // SVE disabled
	default:
		value = 0
	}

	return mmioLoadWriteback(vcpu, uint32(rt), value)
}

// sysreg encodings (SYSREG(op0, op1, crn, crm, op2) per Apple's syndrome format)
func sysregEnc(op0, op1, crn, crm, op2 uint32) uint32 {
	return op0<<20 | op1<<14 | crn<<10 | crm<<1 | op2<<17
}

func (vm *VM) resumeFromException(vcpu uint64, elr uint64) error {
	// direct resume: injected exceptions on Apple's hv leave DAIF unmasked,
	// so a plain PC set is sufficient and avoids eret-to-EL0 issues
	return vcpuSetReg(vcpu, HV_REG_PC, elr)
}

func (vm *VM) emulateSysregTrap(vcpu uint64, esr uint64) error {
	isread := esr&1 == 1
	rt := uint32((esr >> 5) & 0x1f)
	reg := uint32(esr) & 0x3ffc1e

	if vm.trace {
		elr, _ := vcpuGetSysReg(vcpu, 0xc201)
		vm.traps++
		if vm.traps <= 400 {
			log.Printf("vmm[%d]: sysreg emu elr=0x%x %s reg=0x%x rt=%d", vm.traps, elr, map[bool]string{true: "mrs", false: "msr"}[isread], reg, rt)
		}
	}

	if isread {
		v := vm.sysregRead(vcpu, reg)
		if err := mmioLoadWriteback(vcpu, uint32(rt), v); err != nil {
			return err
		}
	} else {
		val, err := vcpuGetReg(vcpu, rt)
		if err != nil {
			return err
		}
		if err := vm.sysregWrite(vcpu, reg, val); err != nil {
			return err
		}
	}

	elr, err := vcpuGetSysReg(vcpu, 0xc201)
	if err != nil {
		return err
	}
	return vm.resumeFromException(vcpu, elr+4)
}

func (vm *VM) sysregRead(vcpu uint64, reg uint32) uint64 {
	switch reg {
	case sysregEnc(3, 3, 0, 0, 1): // CTR_EL0
		return 0x8444c004
	case sysregEnc(3, 3, 14, 0, 0): // CNTFRQ_EL0
		return 24000000
	case sysregEnc(3, 3, 14, 0, 1): // CNTPCT_EL0
		return vm.guestTime()
	case sysregEnc(3, 3, 14, 0, 2): // CNTVCT_EL0
		return vm.guestTime()
	case sysregEnc(3, 0, 0, 0, 0): // MIDR_EL1
		return 0x610f0000
	case sysregEnc(3, 0, 0, 0, 5): // MPIDR_EL1
		return 0x80000000
	case sysregEnc(3, 3, 0, 0, 7): // DCZID_EL0
		return 0x10 // DZP=1 (baseline; real A9 0x4, revisit)
	case sysregEnc(3, 0, 1, 0, 0): // SCTLR_EL1
		if v, err := vcpuGetSysReg(vcpu, 0xc080); err == nil {
			return v
		}
		return 0
	case sysregEnc(3, 0, 4, 2, 2): // CurrentEL
		return 4
	}
	if v, ok := vm.idRegs[reg]; ok {
		return v
	}
	return 0
}

func (vm *VM) sysregWrite(vcpu uint64, reg uint32, val uint64) error {
	if vm.trace && vm.traps <= 40 {
		log.Printf("vmm[%d]: sysregWrite reg=0x%x val=0x%x", vm.traps, reg, val)
	}
	switch reg {
	case sysregEnc(3, 0, 1, 0, 0): // SCTLR_EL1
		return vcpuSetSysReg(vcpu, 0xc080, val)
	case sysregEnc(3, 0, 4, 0, 1): // ELR_EL1
		return vcpuSetSysReg(vcpu, 0xc201, val)
	case sysregEnc(3, 0, 4, 1, 0): // SPSR_EL1
		if vm.trace {
			val &^= 0x3C0 // unmask DAIF so the vtimer sampling can interrupt
		}
		return vcpuSetSysReg(vcpu, 0xc200, val)
	}
	return nil
}

func (vm *VM) emulateSysregInstr(vcpu uint64, elr uint64, instr uint32) error {
	rt := instr & 0x1f
	f := instr & 0x1fffe0
	reg := sysregEnc((f>>19)&3, (f>>16)&7, (f>>12)&0xf, (f>>8)&0xf, (f>>5)&7)

	if vm.trace {
		vm.traps++
		if vm.traps <= 400 {
			op := "mrs"
			if (instr>>20)&0xfff != 0xd53 {
				op = "msr"
			}
			log.Printf("vmm[%d]: undef emu elr=0x%x %s reg=0x%x rt=%d", vm.traps, elr, op, reg, rt)
		}
	}

	if (instr>>20)&0xfff == 0xd53 { // mrs
		v := vm.sysregRead(vcpu, reg)
		if err := vcpuSetReg(vcpu, uint32(rt), v); err != nil {
			return err
		}
	} else { // msr
		val, err := vcpuGetReg(vcpu, uint32(rt))
		if err != nil {
			return err
		}
		if err := vm.sysregWrite(vcpu, reg, val); err != nil {
			return err
		}
	}
	return vm.resumeFromException(vcpu, elr+4)
}

// walkPT walks a 48-bit 4-level page table rooted at pgd (guest PA) for va,
// logging each descriptor. Debug aid for TTBR switch stalls.
// Vector-forwarding scratch: the kernel (BHB/errata workaround) relocates
// VBAR_EL1 to MODULES_VADDR+0x800, but never maps that page in swapper, so
// the first EL1 sync exception spins on an unmapped vector fetch. We map the
// modules page to a VMM-built forwarding table (VA-independent ldr-literal+br
// to the real vectors) using scratch pages reserved from memblock via the DTB.
const (
	vecScratchPA  = 0x41f00000         // L3 table page (4KB)
	vecFwdPA      = 0x41f01000         // forwarding vector page (4KB); stubs at +0x800
	vecModulesVA  = 0xffff800000000000 // MODULES_VADDR (page containing VBAR+0x800)
	vecRealVA     = 0xffff800008091000 // kernel's real `vectors` at RUNTIME (link 0x…011000 + TEXT_OFFSET 0x80000)
	vecSwapperPgd = 0x41125000         // static swapper pgd PA
)

// installVectorMap lazily wires MODULES_VADDR -> vecFwdPA into swapper once the
// kernel has built the intermediate L1/L2 tables. Returns true when installed.
func (vm *VM) installVectorMap() bool {
	rd := func(pa uint64) (uint64, bool) {
		if pa < RamBase || pa+8 > RamBase+uint64(len(vm.ram)) {
			return 0, false
		}
		return binary.LittleEndian.Uint64(vm.ram[pa-RamBase:]), true
	}
	wr := func(pa, v uint64) { binary.LittleEndian.PutUint64(vm.ram[pa-RamBase:], v) }

	// walk swapper to the L2 table for the modules VA
	l0 := uint64(vecSwapperPgd)
	d0, ok := rd(l0 + ((uint64(vecModulesVA)>>39)&0x1ff)*8)
	if !ok || d0&3 != 3 {
		return false
	}
	l1 := d0 & 0x0000fffffffff000
	d1, ok := rd(l1 + ((vecModulesVA>>30)&0x1ff)*8)
	if !ok || d1&3 != 3 {
		return false
	}
	l2 := d1 & 0x0000fffffffff000
	l2e := l2 + ((vecModulesVA>>21)&0x1ff)*8
	if _, ok := rd(l2e); !ok {
		return false
	}

	// build the forwarding stubs: 16 vector slots, each ldr x16,[pc,#8]; br x16
	// then an 8-byte absolute literal = real vectors + slot*0x80.
	for i := uint64(0); i < 16; i++ {
		slot := uint64(vecFwdPA) + 0x800 + i*0x80 - RamBase
		binary.LittleEndian.PutUint32(vm.ram[slot:], 0x58000050)   // ldr x16, [pc, #8]
		binary.LittleEndian.PutUint32(vm.ram[slot+4:], 0xd61f0200) // br x16
		binary.LittleEndian.PutUint64(vm.ram[slot+8:], uint64(vecRealVA)+i*0x80)
	}
	// L3[0] -> fwd page (valid|page|AF|SH-inner|AttrIdx0, EL1 RWX)
	wr(uint64(vecScratchPA), uint64(vecFwdPA)|0x703)
	// L2[modules] -> L3 table
	wr(l2e, uint64(vecScratchPA)|0x3)
	log.Printf("vmm: vector map installed: MODULES_VADDR -> fwd@0x%x -> vectors@0x%x", uint64(vecFwdPA), uint64(vecRealVA))
	return true
}

func (vm *VM) walkPT(tag string, pgd, va uint64) {
	table := pgd
	for lvl, shift := range []uint{39, 30, 21, 12} {
		idx := (va >> shift) & 0x1ff
		off := table - RamBase + idx*8
		if table < RamBase || off+8 > uint64(len(vm.ram)) {
			log.Printf("vmm: walk %s va=0x%x L%d table 0x%x out of ram", tag, va, lvl, table)
			return
		}
		desc := binary.LittleEndian.Uint64(vm.ram[off:])
		log.Printf("vmm: walk %s va=0x%x L%d[%d]@0x%x = 0x%016x", tag, va, lvl, idx, table, desc)
		if desc&1 == 0 {
			log.Printf("vmm: walk %s va=0x%x FAULT at L%d", tag, va, lvl)
			return
		}
		if desc&2 == 0 { // block
			return
		}
		table = desc & 0x0000fffffffff000
	}
}

// translate resolves va to a PA through a 4-level 4KB page table rooted at
// pgd (guest PA), following block descriptors at L1/L2. Returns false on a
// fault. TTBR1 pgds mask off the top VA bits implicitly via the L0 index.
// xnuTranslate walks a 16KB-granule, 39-bit-VA page table (Apple TTBR1) rooted
// at ttbr for va, returning (pa, finalDesc, ok). RAM is at xnuRamBase.
// xnuLeafPTE walks TTBR1 for va and returns the RAM offset of the leaf PTE entry
// (so it can be modified in place), the descriptor, and ok.
func (vm *VM) xnuLeafPTE(ttbr, va uint64) (uint64, uint64, bool) {
	const paMask = 0x0000ffffffffc000
	table := ttbr & paMask
	levels := []struct{ shift, bits uint }{{36, 3}, {25, 11}, {14, 11}}
	for lvl, L := range levels {
		idx := (va >> L.shift) & ((1 << L.bits) - 1)
		off := table - xnuRamBase + idx*8
		if table < xnuRamBase || off+8 > uint64(len(vm.ram)) {
			return 0, 0, false
		}
		desc := binary.LittleEndian.Uint64(vm.ram[off:])
		if desc&1 == 0 {
			return 0, desc, false
		}
		if desc&2 == 0 || lvl == 2 {
			return off, desc, true // this entry is the leaf (block or page)
		}
		table = desc & paMask
	}
	return 0, 0, false
}

// xnuTranslateUser walks a USER (TTBR0) table. Same 16KB-granule/39-bit walk as
// xnuTranslate, but the top-level table (T0SZ=25 => 3-bit L1 index => 8 entries =
// 64 bytes) is only 64-byte aligned, not 16KB — so the root base must be masked
// to bits[47:6], not [47:14] (the kernel's page-aligned TTBR1 hides this). Lower
// levels are full 16KB-aligned page tables (paMask).
func (vm *VM) xnuTranslateUser(ttbr, va uint64) (uint64, bool) {
	const paMask = 0x0000ffffffffc000
	table := ttbr & 0x0000ffffffffffc0 // root: 64-byte aligned
	levels := []struct{ shift, bits uint }{{36, 3}, {25, 11}, {14, 11}}
	for lvl, L := range levels {
		idx := (va >> L.shift) & ((1 << L.bits) - 1)
		off := table - xnuRamBase + idx*8
		if table < xnuRamBase || off+8 > uint64(len(vm.ram)) {
			return 0, false
		}
		desc := binary.LittleEndian.Uint64(vm.ram[off:])
		if desc&1 == 0 {
			return 0, false
		}
		if desc&2 == 0 || lvl == 2 {
			bm := (uint64(1) << L.shift) - 1
			return (desc & paMask &^ bm) | (va & bm), true
		}
		table = desc & paMask
	}
	return 0, false
}

func (vm *VM) xnuTranslate(ttbr, va uint64) (uint64, uint64, bool) {
	const paMask = 0x0000ffffffffc000
	table := ttbr & paMask
	levels := []struct{ shift, bits uint }{{36, 3}, {25, 11}, {14, 11}}
	for lvl, L := range levels {
		idx := (va >> L.shift) & ((1 << L.bits) - 1)
		off := table - xnuRamBase + idx*8
		if table < xnuRamBase || off+8 > uint64(len(vm.ram)) {
			return 0, 0, false
		}
		desc := binary.LittleEndian.Uint64(vm.ram[off:])
		if desc&1 == 0 {
			return 0, desc, false
		}
		if desc&2 == 0 || lvl == 2 {
			bm := (uint64(1) << L.shift) - 1
			return (desc & paMask &^ bm) | (va & bm), desc, true
		}
		table = desc & paMask
	}
	return 0, 0, false
}

// xnuWalkDump traces the Apple 16KB-granule / 39-bit-VA translation for va
// through the page table rooted at ttbr, logging every level's index, table PA,
// RAM offset, and raw descriptor, plus a decode of the leaf's attribute bits.
// Unlike xnuTranslate (which just returns pa/ok) this is a diagnostic: it shows
// EXACTLY where the walk faults (which level is absent) or, when it resolves,
// what the mapping's permissions are (AP[2:1], UXN/PXN, AF, memattr) — enough to
// tell a genuinely-absent mapping (kernel-side gap) from a walker bug, and an
// EL0-executable commpage from one that would fault at EL0.
func (vm *VM) xnuWalkDump(tag string, ttbr, va uint64) {
	const paMask = 0x0000ffffffffc000
	table := ttbr & paMask
	// 16KB granule, 39-bit VA (T1SZ=25): L1 bits[38:36] (3), L2 bits[35:25] (11),
	// L3 bits[24:14] (11), page offset 14 bits. There is no L0 at this T1SZ — the
	// concatenated L1 is the top level (matching xnuTranslate).
	levels := []struct {
		name  string
		shift uint
		bits  uint
	}{{"L1", 36, 3}, {"L2", 25, 11}, {"L3", 14, 11}}
	log.Printf("vmm: CPWALK[%s] va=0x%x ttbr=0x%x root-table=0x%x", tag, va, ttbr, table)
	for lvl, L := range levels {
		idx := (va >> L.shift) & ((1 << L.bits) - 1)
		off := table - xnuRamBase + idx*8
		if table < xnuRamBase || off+8 > uint64(len(vm.ram)) {
			log.Printf("vmm: CPWALK[%s]   %s: table 0x%x OUT OF RAM (off=0x%x) — cannot read descriptor", tag, L.name, table, off)
			return
		}
		desc := binary.LittleEndian.Uint64(vm.ram[off:])
		log.Printf("vmm: CPWALK[%s]   %s[%d]@table=0x%x (ramoff=0x%x) desc=0x%016x valid=%d type=%s",
			tag, L.name, idx, table, off, desc, desc&1, descType(desc, lvl))
		if desc&1 == 0 {
			log.Printf("vmm: CPWALK[%s]   -> FAULT: mapping ABSENT at %s (descriptor invalid)", tag, L.name)
			return
		}
		isLeaf := desc&2 == 0 || lvl == 2 // block (L1/L2) or L3 page
		if isLeaf {
			bm := (uint64(1) << L.shift) - 1
			pa := (desc & paMask &^ bm) | (va & bm)
			// leaf attribute decode (stage-1 lower attrs)
			ap := (desc >> 6) & 0x3   // AP[2:1]
			af := (desc >> 10) & 0x1  // access flag
			uxn := (desc >> 54) & 0x1 // unpriv exec never
			pxn := (desc >> 53) & 0x1 // priv exec never
			attrIdx := (desc >> 2) & 0x7
			el0 := "EL0-inaccessible"
			if ap&1 == 1 { // AP[1]=1 -> EL0 accessible
				el0 = "EL0-accessible"
			}
			el0x := "EL0-exec-OK"
			if uxn == 1 {
				el0x = "EL0-exec-BLOCKED(UXN)"
			}
			log.Printf("vmm: CPWALK[%s]   -> LEAF at %s: pa=0x%x AP=%d(%s) AF=%d UXN=%d(%s) PXN=%d attrIdx=%d",
				tag, L.name, pa, ap, el0, af, uxn, el0x, pxn, attrIdx)
			// dump the instruction words at the leaf PA if it lands in RAM
			if pa >= xnuRamBase && pa-xnuRamBase+16 <= uint64(len(vm.ram)) {
				var w []string
				for i := uint64(0); i < 4; i++ {
					w = append(w, fmt.Sprintf("%08x", binary.LittleEndian.Uint32(vm.ram[pa-xnuRamBase+i*4:])))
				}
				log.Printf("vmm: CPWALK[%s]   -> instr@pa: [%s]", tag, strings.Join(w, " "))
			} else {
				log.Printf("vmm: CPWALK[%s]   -> leaf pa 0x%x is OUTSIDE guest RAM [0x%x,0x%x)", tag, pa, uint64(xnuRamBase), xnuRamBase+uint64(len(vm.ram)))
			}
			return
		}
		table = desc & paMask
	}
}

// readKmem reads 8 bytes at a kernel VA through the live TTBR1 (kernel_pmap),
// returning (value, ok). Used by the thread/wait-state probe.
// currentProcName resolves the running thread's proc as "pid:name" via
// TPIDR_EL1 -> thread -> t_tro(+0x3b8) -> task(+0x20) -> bsd_info(+0x378 = proc,
// from get_bsdtask_info) -> pid(+0x68)/p_comm(+0x370). "?" if any hop fails.
// Identifies WHICH process is driving a trapped kernel path (e.g. a read loop).
func (vm *VM) currentProcName(vcpu uint64) string {
	thr, err := vcpuGetSysReg(vcpu, 0xc684) // TPIDR_EL1 = current thread
	if err != nil || thr < 0xfffffff200000000 || thr >= 0xfffffffe00000000 {
		return "?"
	}
	tro, ok := vm.readKmem(vcpu, thr+0x3b8)
	if !ok || tro < 0xfffffff200000000 || tro >= 0xfffffffe00000000 {
		return "?thr"
	}
	task, ok := vm.readKmem(vcpu, tro+0x20)
	if !ok || task < 0xfffffff200000000 || task >= 0xfffffffe00000000 {
		return "?task"
	}
	proc, ok := vm.readKmem(vcpu, task+0x378)
	if !ok || proc < 0xfffffff200000000 || proc >= 0xfffffffe00000000 {
		return "?proc"
	}
	pid, _ := vm.readKmem(vcpu, proc+0x68)
	var nb []byte
	for off := uint64(0); off < 24; off += 8 {
		q, ok := vm.readKmem(vcpu, proc+0x370+off)
		if !ok {
			break
		}
		for k := 0; k < 8; k++ {
			c := byte(q >> (uint(k) * 8))
			if c < 0x20 || c >= 0x7f {
				return fmt.Sprintf("%d:%s", uint32(pid), string(nb))
			}
			nb = append(nb, c)
		}
	}
	return fmt.Sprintf("%d:%s", uint32(pid), string(nb))
}

func (vm *VM) readKmem(vcpu, va uint64) (uint64, bool) {
	ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
	pa, _, ok := vm.xnuTranslate(ttbr1, va)
	if !ok || pa < xnuRamBase || pa-xnuRamBase+8 > uint64(len(vm.ram)) {
		return 0, false
	}
	return binary.LittleEndian.Uint64(vm.ram[pa-xnuRamBase:]), true
}

// reapFix locates the task the parked init thread is deallocating (via its saved
// switch-frame) and clears the reaper-wait condition on it, so the deadline-poll
// exits through the normal lock-balanced path. Logs the first time it acts.
func (vm *VM) reapFix(vcpu uint64) {
	ksp, ok := vm.readKmem(vcpu, vm.initThread+0x1d8) // kstackptr
	if !ok || ksp < 0xfffffff000000000 {
		return
	}
	// Find the lck_rw_sleep_deadline (0x71aa070) return address in the saved frame;
	// the wait object (x19 in the 0x71bb230 caller) is saved right after it. That
	// object's refcount [+0x1d4] is the poll condition of the deadline wait. Zero it
	// (and the low waiter/count fields) every poll so the deadline-wake returns clean.
	for off := uint64(0); off < 0x200; off += 8 {
		lr, ok := vm.readKmem(vcpu, ksp+off)
		if !ok || lr < 0xfffffff0071a6d14 || lr >= 0xfffffff0071ac944 { // inside lck_rw_sleep_deadline
			continue
		}
		obj, _ := vm.readKmem(vcpu, ksp+off+8)
		if obj < 0xfffffff200000000 || obj >= 0xfffffffe00000000 {
			continue
		}
		rc, _ := vm.readKmem(vcpu, obj+0x1d4) // refcount (u32) the wait polls
		if !vm.reapFixLogged {
			vm.reapFixLogged = true
			log.Printf("vmm: REAPFIX obj=0x%x refcount[+0x1d4]=0x%x (frame+0x%x) — dumping+zeroing", obj, uint32(rc), off)
			vm.dumpKStruct(vcpu, "sleep-obj", obj, 0x220)
		}
		vm.writeKmem(vcpu, obj+0x1d4, 0, 4) // drain the refcount the deadline-poll checks
	}
}

// findProc1 uses the pidhash (as proc_find does) to locate PID 1 (launchd)
// reliably, then follows proc->task to the LIVE task and dumps it + its threads.
// Offsets from proc_find/current_task: pidhashtbl=*[0x70ff3c0], mask=*[0x70ff3c8],
// proc p_hash.next=+0xa8, p_pid=+0x68, proc->task=+0x10, task->map=+0x28,
// task->bsd_info=+0x378.
// enqueueSetrunThread performs a DIRECT-MEMORY run_queue insert of launchd's
// floating TH_RUN thread onto cpu0's local (bound) run_queue at cpu0proc+0x170,
// replicating thread_setrun's bound-path enqueue (0x71b2548/0x71b25c0) with
// writeKmem — NO code injection, so no injection-PC / leaf-return fragility.
// Run_queue layout (base=cpu0proc+0x170): +0x00 highq(int32,signed), +0x08/+0x10
// priority bitmap u64 words, +0x18 count(u32), +0x1c urgency-count(u32),
// +0x20+pri*8 bucket heads; element links thread+0x0(next)/+0x8(prev) (circular).
// Setting the bitmap is what lets the periodic timer-IRQ csw_check/thread_select
// find the thread and preempt to it — no manual AST needed. Returns true on success.
func (vm *VM) enqueueSetrunThread(vcpu, thread, cpu0proc uint64) bool {
	runq := cpu0proc + 0x170
	priRaw, ok := vm.readKmem(vcpu, thread+0x1b4)
	if !ok {
		return false
	}
	pri := int64(int16(uint16(priRaw)))
	if pri < 0 || pri >= 128 {
		log.Printf("vmm: SETRUN enqueue rejected: bad sched_pri=%d (thread+0x1b4=0x%x)", pri, priRaw)
		return false
	}
	// Bind to cpu0 (so thread_select checks the LOCAL runq for it) and set __runq.
	vm.writeKmem(vcpu, thread+0x240, cpu0proc, 8) // bound_processor = cpu0
	vm.writeKmem(vcpu, thread+0x20, cpu0proc, 8)  // __runq = processor
	// Circular doubly-linked insert at the priority bucket (TAILQ = at tail).
	bucket := runq + 0x20 + uint64(pri)*8
	head, _ := vm.readKmem(vcpu, bucket)
	if head == 0 {
		vm.writeKmem(vcpu, thread+0x0, thread, 8) // next = self
		vm.writeKmem(vcpu, thread+0x8, thread, 8) // prev = self
		vm.writeKmem(vcpu, bucket, thread, 8)     // bucket head = thread
	} else {
		prev, _ := vm.readKmem(vcpu, head+0x8)
		vm.writeKmem(vcpu, thread+0x0, head, 8) // thread.next = head
		vm.writeKmem(vcpu, thread+0x8, prev, 8) // thread.prev = old tail
		vm.writeKmem(vcpu, prev+0x0, thread, 8) // old tail.next = thread
		vm.writeKmem(vcpu, head+0x8, thread, 8) // head.prev = thread   (TAILQ: head unchanged)
	}
	// Priority bitmap: word at runq + 8 + (pri>>6)*8, set bit (pri & 63).
	bmAddr := runq + 8 + uint64(pri>>6)*8
	bm, _ := vm.readKmem(vcpu, bmAddr)
	vm.writeKmem(vcpu, bmAddr, bm|(uint64(1)<<uint(pri&63)), 8)
	// highq (signed int32 at runq+0): raise to pri if lower.
	hqRaw, _ := vm.readKmem(vcpu, runq)
	if int64(int32(uint32(hqRaw))) < pri {
		vm.writeKmem(vcpu, runq, uint64(uint32(pri)), 4)
	}
	// count (+0x18) always +1; urgency (+0x1c) +1 iff the global preempt-pri mask
	// [0x780d8b8 + (pri>>6)*8] has bit (pri&63) set (matches 0x71b25c0..0x71b25e4).
	cnt, _ := vm.readKmem(vcpu, runq+0x18)
	vm.writeKmem(vcpu, runq+0x18, (cnt&0xffffffff)+1, 4)
	pmask, _ := vm.readKmem(vcpu, 0xfffffff00780d8b8+uint64(pri>>6)*8)
	if (pmask>>uint(pri&63))&1 != 0 {
		uc, _ := vm.readKmem(vcpu, runq+0x1c)
		vm.writeKmem(vcpu, runq+0x1c, (uc&0xffffffff)+1, 4)
	}
	log.Printf("vmm: SETRUN direct-enqueued thr=0x%x pri=%d -> cpu0proc(0x%x)+0x170 (bucket=0x%x head-was=0x%x bitmap[%d]|=bit%d highq<-%d)", thread, pri, cpu0proc, bucket, head, pri>>6, pri&63, pri)
	return true
}

// findUserSavedState scans a thread's kernel stack (around kstackptr=thread+0x1d8)
// for its user saved-state (arm_saved_state): a slot S where [S+0x100]=SP_EL0 and
// [S+0x108]=ELR(user PC) are both EL0 VAs and [S+0x110]=SPSR has EL0 mode
// (M[4:0]==0). The eret path (0x71518c8) takes x0=sp = this frame. Returns S or 0.
func (vm *VM) findUserSavedState(vcpu, thread uint64) uint64 {
	ksp, ok := vm.readKmem(vcpu, thread+0x1d8)
	if !ok || ksp < 0xfffffff000000000 || ksp >= 0xfffffffe00000000 {
		return 0
	}
	isUser := func(v uint64) bool { return v >= 0x100000000 && v < 0x1000000000 }
	base := ksp &^ uint64(0x3fff) // 16K kernel-stack page
	for s := base; s < base+0x4000; s += 8 {
		spv, ok1 := vm.readKmem(vcpu, s+0x100)
		if !ok1 || !isUser(spv) {
			continue
		}
		pcv, _ := vm.readKmem(vcpu, s+0x108)
		if !isUser(pcv) {
			continue
		}
		spsrv, _ := vm.readKmem(vcpu, s+0x110)
		if spsrv < 0x100000000 && (spsrv&0x1f) == 0 {
			return s
		}
	}
	return 0
}

// kresumeSetrunThread replicates XNU's Switch_context to resume launchd's thread
// at its bootstrap continuation (0x71bb27c), so the KERNEL sets up the user state
// and erets to EL0 itself. Best-effort frame interpretation (heavily logged so a
// fault teaches the exact layout): the kstack frame (thread+0x1d8) holds the
// resume PC at +0x50; {x29,x30} at +0x48/+0x50, x19-x28 below (~0 for a fresh
// thread), and SP just past the frame.
func (vm *VM) kresumeSetrunThread(vcpu, thread uint64) bool {
	ksp, ok := vm.readKmem(vcpu, thread+0x1d8)
	if !ok || ksp < 0xfffffff000000000 || ksp >= 0xfffffffe00000000 {
		log.Printf("vmm: KRESUME bad kstackptr [thread+0x1d8]=0x%x", ksp)
		return false
	}
	resumePC, _ := vm.readKmem(vcpu, ksp+0x50)
	var fr []string
	for off := uint64(0); off <= 0xe0; off += 8 {
		if v, _ := vm.readKmem(vcpu, ksp+off); v != 0 {
			fr = append(fr, fmt.Sprintf("+0x%x=0x%x", off, v))
		}
	}
	log.Printf("vmm: KRESUME thr=0x%x kstackptr=0x%x resumePC[+0x50]=0x%x frame: %s", thread, ksp, resumePC, strings.Join(fr, " "))
	if resumePC != 0xfffffff0071bb27c {
		log.Printf("vmm: KRESUME frame resume PC != 0x71bb27c; wrong thread — abort")
		vm.setrunThread = 0 // re-capture
		return false
	}
	// CRITICAL: the EL1 exception vector (0x7150200) does
	//   mrs x18,tpidr_el1; ldr x18,[x18,#0x188]; ldr x18,[x18,#0xb0]; ...
	// i.e. it derefs current_thread->CpuDatap (thread+0x188). launchd's floating
	// thread has CpuDatap == 0, so the FIRST exception after we make it current
	// faults in the vector. Set it to cpu0's cpu_data (from the thread currently
	// running on cpu0) so the vector — and every future trap from EL0 — works.
	curThr, _ := vcpuGetSysReg(vcpu, 0xc684)
	if cpd, ok := vm.readKmem(vcpu, curThr+0x188); ok && cpd >= 0xfffffff007000000 && cpd < 0xfffffffe00000000 {
		vm.writeKmem(vcpu, thread+0x188, cpd, 8)
		// The vector's stack-bounds check (0x715140c: ldr x18,[CpuDatap+0x28];
		// cmp sp,x18; b.gt .) spins unless SP ∈ [top-0x4000, top]. CpuDatap+0x28 is
		// the current-thread kernel-stack top; a real switch updates it. Point it at
		// launchd's kernel stack so exceptions land in-bounds.
		stackTop := (ksp &^ uint64(0x3fff)) + 0x4000
		vm.writeKmem(vcpu, cpd+0x28, stackTop, 8)
		// The deeper sleh check (0x72a79c8) validates the exception SP against
		// thread->kernel_stack (thread+0x130). The floating thread's +0x130 is STALE
		// (a different stack than kstackptr +0x1d8), causing "Invalid kernel stack
		// pointer". Point it at the kstackptr stack so both are consistent.
		oldKstk, _ := vm.readKmem(vcpu, thread+0x130)
		vm.writeKmem(vcpu, thread+0x130, ksp, 8)
		log.Printf("vmm: KRESUME CpuDatap=0x%x; CpuDatap+0x28=0x%x; kernel_stack[+0x130] 0x%x->0x%x (=ksp) ksp=0x%x", cpd, stackTop, oldKstk, ksp, ksp)
	} else {
		log.Printf("vmm: KRESUME WARNING cur-thread 0x%x CpuDatap unreadable — vector will fault", curThr)
	}
	for n := uint32(19); n <= 28; n++ {
		v, _ := vm.readKmem(vcpu, ksp+uint64(n-19)*8)
		_ = vcpuSetReg(vcpu, n, v)
	}
	fp, _ := vm.readKmem(vcpu, ksp+0x48)
	_ = vcpuSetReg(vcpu, 29, fp)
	_ = vcpuSetReg(vcpu, 30, 0xfffffff0071bb27c)
	_ = vcpuSetSysReg(vcpu, 0xe208, ksp+0x60) // SP_EL1 (framesize guess 0x60)
	_ = vcpuSetSysReg(vcpu, 0xc684, thread)   // TPIDR_EL1 = launchd
	_ = vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff0071bb27c)
	// thread_continue(0x71bb27c) does `add x20,x0,#0x98; ldaxr [x20]` = acquire
	// thread_lock at x0+0x98, so x0 MUST be the thread. Set x0/x1 LAST and verify.
	_ = vcpuSetReg(vcpu, 1, 0)      // wait_result = THREAD_AWAKENED
	_ = vcpuSetReg(vcpu, 0, thread) // x0 = thread (thread_continue arg)
	x0back, _ := vcpuGetReg(vcpu, 0)
	x0v := thread
	log.Printf("vmm: KRESUME x0 readback=0x%x (want thread 0x%x)", x0back, thread)
	// Spin the EL1 sync-exception vectors so the bootstrap's FIRST fault halts AT the
	// vector (before the handler) with ELR=faulting PC + ESR intact — post-state
	// reads them. This captures the ORIGINAL fault instead of the downstream panic.
	binary.LittleEndian.PutUint32(vm.ram[vaOff(0xfffffff007150200):], 0x14000000) // b . (sync EL1h)
	binary.LittleEndian.PutUint32(vm.ram[vaOff(0xfffffff007150000):], 0x14000000) // b . (sync EL1t)
	binary.LittleEndian.PutUint32(vm.ram[vaOff(0xfffffff0072a79ec):], 0x14000000) // b . (stack-check panic, fallback)
	// The x0 GPR write does not reach the guest (run-loop timing), but x22=tpidr
	// IS the thread. 0x71bb27c is launchd-specific (never executed => not I-cached),
	// so patch its `mov x19,x0` -> `mov x19,x22` so x19 (and x20=x19+0x98=thread_lock)
	// is the thread regardless of x0 (x22 isn't loaded until 0x71bb290, so use tpidr).
	binary.LittleEndian.PutUint32(vm.ram[vaOff(0xfffffff0071bb28c):], 0xd538d093) // mrs x19, tpidr_el1 (=thread)
	log.Printf("vmm: KRESUME ==> thr=0x%x -> bootstrap 0x71bb27c SP_EL1=0x%x x0=0x%x fp=0x%x TPIDR set", thread, ksp+0x60, x0v, fp)
	return true
}

// cswitchSetrunThread performs a MANUAL context-switch of launchd's floating
// thread to EL0, bypassing the scheduler entirely. The kernel's own exception
// return (the sole eret at 0x71519b0) reads the user saved-state from
// thread->machine.upcb (thread+0x118): x[n] at +0x08+n*8, SP_EL0 at +0x100,
// user PC (ELR) at +0x108, SPSR at +0x110. We load that state into the vCPU,
// activate launchd's user pmap (TTBR0, auto-detected as the pmap field that
// translates the user PC), set TPIDR_EL1, and drop the vCPU to EL0 — a
// register-state eret. No runq, no choose_processor, no thread validation.
func (vm *VM) cswitchSetrunThread(vcpu, thread uint64) bool {
	sst := vm.findUserSavedState(vcpu, thread) // user saved-state on the kernel stack
	if sst == 0 {
		log.Printf("vmm: CSWITCH no user saved-state on thr=0x%x kernel stack (kstackptr=[thread+0x1d8])", thread)
		return false
	}
	upc, _ := vm.readKmem(vcpu, sst+0x108)
	usp, _ := vm.readKmem(vcpu, sst+0x100)
	uspsr, _ := vm.readKmem(vcpu, sst+0x110)
	ufp, _ := vm.readKmem(vcpu, sst+0xf0)
	ulr, _ := vm.readKmem(vcpu, sst+0xf8)
	log.Printf("vmm: CSWITCH thr=0x%x saved-state=0x%x userPC=0x%x SP_EL0=0x%x SPSR=0x%x fp=0x%x lr=0x%x", thread, sst, upc, usp, uspsr, ufp, ulr)
	if upc < 0x100000000 || upc >= 0x1000000000 {
		log.Printf("vmm: CSWITCH userPC 0x%x is not an EL0 VA (saved-state offset wrong?) — abort", upc)
		return false
	}
	tro, _ := vm.readKmem(vcpu, thread+0x3b8)
	task, _ := vm.readKmem(vcpu, tro+0x20)
	vmap, _ := vm.readKmem(vcpu, task+0x28)
	pmap, _ := vm.readKmem(vcpu, vmap+0x40)
	log.Printf("vmm: CSWITCH t_tro=0x%x task=0x%x vm_map=0x%x pmap=0x%x", tro, task, vmap, pmap)
	// Auto-detect TTBR0: the pmap field that, used as a translation base, maps the
	// user PC. Try raw, asid-masked, and page-aligned candidates.
	var ttbr0 uint64
	if pmap >= 0xfffffff000000000 && pmap < 0xfffffffe00000000 {
		for off := uint64(0); off <= 0x48 && ttbr0 == 0; off += 8 {
			cand, _ := vm.readKmem(vcpu, pmap+off)
			if cand == 0 {
				continue
			}
			for _, t := range []uint64{cand, cand & 0x0000ffffffffffff, cand &^ uint64(0xfff)} {
				if _, _, ok := vm.xnuTranslate(t, upc); ok {
					ttbr0 = t
					log.Printf("vmm: CSWITCH TTBR0=0x%x (pmap+0x%x raw=0x%x) maps userPC 0x%x", t, off, cand, upc)
					break
				}
			}
		}
	}
	if ttbr0 == 0 {
		log.Printf("vmm: CSWITCH could not resolve TTBR0 mapping userPC 0x%x — abort", upc)
		return false
	}
	// Load the EL0 context and drop to EL0 (register-state eret).
	for n := uint32(0); n < 29; n++ {
		v, _ := vm.readKmem(vcpu, sst+0x08+uint64(n)*8)
		_ = vcpuSetReg(vcpu, n, v)
	}
	_ = vcpuSetReg(vcpu, 29, ufp)
	_ = vcpuSetReg(vcpu, 30, ulr)
	_ = vcpuSetSysReg(vcpu, 0xc208, usp)    // SP_EL0
	_ = vcpuSetSysReg(vcpu, 0xc100, ttbr0)  // TTBR0_EL1 = launchd's user pmap
	_ = vcpuSetSysReg(vcpu, 0xc684, thread) // TPIDR_EL1 = launchd thread
	_ = vcpuSetReg(vcpu, HV_REG_PC, upc)
	pstate := uspsr &^ uint64(0x1f) // EL0t, aarch64; keep NZCV/DAIF from the frame
	_ = vcpuSetReg(vcpu, HV_REG_CPSR, pstate)
	log.Printf("vmm: CSWITCH ==> ERET to EL0: launchd thr=0x%x PC=0x%x SP=0x%x TTBR0=0x%x TPIDR=0x%x PSTATE=0x%x", thread, upc, usp, ttbr0, thread, pstate)
	return true
}

// cbuildSetrunThread reconstructs an EL0 eret from the loose user-context fields
// exec recorded on launchd's thread BEFORE it got stuck building the
// arm_saved_state (findUserSavedState=0 — no saved-state exists on the kstack).
// PC = the low (code-region) user VA that translates under launchd's pmap to a
// real instruction; SP = a high (stack-region) user VA; GPRs=0 (fresh exec);
// PSTATE = EL0t with IRQ/FIQ masked (clean proof-of-EL0 run). This is the
// "finish the stuck exec by hand" path.
func (vm *VM) cbuildSetrunThread(vcpu, thread uint64) bool {
	rd := func(off uint64) uint64 { v, _ := vm.readKmem(vcpu, thread+off); return v }
	lowUser := func(v uint64) bool { return v >= 0x100000000 && v < 0x140000000 }
	hiUser := func(v uint64) bool { return v >= 0x140000000 && v < 0x800000000 }
	type cand struct{ off, v uint64 }
	var pcCands, spCands []cand
	for _, o := range []uint64{0x120, 0x508, 0x518, 0x478, 0x550, 0x100, 0x110, 0x128} {
		v := rd(o)
		if lowUser(v) {
			pcCands = append(pcCands, cand{o, v})
		} else if hiUser(v) {
			spCands = append(spCands, cand{o, v})
		}
	}
	log.Printf("vmm: CBUILD thr=0x%x pcCands=%v spCands=%v", thread, pcCands, spCands)
	tro := rd(0x3b8)
	task, _ := vm.readKmem(vcpu, tro+0x20)
	vmap, _ := vm.readKmem(vcpu, task+0x28)
	pmap, _ := vm.readKmem(vcpu, vmap+0x40)
	log.Printf("vmm: CBUILD t_tro=0x%x task=0x%x vm_map=0x%x pmap=0x%x", tro, task, vmap, pmap)
	rdPhys32 := func(pa uint64) (uint32, bool) {
		if pa < xnuRamBase || pa-xnuRamBase+4 > uint64(len(vm.ram)) {
			return 0, false
		}
		return binary.LittleEndian.Uint32(vm.ram[pa-xnuRamBase:]), true
	}
	var ttbr0, pc uint64
	if pmap >= 0xfffffff000000000 && pmap < 0xfffffffe00000000 {
		for _, pcC := range pcCands {
			for off := uint64(0); off <= 0x48; off += 8 {
				raw, _ := vm.readKmem(vcpu, pmap+off)
				if raw == 0 {
					continue
				}
				for _, t := range []uint64{raw, raw & 0x0000ffffffffffff, raw &^ uint64(0xfff)} {
					if pa, _, ok := vm.xnuTranslate(t, pcC.v); ok {
						instr, _ := rdPhys32(pa)
						log.Printf("vmm: CBUILD PC-cand +0x%x=0x%x MAPS via ttbr0=0x%x (pmap+0x%x) -> pa=0x%x instr=0x%08x", pcC.off, pcC.v, t, off, pa, instr)
						if ttbr0 == 0 {
							ttbr0, pc = t, pcC.v
						}
					}
				}
			}
		}
	}
	if ttbr0 == 0 || pc == 0 {
		log.Printf("vmm: CBUILD no PC candidate maps under launchd's pmap — abort")
		return false
	}
	var sp uint64 // lower high-user candidate = arg-block base (initial SP)
	for _, s := range spCands {
		if sp == 0 || s.v < sp {
			sp = s.v
		}
	}
	if sp == 0 {
		log.Printf("vmm: CBUILD no stack candidate — abort")
		return false
	}
	// Trap-back safety: make the EL1 vector usable if launchd svc/faults to EL1.
	curThr, _ := vcpuGetSysReg(vcpu, 0xc684)
	if cpd, ok := vm.readKmem(vcpu, curThr+0x188); ok && cpd >= 0xfffffff007000000 && cpd < 0xfffffffe00000000 {
		vm.writeKmem(vcpu, thread+0x188, cpd, 8)
		if ksp, ok := vm.readKmem(vcpu, thread+0x1d8); ok && ksp >= 0xfffffff000000000 {
			vm.writeKmem(vcpu, cpd+0x28, (ksp&^uint64(0x3fff))+0x4000, 8)
			vm.writeKmem(vcpu, thread+0x130, ksp, 8)
		}
	}
	for n := uint32(0); n <= 30; n++ {
		_ = vcpuSetReg(vcpu, n, 0)
	}
	_ = vcpuSetSysReg(vcpu, 0xc208, sp)     // SP_EL0
	_ = vcpuSetSysReg(vcpu, 0xc100, ttbr0)  // TTBR0_EL1 = launchd user pmap
	_ = vcpuSetSysReg(vcpu, 0xc684, thread) // TPIDR_EL1
	_ = vcpuSetReg(vcpu, HV_REG_PC, pc)
	_ = vcpuSetReg(vcpu, HV_REG_CPSR, 0x3c0) // EL0t, DAIF masked (clean EL0 proof)
	log.Printf("vmm: CBUILD ==> ERET to EL0: launchd thr=0x%x PC=0x%x SP=0x%x TTBR0=0x%x TPIDR=0x%x PSTATE=0x3c0", thread, pc, sp, ttbr0, thread)
	return true
}

// buildSetrunStub writes a register-preserving trampoline into the __TEXT_EXEC
// pad (0x714d814) that calls thread_setrun(cpu0proc, thread, SCHED_TAILQ) on a
// scratch stack, then returns to the interrupted PC. Mirrors the proven UNPARK
// stub but uses the thread_setrun 3-arg ABI: x0=processor, x1=thread, x2=options.
func (vm *VM) buildSetrunStub(vcpu uint64, th, cpu0proc uint64) {
	const caveVA = uint64(0xfffffff00714d814)
	const target = uint64(0xfffffff0071a74f4) // thread_setrun
	scratch := ipaToVA(xnuBootCpuTblIPA) + 0x2000
	stpPre := func(rt, rt2, rn uint32, off int) uint32 {
		return 0xa9800000 | (uint32(off/8)&0x7f)<<15 | rt2<<10 | rn<<5 | rt
	}
	stpOff := func(rt, rt2, rn uint32, off int) uint32 {
		return 0xa9000000 | (uint32(off/8)&0x7f)<<15 | rt2<<10 | rn<<5 | rt
	}
	ldpOff := func(rt, rt2, rn uint32, off int) uint32 {
		return 0xa9400000 | (uint32(off/8)&0x7f)<<15 | rt2<<10 | rn<<5 | rt
	}
	ldpPost := func(rt, rt2, rn uint32, off int) uint32 {
		return 0xa8c10000 | (uint32(off/8)&0x7f)<<15 | rt2<<10 | rn<<5 | rt
	}
	// movz/movk sequence to materialize a full 64-bit immediate into Xrd.
	movImm := func(rd uint32, v uint64) []uint32 {
		return []uint32{
			0xd2800000 | (uint32(v&0xffff) << 5) | rd,     // movz  rd, #lo16
			0xf2a00000 | (uint32(v>>16&0xffff) << 5) | rd, // movk  rd, #mid16, lsl #16
			0xf2c00000 | (uint32(v>>32&0xffff) << 5) | rd, // movk  rd, #hi16,  lsl #32
			0xf2e00000 | (uint32(v>>48&0xffff) << 5) | rd, // movk  rd, #top16, lsl #48
		}
	}
	insns := []uint32{
		stpPre(4, 5, 31, -0x10),  // stp x4, x5, [sp, #-0x10]!
		stpPre(3, 31, 31, -0x10), // stp x3, xzr, [sp, #-0x10]!
		0x910003e3,               // mov x3, sp (orig sp - 0x20)
	}
	insns = append(insns, movImm(4, scratch)...)
	insns = append(insns,
		0x9100009f, // mov sp, x4 (switch to scratch stack)
		0xd10283ff, // sub sp, sp, #0xa0 (save area)
		stpOff(0, 1, 31, 0x00), stpOff(2, 6, 31, 0x10), stpOff(7, 8, 31, 0x20), stpOff(9, 10, 31, 0x30),
		stpOff(11, 12, 31, 0x40), stpOff(13, 14, 31, 0x50), stpOff(15, 16, 31, 0x60), stpOff(17, 18, 31, 0x70),
		stpOff(29, 30, 31, 0x80), stpOff(28, 31, 31, 0x90),
		0xaa0303fc, // mov x28, x3 (orig sp - 0x20 in a callee-saved reg)
	)
	insns = append(insns, movImm(0, cpu0proc)...) // x0 = cpu0 processor (arg0)
	insns = append(insns, movImm(1, th)...)       // x1 = thread             (arg1)
	insns = append(insns, 0xd2800022)             // mov x2, #1 (SCHED_TAILQ) (arg2)
	delta := (target - (caveVA + uint64(len(insns))*4)) >> 2
	insns = append(insns, 0x94000000|uint32(delta&0x3ffffff)) // bl thread_setrun
	// Stash the call's return value (x0) at [scratch-0x20] for the VMM to inspect.
	insns = append(insns, movImm(4, scratch)...)
	insns = append(insns,
		0xd1008084, // sub x4, x4, #0x20
		0xf9000080, // str x0, [x4]
	)
	// Epilogue: re-materialize scratch, restore all caller-saved regs from the
	// save area, restore SP from the callee-saved x28, ret to the entry x30.
	insns = append(insns, movImm(4, scratch)...)
	insns = append(insns,
		0xd1028084, // sub x4, x4, #0xa0 (x4 = save area)
		ldpOff(0, 1, 4, 0x00), ldpOff(2, 6, 4, 0x10), ldpOff(7, 8, 4, 0x20), ldpOff(9, 10, 4, 0x30),
		ldpOff(11, 12, 4, 0x40), ldpOff(13, 14, 4, 0x50), ldpOff(15, 16, 4, 0x60), ldpOff(17, 18, 4, 0x70),
		ldpOff(29, 30, 4, 0x80),
		0x9100039f,               // mov sp, x28 (sp = orig sp - 0x20)
		0xf940489c,               // ldr x28, [x4, #0x90] (x28's live value)
		ldpPost(3, 31, 31, 0x10), // ldp x3, xzr, [sp], #0x10
		ldpPost(4, 5, 31, 0x10),  // ldp x4, x5, [sp], #0x10
		0xd65f03c0,               // ret
	)
	for i, w := range insns {
		binary.LittleEndian.PutUint32(vm.ram[vaOff(caveVA)+uint64(i*4):], w)
	}
	if os.Getenv("VMM_XNU_STUBDUMP") != "" {
		var sb []byte
		for _, w := range insns {
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], w)
			sb = append(sb, b[:]...)
		}
		if err := os.WriteFile(os.Getenv("VMM_XNU_STUBDUMP"), sb, 0644); err == nil {
			log.Printf("vmm: SETRUN stub dumped to %s", os.Getenv("VMM_XNU_STUBDUMP"))
		}
	}
	vm.setrunStub = caveVA
	vm.setrunScratch = scratch
	log.Printf("vmm: SETRUN stub built at 0x%x -> thread_setrun(proc=0x%x, thr=0x%x, TAILQ=1) scratch=0x%x %d insns", caveVA, cpu0proc, th, scratch, len(insns))
}

// captureSetrunThread walks the GLOBAL threads list to find launchd's orphaned
// post-exec main thread. At the deadlock the task->threads list is EMPTY (the
// hand-off that would link + enqueue the new main thread never ran), so the
// per-task scan finds nothing — only the global list sees this floating thread.
// Signature: TH_RUN (state+0x198 bit2), NULL continuation (+0xd0), EL0-poised
// (userspace register state in the saved-state region +0x478..+0x560), and not
// the currently-running thread. Global-list offsets (from findAllThreads):
// head=0x7838898, next-link=thread+0x398, list stores thread BASE pointers.
func (vm *VM) captureSetrunThread(vcpu uint64) {
	const head = uint64(0xfffffff007838898)
	tpidr, _ := vcpuGetSysReg(vcpu, 0xc684)
	cur, ok := vm.readKmem(vcpu, head)
	if !ok {
		return
	}
	inRange := func(p uint64) bool { return p >= 0xfffffff200000000 && p < 0xfffffffe00000000 }
	taskOf := func(thr uint64) uint64 {
		tro, ok := vm.readKmem(vcpu, thr+0x3b8)
		if !ok || !inRange(tro) {
			return 0
		}
		t, _ := vm.readKmem(vcpu, tro+0x20)
		return t
	}
	seen := map[uint64]bool{}
	var best, fallback uint64
	nWalk, nRun := 0, 0
	for i := 0; i < 4000 && cur != head && inRange(cur); i++ {
		thr := cur
		if seen[thr] {
			break
		}
		seen[thr] = true
		nWalk++
		f198, _ := vm.readKmem(vcpu, thr+0x198)
		cont, _ := vm.readKmem(vcpu, thr+0xd0)
		// Log EVERY launchd-task thread's scheduler state (not just TH_RUN/),
		// so we can see where launchd's thread sits once copyin works (PANFIX): is it
		// TH_WAIT (blocked, needs a wakeup) vs TH_RUN (orphaned, needs enqueue)?
		if vm.reapTask != 0 && taskOf(thr) == vm.reapTask {
			s := f198 & 0xff
			st := ""
			if s&0x1 != 0 {
				st += "WAIT "
			}
			if s&0x2 != 0 {
				st += "SUSP "
			}
			if s&0x4 != 0 {
				st += "RUN "
			}
			if s&0x8 != 0 {
				st += "UNINT "
			}
			if s&0x10 != 0 {
				st += "TERM "
			}
			if s&0x80 != 0 {
				st += "IDLE "
			}
			wq, _ := vm.readKmem(vcpu, thr+0xe8) // waitq ptr (approx)
			we, _ := vm.readKmem(vcpu, thr+0xe0) // wait_event (approx)
			log.Printf("vmm: LAUNCHD-THR thr=0x%x state=0x%x [%s] cont=0x%x waitq=0x%x wevent=0x%x cur=%v", thr, f198, st, cont, wq, we, thr == tpidr)
		}
		if f198&0x4 != 0 && cont == 0 && thr != tpidr {
			nRun++
			// ERET-READY = the thread has a user saved-state (upcb=thread+0x118)
			// whose saved PC (upcb+0x108) is an EL0 VA. This is the ONLY thread that
			// can be context-switched to EL0; the floating thread's init is racy, so
			// per boot only the fully-set-up one qualifies.
			sst := vm.findUserSavedState(vcpu, thr)
			var userPC uint64
			if sst != 0 {
				userPC, _ = vm.readKmem(vcpu, sst+0x108)
			}
			el0ready := sst != 0
			task := taskOf(thr)
			log.Printf("vmm: SETRUN walk cand thr=0x%x f198=0x%x cont=0 task=0x%x kstack-savedstate=0x%x userPC=0x%x el0ready=%v", thr, f198, task, sst, userPC, el0ready)
			if el0ready {
				best = thr
				break
			}
			if fallback == 0 {
				fallback = thr // first TH_RUN, cont==0, non-current thread
			}
		}
		nxt, ok := vm.readKmem(vcpu, thr+0x398)
		if !ok {
			break
		}
		cur = nxt
	}
	pick := best
	if pick == 0 && os.Getenv("VMM_XNU_SETRUN_ACT") != "cswitch" {
		pick = fallback // cswitch REQUIRES an eret-ready thread (valid upcb); others allow fallback
	}
	if pick != 0 {
		vm.setrunThread = pick
		log.Printf("vmm: SETRUN captured (global-walk) thr=0x%x [best=%v] (walked %d threads, %d TH_RUN/cont0 non-current)", pick, best != 0, nWalk, nRun)
		// One-time dump of the thread's machine/saved-state region + kstackptr frame,
		// so the manual context-switch (resume the EL0-poised thread, ~+0x478) or the
		// kernel-context resume (kstackptr +0x1d8) can be built from ground truth.
		vm.dumpKStruct(vcpu, "setrun-thr", pick, 0x680)
		if ksp, ok := vm.readKmem(vcpu, pick+0x1d8); ok && ksp >= 0xfffffff000000000 {
			log.Printf("vmm: SETRUN kstackptr(+0x1d8)=0x%x — kernel switch-frame:", ksp)
			vm.dumpKStruct(vcpu, "setrun-ksp", ksp, 0x120)
		}
		// TTBR0/pmap of the thread's task (for EL0 address-space activation):
		// thread+0x3b8=t_tro -> +0x20=task -> +0x28=vm_map -> +0x40=pmap -> ttbr0.
		if tro, ok := vm.readKmem(vcpu, pick+0x3b8); ok && tro >= 0xfffffff200000000 {
			task, _ := vm.readKmem(vcpu, tro+0x20)
			vmap, _ := vm.readKmem(vcpu, task+0x28)
			pmap, _ := vm.readKmem(vcpu, vmap+0x40)
			log.Printf("vmm: SETRUN t_tro=0x%x task=0x%x vm_map=0x%x pmap=0x%x", tro, task, vmap, pmap)
			if pmap >= 0xfffffff200000000 {
				vm.dumpKStruct(vcpu, "setrun-pmap", pmap, 0x60)
			}
		}
		// LOCATE the user saved-state: scan thread struct + full kernel stack for a slot
		// S with [S+0x100](SP_EL0) and [S+0x108](user PC) BOTH EL0 VAs (arm_saved_state).
		isU := func(v uint64) bool { return v >= 0x100000000 && v < 0x1000000000 }
		scan := func(name string, lo, hi uint64) {
			n := 0
			for s := lo; s+0x110 < hi && n < 12; s += 8 {
				sp, ok1 := vm.readKmem(vcpu, s+0x100)
				pc, _ := vm.readKmem(vcpu, s+0x108)
				if ok1 && isU(sp) && isU(pc) {
					spsr, _ := vm.readKmem(vcpu, s+0x110)
					log.Printf("vmm: SETRUN SAVEDSTATE? %s S=0x%x SP_EL0=0x%x userPC=0x%x SPSR=0x%x", name, s, sp, pc, spsr)
					n++
				}
			}
			if n == 0 {
				log.Printf("vmm: SETRUN SAVEDSTATE? %s: none", name)
			}
		}
		scan("thread-struct", pick, pick+0x700)
		if ksp2, ok := vm.readKmem(vcpu, pick+0x1d8); ok && ksp2 >= 0xfffffff000000000 {
			kb := ksp2 &^ uint64(0x3fff)
			scan("kstack", kb, kb+0x4000)
		}
		var uv []string
		for off := uint64(0); off < 0x700; off += 8 {
			if v, _ := vm.readKmem(vcpu, pick+off); isU(v) {
				uv = append(uv, fmt.Sprintf("+0x%x=0x%x", off, v))
			}
		}
		log.Printf("vmm: SETRUN thread EL0-VAs: %s", strings.Join(uv, " "))
	} else {
		log.Printf("vmm: SETRUN global-walk found no TH_RUN/cont==0 non-current thread (walked %d)", nWalk)
	}
}

// sepTraceHVC handles a VMM_SEP_TRACE hvc trap at a cold-patched RTKit PC: logs the
// call (regs + the RTKit connection state + the message), emulates the original
// instruction (the site's known prologue), and advances PC. Returns false if the PC
// is not a trace site. Hit logging is capped per site.
func (vm *VM) sepTraceHVC(vcpu uint64) bool {
	pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
	orig, ok := sepTraceOrig[pc]
	if !ok {
		return false
	}
	if vm.socLog == nil {
		vm.socLog = make(map[uint64]int)
	}
	key := 0x5e70000 | pc
	if vm.socLog[key] < 24 {
		vm.socLog[key]++
		x0, _ := vcpuGetReg(vcpu, 0)
		x1, _ := vcpuGetReg(vcpu, 1)
		x2, _ := vcpuGetReg(vcpu, 2)
		// message pointer is x2 for the endpoint handlers; RTKit connection state
		// for the Management handler is [[x0+0x70]+0x148].
		msg, _ := vm.readKmem(vcpu, x2)
		sub, _ := vm.readKmem(vcpu, x0+0x70)
		st, _ := vm.readKmem(vcpu, sub+0x148)
		log.Printf("vmm: SEPTRACE @0x%x x0=0x%x x1=0x%x x2=0x%x [x2]=0x%x state[sub+0x148]=0x%x", pc, x0, x1, x2, msg, uint32(st))
	}
	// emulate the original prologue instruction, then advance past the hvc.
	sp, _ := vcpuGetSysReg(vcpu, 0xc208) // SP_EL1
	switch orig {
	case 0xd10203ff: // sub sp,sp,#0x80
		vcpuSetSysReg(vcpu, 0xc208, sp-0x80)
	case 0xa9bd57f6: // stp x22,x21,[sp,#-0x30]!
		x22, _ := vcpuGetReg(vcpu, 22)
		x21, _ := vcpuGetReg(vcpu, 21)
		ns := sp - 0x30
		vm.writeKmem(vcpu, ns, x22, 8)
		vm.writeKmem(vcpu, ns+8, x21, 8)
		vcpuSetSysReg(vcpu, 0xc208, ns)
	case 0xa9be4ff4: // stp x20,x19,[sp,#-0x20]!
		x20, _ := vcpuGetReg(vcpu, 20)
		x19, _ := vcpuGetReg(vcpu, 19)
		ns := sp - 0x20
		vm.writeKmem(vcpu, ns, x20, 8)
		vm.writeKmem(vcpu, ns+8, x19, 8)
		vcpuSetSysReg(vcpu, 0xc208, ns)
	}
	vm.advancePC(vcpu, 4)
	return true
}

// readUser reads 8 bytes at a USER VA through a task's page-table root (ttep).
func (vm *VM) readUser(ttep, va uint64) (uint64, bool) {
	pa, ok := vm.xnuTranslateUser(ttep, va)
	if !ok || pa < xnuRamBase || pa-xnuRamBase+8 > uint64(len(vm.ram)) {
		return 0, false
	}
	return binary.LittleEndian.Uint64(vm.ram[pa-xnuRamBase:]), true
}

// taskTTEP derives the user page-table root (TTBR0/ttep, a guest-physical addr)
// for a task via task->map(+0x28)->pmap(+0x40)->ttep. The ttep field offset in the
// pmap varies, so we probe pmap+0..0x48 and return the first candidate under which
// probeVA (a known user VA of the task) translates. 0 if none. Mirrors PMAPCHK.
// vmPmapTtepOff/Mask cache the pmap field + mask that yields a task's user page-table
// root, discovered once (the offset is constant across tasks; only the value differs).
// This makes ttep resolution deterministic and probe-independent — the probeVA-validated
// scan fails whenever the probe page happens to be paged out, which caused intermittent
// "no ttep". maskSel: 0=raw, 1=&0xffffffffffff, 2=&^0x3fff.
var (
	vmPmapTtepOff  int64 = -1
	vmPmapTtepMask int
)

func applyTtepMask(cand uint64, sel int) uint64 {
	switch sel {
	case 1:
		return cand & 0x0000ffffffffffff
	case 2:
		return cand &^ uint64(0x3fff)
	default:
		return cand
	}
}

func (vm *VM) taskTTEP(vcpu, task, probeVA uint64) uint64 {
	vmap, ok := vm.readKmem(vcpu, task+0x28)
	if !ok || vmap < 0xfffffff200000000 || vmap >= 0xfffffffe00000000 {
		return 0
	}
	pmap, ok := vm.readKmem(vcpu, vmap+0x40)
	if !ok || pmap < 0xfffffff200000000 || pmap >= 0xfffffffe00000000 {
		return 0
	}
	// Fast path: use the discovered offset/mask directly (no probeVA needed).
	if vmPmapTtepOff >= 0 {
		if cand, ok := vm.readKmem(vcpu, pmap+uint64(vmPmapTtepOff)); ok && cand != 0 {
			t := applyTtepMask(cand, vmPmapTtepMask)
			// Trust it if a probe is unavailable; validate opportunistically when one is.
			if probeVA == 0 {
				return t
			}
			if _, ok := vm.xnuTranslateUser(t, probeVA); ok {
				return t
			}
			// fall through to a fresh scan if the cached offset didn't translate this probe
		}
	}
	for off := uint64(0); off <= 0x48; off += 8 {
		cand, _ := vm.readKmem(vcpu, pmap+off)
		if cand == 0 {
			continue
		}
		for mi, t := range []uint64{cand, cand & 0x0000ffffffffffff, cand &^ uint64(0x3fff)} {
			if _, ok := vm.xnuTranslateUser(t, probeVA); ok {
				if vmPmapTtepOff < 0 {
					vmPmapTtepOff, vmPmapTtepMask = int64(off), mi
					log.Printf("vmm: TTEP-DISCOVER pmap->ttep=+0x%x mask=%d", off, mi)
				}
				return t
			}
		}
	}
	if os.Getenv("VMM_MACH_TRACE") != "" && !vm.ttepDbgOnce {
		vm.ttepDbgOnce = true
		c0, _ := vm.readKmem(vcpu, pmap)
		c8, _ := vm.readKmem(vcpu, pmap+8)
		c10, _ := vm.readKmem(vcpu, pmap+0x10)
		log.Printf("vmm: TTEP-FAIL task=0x%x pmap=0x%x probe=0x%x [pmap+0]=0x%x [+8]=0x%x [+0x10]=0x%x", task, pmap, probeVA, c0, c8, c10)
	}
	return 0
}

// unwindUserStack recovers a blocked thread's USERSPACE backtrace — even when it is
// parked with no kernel stack (continuation block) and cannot be shim-instrumented
// (sealed rootfs). It scans thread+0..0x800 for the saved user arm_saved_state
// (pc@+0x108 is a userspace code addr; fp@+0xf0, lr@+0xf8, sp@+0x100), derives the
// task's user page-table root, and walks the user frame-pointer chain out of guest
// memory. Frames are raw user VAs — map to dylib+off offline via the shared-cache slide.
func (vm *VM) unwindUserStack(vcpu, thread, task uint64, label string) {
	isUserCode := func(a uint64) bool { return a > 0x100000000 && a < 0x280000000 }
	isUserAddr := func(a uint64) bool { return a >= 0x100000000 && a < 0x800000000 }
	var ss, pc, lr, fp, sp uint64
	for off := uint64(0); off <= 0x800; off += 8 {
		cand, ok := vm.readKmem(vcpu, thread+off)
		if !ok || cand < 0xfffffff200000000 || cand >= 0xfffffffe00000000 {
			continue
		}
		p, _ := vm.readKmem(vcpu, cand+0x108)
		if !isUserCode(p) {
			continue
		}
		ss, pc = cand, p
		lr, _ = vm.readKmem(vcpu, cand+0xf8)
		fp, _ = vm.readKmem(vcpu, cand+0xf0)
		sp, _ = vm.readKmem(vcpu, cand+0x100)
		break
	}
	if ss == 0 {
		log.Printf("vmm: USTACK[%s] thr=0x%x no user saved-state found", label, thread)
		return
	}
	// Try several probe VAs — the pc page (shared cache) can be paged out at dump time,
	// while the active stack (sp) is reliably resident; the first success also seeds the
	// pmap->ttep offset cache so later lookups are probe-independent.
	ttep := uint64(0)
	for _, probe := range []uint64{sp, pc, lr, fp} {
		if probe >= 0x100000000 && probe < 0x800000000 {
			if t := vm.taskTTEP(vcpu, task, probe); t != 0 {
				ttep = t
				break
			}
		}
	}
	if ttep == 0 {
		log.Printf("vmm: USTACK[%s] thr=0x%x ss=0x%x pc=0x%x lr=0x%x fp=0x%x sp=0x%x — no ttep", label, thread, ss, pc, lr, fp, sp)
		if os.Getenv("VMM_MACH_TRACE") != "" {
			vm.traceMachMsg(vcpu, ss, 0, task, label) // recompute ttep from the msg ptr
		}
		return
	}
	frames := []uint64{pc}
	if isUserCode(lr) {
		frames = append(frames, lr)
	}
	cur := fp
	for d := 0; d < 48 && cur >= 0x100000000 && cur < 0x800000000; d++ {
		ret, ok := vm.readUser(ttep, cur+8)
		nfp, ok2 := vm.readUser(ttep, cur)
		if ok && isUserAddr(ret) {
			frames = append(frames, ret)
		}
		if !ok2 || nfp <= cur {
			break
		}
		cur = nfp
	}
	var fs []string
	for _, a := range frames {
		fs = append(fs, fmt.Sprintf("0x%x", a))
	}
	log.Printf("vmm: USTACK[%s] thr=0x%x ss=0x%x ttep=0x%x sp=0x%x frames(%d): %s", label, thread, ss, ttep, sp, len(frames), strings.Join(fs, " "))
	if os.Getenv("VMM_USTACK_CODE") != "" {
		// Slide-independent symbolication aid: dump raw code bytes around each return address
		// (a-8 .. a+16) so they can be matched byte-for-byte against the dyld_shared_cache to
		// name the function/call-site, without needing the per-boot shared-cache slide.
		for i, a := range frames {
			var bb []byte
			for off := -8; off < 16; off += 8 {
				w, ok := vm.readUser(ttep, uint64(int64(a)+int64(off)))
				if !ok {
					break
				}
				for k := 0; k < 8; k++ {
					bb = append(bb, byte(w>>(8*uint(k))))
				}
			}
			log.Printf("vmm: USTACK-CODE[%s] f%d a=0x%x code(a-8..a+16)=%x", label, i, a, bb)
		}
	}
	if os.Getenv("VMM_MACH_TRACE") != "" {
		vm.traceMachMsg(vcpu, ss, ttep, task, label)
	}
}

// IPC struct offsets (iOS 15.8.8 arm64 / s8000). Initial values are refined at runtime by
// discoverIPCOffsets (round-trip validation); logged so they can be hardcoded once confirmed.
var (
	vmItkSpaceOff    uint64 = 0x308 // task->itk_space (discovered)
	vmIsTableOff     uint64 = 0x20  // ipc_space->is_table (ipc_entry array)
	vmIpcEntryStride uint64 = 0x18  // sizeof(ipc_entry)
	vmIpReceiverOff  uint64 = 0x60  // ipc_port->ip_receiver (ipc_space*) — refined at runtime
	vmIsTaskOff      uint64 = 0x30  // ipc_space->is_task (discovered)
	vmIPCDiscovered  bool
	vmIpRecvFound    bool
	vmLaunchdSpace   uint64 // captured when a port resolves to launchd (pid 1)
)

// discoverIPCOffsets finds task->itk_space and ipc_space->is_task structurally: itk_space is
// the task field pointing to a kernel object that points BACK to the task (is_task). Runs once
// against a known live task and logs the offsets so resolvePortReceiver can use them.
func (vm *VM) discoverIPCOffsets(vcpu, task uint64) {
	if vmIPCDiscovered {
		return
	}
	inRange := func(p uint64) bool { return p >= 0xfffffff200000000 && p < 0xfffffffe00000000 }
	for o1 := uint64(0x280); o1 <= 0x400; o1 += 8 {
		space, ok := vm.readKmem(vcpu, task+o1)
		if !ok || !inRange(space) {
			continue
		}
		for o2 := uint64(0); o2 <= 0x40; o2 += 8 {
			back, ok := vm.readKmem(vcpu, space+o2)
			if ok && back == task {
				vmItkSpaceOff, vmIsTaskOff = o1, o2
				vmIPCDiscovered = true
				log.Printf("vmm: IPC-DISCOVER task->itk_space=+0x%x (space=0x%x) ipc_space->is_task=+0x%x", o1, space, o2)
				// probe is_table: a pointer field in space (not is_task) whose target's first
				// qword (entry[0].ie_object) is null or a kernel object; log candidates.
				for ot := uint64(0x8); ot <= 0x40; ot += 8 {
					if ot == o2 {
						continue
					}
					tbl, ok := vm.readKmem(vcpu, space+ot)
					if ok && inRange(tbl) {
						e1, _ := vm.readKmem(vcpu, tbl+vmIpcEntryStride)   // entry[1].ie_object
						e2, _ := vm.readKmem(vcpu, tbl+2*vmIpcEntryStride) // entry[2].ie_object
						log.Printf("vmm: IPC-DISCOVER   is_table? space+0x%x -> 0x%x [+stride]=0x%x [+2stride]=0x%x", ot, tbl, e1, e2)
					}
				}
				return
			}
		}
	}
	log.Printf("vmm: IPC-DISCOVER failed for task 0x%x", task)
}

// traceMachMsg passively decodes the mach_msg a thread is blocked in, WITHOUT hooking
// the (high-frequency) mach_msg trap. The saved userspace state captured at the SVC
// holds the syscall args: x0 (@ss+0x8) = the mach_msg header pointer for
// mach_msg_trap/mach_msg2_trap. We read the header (msgh_bits@0, size@4, remote_port
// name@8, local_port@0xc, voucher@0x10, id@0x14) via the task's page tables, then
// resolve the DESTINATION port name to its receiving process — answering exactly which
// service a blocked daemon is waiting on (e.g. is containermanager's per-attribute XPC
// going to keybagd, to itself, or elsewhere —).
func (vm *VM) traceMachMsg(vcpu, ss, ttep, task uint64, label string) {
	x0, ok := vm.readKmem(vcpu, ss+0x8) // saved userspace x0 = mach_msg header ptr
	if !ok || x0 < 0x100000000 || x0 >= 0x800000000 {
		return
	}
	if ttep == 0 { // recompute from the message ptr (a guaranteed-mapped user addr)
		ttep = vm.taskTTEP(vcpu, task, x0)
		if ttep == 0 {
			return
		}
	}
	w0, ok0 := vm.readUser(ttep, x0)     // msgh_bits(0) | msgh_size(4)
	w1, ok1 := vm.readUser(ttep, x0+0x8) // remote_port(8) | local_port(0xc)
	w2, _ := vm.readUser(ttep, x0+0x10)  // voucher(0x10) | msgh_id(0x14)
	if !ok0 || !ok1 {
		return
	}
	bits := uint32(w0)
	size := uint32(w0 >> 32)
	remote := uint32(w1)
	local := uint32(w1 >> 32)
	id := uint32(w2 >> 32)
	// Validate this really is a mach_msg header (x0 is only the msg ptr when the thread is
	// in mach_msg_trap; other syscalls leave garbage in x0). Port names are small
	// (index<<8|gen); reject implausible remote/local/size. Only trace SENDS (remote!=0).
	rtype := bits & 0x1f
	valid := size < 0x10000 && local < 0x01000000 &&
		((remote == 0 && bits == 0) || (remote != 0 && remote < 0x01000000 && rtype >= 0x10 && rtype <= 0x18))
	if !valid || remote == 0 {
		return // garbage, or an idle receive-wait (not the blocking send)
	}
	vm.discoverIPCOffsets(vcpu, task)
	dstProc := vm.resolvePortReceiver(vcpu, task, remote)
	log.Printf("vmm: MACHMSG[%s] hdr@0x%x bits=0x%x size=%d remote=0x%x(->%s) local=0x%x id=%d(0x%x)",
		label, x0, bits, size, remote, dstProc, local, id, id)
	// Dump the message body as ASCII — XPC messages carry the connection's service name /
	// dictionary keys as strings, which names the dead service. Scan a window past
	// the header+descriptors for printable runs.
	if size > 0x20 && size < 0x2000 {
		var asc []byte
		for o := uint64(0x18); o < uint64(size) && o < 0x400; o += 8 {
			w, ok := vm.readUser(ttep, x0+o)
			if !ok {
				break
			}
			for b := 0; b < 8; b++ {
				c := byte(w >> (b * 8))
				if c >= 0x20 && c < 0x7f {
					asc = append(asc, c)
				} else {
					asc = append(asc, '.')
				}
			}
		}
		// collapse dot-runs and log any printable strings >= 4 chars
		s := string(asc)
		var out []string
		cur := ""
		for _, ch := range s {
			if ch == '.' {
				if len(cur) >= 4 {
					out = append(out, cur)
				}
				cur = ""
			} else {
				cur += string(ch)
			}
		}
		if len(cur) >= 4 {
			out = append(out, cur)
		}
		if len(out) > 0 {
			log.Printf("vmm: MACHMSG[%s]   body-strings: %s", label, strings.Join(out, " | "))
		}
	}
}

// resolvePortReceiver resolves a mach port NAME in `task`'s ipc_space to the p_comm of
// the process that holds the RECEIVE right (the service the message is sent to). Returns
// a short description ("keybagd", "self", "?", ...). Offsets are for iOS 15.8.8 arm64
// (s8000): task->itk_space, ipc_space->is_table, ipc_entry stride, ipc_port->ip_receiver
// (ipc_space), ipc_space->is_task — resolved lazily below and logged if a hop fails.
func (vm *VM) resolvePortReceiver(vcpu, task uint64, name uint32) string {
	if name == 0 {
		return "null"
	}
	// task->itk_space (get_task_ipcspace); resolved from the kernel: see.
	space, ok := vm.readKmem(vcpu, task+vmItkSpaceOff)
	if !ok || space < 0xfffffff200000000 || space >= 0xfffffffe00000000 {
		return fmt.Sprintf("name0x%x(no-space)", name)
	}
	// ipc_space->is_table = the ipc_entry array; entry = is_table + (name>>8)*stride.
	table, ok := vm.readKmem(vcpu, space+vmIsTableOff)
	if !ok || table < 0xfffffff200000000 || table >= 0xfffffffe00000000 {
		return fmt.Sprintf("name0x%x(no-table)", name)
	}
	idx := uint64(name >> 8)
	entry := table + idx*vmIpcEntryStride
	port, ok := vm.readKmem(vcpu, entry) // ipc_entry.ie_object @ +0
	if !ok || port < 0xfffffff200000000 || port >= 0xfffffffe00000000 {
		return fmt.Sprintf("name0x%x(no-port)", name)
	}
	inRange := func(p uint64) bool { return p >= 0xfffffff200000000 && p < 0xfffffffe00000000 }
	// A VALID ipc_space has both is_table(+0x20) and is_task(+0x30) as kernel pointers (or IS
	// launchd's captured space). ip_receiver's offset varies by port state, so scan port+0x38..
	// 0xb8 for a field that points to such a valid space, PER PORT (the previous single-offset
	// cache resolved a zeroed region for some ports —).
	validSpace := func(sp uint64) bool {
		if sp == vmLaunchdSpace && sp != 0 {
			return true
		}
		if !inRange(sp) {
			return false
		}
		tbl, ok1 := vm.readKmem(vcpu, sp+vmIsTableOff)
		tk, ok2 := vm.readKmem(vcpu, sp+vmIsTaskOff)
		return ok1 && inRange(tbl) && ok2 && inRange(tk)
	}
	var rspace uint64
	if c, ok := vm.readKmem(vcpu, port+vmIpReceiverOff); ok && validSpace(c) {
		rspace = c
	} else {
		for o := uint64(0x38); o <= 0xb8; o += 8 {
			if c, ok := vm.readKmem(vcpu, port+o); ok && validSpace(c) {
				rspace = c
				if !vmIpRecvFound {
					vmIpReceiverOff, vmIpRecvFound = o, true
					log.Printf("vmm: IPC-DISCOVER ipc_port->ip_receiver=+0x%x (port=0x%x space=0x%x)", o, port, c)
				}
				break
			}
		}
	}
	if rspace == 0 {
		// No valid receiver space anywhere in the port — a dead-name/no-receiver port.
		io, _ := vm.readKmem(vcpu, port)
		return fmt.Sprintf("port0x%x(dead io=0x%x)", port, io)
	}
	if rspace == vmLaunchdSpace {
		return "launchd(pending-demand-launch)"
	}
	rtask, ok := vm.readKmem(vcpu, rspace+vmIsTaskOff)
	if !ok || rtask < 0xfffffff200000000 || rtask >= 0xfffffffe00000000 {
		if rspace == vmLaunchdSpace {
			return "launchd(pending-demand-launch)"
		}
		if !vm.noTaskDbgOnce {
			vm.noTaskDbgOnce = true
			io, _ := vm.readKmem(vcpu, port) // ipc_port io_bits
			s28, _ := vm.readKmem(vcpu, rspace+0x28)
			s30, _ := vm.readKmem(vcpu, rspace+0x30)
			s38, _ := vm.readKmem(vcpu, rspace+0x38)
			log.Printf("vmm: NOTASK-DBG port=0x%x io_bits=0x%x rspace=0x%x [+0x28]=0x%x [+0x30]=0x%x [+0x38]=0x%x launchdSpace=0x%x",
				port, io, rspace, s28, s30, s38, vmLaunchdSpace)
		}
		return fmt.Sprintf("space0x%x(no-task)", rspace)
	}
	if rtask == task {
		return "SELF"
	}
	proc, ok := vm.readKmem(vcpu, rtask+0x378)
	if !ok || proc < 0xfffffff200000000 || proc >= 0xfffffffe00000000 {
		if !vm.recvDbgOnce {
			vm.recvDbgOnce = true
			pid, _ := vm.readKmem(vcpu, rtask+0x20) // task->ref? diag only
			log.Printf("vmm: RECV-DBG rtask=0x%x proc(+0x378)=0x%x [+0x20]=0x%x (dead/no-proc receiver)", rtask, proc, pid)
		}
		return fmt.Sprintf("deadtask0x%x", rtask)
	}
	pid, _ := vm.readKmem(vcpu, proc+0x68)
	var nb []byte
	for off := uint64(0); off < 20; off++ {
		b, _ := vm.readKmem(vcpu, proc+0x370+off)
		c := byte(b)
		if c == 0 {
			break
		}
		nb = append(nb, c)
	}
	if len(nb) == 0 {
		return fmt.Sprintf("task0x%x(pid%d)", rtask, uint32(pid))
	}
	_ = pid
	name2 := string(nb)
	if name2 == "launchd" && vmLaunchdSpace == 0 {
		vmLaunchdSpace = rspace
	}
	return name2
}

// dumpAllTaskThreads walks the GLOBAL threads list (head 0x7838898, link +0x398,
// count 0x7850e44) and, for every thread whose task == `task`, logs its scheduler
// state + continuation and unwinds its USERSPACE stack. The per-task heuristic scan
// in dumpBlockedThreads can miss threads (it only finds thread ptrs stored in
// task+0..0x800); this global walk is authoritative — so we KNOW whether a hidden
// handler/manager thread exists. Also logs task->thread_count (task+0x20).
func (vm *VM) dumpAllTaskThreads(vcpu, task uint64, label string) {
	const head = uint64(0xfffffff007838898)
	inRange := func(p uint64) bool { return p >= 0xfffffff200000000 && p < 0xfffffffe00000000 }
	if tc, ok := vm.readKmem(vcpu, task+0x20); ok {
		log.Printf("vmm: TASKTHREADS[%s] task=0x%x thread_count(+0x20)=%d", label, task, tc&0xffffffff)
	}
	cur, ok := vm.readKmem(vcpu, head)
	if !ok {
		return
	}
	seen := map[uint64]bool{}
	n := 0
	for i := 0; i < 8000 && cur != head && inRange(cur); i++ {
		thr := cur
		if seen[thr] {
			break
		}
		seen[thr] = true
		tro, _ := vm.readKmem(vcpu, thr+0x3b8)
		var t uint64
		if inRange(tro) {
			t, _ = vm.readKmem(vcpu, tro+0x20)
		}
		if t == task {
			n++
			s198, _ := vm.readKmem(vcpu, thr+0x198)
			cont, _ := vm.readKmem(vcpu, thr+0xd0)
			log.Printf("vmm: TASKTHREADS[%s] thr=0x%x state198=0x%x cont=0x%x", label, thr, s198&0xff, cont)
			vm.unwindUserStack(vcpu, thr, task, label)
			if cont == 0 {
				vm.walkKernelStack(vcpu, thr, label)
			}
		}
		nxt, ok2 := vm.readKmem(vcpu, thr+0x398)
		if !ok2 {
			break
		}
		cur = nxt
	}
	log.Printf("vmm: TASKTHREADS[%s] enumerated %d task threads (global-list walk)", label, n)
}

// walkKernelStack logs the kernel call chain of a thread blocked WITHOUT a continuation (its full
// kernel stack is preserved): kstackptr [thr+0x1d8] points at the saved switch frame; find the first
// fp whose saved LR is kernel text (core __TEXT_EXEC or kext __PLK_TEXT_EXEC) and walk the fp chain.
// Symbolize offline. Names where an IOSurface create blocks.
func (vm *VM) walkKernelStack(vcpu, thr uint64, label string) {
	isText := func(v uint64) bool {
		return (v >= 0xfffffff007148000 && v < 0xfffffff0077d4000) || (v >= 0xfffffff005b04000 && v < 0xfffffff006d18000)
	}
	// Switch_context (0xfffffff007157540): ss = *(thread+0x130); stp x19..x28 @ss+0x0..0x48, fp/lr @ss+0x50,
	// sp @ss+0x60. A thread blocked without a continuation resumes at ss.lr with that fp chain.
	ss, ok := vm.readKmem(vcpu, thr+0x130)
	if !ok || ss < 0xfffffff000000000 {
		return
	}
	fp, _ := vm.readKmem(vcpu, ss+0x50)
	lr, _ := vm.readKmem(vcpu, ss+0x58)
	sp, _ := vm.readKmem(vcpu, ss+0x60)
	fr := []string{fmt.Sprintf("%#x", lr)}
	for i := 0; i < 40 && fp >= sp && fp < sp+0x8000 && fp&7 == 0; i++ {
		nfp, ok1 := vm.readKmem(vcpu, fp)
		ret, ok2 := vm.readKmem(vcpu, fp+8)
		if !ok1 || !ok2 {
			break
		}
		if isText(ret) {
			fr = append(fr, fmt.Sprintf("%#x", ret))
		}
		if nfp <= fp {
			break
		}
		fp = nfp
	}
	var regs []string
	for i := uint64(0); i < 10; i++ {
		v, _ := vm.readKmem(vcpu, ss+i*8)
		regs = append(regs, fmt.Sprintf("x%d=%x", 19+i, v))
	}
	log.Printf("vmm: KSTACK[%s] thr=%#x ss=%#x sp=%#x frames(%d): %s | %s", label, thr, ss, sp, len(fr), strings.Join(fr, " "), strings.Join(regs, " "))
	// Lock-owner chase: a thread blocked in IORecursiveLockLock (0x7725bc8 -> lck_mtx_lock) keeps the
	// lock pointer somewhere in its frames. _IORecursiveLock = {lck_mtx_t mutex(0x10); group; thread
	// owner @+0x18; count @+0x20}. Report candidates whose owner is a live thread that is not us, then
	// walk the owner's kernel stack once (owners deduped per dump).
	if strings.HasPrefix(label, "LATE") && !strings.Contains(label, "OWNER") {
		if vm.lockOwnerSeen == nil {
			vm.lockOwnerSeen = map[uint64]bool{}
		}
		isHeap := func(v uint64) bool { return v >= 0xfffffff200000000 && v < 0xfffffffe00000000 && v&7 == 0 }
		for a := sp; a < sp+0x600; a += 8 {
			v, ok := vm.readKmem(vcpu, a)
			if !ok || !isHeap(v) {
				continue
			}
			owner, ok1 := vm.readKmem(vcpu, v+0x18)
			cnt, ok2 := vm.readKmem(vcpu, v+0x20)
			if !ok1 || !ok2 || !isHeap(owner) || owner == thr || uint32(cnt) == 0 || uint32(cnt) > 64 {
				continue
			}
			oss, ok3 := vm.readKmem(vcpu, owner+0x130) // owner must look like a thread (switch save area)
			if !ok3 || !isHeap(oss) {
				continue
			}
			log.Printf("vmm: RLOCK[%s] cand lock=%#x (stack@%#x) owner=%#x count=%d", label, v, a, owner, uint32(cnt))
			if !vm.lockOwnerSeen[owner] {
				vm.lockOwnerSeen[owner] = true
				vm.walkKernelStack(vcpu, owner, label+".OWNER")
			}
		}
	}
}

// dumpBlockedThreads finds the threads of `task` and, for each, logs its// dumpBlockedThreads finds the threads of `task` and, for each, logs its
// scheduler state (+0xb8), continuation (+0xd0 — the kernel fn it is blocked in),
// wait event (+0x50), and the chain of kernel return addresses on its kstack (the
// blocking call stack). Symbolize those offline (tools/kctool.py sym <addr>) to
// name the exact wait — e.g. ipc_mqueue_receive_continue => blocked in mach_msg.
// This is what tells us WHAT the stuck xpcproxy processes are waiting on.
func (vm *VM) dumpBlockedThreads(vcpu, task uint64, label string) {
	if task < 0xfffffff200000000 || task >= 0xfffffffe00000000 {
		log.Printf("vmm: BLOCKED[%s] task=0x%x out of range", label, task)
		return
	}
	threadTask := func(thr uint64) uint64 {
		tro, ok := vm.readKmem(vcpu, thr+0x3b8)
		if !ok || tro < 0xfffffff200000000 || tro >= 0xfffffffe00000000 {
			return 0
		}
		t, _ := vm.readKmem(vcpu, tro+0x20)
		return t
	}
	seen := map[uint64]bool{}
	nth := 0
	for off := uint64(0); off < 0x800 && nth < 8; off += 8 {
		P, _ := vm.readKmem(vcpu, task+off)
		if P < 0xfffffff200000000 || P >= 0xfffffffe00000000 {
			continue
		}
		for lk := uint64(0); lk <= 0x60; lk += 8 {
			base := P - lk
			if seen[base] || threadTask(base) != task {
				continue
			}
			seen[base] = true
			nth++
			b8, _ := vm.readKmem(vcpu, base+0xb8)
			cont, _ := vm.readKmem(vcpu, base+0xd0)
			we, _ := vm.readKmem(vcpu, base+0x50)
			ksp, _ := vm.readKmem(vcpu, base+0x1d8)
			s198, _ := vm.readKmem(vcpu, base+0x198) // sched flags: TH_WAIT=1 TH_SUSP=2 TH_RUN=4 TH_UNINT=8 TH_IDLE=0x80
			we88, _ := vm.readKmem(vcpu, base+0x88)  // wait_event (the object/port waited on)
			// decode the sched-state bits so run-vs-wait is legible without a decoder ring
			st := ""
			for bit, nm := range map[uint64]string{0x1: "WAIT", 0x2: "SUSP", 0x4: "RUN", 0x8: "UNINT", 0x80: "IDLE"} {
				if s198&bit != 0 {
					st += nm + "|"
				}
			}
			log.Printf("vmm: BLOCKED[%s] thr=0x%x sched(+198)=0x%x[%s] state(+b8)=0x%x cont(+d0)=0x%x waitev(+88)=0x%x ksp=0x%x", label, base, s198&0xff, st, b8&0xff, cont, we88, ksp)
			_ = we
			// wait_event calibration: dump early thread-struct words (wait_queue/
			// wait_event live here in XNU 8020). Compare a blocked xpcproxy vs launchd's
			// parked thread to find which offset holds the wait object; K=kernel ptr.
			var tw []string
			for so := uint64(0x40); so < 0x100; so += 8 {
				v, _ := vm.readKmem(vcpu, base+so)
				tag := ""
				if v >= 0xfffffff200000000 && v < 0xfffffffe00000000 {
					tag = "H" // heap/zone: task/thread/port/lock objects
				} else if v >= 0xfffffff000000000 {
					tag = "K" // kernel text/data
				}
				if v != 0 {
					tw = append(tw, fmt.Sprintf("+%x=%x%s", so, v, tag))
				}
			}
			log.Printf("vmm: BLOCKED[%s] thr=0x%x twords: %s", label, base, strings.Join(tw, " "))
			// Decisive probe: the +0xe0 object is set ONLY on stuck xpcproxy. Dump its
			// first 24 words to classify it: a mach ipc_kmsg (msgh header + remote-port
			// ptr) => stuck in a sync RPC; a vm_page/vm_object (object ptr + offset) =>
			// stuck in a page-in fault; a lock (small, an owner thread ptr) => deadlock.
			e0, _ := vm.readKmem(vcpu, base+0xe0)
			if e0 >= 0xfffffff000000000 {
				var ow []string
				for oo := uint64(0); oo < 0xc0; oo += 8 {
					v, _ := vm.readKmem(vcpu, e0+oo)
					tag := ""
					if v >= 0xfffffff200000000 && v < 0xfffffffe00000000 {
						tag = "H"
					} else if v >= 0xfffffff000000000 {
						tag = "K"
					}
					ow = append(ow, fmt.Sprintf("+%x=%x%s", oo, v, tag))
				}
				log.Printf("vmm: BLOCKED[%s] e0=0x%x obj: %s", label, e0, strings.Join(ow, " "))
			}
			{
				// thread+0x1d8 is a sparse saved-register area, NOT the call stack. Find
				// the real 16KB kernel_stack: scan the thread struct for 16KB-aligned
				// kernel pointers, then test each by walking an AArch64 fp-chain inside
				// [base,base+0x4000]. The candidate yielding the longest chain IS the
				// kernel_stack; its chain is the ordered call stack. Comparing an
				// xpcproxy's chain to launchd's (known mach receive) reveals the divergent
				// wait function.
				inText := func(v uint64) bool { return v >= 0xfffffff005000000 && v < 0xfffffff008000000 }
				isKptr := func(v uint64) bool { return v >= 0xfffffff200000000 && v < 0xfffffffe00000000 }
				walk := func(lo uint64) []uint64 {
					hi := lo + 0x4000
					isStk := func(v uint64) bool { return v >= lo && v < hi && v&0xf == 0 }
					var best []uint64
					for p := lo; p < hi; p += 8 {
						fp0, _ := vm.readKmem(vcpu, p)
						if !isStk(fp0) || fp0 <= p {
							continue
						}
						if lr0, _ := vm.readKmem(vcpu, p+8); inText(lr0) {
							chain := []uint64{lr0}
							cur := fp0
							for i := 0; i < 60 && isStk(cur); i++ {
								if nlr, _ := vm.readKmem(vcpu, cur+8); inText(nlr) {
									chain = append(chain, nlr)
								}
								nfp, _ := vm.readKmem(vcpu, cur)
								if !isStk(nfp) || nfp <= cur {
									break
								}
								cur = nfp
							}
							if len(chain) > len(best) {
								best = chain
							}
						}
					}
					return best
				}
				// candidate stack bases: 16KB-aligned kernel ptrs in the thread struct,
				// plus the 16KB page containing ksp (in case +0x1d8 points into the stack).
				seen := map[uint64]bool{}
				var best []uint64
				var bestOff, bestBase uint64
				try := func(off, b uint64) {
					b &^= uint64(0x3fff)
					if b == 0 || seen[b] || !isKptr(b) {
						return
					}
					seen[b] = true
					if ch := walk(b); len(ch) > len(best) {
						best, bestOff, bestBase = ch, off, b
					}
				}
				for so := uint64(0); so < 0x400; so += 8 {
					if v, _ := vm.readKmem(vcpu, base+so); isKptr(v) && v&0x3fff == 0 {
						try(so, v)
					}
				}
				if ksp >= 0xfffffff200000000 {
					try(0x1d8, ksp)
				}
				var fr []string
				for _, a := range best {
					fr = append(fr, fmt.Sprintf("0x%x", a))
				}
				log.Printf("vmm: BLOCKED[%s] thr=0x%x STK(kstk@+0x%x base=0x%x n=%d): %s", label, base, bestOff, bestBase, len(best), strings.Join(fr, " "))
			}
			// USERSPACE unwind: kstack is empty for continuation-blocked threads, so
			// recover the daemon's user backtrace from its saved arm_saved_state + the
			// task's TTBR0 — the only way to see WHAT the stuck handler / lock-holder does.
			vm.unwindUserStack(vcpu, base, task, label)
		}
	}
	if nth == 0 {
		log.Printf("vmm: BLOCKED[%s] no threads found for task=0x%x", label, task)
	}
	// Authoritative complete enumeration (global threads list) — catches any thread
	// the per-task heuristic scan missed (e.g. a hidden stuck XPC handler).
	vm.dumpAllTaskThreads(vcpu, task, label)
}

// scanForMagic sweeps guest RAM for the shim's magic-tagged result buffer(s)
// ("zXQpixlabMAGIC7:<data>") — the reliable output channel from processes whose
// sandbox silences the /SL_ log channel (SpringBoard) and where /var writes don't
// persist. Each distinct hit is logged (one buffer per process that loaded the shim).
func (vm *VM) scanForMagic() {
	for _, mg := range []string{"zXQpixlabMAGIC7:", "zMTLMAGIC8:", "zGPUMAGIC9:", "zBTMAGIC6:"} {
		vm.scanOneMagic([]byte(mg))
	}
}

func (vm *VM) scanOneMagic(magic []byte) {
	ram := vm.ram
	seen := map[string]bool{}
	n := 0
	for i := 0; i+len(magic) < len(ram); {
		idx := bytes.Index(ram[i:], magic)
		if idx < 0 {
			break
		}
		pos := i + idx + len(magic)
		end := pos
		for end < len(ram) && end < pos+32000 && ram[end] != 0 {
			end++
		}
		s := string(ram[pos:end])
		if !seen[s] && len(s) > 0 {
			seen[s] = true
			log.Printf("vmm: SBMAGIC @0x%x: %s", uint64(pos), s)
			n++
		}
		i = pos
		if n > 200 {
			break
		}
	}
	if n == 0 {
		log.Printf("vmm: SBMAGIC scan: no buffer found (shim not loaded in a probed process, or not written yet)")
	}
}

// scanForPixData finds the injected shim's CoreGraphics-rendered image buffer in
// guest RAM ("PIXDATA:<w>x<h>:" header, then w*h BGRA pixels at +64) and writes it
// out as ios_cg.png — real iOS CoreGraphics output, CPU-rasterized (no GPU).
func (vm *VM) scanForPixData() {
	ram := vm.ram
	off := 0
	for {
		rel := bytes.Index(ram[off:], []byte("PIXDATA:"))
		if rel < 0 {
			return
		}
		idx := off + rel
		off = idx + 8
		hdrEnd := idx
		for hdrEnd < len(ram) && hdrEnd < idx+63 && ram[hdrEnd] != 0 {
			hdrEnd++
		}
		var w, h int
		// skip the shim's format-string literal ("PIXDATA:%dx%d:") — only a real
		// numeric header parses to two positive dimensions.
		if n, err := fmt.Sscanf(string(ram[idx:hdrEnd]), "PIXDATA:%dx%d:", &w, &h); err != nil || n != 2 || w <= 0 || h <= 0 || w > 4096 || h > 4096 {
			continue
		}
		pxOff := idx + 64
		if pxOff+w*h*4 > len(ram) {
			continue
		}
		nz := 0
		img := image.NewRGBA(image.Rect(0, 0, w, h))
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				p := pxOff + (y*w+x)*4
				b, g, r := ram[p], ram[p+1], ram[p+2]
				if b|g|r != 0 {
					nz++
				}
				img.SetRGBA(x, y, color.RGBA{R: r, G: g, B: b, A: 255})
			}
		}
		if nz == 0 {
			continue // header found but pixels all zero — keep looking / try again next scan
		}
		f, err := os.Create("ios_cg.png")
		if err != nil {
			return
		}
		png.Encode(f, img)
		f.Close()
		log.Printf("vmm: PIXDATA CAPTURED %dx%d (%d nonzero px) -> ios_cg.png (magic @0x%x)", w, h, nz, uint64(idx))
		return
	}
}

// scanForPixStripes assembles the image from page-aligned "PIXSTRIP:<row>:" stripes the
// shim emits (each one physical page, so the flat RAM read is exact despite buffer scatter).
func (vm *VM) scanForPixStripes() {
	ram := vm.ram
	// capture is a SMALL 12-page buffer (80x144, 12 rows/stripe = 12 stripes) so the whole frame
	// stays uncompressed-resident (a 48-page buffer had only ~13 pages physically resident -> VMM found 1).
	W, H := 80, 144
	stride := W * 4
	img := image.NewRGBA(image.Rect(0, 0, W, H))
	found, off := 0, 0
	seen := 0
	foundRows := []int{}
	for {
		if off < 0 || off >= len(ram) {
			break
		}
		rel := bytes.Index(ram[off:], []byte("PIXSTRIP:"))
		if rel < 0 {
			break
		}
		seen++
		idx := off + rel
		off = idx + 9
		he := idx
		for he < len(ram) && he < idx+40 && ram[he] != 0 {
			he++
		}
		var row int
		if n, err := fmt.Sscanf(string(ram[idx:he]), "PIXSTRIP:%d:", &row); err != nil || n != 1 || row < 0 || row >= H {
			continue // skip the format-string literal
		}
		rows := 12
		if row+rows > H {
			rows = H - row
		}
		pxOff := idx + 64
		if pxOff+rows*stride > len(ram) {
			continue
		}
		for y := 0; y < rows; y++ {
			base := pxOff + y*stride
			for x := 0; x < W; x++ {
				p := base + x*4
				img.SetRGBA(x, row+y, color.RGBA{R: ram[p+2], G: ram[p+1], B: ram[p], A: 255})
			}
		}
		found++
		if len(foundRows) < 12 {
			foundRows = append(foundRows, row)
		}
	}
	if seen > 0 {
		// diagnostic: which rows landed, and is the shim's static stripe buffer end-marker present?
		endm := bytes.Count(ram, []byte("STRIPEBUFEND"))
		startm := bytes.Count(ram, []byte("STRIPEBUFSTART"))
		log.Printf("vmm: PIXSTRIP scan: %d 'PIXSTRIP:' occ, %d valid, rows=%v, startmark=%d endmark=%d", seen, found, foundRows, startm, endm)
	}
	if found > 0 {
		if f, err := os.Create("ios_cg.png"); err == nil {
			png.Encode(f, img)
			f.Close()
			log.Printf("vmm: PIXSTRIP assembled %d/12 stripes -> ios_cg.png (80x144, small-buffer)", found)
		}
	}
}

// scanForRealDisplay assembles the "RDISP:" channel — iOS's OWN QuartzCore software renderer's composite of
// the REAL display (CARenderServerRenderDisplay into an in-guest IOSurface), downscaled to 80x144 by the shim
// in backboardd and published on a dedicated marker so it never collides with the shim-grid "PIXSTRIP:". These
// are genuinely the VM's pixels — iOS composited them on the CPU; the VMM only reads them out of guest RAM.
func (vm *VM) scanForRealDisplay() {
	ram := vm.ram
	W, H := 80, 144
	stride := W * 4
	img := image.NewRGBA(image.Rect(0, 0, W, H))
	found, off, seen := 0, 0, 0
	for {
		if off < 0 || off >= len(ram) {
			break
		}
		rel := bytes.Index(ram[off:], []byte("RDISP:"))
		if rel < 0 {
			break
		}
		seen++
		idx := off + rel
		off = idx + 6
		he := idx
		for he < len(ram) && he < idx+40 && ram[he] != 0 {
			he++
		}
		var row int
		if n, err := fmt.Sscanf(string(ram[idx:he]), "RDISP:%d:", &row); err != nil || n != 1 || row < 0 || row >= H {
			continue
		}
		rows := 12
		if row+rows > H {
			rows = H - row
		}
		pxOff := idx + 64
		if pxOff+rows*stride > len(ram) {
			continue
		}
		for y := 0; y < rows; y++ {
			base := pxOff + y*stride
			for x := 0; x < W; x++ {
				p := base + x*4
				img.SetRGBA(x, row+y, color.RGBA{R: ram[p+2], G: ram[p+1], B: ram[p], A: 255})
			}
		}
		found++
	}
	if found > 0 {
		if f, err := os.Create("ios_realdisplay.png"); err == nil {
			png.Encode(f, img)
			f.Close()
			log.Printf("vmm: RDISP assembled %d/12 stripes -> ios_realdisplay.png (iOS software-rendered REAL display, 80x144)", found)
		}
	}
}

// scanForFullDisplay assembles the "FDISP:" channel — the FULL 640x1136 of iOS's own software render (one row per
// page). One-shot, kept resident by the shim re-publishing; partial assembly is fine (shows most of the frame).
func (vm *VM) scanForFullDisplay() {
	ram := vm.ram
	W, H := 640, 1136
	stride := W * 4
	img := image.NewRGBA(image.Rect(0, 0, W, H))
	found, off, seen := 0, 0, 0
	for {
		if off < 0 || off >= len(ram) {
			break
		}
		rel := bytes.Index(ram[off:], []byte("FDISP:"))
		if rel < 0 {
			break
		}
		seen++
		idx := off + rel
		off = idx + 6
		he := idx
		for he < len(ram) && he < idx+40 && ram[he] != 0 {
			he++
		}
		var row int
		if n, err := fmt.Sscanf(string(ram[idx:he]), "FDISP:%d:", &row); err != nil || n != 1 || row < 0 || row >= H {
			continue
		}
		pxOff := idx + 64
		if pxOff+stride > len(ram) {
			continue
		}
		for x := 0; x < W; x++ {
			p := pxOff + x*4
			img.SetRGBA(x, row, color.RGBA{R: ram[p+2], G: ram[p+1], B: ram[p], A: 255})
		}
		found++
	}
	if found > 0 {
		if f, err := os.Create("ios_fulldisplay.png"); err == nil {
			png.Encode(f, img)
			f.Close()
			log.Printf("vmm: FDISP assembled %d/%d rows -> ios_fulldisplay.png (iOS software-rendered REAL display, 640x1136)", found, H)
		}
	}
}

// scanForSurfaces sweeps guest DRAM for framebuffer/IOSurface-like regions: large,
// page-aligned runs of pixel-like data (high nonzero density + byte variety). Finds
// where iOS CPU-rendered content (wallpaper, UI layer contents) lives so we can blit
// it out. Reports clusters of consecutive image-like 16KB pages.
// scanPatchKeybagdSE finds keybagd's Secure-Element availability predicate
// (func_0x10003f8f0) in physical guest RAM by its 16-byte prologue signature and
// rewrites the entry to `mov w0,#0; ret` so it returns "SE unavailable". keybagd's
// caller (func_0x1000417d0: bl predicate; cbz w0, skip) then skips the blocking
// [NFHardwareManager embeddedSecureElement] XPC to nfcd (no SE hardware in the VM),
// letting keybagd's --init/seshat_sep_rm_init take the SE-less (ccec_cp_256) path and
// reach service registration (usermanagerd.synchronous.xpc). keybagd is decmpfs-
// compressed on the sealed volume, so this patches the decompressed page in RAM
// (physical scan — no ASLR/TTBR0 needed). Idempotent; run frequently until it lands
// BEFORE keybagd executes the predicate (no I-cache concern pre-execution). Returns
// the number of copies newly patched this pass.
func (vm *VM) scanPatchKeybagdSE() int {
	// 16-byte entry signature of func_0x10003f8f0 (stp x20,x19,[sp,#-0x20]!;
	// stp x29,x30,[sp,#0x10]; add x29,sp,#0x10; adrp x19,#0x100099000).
	sig := []byte{0xf4, 0x4f, 0xbe, 0xa9, 0xfd, 0x7b, 0x01, 0xa9, 0xfd, 0x43, 0x00, 0x91, 0xd3, 0x02, 0x00, 0xd0}
	// Replacement for the first 8 bytes: mov w0,#0 (0x52800000); ret (0xd65f03c0).
	repl := []byte{0x00, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6}
	n := 0
	off := 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		p := off + i
		// Skip if already patched (first 8 bytes already the replacement).
		if !bytes.Equal(vm.ram[p:p+8], repl) {
			copy(vm.ram[p:p+8], repl)
			n++
			log.Printf("vmm: KB_SE_SKIP patched keybagd SE predicate at ram off 0x%x (mov w0,#0; ret)", uint64(p))
		}
		off = p + 16
	}
	return n
}

// scanPatchCMLegacy forces containermanagerd's -[MCMUserIdentityCache _lock_resync]
// to take its early "no user manager -> nothing to resync, return cleanly" branch
// (0x100007718 `cbz w0,0x100007ba8` -> unconditional `b 0x100007ba8`), so it SKIPS
// the [UMUserManager listAllPersonaAttributesWithError:] sync XPC to keybagd that
// otherwise blocks/retries forever (keybagd returns empty — no persona session on the
// empty Data volume). containermanagerd then resolves container paths with
// its default/legacy identity (correct for a single-user VM), unblocking backboardd's
// container_system_path_for_identifier -> SpringBoard's screen-info wait. Physical-RAM
// signature-patch (containermanagerd is decmpfs-compressed); safe in the vcpu-exit
// handler; idempotent. Matches a unique 16-byte window at 0x100007708 and rewrites the
// 4-byte cbz that immediately follows it. Returns copies newly patched.
// writeUser writes bytes b at USER VA va through a task's page-table root (ttep).
func (vm *VM) writeUser(ttep, va uint64, b []byte) bool {
	pa, ok := vm.xnuTranslateUser(ttep, va)
	if !ok || pa < xnuRamBase || pa-xnuRamBase+uint64(len(b)) > uint64(len(vm.ram)) {
		return false
	}
	copy(vm.ram[pa-xnuRamBase:], b)
	return true
}

// decmpfsPatchCM is the CM_DECMPFS pagein hook (hvc #0x76): called from the decmpfs
// pagein path AFTER a compressed file page has been decompressed into a ubc_upl_map'd
// kernel buffer [bufVA, bufVA+n) but BEFORE it is unmapped and made executable. It scans
// the freshly-decompressed bytes for containermanagerd's persona-query signature and, if
// present, rewrites the `bl objc_msgSend` @+0xc (bytes d88b0294) to `mov x0,#0` (000080d2)
// IN the page-cache page itself. This is race-free (there is no transient/live copy — the
// buffer IS the page-cache page every fault maps) and cheap (fires only on real pageins,
// a bytes.Index of one small buffer, so it never trips the ApplePMGR perf-state watchdog
// the way a continuous full-RAM scan does). See work log.
func (vm *VM) decmpfsPatchCM(vcpu, bufVA, n uint64) {
	// bufVA is a kernel (ubc_upl_map'd) VA — accept any high-half address; the
	// page-by-page xnuTranslate below plus the RAM-bounds check are the real safety net.
	if n < 16 || n > 0x400000 || bufVA < 0xffff000000000000 {
		return
	}
	ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
	buf := make([]byte, n)
	for i := uint64(0); i < n; {
		pa, _, ok := vm.xnuTranslate(ttbr1, bufVA+i)
		if !ok || pa < xnuRamBase {
			return
		}
		off := pa - xnuRamBase
		pn := 0x4000 - (bufVA+i)&0x3fff
		if pn > n-i {
			pn = n - i
		}
		if off+pn > uint64(len(vm.ram)) {
			return
		}
		copy(buf[i:i+pn], vm.ram[off:off+pn])
		i += pn
	}
	sig := []byte{0xe3, 0x43, 0x0c, 0x91, 0xe1, 0x7f, 0x40, 0xf9, 0x04, 0x02, 0x80, 0x52, 0xd8, 0x8b, 0x02, 0x94}
	blb := []byte{0xd8, 0x8b, 0x02, 0x94}  // bl objc_msgSend
	repl := []byte{0x00, 0x00, 0x80, 0xd2} // mov x0,#0
	scanFrom := 0
	for {
		idx := bytes.Index(buf[scanFrom:], sig)
		if idx < 0 {
			return
		}
		blOff := uint64(scanFrom+idx) + 0xc
		scanFrom = scanFrom + idx + 16
		if blOff+4 > n || !bytes.Equal(buf[blOff:blOff+4], blb) {
			continue
		}
		if vm.writeKmemBuf(vcpu, bufVA+blOff, repl) {
			vm.cmDecmpfsPatched++
			log.Printf("vmm: CM_DECMPFS patched persona-msgSend in decompressed page @kva 0x%x (buf 0x%x n=0x%x, hit #%d) -> mov x0,#0",
				bufVA+blOff, bufVA, n, vm.cmDecmpfsPatched)
		}
	}
}

// patchCMTargeted patches containermanagerd's blocking persona msgSend by scanning ONLY
// its own __text (via its page-table root), not all of RAM — so it is cheap (no host-core
// saturation -> no ApplePMGR watchdog trip) and hits the LIVE page directly. Finds
// the containermanager proc via the pid hash, derives its ttep, and page-walks its low
// userspace for the unique signature, patching the `bl objc_msgSend` @0x10000922c ->
// `mov x0,#0`. Returns true once patched.
func (vm *VM) patchCMTargeted(vcpu uint64) bool {
	if vm.cmLegacyDone {
		return false
	}
	tbl, ok1 := vm.readKmem(vcpu, 0xfffffff0070ff3c0)
	mask, ok2 := vm.readKmem(vcpu, 0xfffffff0070ff3c8)
	if !ok1 || !ok2 || tbl < 0xfffffff000000000 {
		return false
	}
	inRange := func(p uint64) bool { return p >= 0xfffffff200000000 && p < 0xfffffffe00000000 }
	var task uint64
	seen := map[uint64]bool{}
	for b := uint64(0); b <= mask && task == 0; b++ {
		p, _ := vm.readKmem(vcpu, tbl+b*8)
		for i := 0; i < 128 && inRange(p) && !seen[p]; i++ {
			seen[p] = true
			var nb []byte
			for off := uint64(0); off < 24; off += 8 {
				q, ok := vm.readKmem(vcpu, p+0x370+off)
				if !ok {
					break
				}
				brk := false
				for k := 0; k < 8; k++ {
					c := byte(q >> (uint(k) * 8))
					if c < 0x20 || c >= 0x7f {
						brk = true
						break
					}
					nb = append(nb, c)
				}
				if brk {
					break
				}
			}
			if string(nb) == "containermanager" {
				t, _ := vm.readKmem(vcpu, p+0x10) // proc->task
				if bp, ok := vm.readKmem(vcpu, t+0x378); ok && bp == p {
					task = t
				}
				break
			}
			p, _ = vm.readKmem(vcpu, p+0xa8)
		}
	}
	if task == 0 {
		return false
	}
	ttep := vm.taskTTEP(vcpu, task, 0)
	if ttep == 0 {
		return false
	}
	sig := []byte{0xe3, 0x43, 0x0c, 0x91, 0xe1, 0x7f, 0x40, 0xf9, 0x04, 0x02, 0x80, 0x52, 0xd8, 0x8b, 0x02, 0x94}
	blb := []byte{0xd8, 0x8b, 0x02, 0x94}
	repl := []byte{0x00, 0x00, 0x80, 0xd2}
	for va := uint64(0x100000000); va < 0x110000000; va += 0x4000 {
		pa, ok := vm.xnuTranslateUser(ttep, va)
		if !ok || pa < xnuRamBase || pa-xnuRamBase+0x4000 > uint64(len(vm.ram)) {
			continue
		}
		page := vm.ram[pa-xnuRamBase : pa-xnuRamBase+0x4000]
		idx := bytes.Index(page, sig)
		if idx < 0 {
			continue
		}
		blva := va + uint64(idx) + 0xc
		cur, ok := vm.readUser(ttep, blva)
		if !ok {
			continue
		}
		if uint32(cur) == binary.LittleEndian.Uint32(repl) {
			// The LIVE mapped page already shows the patch (applied via the cache copy
			// before it was mapped) — the block is skipped. This is the STOP signal.
			return true
		}
		if uint32(cur) == binary.LittleEndian.Uint32(blb) {
			// Live page mapped but not yet patched — patch it directly (belt-and-suspenders;
			// may be too late for an already-blocked thread, but confirms the site).
			if vm.writeUser(ttep, blva, repl) {
				log.Printf("vmm: CM_TARGETED patched CM persona-msgSend at va 0x%x (task 0x%x, bl->mov x0,#0)", blva, task)
				return true
			}
		}
	}
	return false
}

// compensateVtimer hides a guest-halt of (machTime()-startMach) ticks from the guest's
// virtual counter by advancing the vtimer offset (and machBoot, the VMM's guest-time zero,
// to match) by that amount. The guest's CNTVCT_EL0 = CNTPCT - vtOff, and XNU reads CNTVCT
// for mach_absolute_time; so a long VMM operation that halts the guest (the CM full-RAM scan)
// no longer inflates the ApplePMGR perf-state execTime -> the "_updateCPUComplexPerfState /
// _syncDeviceStatusChange takes too long" watchdog never trips. mach_absolute_time ticks ==
// CNTVCT ticks (both 24MHz on this SoC), so the delta is directly additive. This lets the
// scan keep-run until it catches containermanagerd's LIVE page without any PMGR risk.
func (vm *VM) compensateVtimer(vcpu, startMach uint64) {
	if os.Getenv("VMM_VTIMER_COMP") == "" {
		return
	}
	delta := machTime() - startMach
	if delta < 24000 { // < ~1ms: not worth compensating
		return
	}
	vm.primaryVtOff += delta
	vm.machBoot += delta // keep guestNow (= machTime()-machBoot) consistent with the guest CNTVCT
	if err := vcpuSetVtimerOffset(vcpu, vm.primaryVtOff); err != nil {
		vcpuSetSysReg(vcpu, 0xe703, vm.primaryVtOff) // architectural CNTVOFF fallback
	}
	vm.vtCompTotal += delta
	if vm.vtCompLogged < 24 {
		log.Printf("vmm: VTIMER_COMP hid %.2fms scan halt (delta=%d ticks); vtOff=0x%x total=%.1fms",
			float64(delta)/24000.0, delta, vm.primaryVtOff, float64(vm.vtCompTotal)/24000.0)
		vm.vtCompLogged++
	}
}

// scanPatchCSP patches container_system_path_for_identifier (in the dyld shared cache) to
// return NULL immediately, so backboardd's sync XPC to the stuck containermanagerd is skipped
// (backboardd -> SpringBoard -> the screen unblocks). The call is shared-cache-INTERNAL, so
// dyld interposing can't reach it and an in-process patch is blocked by AMFI on execute; the
// VMM patches guest physical RAM (executed without re-validation, like the CM patch). The
// shared cache is one physical copy, so a single occurrence is patched. Prologue signature
// (24B) + patch of the first 2 instrs to `mov x0,#0; ret`. Must land BEFORE backboardd's call
// (~t20s); the shared cache is resident from early boot.
// cspStub builds a SLIDE-INDEPENDENT arm64 stub (written at container_system_path's start)
// that returns strdup("/var/tmp") via the guest malloc, so the caller can free() it without
// aborting. malloc is reached with adrp+add: malloc and container_system_path are
// both in the shared cache, so their page-offset delta is invariant under the (page-aligned)
// ASLR slide — computed once from an observed boot. No runtime address needed, so
// the patch can land EARLY, before backboardd's call.
func cspStub() []byte {
	// observed same-boot VAs: container_system_path start and malloc entry.
	const cspObs = uint64(0x1dc6b181c)
	const mallocObs = uint64(0x192513280)
	// stub layout offsets: stp@0 movz@4 adrp@8 add@12 ...
	adrpPC := cspObs + 8
	immPages := int64(mallocObs&^0xfff) - int64(adrpPC&^0xfff) // bytes, page-aligned
	imm21 := uint32((immPages >> 12) & 0x1fffff)
	addLo := uint32(mallocObs & 0xfff)
	adrp := uint32(0x90000000) | ((imm21 & 3) << 29) | (((imm21 >> 2) & 0x7ffff) << 5) | 16 // adrp x16,#page
	addI := uint32(0x91000000) | (addLo << 10) | (16 << 5) | 16                             // add x16,x16,#lo
	le := func(v uint32) []byte { return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)} }
	movz := func(rd, imm uint32) uint32 { return 0xd2800000 | (imm << 5) | rd }
	movk := func(rd, imm, hw uint32) uint32 { return 0xf2800000 | (hw << 21) | (imm << 5) | rd }
	var b []byte
	add := func(ins uint32) { b = append(b, le(ins)...) }
	add(0xa9bf7bfd)         // stp x29,x30,[sp,#-0x10]!
	add(movz(0, 16))        // movz x0,#16
	add(adrp)               // adrp x16,<malloc page>
	add(addI)               // add  x16,x16,#<malloc & 0xfff>
	add(0xd63f0200)         // blr x16  (x0 = malloc(16))
	add(movz(1, 0x762f))    // "/v"
	add(movk(1, 0x7261, 1)) // "ar"
	add(movk(1, 0x742f, 2)) // "/t"
	add(movk(1, 0x706d, 3)) // "mp"
	add(0xf9000001)         // str x1,[x0]     -> "/var/tmp"
	add(0xf900041f)         // str xzr,[x0,#8] -> NUL + pad
	add(0xa8c17bfd)         // ldp x29,x30,[sp],#0x10
	add(0xd65f03c0)         // ret
	return b
}

// csgpStub builds the same /var/tmp malloc-stub as cspStub but positioned for
// __commonSystemContainerPathOperation. SpringBoard's MAIN thread blocks in
// container_system_group_path_for_identifier -> _commonSystemContainerPathOperation ->
// _container_xpc_send_sync_message -> sync XPC to the unresponsive containermanagerd, which stalls
// home-screen population (SpringBoard then relaunches). container_system_path is already CSP-patched
// and never reaches _commonSystemContainerPathOperation, so patching the common op only affects the
// system-GROUP path. It returns the path in x0, so the malloc'd "/var/tmp" stub is drop-in.
// Uses UNSLID cache VAs (the malloc adrp page-delta is slide-invariant).
func csgpStub() []byte {
	const funcVA = uint64(0x1db79e744)   // __commonSystemContainerPathOperation (unslid)
	const mallocVA = uint64(0x1bacb9070) // _malloc (unslid)
	adrpPC := funcVA + 8
	immPages := int64(mallocVA&^0xfff) - int64(adrpPC&^0xfff)
	imm21 := uint32((immPages >> 12) & 0x1fffff)
	addLo := uint32(mallocVA & 0xfff)
	adrp := uint32(0x90000000) | ((imm21 & 3) << 29) | (((imm21 >> 2) & 0x7ffff) << 5) | 16
	addI := uint32(0x91000000) | (addLo << 10) | (16 << 5) | 16
	le := func(v uint32) []byte { return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)} }
	movz := func(rd, imm uint32) uint32 { return 0xd2800000 | (imm << 5) | rd }
	movk := func(rd, imm, hw uint32) uint32 { return 0xf2800000 | (hw << 21) | (imm << 5) | rd }
	var b []byte
	add := func(ins uint32) { b = append(b, le(ins)...) }
	add(0xa9bf7bfd)         // stp x29,x30,[sp,#-0x10]!
	add(movz(0, 16))        // movz x0,#16
	add(adrp)               // adrp x16,<malloc page>
	add(addI)               // add  x16,x16,#<malloc&0xfff>
	add(0xd63f0200)         // blr x16  (x0 = malloc(16))
	add(movz(1, 0x762f))    // "/v"
	add(movk(1, 0x7261, 1)) // "ar"
	add(movk(1, 0x742f, 2)) // "/t"
	add(movk(1, 0x706d, 3)) // "mp"
	add(0xf9000001)         // str x1,[x0]
	add(0xf900041f)         // str xzr,[x0,#8]
	add(0xa8c17bfd)         // ldp x29,x30,[sp],#0x10
	add(0xd65f03c0)         // ret
	return b
}

// scanPatchCSGP finds __commonSystemContainerPathOperation via a unique 20-byte window at func+0x18
// and overwrites the function start with csgpStub. Idempotent; the shared cache is one physical copy.
func (vm *VM) scanPatchCSGP() int {
	// mov x19,x3; mov x20,x2; mov x21,x1; mov x22,x0; adrp x8,#0x1f272d000 (func+0x18..+0x2b).
	// The full 20-byte window is UNIQUE across the shared cache (verified: 1 occurrence); the
	// 16-byte arg-move prefix alone appears 6047 times, so ONLY the 20-byte sig may drive a patch.
	sig := []byte{0xf3, 0x03, 0x03, 0xaa, 0xf4, 0x03, 0x02, 0xaa, 0xf5, 0x03, 0x01, 0xaa, 0xf6, 0x03, 0x00, 0xaa, 0x68, 0x7c, 0x0b, 0xf0}
	sig16 := sig[:16] // diagnostic count only — NEVER used to locate a patch site (not unique)
	stub := csgpStub()
	n, off := 0, 0
	seen, seen16 := 0, 0
	for {
		i := bytes.Index(vm.ram[off:], sig16)
		if i < 0 {
			break
		}
		off = off + i + 16
		seen16++
	}
	off = 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		idx := off + i
		off = idx + 20
		seen++
		start := idx - 0x18 // function start = match - 0x18
		if start < 0 || start+len(stub) > len(vm.ram) {
			continue
		}
		if bytes.Equal(vm.ram[start:start+len(stub)], stub) {
			continue // already patched
		}
		copy(vm.ram[start:start+len(stub)], stub)
		icacheFlush(unsafe.Pointer(&vm.ram[start]), len(stub))
		n++
	}
	if !vm.csgpLogged {
		vm.csgpLogged = true
		log.Printf("vmm: CSGP scan (baseline): 20B-sig=%d 16B-sig(argmoves)=%d patched=%d", seen, seen16, n)
	}
	if seen > 0 && !vm.csgpSeenLogged {
		vm.csgpSeenLogged = true
		log.Printf("vmm: CSGP sig FIRST SEEN in RAM: 20B-sig=%d 16B-sig(argmoves)=%d patched=%d", seen, seen16, n)
	}
	return n
}

// scanPatchTile finds CMPhoto's __isTileDecoderAvailable via a UNIQUE 16-byte window at func+0x28
// (the 'hvc1' fourCC compare: movz w8,#0x6331; movk w8,#0x6876,lsl#16; cmp w20,w8; b.eq) and
// overwrites the function entry with `movz x0,#0; ret` so the tile-decoder availability check returns
// NO WITHOUT the VT-remote probe. That probe (VTTileDecompressionSessionRemote_Create -> FigRPC sync
// mach_msg to the dead videotoolbox/mediaserverd) blocks SpringBoard's MAIN thread while decoding the
// wallpaper; returning NO makes CMPhoto take the non-tiled CPU decode path (GPU-free). Idempotent.
func (vm *VM) scanPatchTile() int {
	sig := []byte{0x28, 0x66, 0x8c, 0x52, 0xc8, 0x0e, 0xad, 0x72, 0x9f, 0x02, 0x08, 0x6b, 0x20, 0x02, 0x00, 0x54}
	stub := []byte{0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6} // movz x0,#0 ; ret
	n, off, seen := 0, 0, 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		idx := off + i
		off = idx + 16
		seen++
		start := idx - 0x28 // function entry = match - 0x28
		if start < 0 || start+len(stub) > len(vm.ram) {
			continue
		}
		if bytes.Equal(vm.ram[start:start+len(stub)], stub) {
			continue // already patched
		}
		copy(vm.ram[start:start+len(stub)], stub)
		icacheFlush(unsafe.Pointer(&vm.ram[start]), len(stub))
		n++
	}
	if seen > 0 && !vm.tileSeenLogged {
		vm.tileSeenLogged = true
		log.Printf("vmm: TILE sig FIRST SEEN in RAM: sig=%d patched=%d", seen, n)
	}
	// diagnostic: prove the scan is live and report seen-count at a few checkpoints (scan runs ~20Hz)
	vm.tileScanCount++
	if vm.tileScanCount == 1 || vm.tileScanCount == 400 || vm.tileScanCount == 2000 || vm.tileScanCount == 4000 {
		log.Printf("vmm: TILE scan #%d: seen=%d patched=%d (up %.0fs)", vm.tileScanCount, seen, n, time.Since(vm.bootTime).Seconds())
	}
	return n
}

// scanPatchLSClean no-ops CoreServices __LSServerCleanEphemeralMobileContainersForFirstBoot (unslid
// 0x1808bf748). lsd's MAIN thread blocks there during _performFirstBootWorkIfNecessary ->
// -[_LSDefaults userContainerURL] -> container_create_or_lookup_path_for_current_user -> sync XPC to the
// unresponsive containermanagerd, so lsd never serves LaunchServices and SpringBoard deadlocks. The
// function takes x0 = error out-param; we overwrite its entry with `str xzr,[x0]; ret` (report no error,
// skip the first-boot ephemeral cleanup — nothing to clean on a fresh boot). Applied to the shared cache
// (all processes) BEFORE lsd runs, so it wins the race an in-process hook can't. Unique 16-byte sig at
// func+0x18 (verified 1 occurrence cache-wide).
func (vm *VM) scanPatchLSClean() int {
	sig := []byte{0xfd, 0x7b, 0x15, 0xa9, 0xfd, 0x43, 0x05, 0x91, 0xf3, 0x03, 0x00, 0xaa, 0xe8, 0x6e, 0x35, 0xd0}
	stub := []byte{0x1f, 0x00, 0x00, 0xf9, 0xc0, 0x03, 0x5f, 0xd6} // str xzr,[x0] ; ret
	n, off, seen := 0, 0, 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		idx := off + i
		off = idx + 16
		seen++
		start := idx - 0x18 // function entry = match - 0x18
		if start < 0 || start+len(stub) > len(vm.ram) {
			continue
		}
		if bytes.Equal(vm.ram[start:start+len(stub)], stub) {
			continue // already patched
		}
		copy(vm.ram[start:start+len(stub)], stub)
		icacheFlush(unsafe.Pointer(&vm.ram[start]), len(stub))
		n++
	}
	if seen > 0 && !vm.lscleanSeenLogged {
		vm.lscleanSeenLogged = true
		log.Printf("vmm: LSCLEAN sig FIRST SEEN in RAM: sig=%d patched=%d", seen, n)
	}
	vm.lscleanScanCount++
	if vm.lscleanScanCount == 1 || vm.lscleanScanCount == 400 || vm.lscleanScanCount == 2000 || vm.lscleanScanCount == 4000 {
		log.Printf("vmm: LSCLEAN scan #%d: seen=%d patched=%d (up %.0fs)", vm.lscleanScanCount, seen, n, time.Since(vm.bootTime).Seconds())
	}
	return n
}

// scanPatchLSNU forces CoreServices _LSDatabaseNeedsUpdate (unslid 0x1807d62f4) to return 0. On first
// boot it returns nonzero (notifyd staleness check), which makes _LSContextInitCommon(mask=0) fall through
// to __LSCopyServerStore -> sync XPC to the dead lsd -> a process-local LS os_unfair_lock deadlock that
// recurs at EVERY LaunchServices entry point in SpringBoard (addObserver, _load, UTType folder-name
// lookup, ...). Returning 0 makes LSContextInitCommon take the LOCAL on-disk-DB path (no lsd) for all
// callers, so LS never blocks on lsd. Entry -> `movz x0,#0; ret`. Unique 16-byte sig at func+0x10.
func (vm *VM) scanPatchLSNU() int {
	sig := []byte{0xf3, 0x03, 0x00, 0xaa, 0x08, 0x60, 0x58, 0x39, 0x1f, 0x05, 0x1f, 0x72, 0x60, 0x00, 0x00, 0x54}
	stub := []byte{0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6} // movz x0,#0 ; ret
	n, off, seen := 0, 0, 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		idx := off + i
		off = idx + 16
		seen++
		start := idx - 0x10
		if start < 0 || start+len(stub) > len(vm.ram) {
			continue
		}
		if bytes.Equal(vm.ram[start:start+len(stub)], stub) {
			continue
		}
		copy(vm.ram[start:start+len(stub)], stub)
		icacheFlush(unsafe.Pointer(&vm.ram[start]), len(stub))
		n++
	}
	if seen > 0 && !vm.lsnuSeenLogged {
		vm.lsnuSeenLogged = true
		log.Printf("vmm: LSNU sig FIRST SEEN in RAM: sig=%d patched=%d (up %.0fs)", seen, n, time.Since(vm.bootTime).Seconds())
	}
	return n
}

// readMallocVA scans guest RAM for the shim's "MALLOCVA:0x..." report and caches it.
func (vm *VM) readMallocVA() uint64 {
	if vm.mallocVA != 0 {
		return vm.mallocVA
	}
	needle := []byte("MALLOCVA:0x")
	i := bytes.Index(vm.ram, needle)
	if i < 0 {
		return 0
	}
	j := i + len(needle)
	var v uint64
	for j < len(vm.ram) && j < i+len(needle)+16 {
		c := vm.ram[j]
		var d uint64
		switch {
		case c >= '0' && c <= '9':
			d = uint64(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint64(c-'a') + 10
		default:
			j = len(vm.ram)
			continue
		}
		v = v<<4 | d
		j++
	}
	if v > 0x180000000 {
		vm.mallocVA = v
		log.Printf("vmm: CSP got guest malloc VA = 0x%x (from shim)", v)
	}
	return vm.mallocVA
}

// ctxStub builds the 0x90-byte replacement for the CAContext-creation MIG stub's request-build
// + mach_msg region ([+0x14,+0xa4)). Instead of sending to the (stuck) render server, it fabricates
// the exact reply the stub's parser expects (complex msg, id 0x9d8b, size 0x38, 1 port descriptor,
// type byte=1, equal words @+0x30/+0x3c), sets x0=0 (mach_msg success), and falls through to the
// parser (+0xa4), which then writes the context port to out-arg1 and the word to out-arg2. This lets
// SpringBoard get a CAContext WITHOUT the render server, so it builds its UIWindow/home-screen for
// renderInContext. The context port is a placeholder (0x103) — valid enough to build the
// layer tree; only later submission would need a real port.
func ctxStub() []byte {
	le := func(v uint32) []byte { return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)} }
	movz := func(rd, imm uint32) uint32 { return 0x52800000 | (imm << 5) | rd }
	movk := func(rd, imm, hw uint32) uint32 { return 0x72800000 | (hw << 21) | (imm << 5) | rd }
	strw := func(rt, rn, off uint32) uint32 { return 0xb9000000 | ((off / 4) << 10) | (rn << 5) | rt }
	var b []byte
	add := func(i uint32) { b = append(b, le(i)...) }
	setw := func(off, val uint32) { // [sp+off] = val (32-bit)
		if val == 0 {
			add(strw(31, 31, off)) // str wzr,[sp,#off]
			return
		}
		add(movz(8, val&0xffff))
		if val>>16 != 0 {
			add(movk(8, val>>16, 1))
		}
		add(strw(8, 31, off)) // str w8,[sp,#off]
	}
	add(0xaa0203f3)        // mov x19,x2  (out-arg2)
	add(0xaa0103f4)        // mov x20,x1  (out-arg1 = context port)
	setw(0x08, 0x80000000) // msgh_bits: complex
	setw(0x0c, 0x38)       // msgh_size
	setw(0x10, 0)          // msgh_remote_port = 0 (parser requires)
	setw(0x14, 0)          // msgh_local_port
	setw(0x18, 0)          // msgh_voucher
	setw(0x1c, 0x9d8b)     // msgh_id (reply)
	setw(0x20, 1)          // descriptor_count
	setw(0x24, 0x103)      // port descriptor: name (placeholder context port)
	setw(0x28, 0)          // pad1
	setw(0x2c, 0x01000000) // disp/type: type byte @ +0x2f = 1
	setw(0x30, 0)          // word A (-> out-arg2)
	setw(0x34, 0)
	setw(0x38, 0)
	setw(0x3c, 0)   // word B (must == A)
	add(0xd2800000) // mov x0,#0  (mach_msg success)
	for len(b) < 0x90 {
		add(0xd503201f) // nop
	}
	return b[:0x90]
}

func (vm *VM) scanPatchCTX() int {
	sig := []byte{0xff, 0x03, 0x02, 0xd1, 0xf6, 0x57, 0x05, 0xa9, 0xf4, 0x4f, 0x06, 0xa9, 0xfd, 0x7b, 0x07, 0xa9,
		0xfd, 0xc3, 0x01, 0x91, 0xf3, 0x03, 0x02, 0xaa, 0xf4, 0x03, 0x01, 0xaa, 0x68, 0xdb, 0x33, 0xd0,
		0x08, 0x79, 0x44, 0xf9, 0x08, 0x01, 0x40, 0xf9, 0xa8, 0x83, 0x1d, 0xf8, 0x00, 0xe4, 0x00, 0x4f,
		0xe0, 0xc3, 0x81, 0x3c, 0xe0, 0xc3, 0x80, 0x3c, 0xe0, 0x83, 0x83, 0x3c, 0x68, 0xdb, 0x33, 0xd0,
		0x08, 0x85, 0x43, 0xf9, 0xe0, 0xc3, 0x82, 0x3c, 0x08, 0x01, 0x40, 0xf9, 0xe8, 0x13, 0x00, 0xf9,
		0x68, 0xa2, 0x82, 0x52, 0xe8, 0x0b, 0x00, 0xb9, 0xe0, 0x13, 0x00, 0xb9, 0xb6, 0x0e, 0x27, 0x97,
		0xe4, 0x03, 0x00, 0xaa, 0xe8, 0xa4, 0x93, 0x52, 0xe0, 0x17, 0x00, 0xb9}
	stub := ctxStub()
	n, off := 0, 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		p := off + i + 0x14 // patch region starts at fn+0x14
		if p+len(stub) <= len(vm.ram) && !bytes.Equal(vm.ram[p:p+len(stub)], stub) {
			copy(vm.ram[p:p+len(stub)], stub)
			n++
			log.Printf("vmm: CTX patched CAContext-creation MIG stub at ram off 0x%x (fabricate reply, no render server)", uint64(p))
		}
		off = off + i + len(sig)
	}
	return n
}

// ctx2Stub builds the 0x44-byte replacement for the 0x9d28 render-server MIG stub's region
// [fn+0x104, fn+0x148) (the message finalize + mach_msg). It fabricates a SIMPLE (non-complex)
// reply in the stub's receive buffer at [sp+0x300] — msgh_id 0x9d8c, size 0x24, remote port 0,
// a non-zero result handle at reply+0x20 — and sets x0=0 (KERN_SUCCESS). Falling through to
// fn+0x14c, the stub's own parser reads the fabricated reply and returns success with the handle,
// so SpringBoard's FrontBoard shell-init advances past this RPC WITHOUT the render server.
func ctx2Stub() []byte {
	le := func(v uint32) []byte { return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)} }
	movz := func(rd, imm uint32) uint32 { return 0x52800000 | (imm << 5) | rd }
	strw := func(rt, rn, off uint32) uint32 { return 0xb9000000 | ((off / 4) << 10) | (rn << 5) | rt }
	var b []byte
	add := func(i uint32) { b = append(b, le(i)...) }
	setw := func(off, val uint32) {
		if val == 0 {
			add(strw(31, 31, off))
			return
		}
		add(movz(8, val&0xffff))
		add(strw(8, 31, off))
	}
	movk := func(rd, imm, hw uint32) uint32 { return 0x72800000 | (hw << 21) | (imm << 5) | rd }
	setw(0x300, 0x1200) // msgh_bits (non-complex; only bit31 is checked, and it's clear)
	setw(0x304, 0x24)   // msgh_size (simple-reply size the parser requires)
	setw(0x308, 0)      // msgh_remote_port = 0 (parser requires)
	setw(0x314, 0x9d8c) // msgh_id (reply id the parser requires)
	// result at reply+0x20 = 0xfb294001 — the render server's "no object / graceful" sentinel the
	// stub explicitly checks (cmp w25,#0xfb294001; b.eq) → routes to the empty path that produces
	// NO object to retain (result=1 got objc_retain'd as a pointer and faulted).
	add(movz(8, 0x4001))    // movz w8, #0x4001
	add(movk(8, 0xfb29, 1)) // movk w8, #0xfb29, lsl #16
	add(strw(8, 31, 0x320)) // str  w8, [sp, #0x320]
	add(0xd2800000)         // mov x0, #0  (KERN_SUCCESS -> success parse path)
	for len(b) < 0x44 {
		add(0xd503201f) // nop
	}
	return b[:0x44]
}

func (vm *VM) scanPatchCTX2() int {
	// slide-invariant prologue of the 0x9d28 stub (stp d15/d14..stp x29/x30; add x29; sub sp,#0x5c0; mov x21,x0)
	sig := []byte{0xef, 0x3b, 0xb6, 0x6d, 0xed, 0x33, 0x01, 0x6d, 0xeb, 0x2b, 0x02, 0x6d, 0xe9, 0x23, 0x03, 0x6d,
		0xfc, 0x6f, 0x04, 0xa9, 0xfa, 0x67, 0x05, 0xa9, 0xf8, 0x5f, 0x06, 0xa9, 0xf6, 0x57, 0x07, 0xa9,
		0xf4, 0x4f, 0x08, 0xa9, 0xfd, 0x7b, 0x09, 0xa9, 0xfd, 0x43, 0x02, 0x91, 0xff, 0x03, 0x17, 0xd1,
		0xf5, 0x03, 0x00, 0xaa}
	c1513 := []byte{0x68, 0xa2, 0x82, 0x52} // movz w8,#0x1513 at fn+0xf8
	c9d28 := []byte{0x08, 0xa5, 0x93, 0x52} // movz w8,#0x9d28 at fn+0x10c
	stub := ctx2Stub()
	n, off := 0, 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		start := off + i
		// verify the two constants so we only patch the exact 0x9d28 routine (not a lookalike prologue)
		if start+0x110 <= len(vm.ram) &&
			bytes.Equal(vm.ram[start+0xf8:start+0xfc], c1513) &&
			bytes.Equal(vm.ram[start+0x10c:start+0x110], c9d28) {
			p := start + 0x104
			if p+len(stub) <= len(vm.ram) && !bytes.Equal(vm.ram[p:p+len(stub)], stub) {
				copy(vm.ram[p:p+len(stub)], stub)
				n++
				log.Printf("vmm: CTX2 patched 0x9d28 render-server MIG stub at ram off 0x%x (fabricate simple reply)", uint64(p))
			}
		}
		off = start + len(sig)
	}
	return n
}

// scanPatchScale patches the FrontBoardServices FBSDisplayMode initializer's scale validation.
// The display's CADisplayMode is empty (scale d8=0), so `fcmp d8,#0; b.ls throw` raises
// "FBSDisplayMode cannot be configured" (backboardd) and downstream "MainScreenScale is not valid:
// 0.0" (SpringBoard). We force the scale to 2.0: replace `fcmp d8,#0.0` with `fmov d8,#2.0` and the
// throwing `b.ls` with a nop. d8 is then stored as the FBSDisplayMode scale (str d8,[x25,#0x28]),
// so both processes get scale 2.0 and proceed on the REAL render server. Shared FrontBoardServices
// code -> one patch fixes both.
func (vm *VM) scanPatchScale() int {
	// UNIQUE 36-byte signature anchored at the real FBSDisplayMode builder (FrontBoardServices
	// mach_header+0x9864 in 19H422). The old 16-byte sig (fcmp d9;b.mi;fcmp d8;b.ls) is a common
	// pattern and bytes.Index could hit a different dylib. We include the two INVARIANT check-call
	// `bl` encodings (bl 0xc464, bl 0xa704 — PC-relative, slide-independent within the cache) so the
	// match is pinned to exactly this function. Layout from p:
	//   +0x00 fcmp d9,#0    +0x04 b.mi throw   +0x08 fcmp d8,#0   +0x0c b.ls throw
	//   +0x10 mov x0,x28    +0x14 bl 0xc464    +0x18 cbz w0,throw  +0x1c mov x0,x21  +0x20 bl 0xa704
	//   +0x24 cbz w0,throw  +0x2c mov x0,x20   +0x30 tbz w0,throw  +0x34 mov w19,#1 (success/build)
	// The build path stores d8 as scale (str d8,[x25,#0x28]) and d9-derived at +0x20, so forcing
	// BOTH d8 and d9 to 2.0 and nop-ing every throw-branch makes it build a real 640x1136@2 mode.
	sig := []byte{
		0x28, 0x21, 0x60, 0x1e, 0x84, 0xf6, 0xff, 0x54, 0x08, 0x21, 0x60, 0x1e, 0x49, 0xf6, 0xff, 0x54,
		0xe0, 0x03, 0x1c, 0xaa, 0xfb, 0x0a, 0x00, 0x94, 0xe0, 0xf5, 0xff, 0x34, 0xe0, 0x03, 0x15, 0xaa,
		0xa0, 0x03, 0x00, 0x94,
	}
	nop := []byte{0x1f, 0x20, 0x03, 0xd5}
	brOffs := []int{4, 0xc, 0x18, 0x24, 0x30} // b.mi, b.ls, cbz, cbz, tbz — every branch to the raise path
	isBranch := func(w uint32) bool {
		top := w >> 24
		return top == 0x54 || top == 0x34 || top == 0xb4 || (top&0x7f) == 0x36
	} // b.cond/cbz/tbz
	n, off := 0, 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		p := off + i
		// CRUCIAL: force the scale ARGS to 2.0 at the PROLOGUE (mov v8,v1 @p-0x198;
		// mov v9,v0 @p-0x194). d8/d9 arrive 0 from the caller (CADisplayMode scale=0). An earlier
		// failure gate `bl 0x7a254; tbnz w0,#0,#0x9738` at p-8/p-4 validates d9 BEFORE 0x9864, so
		// forcing d8/d9 only at 0x9864 was too late (real-display path raised with layout=WxH/0).
		// Forcing them at entry makes the gate see 2.0 and the built mode + its layout carry scale 2.
		if p-0x198 >= 0 {
			if bytes.Equal(vm.ram[p-0x198:p-0x194], []byte{0x28, 0x1c, 0xa1, 0x4e}) {
				copy(vm.ram[p-0x198:p-0x194], []byte{0x08, 0x10, 0x60, 0x1e}) // mov v8,v1 -> fmov d8,#2.0
			}
			if bytes.Equal(vm.ram[p-0x194:p-0x190], []byte{0x09, 0x1c, 0xa0, 0x4e}) {
				copy(vm.ram[p-0x194:p-0x190], []byte{0x09, 0x10, 0x60, 0x1e}) // mov v9,v0 -> fmov d9,#2.0
			}
		}
		copy(vm.ram[p+0:p+4], []byte{0x09, 0x10, 0x60, 0x1e})  // fcmp d9,#0 -> fmov d9,#2.0
		copy(vm.ram[p+8:p+12], []byte{0x08, 0x10, 0x60, 0x1e}) // fcmp d8,#0 -> fmov d8,#2.0
		nopped := 0
		for _, bo := range brOffs {
			q := p + bo
			if q+4 <= len(vm.ram) {
				w := binary.LittleEndian.Uint32(vm.ram[q:])
				if isBranch(w) {
					copy(vm.ram[q:q+4], nop)
					nopped++
				}
			}
		}
		n++
		vm.fbsCfgDone = true
		log.Printf("vmm: FBS_SCALE patched FBSDisplayMode builder at ram off 0x%x (d8=d9=2.0, %d throws nop'd)", uint64(p), nopped)
		off = p + len(sig)
	}
	// ALSO patch -[FBSDisplayMode scale] to return 2.0 (the single shared accessor every reader uses:
	// MainScreenScale check, config description, etc). Locate via its scale-return logic at imp+0x18
	// (cbz; ldr d0,[x19,#0x18]; ucvtf; b; ldr d0,[x19,#0x20]) and overwrite imp[0..8) with
	// `fmov d0,#2.0; ret`.
	accSig := []byte{0x80, 0x00, 0x00, 0x34, 0x60, 0x0e, 0x40, 0xfd, 0x00, 0xd8, 0x61, 0x7e, 0x02, 0x00, 0x00, 0x14, 0x60, 0x12, 0x40, 0xfd}
	// THE choke point: -[FBSDisplayMode _initWithCADisplayMode:scale:rotation:] saves the scale param
	// (d0) via `mov v8.16b,v0.16b` at +0x28, then passes it to the inner init. Force it to 2.0 so
	// every FBSDisplayMode built from a CADisplayMode gets scale 2.0 regardless of the (0) caller value.
	initSig := []byte{0xf4, 0x03, 0x03, 0xaa, 0x08, 0x1c, 0xa0, 0x4e, 0xf6, 0x03, 0x01, 0xaa, 0xf5, 0x03, 0x00, 0xaa, 0xe0, 0x03, 0x02, 0xaa}
	initRepl := []byte{0x08, 0x10, 0x60, 0x1e} // fmov d8,#2.0
	off = 0
	for !vm.fbsInitDone {
		i := bytes.Index(vm.ram[off:], initSig)
		if i < 0 {
			break
		}
		p := off + i + 4 // the `mov v8.16b,v0.16b`
		copy(vm.ram[p:p+4], initRepl)
		n++
		vm.fbsInitDone = true
		log.Printf("vmm: FBS_SCALE patched _initWithCADisplayMode:scale: at ram off 0x%x (scale param -> 2.0)", uint64(p))
		off = off + i + len(initSig)
	}
	accRepl := []byte{0x00, 0x10, 0x60, 0x1e, 0xc0, 0x03, 0x5f, 0xd6} // fmov d0,#2.0 ; ret
	off = 0
	for !vm.fbsAccDone {
		i := bytes.Index(vm.ram[off:], accSig)
		if i < 0 {
			break
		}
		m := off + i
		imp := m - 0x18 // sig is at accessor+0x18; function start is 0x18 earlier
		if imp >= 0 && imp+8 <= len(vm.ram) {
			copy(vm.ram[imp:imp+8], accRepl)
			n++
			vm.fbsAccDone = true
			log.Printf("vmm: FBS_SCALE patched -[FBSDisplayMode scale] at ram off 0x%x (return 2.0)", uint64(imp))
		}
		off = m + len(accSig)
	}
	return n
}

// scanPatchGSScale patches GraphicsServices GSMainScreenScaleFactor() to return 2.0. This is the
// system-wide main-screen scale (the cached float at [x19+0x890]) which is 0 because the display's
// native scale was never resolved — and it's the source that surfaces as MobileGestalt
// main-screen-scale=0 and FBSDisplayMode scale=0 -> "MainScreenScale is not valid". Patching this
// single accessor to `fmov s0,#2.0; ret` gives every consumer of the system scale 2.0.
func (vm *VM) scanPatchGSScale() int {
	// generic prologue (stp x20,x19; stp x29,x30; add x29) + verify the distinctive
	// `ldr s0,[x19,#0x890]` at fn+0x10 to pin GSMainScreenScaleFactor exactly.
	sig := []byte{0xf4, 0x4f, 0xbe, 0xa9, 0xfd, 0x7b, 0x01, 0xa9, 0xfd, 0x43, 0x00, 0x91}
	ldrS0 := []byte{0x60, 0x92, 0x48, 0xbd}                        // ldr s0,[x19,#0x890]
	repl := []byte{0x00, 0x10, 0x20, 0x1e, 0xc0, 0x03, 0x5f, 0xd6} // fmov s0,#2.0 ; ret
	n, off := 0, 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		p := off + i
		if p+0x14 <= len(vm.ram) && bytes.Equal(vm.ram[p+0x10:p+0x14], ldrS0) {
			if !bytes.Equal(vm.ram[p:p+8], repl) {
				copy(vm.ram[p:p+8], repl)
				n++
				log.Printf("vmm: GS_SCALE patched GSMainScreenScaleFactor at ram off 0x%x (return 2.0)", uint64(p))
			}
		}
		off = p + len(sig)
	}
	return n
}

// scanPatchBBScale patches backboardd's own main-screen-scale getter (the one raising "MainScreenScale
// is not valid: 0.0"). It loads a cached scale double from a __DATA global (adrp x22,#0x103000;
// ldr d0,[x22,#0xe0]) and throws via `fcmp d0,#0; b.eq throw`. We replace the load with `fmov d0,#2.0`
// so the getter always returns a valid 2.0 and the throw branch is never taken. The adrp/ldr/fcmp/b.eq
// encodings are all slide-invariant within the backboardd Mach-O, so this signature is exact.
func (vm *VM) scanPatchBBScale() int {
	// adrp x22,#0x103000 | ldr d0,[x22,#0xe0] | fcmp d0,#0.0 | b.eq #throw
	sig := []byte{0x36, 0x07, 0x00, 0xb0, 0xc0, 0x72, 0x40, 0xfd, 0x08, 0x20, 0x60, 0x1e, 0x80, 0x01, 0x00, 0x54}
	repl := []byte{0x00, 0x10, 0x60, 0x1e} // fmov d0,#2.0
	n, off := 0, 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		p := off + i
		if !bytes.Equal(vm.ram[p+4:p+8], repl) {
			copy(vm.ram[p+4:p+8], repl)                             // ldr d0,[x22,#0xe0] -> fmov d0,#2.0
			copy(vm.ram[p+12:p+16], []byte{0x1f, 0x20, 0x03, 0xd5}) // b.eq throw -> nop (race-immune: no assert even if scale read 0)
			icacheFlush(unsafe.Pointer(&vm.ram[p+4]), 12)           // without this the stale I-cache line keeps reading the __DATA scale (0) -> "MainScreenScale is not valid: 0.0" NSException in the listener-setup path
			n++
			log.Printf("vmm: BB_SCALE patched backboardd MainScreenScale getter at ram off 0x%x (return 2.0 + nop throw, icache flushed)", uint64(p))
		}
		off = p + len(sig)
	}
	return n
}

// scanPatchBBOverlay breaks backboardd's MAIN-THREAD hang in -[BKDisplayRenderOverlayPersistenceCoordinator
// init] at VA 0x100083cfc: `bl _BSSystemSharedDirectoryForCurrentProcess` -> BaseBoard ->
// container_system_path_for_identifier -> sync XPC -> mach_msg -> blocks forever on containermanagerd
// (backboardd has NO system container in our boot). This hang is in a BKIgnition startup phase BEFORE the
// "system shell servers" phase, so main never stands up BKSystemShellSentinel / its check-in listeners ->
// SpringBoard's -[BKSSystemShellService _checkIn] to com.apple.backboard.system-app-server blocks (peer:TBD)
// -> no scene arbitration -> no home screen. We replace the blocking bl with `movz x0,#0` (return a nil
// shared-dir): the coordinator's persistence dir becomes nil (pure ObjC nil-chain, no XPC, no crash — the
// dir is only used to save/restore the boot-UI overlay image, which degrades gracefully on a fresh boot).
// Slide-invariant 16-byte signature (all internal-relative), patch bytes [+8,+12).
func (vm *VM) scanPatchBBOverlay() int {
	// mov x19,x0 ; cbz x0,#..; bl _BSSystemSharedDirectoryForCurrentProcess ; mov x29,x29
	sig := []byte{0xf3, 0x03, 0x00, 0xaa, 0x00, 0x03, 0x00, 0xb4, 0x08, 0x51, 0x00, 0x94, 0xfd, 0x03, 0x1d, 0xaa}
	repl := []byte{0x00, 0x00, 0x80, 0xd2} // movz x0, #0  (return nil shared dir, no XPC)
	n, off := 0, 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		p := off + i
		copy(vm.ram[p+8:p+12], repl) // bl _BSSystemSharedDirectoryForCurrentProcess -> movz x0,#0
		n++
		log.Printf("vmm: BB_OVERLAY patched container-XPC hang at ram off 0x%x (-> nil shared dir, no XPC)", uint64(p))
		off = p + len(sig)
	}
	return n
}

// scanPatchCFPrefs breaks the SYSTEMIC CFPreferences deadlock. VMM-USTACK proof: backboardd's
// MAIN THREAD hangs forever in a synchronous CFPreferences read — the lazy +[EXConcreteExtension initialize]
// -> +[EXConcreteExtension(Filtering) initializeFiltering] -> -[_CFXPreferences copyAppValueForKey:...] ->
// -[CFPrefsSearchListSource synchronouslySendDaemonMessage:andAgentMessage:andDirectMessage:replyHandler:]
// -> _dispatch_mach_send_and_wait_for_reply -> mach_msg -> blocks on system cfprefsd which never replies
// (cfprefsd's container-scoped resolution depends on containermanagerd, itself blocked on os_log firehose->logd,
// which crash-loops). backboardd is killed by the launchd watchdog ~11s later -> respawns 7x -> never stands
// up its system-app-server listener -> SpringBoard _checkIn blocks -> no home screen.
// FIX: neuter the CoreFoundation daemon-send at its ENTRY (unslid VA 0x180446084, in the shared cache resident
// in vm.ram). Rather than the XPC round trip, TAIL-CALL the caller's replyHandler block (x5, the method's 4th
// ObjC arg) with a NIL reply, then return to the caller. CFPreferences treats a nil daemon reply as "daemon
// unavailable" and falls back to reading the on-disk plist (its documented degraded mode) -> correct pref
// values from the rootfs, no block. This unblocks EVERY process wedged on cfprefsd, not just backboardd.
//
//	entry patch (16 bytes):  ldr x8,[x5,#0x10] ; mov x0,x5 ; movz x1,#0 ; br x8
//
// 40-byte entry signature is unique across the whole cache (verified count==1). Self-disarming: after the
// patch the first 16 sig bytes differ so it never re-matches. (VMM-USTACK-derived)
func (vm *VM) scanPatchCFPrefs() int {
	// prologue of -[CFPrefsSearchListSource synchronouslySendDaemonMessage:andAgentMessage:andDirectMessage:replyHandler:]
	// sub sp,#0x140 ; stp d9,d8,[sp,..] ; stp x22,x21 ; stp x20,x19 ; stp x29,x30 ; add x29,sp,#0x130 ; adrp x8 ; ldr x8 ; ldr x8,[x8] ; stur x8,[x29,..]
	sig := []byte{0xff, 0x03, 0x05, 0xd1, 0xe9, 0x23, 0x10, 0x6d, 0xf6, 0x57, 0x11, 0xa9,
		0xf4, 0x4f, 0x12, 0xa9, 0xfd, 0x7b, 0x13, 0xa9, 0xfd, 0xc3, 0x04, 0x91,
		0xc8, 0xec, 0x3c, 0xf0, 0x08, 0x09, 0x47, 0xf9, 0x08, 0x01, 0x40, 0xf9, 0xa8, 0x83, 0x1c, 0xf8}
	// mov x0,#0 ; ret  — return nil WITHOUT the daemon round-trip. The caller
	// (-[CFPrefsSearchListSource alreadylocked_generationCountFromListOfSources:count:]) IGNORES the return
	// value (it releases the message objects and continues), so a bare nil return can't crash it. CFPreferences
	// then has no daemon generation/values and uses defaults / on-disk plists. (An earlier attempt to tail-call
	// the replyHandler block via [x5+0x10] SIGBUS'd — x5 is not reliably a std Block_layout here; don't deref it.)
	repl := []byte{0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6}
	n, off := 0, 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		p := off + i
		if !bytes.Equal(vm.ram[p:p+len(repl)], repl) {
			copy(vm.ram[p:p+len(repl)], repl)
			n++
			log.Printf("vmm: CFPREFS patched synchronouslySendDaemonMessage at ram off 0x%x (-> replyHandler(nil), disk fallback, no cfprefsd block)", uint64(p))
		}
		off = p + len(sig)
	}
	return n
}

// scanPatchAVScreen neuters +[AVPlayer registerForScreenConnectionChanges] (AVFCore, shared cache).
// VMM-LATEDUMP proof: after CFPREFS unblocked backboardd, its MAIN thread deadlocks in this
// method's chain — +[AVPlayer initialize] -> registerForScreenConnectionChanges -> MediaToolbox
// FPSupport_VideoRangeSingleton (dispatch_once) -> +[CADisplay mainDisplay] -> QuartzCore
// __CASGetDisplays -> mach_msg to the CARenderServer, which is NOT UP (backboardd has only 2 threads;
// main never reached render-server start because it deadlocked HERE first). SpringBoard then blocks on
// the same CASGetDisplays to backboardd's absent render server. AVPlayer screen-connection observation
// is irrelevant to booting SpringBoard, so make the method a no-op (ret at entry) -> +initialize finishes,
// main proceeds to start the real render server, which enumerates the forced 640x1136 display and
// answers every CADisplay query. Unique 24-byte entry signature.
func (vm *VM) scanPatchAVScreen() int {
	// stp x22,x21 ; stp x20,x19 ; stp x29,x30 ; add x29,sp ; mov x19,x0 ; bl ...
	sig := []byte{0xf6, 0x57, 0xbd, 0xa9, 0xf4, 0x4f, 0x01, 0xa9, 0xfd, 0x7b, 0x02, 0xa9,
		0xfd, 0x83, 0x00, 0x91, 0xf3, 0x03, 0x00, 0xaa, 0x06, 0x45, 0x4f, 0x94}
	repl := []byte{0xc0, 0x03, 0x5f, 0xd6} // ret
	n, off := 0, 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		p := off + i
		if !bytes.Equal(vm.ram[p:p+len(repl)], repl) {
			copy(vm.ram[p:p+len(repl)], repl)
			icacheFlush(unsafe.Pointer(&vm.ram[p]), len(repl))
			n++
			log.Printf("vmm: AV_NOSCREEN patched +[AVPlayer registerForScreenConnectionChanges] at ram off 0x%x (ret; no premature CASGetDisplays)", uint64(p))
		}
		off = p + len(sig)
	}
	return n
}

// scanPatchCASGD makes CoreAnimation's __CASGetDisplays (QuartzCore, shared cache, unslid 0x183f34f8c)
// early-return "success, 0 displays" WITHOUT the render-server mach_msg. VMM-LATEDUMP proof:
// backboardd's main thread deadlocks here (via an incidental AVPlayer +initialize -> +[CADisplay mainDisplay])
// BEFORE it starts the CARenderServer thread (backboardd has only 2 threads), and SpringBoard blocks on the
// same query to that absent render server. __CASGetDisplays takes two out-param pointers in x1 (count/array
// @caller x29-0x70) and x2 (@x29-0x74, read back as the display count into w22); its caller query_displays
// checks the return w0 against the 0xFB294001 "no-object" sentinel (which routes to _x_log_crash) so we must
// return w0=0 (success), not the sentinel. Writing 0 to both out-params => query_displays processes 0 displays
// (0 iterations) and returns without blocking or crashing, so backboardd main proceeds to render-server start.
// (TEST GATE: this is a permanent empty-return; if it lets the render server come up, follow with a
// self-disarming or real-display variant so SpringBoard's later query gets the real 640x1136 display.)
// entry stub (16B): str wzr,[x1] ; str wzr,[x2] ; movz w0,#0 ; ret. Unique 32-byte entry sig.
func (vm *VM) scanPatchCASGD() int {
	// prologue: sub sp,#0x80 ; stp x22,x21 ; stp x20,x19 ; stp x29,x30 ; add x29 ; mov x19,x2 ; mov x20,x1 ; adrp x8
	sig := []byte{0xff, 0x03, 0x02, 0xd1, 0xf6, 0x57, 0x05, 0xa9, 0xf4, 0x4f, 0x06, 0xa9, 0xfd, 0x7b, 0x07, 0xa9,
		0xfd, 0xc3, 0x01, 0x91, 0xf3, 0x03, 0x02, 0xaa, 0xf4, 0x03, 0x01, 0xaa, 0x68, 0xdb, 0x33, 0xd0}
	repl := []byte{0x3f, 0x00, 0x00, 0xb9, 0x5f, 0x00, 0x00, 0xb9, 0x00, 0x00, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6}
	n, off := 0, 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		p := off + i
		if !bytes.Equal(vm.ram[p:p+len(repl)], repl) {
			copy(vm.ram[p:p+len(repl)], repl)
			icacheFlush(unsafe.Pointer(&vm.ram[p]), len(repl)) // rarely-executed page: guest I-cache line would otherwise serve the stale (blocking) code
			n++
			log.Printf("vmm: CASGD patched __CASGetDisplays at ram off 0x%x (return 0 displays, no render-server msg, icache flushed)", uint64(p))
		}
		off = p + len(sig)
	}
	return n
}

// scanPatchDMSync neuters -[DMXPCConnection sendMessageSync:] (DataMigration, shared cache) to return
// nil WITHOUT the blocking sync XPC. VMM-USTACK: after SpringBoard's system-app-server check-in
// is ACCEPTED (SHLSN didReceiveConnection), backboardd never REPLIES — a backboardd worker is blocked in
// -[DMConnection migrateCheckingNecessity:] -> -[DMXPCConnection sendMessageSync:] -> sync XPC to the
// unresponsive com.apple.datamigrator, which stalls backboardd's queue so the check-in handler can't run.
// datamigrator is an OPTIONAL first-boot service; DataMigration tolerates a nil reply (no migration). Return
// nil (movz x0,#0; ret) so backboardd's migration check completes, its queue drains, the check-in handler
// replies, and SpringBoard proceeds into UIApplicationMain. Same class/pattern as VMM_CFPREFS_BYPASS. Unique
// 32-byte entry sig; continuous scan + icacheFlush (rarely-executed page lesson).
func (vm *VM) scanPatchDMSync() int {
	// prologue: stp x22,x21 ; stp x20,x19 ; stp x29,x30 ; add x29 ; mov x19,x0 ; adrp x8 ; add ; mov x0,x2
	sig := []byte{0xf6, 0x57, 0xbd, 0xa9, 0xf4, 0x4f, 0x01, 0xa9, 0xfd, 0x7b, 0x02, 0xa9, 0xfd, 0x83, 0x00, 0x91,
		0xf3, 0x03, 0x00, 0xaa, 0xa8, 0xce, 0x06, 0xb0, 0x14, 0x25, 0x29, 0x91, 0xe0, 0x03, 0x02, 0xaa}
	repl := []byte{0x00, 0x00, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6} // movz x0,#0 ; ret
	n, off := 0, 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		p := off + i
		if !bytes.Equal(vm.ram[p:p+len(repl)], repl) {
			copy(vm.ram[p:p+len(repl)], repl)
			icacheFlush(unsafe.Pointer(&vm.ram[p]), len(repl))
			n++
			log.Printf("vmm: DM_NOSYNC patched -[DMXPCConnection sendMessageSync:] at ram off 0x%x (return nil, no datamigrator block, icache flushed)", uint64(p))
		}
		off = p + len(sig)
	}
	return n
}

// scanPatchNoDataMig forces -[BKSSystemShellService waitForDataMigration] (BackBoardServices, shared cache,
// unslid 0x18417fb54) to return NO. RE: the system-app CHECK-IN reply is gated on data migration:
// BKSSystemShellService carries a waitForDataMigration flag, and backboardd's check-in path waits for the
// migration to finish before replying to SpringBoard's sync _checkIn — but the migration is blocked in
// -[DMConnection migrateCheckingNecessity:] -> sync XPC to the unresponsive com.apple.datamigrator. So
// backboardd never replies, SpringBoard hangs before UIApplicationMain, and there's no window to render.
// The getter is `ldrb w0,[x0,#0x30] ; ret`; replace the ldrb with `movz w0,#0` so it always reports NO ->
// the check-in doesn't wait for migration -> backboardd replies -> SpringBoard proceeds. (Neutering the
// datamigrator send itself,, crashed libxpc; skipping the WAIT is the clean fix.) Unique 16-byte
// sig; continuous scan + icacheFlush (rarely-executed page lesson).
func (vm *VM) scanPatchNoDataMig() int {
	// ldrb w0,[x0,#0x30] ; ret ; <next fn prologue: sub sp ; stp x22,x21>
	sig := []byte{0x00, 0xc0, 0x40, 0x39, 0xc0, 0x03, 0x5f, 0xd6, 0xff, 0x03, 0x02, 0xd1, 0xf6, 0x57, 0x05, 0xa9}
	repl := []byte{0x00, 0x00, 0x80, 0x52} // movz w0,#0
	n, off := 0, 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		p := off + i
		if !bytes.Equal(vm.ram[p:p+len(repl)], repl) {
			copy(vm.ram[p:p+len(repl)], repl)
			icacheFlush(unsafe.Pointer(&vm.ram[p]), len(repl))
			n++
			log.Printf("vmm: NO_DATAMIG patched -[BKSSystemShellService waitForDataMigration] at ram off 0x%x (-> NO, no migration wait, icache flushed)", uint64(p))
		}
		off = p + len(sig)
	}
	return n
}

// scanPatchGPUPoll breaks backboardd's CARenderServer GPU-wait loop (QuartzCore, POLLFN with the
// "IOAcceleratorES" wait): while(!IOServiceGetMatchingService(...)) usleep(100ms). The loop
// re-executes, so a physical-RAM patch lands on the next iteration (no demand-paging race). We
// replace the service-lookup result with w0=1 ("found") so backboardd exits the wait and proceeds
// into render-server init — reconnaissance for Path B: where does it FIRST need a real GPU?
// scanPatchQCSoftware forces CA::WindowServer::EAGLServer::renderer() (QuartzCore, in the shared
// cache) to build Apple's REAL software renderer (CA::OGL::SWContext via sw_new_context) instead
// of a Metal context, so the compositor runs on the CPU with NO GPU — the same CPU-only path
// no-GPU path. (iOS 14+ dropped the gpu=0 CoreAnimation software-selection, so the backend must be
// forced here.) This is NOT a fake: it selects Apple's own shipping CPU render path. Two edits at
// renderer()+0x68: P1 NOP the `cbz x0` NULL-device bailout; P2 redirect `bl new_metal_context`
// (0x184037478) to `bl sw_new_context` (0x183ffcde8). The BL is PC-relative, so the 4-byte
// replacement is shared-cache-slide-invariant. Signature + bytes verified vs 19H422 QuartzCore.
// It scans only the RAM window [start,end) so a single call never freezes the vCPU for long —
// the caller sweeps the full RAM across many ticks (the signature, once QuartzCore maps, stays
// resident, so an incremental sweep still catches it). A full-RAM scan every tick starves the
// guest (QuartzCore isn't mapped until userspace, ~60s of fruitless scanning). (cont-sw)
func (vm *VM) scanPatchQCSoftware(start, end int) int {
	// cbz x0,+0x13c ; movz x1,#0 ; movz w2,#0 ; movz w3,#0 ; movz w4,#1 ; movz x5,#0 ; bl new_metal_context
	sig := []byte{0xe0, 0x09, 0x00, 0xb4,
		0x01, 0x00, 0x80, 0xd2, 0x02, 0x00, 0x80, 0x52, 0x03, 0x00, 0x80, 0x52,
		0x24, 0x00, 0x80, 0x52, 0x05, 0x00, 0x80, 0xd2, 0xaa, 0x02, 0x06, 0x94}
	nop := []byte{0x1f, 0x20, 0x03, 0xd5}  // P1: cbz x0 -> nop
	swbl := []byte{0x06, 0x19, 0x05, 0x94} // P2: bl new_metal_context -> bl sw_new_context (0x183ffcde8)
	if start < 0 {
		start = 0
	}
	if end > len(vm.ram) {
		end = len(vm.ram)
	}
	n, off := 0, start
	for off < end {
		i := bytes.Index(vm.ram[off:end], sig)
		if i < 0 {
			break
		}
		p := off + i
		if p+28 <= len(vm.ram) && !bytes.Equal(vm.ram[p:p+4], nop) {
			copy(vm.ram[p:p+4], nop)      // P1
			copy(vm.ram[p+24:p+28], swbl) // P2
			icacheFlush(unsafe.Pointer(&vm.ram[p]), 28)
			n++
			log.Printf("vmm: QC_SOFTWARE patched EAGLServer::renderer at ram off 0x%x (CPU SWContext, no Metal; icache flushed)", uint64(p))
		}
		off = p + len(sig)
	}
	return n
}

func (vm *VM) scanPatchGPUPoll() int {
	// slide-invariant prologue: sub sp,#0x90; stp d9,d8; stp x22,x21; stp x20,x19; stp x29,x30; add x29
	sig := []byte{0xff, 0x43, 0x02, 0xd1, 0xe9, 0x23, 0x05, 0x6d, 0xf6, 0x57, 0x06, 0xa9,
		0xf4, 0x4f, 0x07, 0xa9, 0xfd, 0x7b, 0x08, 0xa9, 0xfd, 0x03, 0x02, 0x91}
	// verify the usleep(0x186a0) constant at fn+0xe0 (movz w0,#0x86a0; movk w0,#1,lsl#16) to be sure
	uk := []byte{0x00, 0xd4, 0x90, 0x52, 0x20, 0x00, 0xa0, 0x72}
	repl := []byte{0x20, 0x00, 0x80, 0x52} // movz w0, #1  (fake "service found")
	n, off := 0, 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		start := off + i
		if start+0xe8 <= len(vm.ram) && bytes.Equal(vm.ram[start+0xe0:start+0xe8], uk) {
			p := start + 0xa4 // the `bl IOServiceGetMatchingService` whose result gates the loop
			if p+4 <= len(vm.ram) && !bytes.Equal(vm.ram[p:p+4], repl) {
				copy(vm.ram[p:p+4], repl)
				n++
				log.Printf("vmm: GPU_POLLBREAK patched CARenderServer wait at ram off 0x%x (fake IOAcceleratorES found)", uint64(p))
			}
		}
		off = start + len(sig)
	}
	return n
}

// scanPatchBKS patches BKSDisplayGetMainScreenInfo (BackBoardServices, shared cache) to fill
// its 6 out-pointers with a fabricated 640x1136@2x screen and return 0 — so SpringBoard gets
// its main screen WITHOUT the mach msg to the stuck backboardd display service, and proceeds
// to build its UIWindow/home-screen for CPU rendering. Signature (int displayID, float* w,
// float* h, float* scale, float* a4, char* b5, char* b6); the out-pointers are x1..x6 at entry.
func (vm *VM) scanPatchBKS() int {
	le := func(v uint32) []byte { return []byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)} }
	movz := func(rd, imm uint32) uint32 { return 0x52800000 | (imm << 5) | rd }                   // movz w<rd>,#imm
	movk16 := func(rd, imm uint32) uint32 { return 0x72a00000 | (imm << 5) | rd }                 // movk w<rd>,#imm,lsl#16
	strw := func(rt, rn uint32) uint32 { return 0xb9000000 | (rn << 5) | rt }                     // str w<rt>,[x<rn>]
	strbw := func(rt, rn uint32) uint32 { return 0x39000000 | (rn << 5) | rt }                    // strb w<rt>,[x<rn>]
	cbzx := func(rt, off uint32) uint32 { return 0xb4000000 | (((off / 4) & 0x7ffff) << 5) | rt } // cbz x<rt>,#off
	var b []byte
	add := func(ins uint32) { b = append(b, le(ins)...) }
	// helper: if x<rn> != 0, store w8 (float bits) — cbz skips the single str (8 bytes ahead)
	putf := func(rn, hi uint32) { add(movz(8, 0)); add(movk16(8, hi)); add(cbzx(rn, 8)); add(strw(8, rn)) }
	putf(1, 0x4420) // *w     = 640.0f  (0x44200000)
	putf(2, 0x448e) // *h     = 1136.0f (0x448e0000)
	putf(3, 0x4000) // *scale = 2.0f    (0x40000000)
	putf(4, 0x4000) // *a4    = 2.0f    (guess)
	add(movz(8, 1))
	add(cbzx(5, 8))
	add(strbw(8, 5)) // *b5 = 1
	add(cbzx(6, 8))
	add(strbw(31, 6)) // *b6 = 0
	add(0xd2800000)   // mov x0,#0
	add(0xd65f03c0)   // ret
	repl := b
	// 64-byte unique signature (prologue + arg moves + movi + the 0x1513 request code region).
	sig := []byte{0xff, 0x83, 0x02, 0xd1, 0xfa, 0x67, 0x05, 0xa9, 0xf8, 0x5f, 0x06, 0xa9,
		0xf6, 0x57, 0x07, 0xa9, 0xf4, 0x4f, 0x08, 0xa9, 0xfd, 0x7b, 0x09, 0xa9, 0xfd, 0x43, 0x02, 0x91,
		0xf3, 0x03, 0x06, 0xaa, 0xf4, 0x03, 0x05, 0xaa, 0xf6, 0x03, 0x04, 0xaa, 0xf7, 0x03, 0x03, 0xaa,
		0xf8, 0x03, 0x02, 0xaa, 0xf9, 0x03, 0x01, 0xaa, 0x00, 0xe4, 0x00, 0x4f, 0xe0, 0xc3, 0x80, 0x3c, 0xe0, 0xc3, 0x83, 0x3c}
	n, off := 0, 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		p := off + i
		if p+len(repl) <= len(vm.ram) && !bytes.Equal(vm.ram[p:p+len(repl)], repl) {
			copy(vm.ram[p:p+len(repl)], repl)
			n++
			log.Printf("vmm: BKS patched BKSDisplayGetMainScreenInfo at ram off 0x%x (-> 640x1136@2x, no XPC)", uint64(p))
		}
		off = p + 64
	}
	return n
}

func (vm *VM) scanPatchCSP() int {
	// UNIQUE 64-byte prologue+body signature (the bare prologue is generic — false matches
	// corrupt the boot).
	sig := []byte{0xff, 0x03, 0x03, 0xd1, 0xf8, 0x5f, 0x08, 0xa9, 0xf6, 0x57, 0x09, 0xa9,
		0xf4, 0x4f, 0x0a, 0xa9, 0xfd, 0x7b, 0x0b, 0xa9, 0xfd, 0xc3, 0x02, 0x91,
		0xf3, 0x03, 0x01, 0xaa, 0xf4, 0x03, 0x00, 0xaa, 0xb6, 0x43, 0x01, 0xd1,
		0xbf, 0x5b, 0x3b, 0xa9, 0xa8, 0x00, 0x00, 0xd0, 0x00, 0xb9, 0x42, 0xfd,
		0xa0, 0x03, 0x1c, 0xfc, 0xbf, 0x83, 0x1c, 0xf8, 0xf7, 0x03, 0x01, 0x91, 0xff, 0x5f, 0x04, 0xa9}
	repl := cspStub() // slide-independent: returns malloc'd "/var/tmp" (freeable by the caller)
	n, off := 0, 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		p := off + i
		if !bytes.Equal(vm.ram[p:p+len(repl)], repl) {
			copy(vm.ram[p:p+len(repl)], repl)
			n++
			log.Printf("vmm: CSP patched container_system_path_for_identifier at ram off 0x%x (slide-indep malloc stub -> \"/var/tmp\")", uint64(p))
		}
		off = p + 64
	}
	return n
}

// scanPatchCMLegacyFull is the background-goroutine (guest-not-halted) full-RAM version:
// patch every unpatched copy of the persona msgSend, scanning all of vm.ram each call.
func (vm *VM) scanPatchCMLegacyFull() int {
	sig := []byte{0xe3, 0x43, 0x0c, 0x91, 0xe1, 0x7f, 0x40, 0xf9, 0x04, 0x02, 0x80, 0x52, 0xd8, 0x8b, 0x02, 0x94}
	blb := []byte{0xd8, 0x8b, 0x02, 0x94}
	repl := []byte{0x00, 0x00, 0x80, 0xd2}
	n, off, seen := 0, 0, 0
	for {
		i := bytes.Index(vm.ram[off:], sig)
		if i < 0 {
			break
		}
		seen++
		p := off + i + 0xc
		if p+4 <= len(vm.ram) && bytes.Equal(vm.ram[p:p+4], blb) {
			copy(vm.ram[p:p+4], repl)
			n++
			log.Printf("vmm: CM_LEGACY(bg) patched CM persona-msgSend at ram off 0x%x (bl->mov x0,#0)", uint64(p))
		}
		off = off + i + 16
	}
	// One-time visibility: has containermanagerd's persona-query page ever reached RAM?
	// (sig seen but 0 patched => already-patched copies; sig never seen => CM hasn't
	// decompressed that page yet, so the scan has nothing to catch.)
	if seen > 0 && !vm.cmSigSeenLogged {
		vm.cmSigSeenLogged = true
		log.Printf("vmm: CM_LEGACY sig FIRST SEEN in RAM (%d copies) at t=%.1fs — CM persona-query page is resident", seen, time.Since(vm.bootTime).Seconds())
	}
	return n
}

func (vm *VM) scanPatchCMLegacy() int {
	// the RUNTIME block (slide-disambiguated) is the persona-query objc_msgSend at
	// 0x10000922c INSIDE -[MCMUserIdentityCache _lock_resync_fromUserPersonaAttributes:]
	// (its per-attribute loop) — NOT _lock_resync's entry gate. Patch that `bl objc_msgSend`
	// (bytes d88b0294) -> `mov x0,#0` (000080d2): the call returns nil, the following
	// `cbz x0,0x100009300` takes the loop-continue path (output buffers already zeroed), the
	// loop finishes and the method returns WITHOUT the blocking sync XPC to keybagd -> CM
	// resolves the container path with a default identity. 16-byte UNIQUE signature at
	// 0x100009220 (add x3,sp,#0x310; ldr x1,[sp,#0xf8]; mov w4,#0x10; bl objc_msgSend); the
	// bl to patch sits at match+0xc.
	sig := []byte{0xe3, 0x43, 0x0c, 0x91, 0xe1, 0x7f, 0x40, 0xf9, 0x04, 0x02, 0x80, 0x52, 0xd8, 0x8b, 0x02, 0x94}
	blb := []byte{0xd8, 0x8b, 0x02, 0x94}  // bl objc_msgSend
	repl := []byte{0x00, 0x00, 0x80, 0xd2} // mov x0, #0
	n := 0
	// INCREMENTAL: scan only a bounded CHUNK per call (cursor vm.cmScanCur), wrapping around.
	// A full-RAM bytes.Index each tick stalls the guest enough to trip ApplePMGR's perf-state
	// watchdog; a 256MB slice is ~5ms. Keep-scanning (no cmLegacyDone) so it re-covers
	// all RAM every ~8 ticks and catches containermanagerd's LIVE __text page whenever it
	// decompresses (the first transient exec-setup copy is not the live page).
	const chunk = 64 << 20
	start := vm.cmScanCur
	if start >= len(vm.ram) {
		start = 0
	}
	end := start + chunk
	if end > len(vm.ram) {
		end = len(vm.ram)
	}
	vm.cmScanCur = end
	if vm.cmScanCur >= len(vm.ram) {
		vm.cmScanCur = 0
	}
	off := start
	for off < end {
		i := bytes.Index(vm.ram[off:end], sig)
		if i < 0 {
			break
		}
		p := off + i + 0xc // the bl inside the signature window
		if p+4 <= len(vm.ram) && bytes.Equal(vm.ram[p:p+4], blb) {
			copy(vm.ram[p:p+4], repl)
			n++
			log.Printf("vmm: CM_LEGACY patched CM _lock_resync_fromUserPersonaAttributes persona-msgSend at ram off 0x%x (bl->mov x0,#0)", uint64(p))
		}
		off = off + i + 16
	}
	return n
}

func (vm *VM) scanForSurfaces() {
	const pg = 0x4000
	npix := 640 * 1136 * 4 // ~2.9MB screen-sized target
	log.Printf("vmm: SCANFB sweeping %d MB of DRAM for image-like surfaces (screen=%d bytes)...", len(vm.ram)/(1<<20), npix)
	type run struct{ start, end uint64 }
	var runs []run
	inRun := false
	var rs uint64
	for off := uint64(0); off+pg <= uint64(len(vm.ram)); off += pg {
		// sample the page: nonzero density + distinct-byte count
		var nz, hist [256]int
		_ = nz
		nzCount := 0
		distinct := 0
		var seen [256]bool
		for i := 0; i < pg; i += 16 { // sample every 16th byte
			b := vm.ram[off+uint64(i)]
			if b != 0 {
				nzCount++
			}
			hist[b]++
			if !seen[b] {
				seen[b] = true
				distinct++
			}
		}
		samples := pg / 16
		imageLike := nzCount*100/samples > 25 && distinct > 40 // varied, mostly nonzero
		if imageLike && !inRun {
			inRun = true
			rs = off
		} else if !imageLike && inRun {
			inRun = false
			if off-rs >= uint64(pg*8) { // >=128KB run
				runs = append(runs, run{rs, off})
			}
		}
	}
	if inRun {
		runs = append(runs, run{rs, uint64(len(vm.ram))})
	}
	log.Printf("vmm: SCANFB found %d image-like runs >=128KB", len(runs))
	// For each screen-sized run, test for a 32bpp framebuffer signature: the 4th byte
	// of each pixel (X/alpha) nearly constant across the region + spatial coherence
	// (adjacent pixels similar). Dump the strongest as a 640x1136 BGRA PNG to view.
	dumped := 0
	for _, r := range runs {
		sz := r.end - r.start
		if sz < uint64(npix)/2 {
			continue
		}
		// scan for the best 640x1136 window within the run that looks like a framebuffer
		base := r.start
		// alpha-channel constancy
		var av [256]int
		coh, cohTot := 0, 0
		for i := 0; i+8 < npix && base+uint64(i)+8 < uint64(len(vm.ram)); i += 4 {
			av[vm.ram[base+uint64(i)+3]]++
			// coherence: compare pixel to next
			d := int(vm.ram[base+uint64(i)]) - int(vm.ram[base+uint64(i)+4])
			if d < 0 {
				d = -d
			}
			if d < 24 {
				coh++
			}
			cohTot++
		}
		amax := 0
		for _, c := range av {
			if c > amax {
				amax = c
			}
		}
		total := 0
		for _, c := range av {
			total += c
		}
		alphaConst := total > 0 && amax*100/total > 70
		coherent := cohTot > 0 && coh*100/cohTot > 40
		tag := ""
		if alphaConst {
			tag += " ALPHA-CONST"
		}
		if coherent {
			tag += " COHERENT"
		}
		log.Printf("vmm: SCANFB cand ipa=0x%x size=%dKB alphaConst=%d%% coherent=%d%%%s", xnuRamBase+r.start, sz/1024, amax*100/max1(total), coh*100/max1(cohTot), tag)
		if (alphaConst || coherent) && dumped < 10 {
			path := fmt.Sprintf("surf_%x.png", xnuRamBase+r.start)
			vm.dumpRegionPNG(base, 640, 1136, path)
			dumped++
		}
	}
	log.Printf("vmm: SCANFB dumped %d framebuffer-signature candidates", dumped)
}

func max1(x int) int {
	if x == 0 {
		return 1
	}
	return x
}

// dumpRegionPNG writes a w*h BGRA region at ram offset `base` as a PNG.
func (vm *VM) dumpRegionPNG(base uint64, w, h int, path string) {
	if base+uint64(w*h*4) > uint64(len(vm.ram)) {
		return
	}
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			p := base + uint64((y*w+x)*4)
			b, g, r := vm.ram[p], vm.ram[p+1], vm.ram[p+2]
			img.SetRGBA(x, y, color.RGBA{R: r, G: g, B: b, A: 255})
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return
	}
	defer f.Close()
	png.Encode(f, img)
	log.Printf("vmm: SCANFB dumped region ipa=0x%x -> %s", xnuRamBase+base, path)
}

// dumpFramebuffer reads the boot framebuffer (boot_args.Video region at DRAM
// offset xnuFramebufferOff) from guest RAM and writes it as a PNG, so we can SEE
// what the kernel's PE console painted. 32bpp; guest byte order is B,G,R,X so we
// map to RGBA. Logs the nonzero-pixel count (0 => kernel isn't drawing to it).
func (vm *VM) dumpFramebuffer(path string) {
	off := uint64(xnuFramebufferIPA - xnuRamBase)
	w, h := xnuFbWidth, xnuFbHeight
	stride := w * 4
	if off+uint64(stride*h) > uint64(len(vm.ram)) {
		log.Printf("vmm: FB dump out of range (off=0x%x need 0x%x have 0x%x)", off, uint64(stride*h), len(vm.ram))
		return
	}
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	nonzero := 0
	for y := 0; y < h; y++ {
		row := off + uint64(y*stride)
		for x := 0; x < w; x++ {
			p := row + uint64(x*4)
			b, g, r := vm.ram[p], vm.ram[p+1], vm.ram[p+2]
			if b|g|r != 0 {
				nonzero++
			}
			img.SetRGBA(x, y, color.RGBA{R: r, G: g, B: b, A: 255})
		}
	}
	f, err := os.Create(path)
	if err != nil {
		log.Printf("vmm: FB create %s: %v", path, err)
		return
	}
	defer f.Close()
	if err := png.Encode(f, img); err != nil {
		log.Printf("vmm: FB encode: %v", err)
		return
	}
	log.Printf("vmm: FB dumped to %s (%d/%d nonzero px)", path, nonzero, w*h)
}

type procEntry struct {
	pid  uint32
	name string
}

// collectProcs walks the pid hash and returns every live process's pid + p_comm
// (the same walk as findAllProcs, but returning data for the boot-screen renderer).
func (vm *VM) collectProcs(vcpu uint64) []procEntry {
	tbl, ok1 := vm.readKmem(vcpu, 0xfffffff0070ff3c0)
	mask, ok2 := vm.readKmem(vcpu, 0xfffffff0070ff3c8)
	if !ok1 || !ok2 || tbl < 0xfffffff000000000 {
		return nil
	}
	var out []procEntry
	seen := map[uint64]bool{}
	for b := uint64(0); b <= mask; b++ {
		p, _ := vm.readKmem(vcpu, tbl+b*8)
		for i := 0; i < 128 && p >= 0xfffffff200000000 && p < 0xfffffffe00000000 && !seen[p]; i++ {
			seen[p] = true
			pid, _ := vm.readKmem(vcpu, p+0x68)
			var nb []byte
			for off := uint64(0); off < 24; off += 8 {
				q, ok := vm.readKmem(vcpu, p+0x370+off)
				if !ok {
					break
				}
				stop := false
				for k := 0; k < 8; k++ {
					c := byte(q >> (uint(k) * 8))
					if c < 0x20 || c >= 0x7f {
						stop = true
						break
					}
					nb = append(nb, c)
				}
				if stop {
					break
				}
			}
			out = append(out, procEntry{uint32(pid), string(nb)})
			p, _ = vm.readKmem(vcpu, p+0xa8)
		}
	}
	return out
}

// fbPixel/fbFill/fbText draw directly into the boot framebuffer region of guest
// RAM (which the kernel leaves untouched — it's reserved and iOS doesn't use the
// legacy console). This is the VMM painting a synthetic "screen" of the live boot
// state, then dumpFramebuffer captures it to PNG.
func (vm *VM) fbPixel(x, y int, r, g, b byte) {
	if x < 0 || x >= xnuFbWidth || y < 0 || y >= xnuFbHeight {
		return
	}
	off := uint64(xnuFramebufferIPA-xnuRamBase) + uint64(y*xnuFbWidth*4+x*4)
	if off+4 > uint64(len(vm.ram)) {
		return
	}
	vm.ram[off] = b
	vm.ram[off+1] = g
	vm.ram[off+2] = r
	vm.ram[off+3] = 0xff
}

func (vm *VM) fbFill(r, g, b byte) {
	for y := 0; y < xnuFbHeight; y++ {
		for x := 0; x < xnuFbWidth; x++ {
			vm.fbPixel(x, y, r, g, b)
		}
	}
}

func (vm *VM) fbText(x, y int, s string, r, g, b byte) {
	cx := x
	for _, ch := range s {
		if ch < 0x20 || ch > 0x7e {
			ch = '?'
		}
		glyph := font8x16[ch-0x20]
		for row := 0; row < 16; row++ {
			bits := glyph[row]
			for col := 0; col < 8; col++ {
				if bits&(1<<(7-col)) != 0 {
					vm.fbPixel(cx+col, y+row, r, g, b)
				}
			}
		}
		cx += 8
	}
}

// renderBootScreen paints a verbose-boot-style status screen (kernel banner +
// live daemon fleet) into the framebuffer from real guest state, then captures
// it to PNG. This is the VMM-drawn "screen": genuine pixels reflecting the boot,
// since iOS itself can't paint without the (unemulated) display controller + GPU.
func (vm *VM) renderBootScreen(vcpu uint64) {
	procs := vm.collectProcs(vcpu)
	real, xpc := 0, 0
	var maxpid uint32
	var names []string
	for _, p := range procs {
		if p.pid < 0x10000 && p.pid > maxpid {
			maxpid = p.pid
		}
		switch p.name {
		case "xpcproxy":
			xpc++
		case "launchd", "":
		default:
			real++
			names = append(names, p.name)
		}
	}
	sort.Strings(names)
	vm.fbFill(0x0a, 0x0b, 0x14)
	for y := 0; y < 44; y++ { // header bar
		for x := 0; x < xnuFbWidth; x++ {
			vm.fbPixel(x, y, 0x18, 0x1c, 0x30)
		}
	}
	vm.fbText(14, 14, "iPhone8,4   iOS 15.8.8", 0xff, 0xff, 0xff)
	y := 64
	vm.fbText(14, y, "xnu-8020.241.44 / s8000 / A9 / Hypervisor.framework", 0x8a, 0x8a, 0xb0)
	y += 30
	if len(procs) == 0 {
		vm.fbText(14, y, "kernel booting ...", 0x6c, 0xc8, 0xff)
	} else {
		vm.fbText(14, y, fmt.Sprintf("launchd (PID 1) up  -  %d daemons running", real), 0x66, 0xff, 0x8c)
		y += 22
		vm.fbText(14, y, fmt.Sprintf("%d starting (xpcproxy)      maxpid = %d", xpc, maxpid), 0xff, 0xcc, 0x66)
		y += 30
		line := ""
		for _, n := range names {
			if len(line)+len(n)+2 > 74 {
				vm.fbText(14, y, line, 0xcc, 0xcc, 0xe0)
				y += 18
				line = ""
			}
			if line != "" {
				line += ", "
			}
			line += n
		}
		if line != "" {
			vm.fbText(14, y, line, 0xcc, 0xcc, 0xe0)
		}
	}
	vm.fbText(14, xnuFbHeight-28, fmt.Sprintf("EIDOLON VMM  -  t=%ds", int(time.Since(vm.bootTime).Seconds())), 0x55, 0x55, 0x70)
	out := os.Getenv("VMM_XNU_FBOUT")
	if out == "" {
		out = "vmfb.png"
	}
	vm.dumpFramebuffer(out)
}

// recentKlog returns roughly the last n bytes of the guest kernel message buffer
// (the same ring the serial console prints), handling ring wrap. This is iOS's
// REAL kernel log output — what a device shows on-screen during a verbose (-v) boot.
func (vm *VM) recentKlog(vcpu uint64, n int) string {
	mbp, ok := vm.readKmem(vcpu, 0xfffffff0077ff498)
	if !ok || mbp < 0xfffffff000000000 {
		return ""
	}
	q0, _ := vm.readKmem(vcpu, mbp)
	q8, _ := vm.readKmem(vcpu, mbp+8)
	bufc, ok2 := vm.readKmem(vcpu, mbp+0x10)
	size := uint32(q0 >> 32)
	bufx := uint32(q8 & 0xffffffff)
	if !ok2 || bufc < 0xfffffff000000000 || size == 0 || size > 0x800000 || bufx > size {
		return ""
	}
	cnt := uint32(n)
	if cnt > size {
		cnt = size
	}
	start := (bufx + size - cnt) % size
	raw := make([]byte, 0, cnt)
	for a := start; a != bufx; a = (a + 1) % size {
		q, okr := vm.readKmem(vcpu, bufc+uint64(a&^7))
		if !okr {
			break
		}
		c := byte(q >> (uint(a&7) * 8))
		if c == '\n' || (c >= 0x20 && c < 0x7f) {
			raw = append(raw, c)
		} else if c == 0 {
			continue
		} else {
			raw = append(raw, ' ')
		}
	}
	return string(raw)
}

// renderVerboseScreen rasterizes the guest's real kernel log to the framebuffer as
// white-on-black text — a faithful reproduction of iOS's verbose (-v) boot screen.
// iOS 15's kernel no longer draws its own framebuffer console, so the VMM does the
// rasterization here from iOS's actual log content.
func (vm *VM) renderVerboseScreen(vcpu uint64) {
	txt := vm.recentKlog(vcpu, 62*95)
	vm.fbFill(0, 0, 0)
	lines := strings.Split(txt, "\n")
	const maxLines = 62
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	y := 10
	for _, ln := range lines {
		if len(ln) > 95 {
			ln = ln[:95]
		}
		vm.fbText(4, y, ln, 0xd0, 0xd0, 0xd0)
		y += 18
		if y > xnuFbHeight-16 {
			break
		}
	}
	out := os.Getenv("VMM_XNU_FBOUT")
	if out == "" {
		out = "verbose.png"
	}
	vm.dumpFramebuffer(out)
}

// dumpKernelLog reads XNU's message-buffer ring (msgbufp @0xfffffff0077ff498 ->
// struct {u32 magic; u32 size@+4; u32 bufx@+8(write idx); ...; char* bufc@+0x10})
// and prints the most recent ~14KB of kernel + driver IOLog output. This is our
// eyes for the whole display/GPU climb — the ADBE/IOMFB driver's own messages.
// klogPrev suppresses re-printing unchanged tails.
func (vm *VM) dumpKernelLog(vcpu uint64) {
	mbp, ok := vm.readKmem(vcpu, 0xfffffff0077ff498)
	if !ok || mbp < 0xfffffff000000000 {
		return
	}
	q0, _ := vm.readKmem(vcpu, mbp)   // magic | size<<32
	q8, _ := vm.readKmem(vcpu, mbp+8) // bufx | bufr<<32
	bufc, ok2 := vm.readKmem(vcpu, mbp+0x10)
	size := uint32(q0 >> 32)
	bufx := uint32(q8 & 0xffffffff)
	if !ok2 || bufc < 0xfffffff000000000 || size == 0 || size > 0x800000 || bufx > size {
		return
	}
	// Track the write index and emit every NEW byte since last time (gapless).
	last := vm.klogBufx
	if !vm.klogInit {
		vm.klogInit = true
		if bufx > 8192 { // first call: include a little recent context
			last = bufx - 8192
		} else {
			last = 0
		}
	}
	if bufx == last {
		return
	}
	var raw []byte
	cachedAddr := ^uint64(0)
	var cachedWord uint64
	for a := last; a != bufx; a = (a + 1) % size {
		wa := bufc + uint64(a&^7)
		if wa != cachedAddr {
			q, okr := vm.readKmem(vcpu, wa)
			if !okr {
				break
			}
			cachedWord, cachedAddr = q, wa
		}
		raw = append(raw, byte(cachedWord>>(uint(a&7)*8)))
		if len(raw) > 300000 { // safety: don't run away if index math is off
			break
		}
	}
	vm.klogBufx = bufx
	// stream bytes through a persistent line buffer so lines split across dumps stay intact
	for _, b := range raw {
		if b == '\n' {
			if s := strings.TrimRight(string(vm.klogCur), " \t\r"); s != "" {
				log.Printf("vmm: KLOG| %s", s)
			}
			vm.klogCur = vm.klogCur[:0]
		} else if b >= 0x20 && b < 0x7f {
			vm.klogCur = append(vm.klogCur, b)
		}
	}
}

// dumpUserArgv resolves a task's user page tables (task+0x28=map, +0x40=pmap,
// pmap+0x8=ttep = the user TTBR0 base) and scans the proc struct for user-space
// pointers, dumping what each points to as ASCII. For a stuck xpcproxy this
// surfaces its argv — argv[1] is the target daemon's job label — so the 26 stuck
// daemons can be NAMED. Calibration pass: identifies which proc field is
// user_stack / the arg area from the real data.
func (vm *VM) dumpUserArgv(vcpu, task uint64, label string) {
	san := func(b []byte) string {
		out := make([]byte, 0, len(b))
		for _, c := range b {
			if c >= 0x20 && c < 0x7f {
				out = append(out, c)
			} else if c == 0 {
				out = append(out, '.')
			} else {
				out = append(out, '?')
			}
		}
		return string(out)
	}
	mapp, _ := vm.readKmem(vcpu, task+0x28)
	pmap, _ := vm.readKmem(vcpu, mapp+0x40)
	tte, _ := vm.readKmem(vcpu, pmap+0x0)
	ttep, _ := vm.readKmem(vcpu, pmap+0x8)
	proc, _ := vm.readKmem(vcpu, task+0x378)
	log.Printf("vmm: ARGV[%s] map=0x%x pmap=0x%x tte=0x%x ttep=0x%x proc=0x%x", label, mapp, pmap, tte, ttep, proc)
	_ = san
	if ttep == 0 || ttep < xnuRamBase {
		log.Printf("vmm: ARGV[%s] ttep unusable (0x%x)", label, ttep)
		return
	}
	stackTop, _ := vm.readKmem(vcpu, proc+0x348) // user_stack (found via calibration)
	if stackTop < 0x100000000 {
		log.Printf("vmm: ARGV[%s] no user_stack at proc+0x348 (0x%x)", label, stackTop)
		return
	}
	// argv/envp/apple[] strings sit at the very top of the user stack. Read the top
	// two pages via the user TTBR0 and extract null-terminated ASCII runs; the
	// daemon's job label (a path or com.apple.*) is among them.
	var strs []string
	cur := []byte{}
	pages := 0
	base := (stackTop - 0x10000) &^ uint64(0x3fff) // scan the top 4 pages
	for pg := base; pg < stackTop; pg += 0x4000 {
		pa, ok := vm.xnuTranslateUser(ttep, pg)
		if !ok || pa < xnuRamBase || pa-xnuRamBase+0x4000 > uint64(len(vm.ram)) {
			continue
		}
		pages++
		page := vm.ram[pa-xnuRamBase : pa-xnuRamBase+0x4000]
		for _, c := range page {
			if c >= 0x20 && c < 0x7f {
				cur = append(cur, c)
			} else {
				if len(cur) >= 3 {
					strs = append(strs, string(cur))
				}
				cur = cur[:0]
			}
		}
	}
	if len(cur) >= 3 {
		strs = append(strs, string(cur))
	}
	// prefer the identity-bearing strings, else show the first several raw.
	var keep []string
	for _, s := range strs {
		if strings.Contains(s, "com.apple") || strings.Contains(s, "SERVICE_NAME") || strings.Contains(s, "executable_path") || strings.Contains(s, "libexec") || strings.Contains(s, "/usr/") || strings.Contains(s, "/System/") {
			keep = append(keep, s)
		}
	}
	if len(keep) == 0 {
		keep = strs // no identity strings — dump everything we found
	}
	if len(keep) > 24 {
		keep = keep[:24]
	}
	log.Printf("vmm: ARGV[%s] stackTop=0x%x pages=%d nstr=%d :: %s", label, stackTop, pages, len(strs), strings.Join(keep, " | "))
}

// checkPersonas walks the kernel persona list to see whether ANY personas exist.
// Offsets RE'd from _persona_lookup (0xfffffff0075998f0): the list head is the
// global @0xfffffff007880ad8; each persona has magic 0x0aa55aa0 @+0x4, id @+0x8,
// and next-link @+0x128. containermanagerd crash-loops fetching persona attributes
// (voucher_get_current_persona/kpersona_info), so an EMPTY list confirms the
// persona/user-identity subsystem was never provisioned in this boot — the root of
// the container-upcall wall.
func (vm *VM) checkPersonas(vcpu, launchdProc uint64) {
	head, ok := vm.readKmem(vcpu, 0xfffffff007880ad8)
	if !ok {
		log.Printf("vmm: PERSONA list head @0xfffffff007880ad8 unreadable")
		return
	}
	log.Printf("vmm: PERSONA list head = 0x%x", head)
	if head == 0 || head < 0xfffffff200000000 || head >= 0xfffffffe00000000 {
		log.Printf("vmm: PERSONA *** LIST IS EMPTY *** — no personas exist; persona subsystem NOT provisioned (root of the daemon wall)")
		if os.Getenv("VMM_XNU_INJECT_PERSONA") != "" {
			vm.injectPersona(vcpu, launchdProc)
		}
		return
	}
	cur := head
	n := 0
	for cur >= 0xfffffff200000000 && cur < 0xfffffffe00000000 && n < 128 {
		v0, _ := vm.readKmem(vcpu, cur)     // low32=refcount, high32=magic(+0x4)
		v8, _ := vm.readKmem(vcpu, cur+0x8) // low32=id
		magic := uint32(v0 >> 32)
		id := uint32(v8)
		log.Printf("vmm: PERSONA[%d] @0x%x id=%d magic=0x%x%s", n, cur, id, magic, map[bool]string{true: "", false: " (BAD MAGIC)"}[magic == 0x0aa55aa0])
		nxt, _ := vm.readKmem(vcpu, cur+0x128)
		if nxt == cur {
			break
		}
		cur = nxt
		n++
	}
	log.Printf("vmm: PERSONA count=%d", n)
}

// injectPersona crafts a minimal-but-valid persona in a zeroed corner of the
// kernelcache __DATA (mapped RW, persistent) and links it into the empty persona
// list, so containermanagerd's persona-attribute fetch succeeds and it stops
// crash-looping — unsticking the Sandbox container upcalls (route A). Fields per
// the layout RE'd from _current_persona_get: refcount@+0x0, magic@+0x4, id@+0x8,
// cred@+0x118 (must be a genuine zone-7 ro kauth_cred — we borrow proc0's real cred
// at proc_ro+0x20, uid 0, permanent), next@+0x128, lock@+0x140.
// VMM_XNU_INJECT_PERSONA_VA/ID override the defaults.
func (vm *VM) injectPersona(vcpu, launchdProc uint64) {
	if launchdProc < 0xfffffff007004000 || launchdProc >= 0xfffffffe00000000 { // proc0 is in __DATA
		log.Printf("vmm: PERSONA inject: no proc (0x%x) for a cred; abort", launchdProc)
		return
	}
	// proc+0x20 is p_proc_ro (the read-only proc struct, zalloc zone id 5) — NOT the
	// cred. The real kauth_cred is proc_ro+0x20 (RE'd from proc_ucred @0x759d2cc:
	// `ldr x2,[x0,#0x20]; ...; ldr x0,[x2,#0x20]; ret`). persona_get_cred's validator
	// (0x756da60) requires the cred be in zone id 7 (the read-only cred zone) and
	// panics `zone_require_ro ... expected proc_ro` otherwise — which is exactly what
	// happened when we mistakenly stored the zone-5 proc_ro pointer as pna_cred.
	procRo, _ := vm.readKmem(vcpu, launchdProc+0x20) // proc->p_proc_ro (zone 5)
	if procRo < 0xfffffff200000000 || procRo >= 0xfffffffe00000000 {
		log.Printf("vmm: PERSONA inject: p_proc_ro @proc+0x20 = 0x%x invalid; abort", procRo)
		return
	}
	cred, _ := vm.readKmem(vcpu, procRo+0x20) // proc_ro->p_ucred (the real zone-7 cred)
	if cred < 0xfffffff200000000 || cred >= 0xfffffffe00000000 {
		log.Printf("vmm: PERSONA inject: real cred @proc_ro+0x20 = 0x%x invalid; abort", cred)
		return
	}
	// Pre-flight the exact invariant the kernel validator (0x756da60) checks before
	// kauth_cred_ref: cred->[0] is the ref-holder companion, and refHolder->[0x10]
	// must point back at the cred. If this holds we have a genuine ro-cred that will
	// pass zone_require_ro + the self-reference check (no more panic-by-guess).
	refHolder, _ := vm.readKmem(vcpu, cred)
	if back, _ := vm.readKmem(vcpu, refHolder+0x10); back != cred {
		log.Printf("vmm: PERSONA inject: cred 0x%x failed self-ref check (refHolder 0x%x ->+0x10 = 0x%x, want cred); abort", cred, refHolder, back)
		return
	}
	log.Printf("vmm: PERSONA inject: real cred = 0x%x (proc_ro 0x%x, refHolder 0x%x, self-ref OK)", cred, procRo, refHolder)
	// Dump the cred's leading fields to locate cr_uid/cr_ruid/cr_gid: the persona
	// leave/drop path (0x759a468) does chgproccnt([pna_cred+0x18], -1), which panics
	// "chgproccnt: lost user" when that uid has no uidinfo. We need to know the uid.
	{
		var cf [8]uint64
		for i := range cf {
			cf[i], _ = vm.readKmem(vcpu, cred+uint64(i)*8)
		}
		log.Printf("vmm: PERSONA inject: cred+0x00..0x38 = %#x %#x %#x %#x %#x %#x %#x %#x (uid@+0x18 => %d/%d)",
			cf[0], cf[1], cf[2], cf[3], cf[4], cf[5], cf[6], cf[7], uint32(cf[3]), uint32(cf[3]>>32))
	}
	// Find genuinely-unused scratch: scan kernelcache __DATA for the LONGEST run of
	// zeros AT RUNTIME (a bss buffer the kernel initialized nothing into), and use
	// its middle so we don't touch adjacent live globals. A hardcoded file-zero VA
	// is unsafe — some become queue-heads/locks at boot.
	scratch := uint64(0)
	{
		var runStart, runLen, best, bestLen uint64
		for va := uint64(0xfffffff0077e0000); va < 0xfffffff007810000; va += 8 {
			if v, ok := vm.readKmem(vcpu, va); ok && v == 0 {
				if runLen == 0 {
					runStart = va
				}
				runLen += 8
				if runLen > bestLen {
					best, bestLen = runStart, runLen
				}
			} else {
				runLen = 0
			}
		}
		if bestLen < 0x1200 {
			log.Printf("vmm: PERSONA inject: no zeroed scratch >=0x1200 (best 0x%x @0x%x); abort", bestLen, best)
			return
		}
		scratch = (best + 0x40) &^ uint64(0xf) // near the run start; room for 8 personas
		log.Printf("vmm: PERSONA inject: scratch region 0x%x (largest zero run 0x%x @0x%x)", scratch, bestLen, best)
	}
	if s := os.Getenv("VMM_XNU_INJECT_PERSONA_VA"); s != "" {
		if v, err := strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 64); err == nil {
			scratch = v
		}
	}
	// Create ONE persona PER TYPE (1..8): iOS daemons — including launchd — look up
	// personas BY TYPE via kpersona_find/persona_find_by_type (type @persona+0xc,
	// RE'd from persona_find_by_type), e.g. "kpersona_find type 6". A type-0 persona
	// never matches, which is why the earlier single type-0 injection did nothing.
	// Chain via next@+0x128; list head -> first.
	stride := uint64(0x200)
	need := stride * 8
	base := scratch &^ uint64(0xf)
	for o := uint64(0); o < need; o += 8 { // whole span must be unused
		if v, _ := vm.readKmem(vcpu, base+o); v != 0 {
			log.Printf("vmm: PERSONA inject: span 0x%x+0x%x not zeroed (0x%x); abort", base, o, v)
			return
		}
	}
	// pna_lock @+0x140 MUST be an initialized lck_mtx — persona_find_by_type locks
	// each persona as it walks; a ZEROED mutex spins forever on its interlock (the
	// launchd hang, diagnosed via thread-unwind: RUN state in lck_mtx_lock). Copy the
	// live all_personas_lock (@0x7850fa8, a real initialized mutex, unlocked pre-userspace).
	lk0, _ := vm.readKmem(vcpu, 0xfffffff007850fa8)
	lk1, _ := vm.readKmem(vcpu, 0xfffffff007850fb0)
	log.Printf("vmm: PERSONA inject: lck_mtx template = 0x%x 0x%x (from all_personas_lock)", lk0, lk1)
	var first, prev uint64
	n := 0
	for t := uint64(1); t <= 8; t++ {
		pa := base + (t-1)*stride
		vm.writeKmem(vcpu, pa+0x0, 0x1000, 4)       // refcount (pinned high, never freed)
		vm.writeKmem(vcpu, pa+0x4, 0x0aa55aa0, 4)   // PERSONA_MAGIC (== persona_init_end)
		vm.writeKmem(vcpu, pa+0x8, 501+(t-1)*10, 4) // valid id (g_next_persona_id scheme: 501,511,..)
		vm.writeKmem(vcpu, pa+0xc, t, 4)            // TYPE (the field daemons match on)
		vm.writeKmem(vcpu, pa+0x118, cred, 8)       // cred (uid 0, stable)
		vm.writeKmem(vcpu, pa+0x140, lk0, 8)        // pna_lock: initialized lck_mtx (copied)
		vm.writeKmem(vcpu, pa+0x148, lk1, 8)
		vm.writeKmemBuf(vcpu, pa+0x10, []byte(fmt.Sprintf("persona%d\x00", t))) // pna_login @0x10 (RE'd; alloc strlcpy's here)
		if first == 0 {
			first = pa
		}
		if prev != 0 {
			vm.writeKmem(vcpu, prev+0x128, pa, 8) // prev.next = pa
		}
		prev = pa
		n++
	}
	if !vm.writeKmem(vcpu, 0xfffffff007880ad8, first, 8) { // all_personas list head -> first
		log.Printf("vmm: PERSONA inject: failed to set list head")
		return
	}
	// keep the subsystem invariants consistent (persona_alloc maintains these):
	vm.writeKmem(vcpu, 0xfffffff007880acc, uint64(n), 4)        // g_total_personas = n
	vm.writeKmem(vcpu, 0xfffffff007880ad0, 501+uint64(n)*10, 4) // g_next_persona_id past ours
	vm.personaBase, vm.personaN, vm.personaStride, vm.personaCred = base, uint64(n), stride, cred
	log.Printf("vmm: PERSONA *** INJECTED %d personas (types 1-8, ids 501+) *** head=0x%x cred=0x%x g_total=%d", n, first, cred, n)
}

// dumpExitReason reads a crashing daemon's kernel exit reason (os_reason) for the
// EXACT abort message — needed to craft the right persona. Corpses persist here
// (ReportCrash isn't running), so a zombie containermanagerd/tccd in the pid-hash
// still has p_exit_reason set. Candidate proc offsets (from os_reason_free
// callers): 0x320 (top), 0x530, 0x1f8. Dumps the os_reason + its kcdata as ASCII.
func (vm *VM) dumpExitReason(vcpu, proc uint64, name string) {
	for _, off := range []uint64{0x320, 0x530, 0x1f8} {
		reason, _ := vm.readKmem(vcpu, proc+off)
		if reason < 0xfffffff200000000 || reason >= 0xfffffffe00000000 {
			continue
		}
		var words []string
		var kcd uint64
		for o := uint64(0); o < 0x40; o += 8 {
			v, _ := vm.readKmem(vcpu, reason+o)
			tag := ""
			if v >= 0xfffffff200000000 && v < 0xfffffffe00000000 {
				tag = "H"
				if kcd == 0 {
					kcd = v
				}
			}
			words = append(words, fmt.Sprintf("+%x=%x%s", o, v, tag))
		}
		log.Printf("vmm: EXITREASON[%s] proc=0x%x @+0x%x reason=0x%x :: %s", name, proc, off, reason, strings.Join(words, " "))
		if kcd != 0 {
			var b []byte
			for o := uint64(0); o < 0x260; o += 8 {
				v, ok := vm.readKmem(vcpu, kcd+o)
				if !ok {
					break
				}
				for k := 0; k < 8; k++ {
					if c := byte(v >> (uint(k) * 8)); c >= 0x20 && c < 0x7f {
						b = append(b, c)
					} else {
						b = append(b, '.')
					}
				}
			}
			log.Printf("vmm: EXITREASON[%s] kcd=0x%x ascii: %s", name, kcd, string(b))
		}
	}
}

// grabAscii reads `n` bytes at addr and returns the printable-ASCII runs (>=6 chars)
// found there AND one level down through any kernel-heap pointer it contains — enough
// to surface an os_reason's abort string wherever the exact struct layout puts it.
func (vm *VM) grabAscii(vcpu, addr, n uint64) string {
	inR := func(p uint64) bool { return p >= 0xfffffff200000000 && p < 0xfffffffe00000000 }
	var out []string
	scan := func(base uint64) {
		var buf []byte
		for o := uint64(0); o < n; o += 8 {
			v, ok := vm.readKmem(vcpu, base+o)
			if !ok {
				break
			}
			for k := 0; k < 8; k++ {
				buf = append(buf, byte(v>>(uint(k)*8)))
			}
		}
		run := []byte{}
		for _, c := range buf {
			if c >= 0x20 && c < 0x7f {
				run = append(run, c)
			} else {
				if len(run) >= 6 {
					out = append(out, string(run))
				}
				run = run[:0]
			}
		}
		if len(run) >= 6 {
			out = append(out, string(run))
		}
	}
	scan(addr)
	// follow one level of pointers (os_reason -> kcdata buffer -> string)
	for o := uint64(0); o < 0x60; o += 8 {
		if v, ok := vm.readKmem(vcpu, addr+o); ok && inR(v) {
			scan(v)
		}
	}
	return strings.Join(out, " | ")
}

// scanExitReasons hunts the crash-looping daemons directly: walk the pidhash and for
// any tccd/containermanagerd, dump readable ASCII reachable from its proc's exit-reason
// candidate fields. Called every ~1.2s (vs findAllProcs' 15s) so it actually catches a
// zombie's abort message — the definitive signal for WHY these daemons crash. Gated by
// VMM_XNU_CRASHSCAN.
func (vm *VM) scanExitReasons(vcpu uint64) {
	if vm.crashDumped == nil {
		vm.crashDumped = map[uint32]bool{}
	}
	tbl, ok1 := vm.readKmem(vcpu, 0xfffffff0070ff3c0)
	mask, ok2 := vm.readKmem(vcpu, 0xfffffff0070ff3c8)
	if !ok1 || !ok2 || tbl < 0xfffffff000000000 {
		return
	}
	inR := func(p uint64) bool { return p >= 0xfffffff200000000 && p < 0xfffffffe00000000 }
	seen := map[uint64]bool{}
	for b := uint64(0); b <= mask && b < 4096; b++ {
		p, _ := vm.readKmem(vcpu, tbl+b*8)
		for i := 0; i < 128 && inR(p) && !seen[p]; i++ {
			seen[p] = true
			var nb []byte
			for off := uint64(0); off < 24; off += 8 {
				q, _ := vm.readKmem(vcpu, p+0x370+off)
				for k := 0; k < 8; k++ {
					nb = append(nb, byte(q>>(uint(k)*8)))
				}
			}
			name := ""
			for _, c := range nb {
				if c >= 0x20 && c < 0x7f {
					name += string(c)
				} else {
					break
				}
			}
			if name == "tccd" || name == "containermanagerd" {
				pid, _ := vm.readKmem(vcpu, p+0x68)
				if !vm.crashDumped[uint32(pid)] {
					// scan the whole proc's back half for anything with an os_reason
					// (its abort string). Fire once we find readable text.
					for off := uint64(0x1f0); off <= 0x620; off += 8 {
						v, _ := vm.readKmem(vcpu, p+off)
						if !inR(v) {
							continue
						}
						if s := vm.grabAscii(vcpu, v, 0x180); len(s) >= 12 {
							log.Printf("vmm: CRASHSCAN %s[%d] proc+0x%x->0x%x :: %s", name, uint32(pid), off, v, s)
							vm.crashDumped[uint32(pid)] = true
							break
						}
					}
				}
			}
			p, _ = vm.readKmem(vcpu, p+0xa8)
		}
	}
}

// findAllProcs walks every pid-hash bucket and reports pid + p_comm/p_name
// (proc+0x370, from proc_name's `add x1,x0,#0x370`) for every live process, so
// the userspace population is legible: a healthy daemon fleet shows many
// distinct names (notifyd/configd/syslogd/UserEventAgent/...) that PERSIST
// across snapshots, whereas a crash-loop shows launchd alone (or one name)
// with a max-pid that climbs every snapshot. Gated by VMM_XNU_PROCS.
func (vm *VM) findAllProcs(vcpu uint64) {
	tbl, ok1 := vm.readKmem(vcpu, 0xfffffff0070ff3c0)  // pidhashtbl
	mask, ok2 := vm.readKmem(vcpu, 0xfffffff0070ff3c8) // pidhash mask
	if !ok1 || !ok2 || tbl < 0xfffffff000000000 {
		log.Printf("vmm: PROCS pidhashtbl=0x%x mask=0x%x unreadable", tbl, mask)
		return
	}
	type pinfo struct {
		pid  uint32
		name string
		task uint64
		ppid uint32
	}
	var procs []pinfo
	var launchdProc uint64 // pid 1's proc — its cred is a real userspace root cred
	seen := map[uint64]bool{}
	inRange := func(p uint64) bool { return p >= 0xfffffff200000000 && p < 0xfffffffe00000000 }
	for b := uint64(0); b <= mask; b++ {
		p, _ := vm.readKmem(vcpu, tbl+b*8)
		for i := 0; i < 128 && inRange(p) && !seen[p]; i++ {
			seen[p] = true
			pid, _ := vm.readKmem(vcpu, p+0x68)
			ppid, _ := vm.readKmem(vcpu, p+0x60) // p_ppid sits just before p_pid
			var nb []byte
			for off := uint64(0); off < 32; off += 8 {
				q, ok := vm.readKmem(vcpu, p+0x370+off)
				if !ok {
					break
				}
				for k := 0; k < 8; k++ {
					nb = append(nb, byte(q>>(uint(k)*8)))
				}
			}
			clean := make([]byte, 0, len(nb))
			for _, c := range nb {
				if c >= 0x20 && c < 0x7f {
					clean = append(clean, c)
				} else {
					break
				}
			}
			if nm := string(clean); (nm == "containermanagerd" || nm == "tccd" || nm == "datamigrator") && os.Getenv("VMM_XNU_EXITREASON") != "" {
				vm.dumpExitReason(vcpu, p, nm) // catch a zombie's abort message (datamigrator: FrontBoard check-in blocker)
			}
			if uint32(pid) == 1 && string(clean) == "launchd" {
				launchdProc = p
			}
			task, _ := vm.readKmem(vcpu, p+0x10)
			procs = append(procs, pinfo{uint32(pid), string(clean), task, uint32(ppid)})
			p, _ = vm.readKmem(vcpu, p+0xa8) // p_hash link
		}
	}
	sort.Slice(procs, func(i, j int) bool { return procs[i].pid < procs[j].pid })
	nameCount := map[string]int{}
	maxpid := uint32(0)
	for _, pr := range procs {
		nameCount[pr.name]++
		if pr.pid < 0x10000 && pr.pid > maxpid {
			maxpid = pr.pid
		}
	}
	log.Printf("vmm: PROCS %d live processes, maxpid=%d:", len(procs), maxpid)
	for _, pr := range procs {
		log.Printf("vmm: PROCS   pid=%-4d ppid=%-4d name=%-24q task=0x%x", pr.pid, pr.ppid, pr.name, pr.task)
	}
	real := 0
	var realNames []string
	for nm, c := range nameCount {
		if nm != "xpcproxy" && nm != "launchd" && nm != "" {
			real++
			realNames = append(realNames, nm)
		}
		if c > 1 {
			log.Printf("vmm: PROCS   *** %q appears %dx live", nm, c)
		}
	}
	sort.Strings(realNames)
	log.Printf("vmm: PROCS-SUM real-daemons=%d xpcproxy=%d live=%d maxpid=%d :: %s", real, nameCount["xpcproxy"], len(procs), maxpid, strings.Join(realNames, " "))
	// Once the fleet is up, check the kernel persona list: containermanagerd
	// crash-loops fetching persona attributes; if the list is EMPTY the persona
	// subsystem was never provisioned (the root of the whole daemon wall).
	if !vm.personaChecked {
		// Prefer launchd (pid 1) as the persona cred source: it is a genuine USERSPACE
		// root cred (real audit session + platform MAC label), whereas proc0's cred is
		// the KERNEL cred — and daemons that adopt a persona derive their identity from
		// that base cred. Security daemons (tccd/containermanagerd) abort when handed a
		// kernel-derived cred, so we wait for pid 1 (which exists long before the first
		// kpersona_find at daemon-spawn time) and borrow its cred. Fall back to kernproc
		// only if pid 1 somehow isn't in the hash yet.
		src, srcName := launchdProc, "launchd(pid1)"
		if src == 0 {
			kp, ok := vm.readKmem(vcpu, 0xfffffff00712e978)
			if !ok || kp < 0xfffffff007004000 || kp >= 0xfffffffe00000000 {
				kp = 0xfffffff00712e978
			}
			src, srcName = kp, "kernproc"
		}
		if cred, _ := vm.readKmem(vcpu, src+0x20); cred >= 0xfffffff200000000 && cred < 0xfffffffe00000000 {
			vm.personaChecked = true
			log.Printf("vmm: PERSONA trigger: cred source = %s proc 0x%x", srcName, src)
			vm.checkPersonas(vcpu, src)
		}
	}
	// CRED UPGRADE: injection fires before pid 1 is fully exec'd, so the personas start
	// with proc0's KERNEL cred. Once launchd (pid 1) is up with a real userspace root
	// cred (proc_ro+0x20), rewrite every persona's pna_cred (+0x118) to it. The
	// crash-looping daemons re-adopt on each respawn, so they pick up the upgraded cred.
	// Gated by VMM_XNU_INJECT_PERSONA (same as the injection itself).
	if vm.personaChecked && !vm.personaCredUpg && vm.personaBase != 0 && launchdProc != 0 && os.Getenv("VMM_XNU_INJECT_PERSONA") != "" {
		procRo, _ := vm.readKmem(vcpu, launchdProc+0x20)
		var lcred uint64
		if procRo >= 0xfffffff200000000 && procRo < 0xfffffffe00000000 {
			lcred, _ = vm.readKmem(vcpu, procRo+0x20)
		}
		if lcred >= 0xfffffff200000000 && lcred < 0xfffffffe00000000 && lcred != vm.personaCred {
			// verify it's a genuine ro-cred (same self-ref invariant as injection)
			rh, _ := vm.readKmem(vcpu, lcred)
			if back, _ := vm.readKmem(vcpu, rh+0x10); back == lcred {
				lu, _ := vm.readKmem(vcpu, lcred+0x18)
				for t := uint64(0); t < vm.personaN; t++ {
					vm.writeKmem(vcpu, vm.personaBase+t*vm.personaStride+0x118, lcred, 8)
				}
				vm.personaCredUpg = true
				log.Printf("vmm: PERSONA *** CRED UPGRADED *** %d personas: pna_cred 0x%x -> launchd 0x%x (uid=%d, proc0 was 0x%x)", vm.personaN, vm.personaCred, lcred, uint32(lu), vm.personaCred)
				vm.personaCred = lcred
			}
		}
	}
	// After the fleet stabilizes (plateau, ~100s in), dump WHERE launchd + a
	// sample of the stuck xpcproxy are blocked — tells launchd-wedged (TH_RUN
	// spinning) from a healthy launchd waiting in kevent while daemons wait on it.
	if os.Getenv("VMM_XNU_BLOCKED") != "" && !vm.blockedDumped && time.Since(vm.bootTime) > 100*time.Second && (nameCount["xpcproxy"] >= 2 || real == 0 || nameCount["SpringBoard"] >= 1) {
		vm.blockedDumped = true
		// DIAG: realhost.special[25] = HOST_CONTAINERMANAGERD_PORT (stored @realhost+0x10+25*8
		// = 0x780d5c8). Dump the ipc_port to see if it's dead/mis-wired or has queued-but-
		// unreceived messages (delivery-not-received). ip_messages@+0 (mqueue), then port
		// fields (ip_receiver/ip_kobject) further in.
		if sp25, ok := vm.readKmem(vcpu, 0xfffffff00780d5c8); ok {
			log.Printf("vmm: CMPORT realhost.special[25]=0x%x", sp25)
			if sp25 >= 0xfffffff000000000 {
				for off := uint64(0); off <= 0x90; off += 8 {
					v, _ := vm.readKmem(vcpu, sp25+off)
					log.Printf("vmm: CMPORT  port+0x%02x = 0x%016x", off, v)
				}
			}
		}
		nx, ctrl, nl := 0, 0, 0
		for _, pr := range procs {
			if pr.name == "xpcproxy" && nx < 8 {
				// The KEY probe: what object/port is each stuck xpcproxy blocked on?
				// waitev(+88) identical across all -> a single common blocker.
				nx++
				vm.dumpBlockedThreads(vcpu, pr.task, fmt.Sprintf("xpc.%d", pr.pid))
			} else if pr.name == "launchd" && nl < 2 {
				// both launchds (pid1 + the anomalous pid34): wedged vs idle-waiting.
				nl++
				vm.dumpBlockedThreads(vcpu, pr.task, fmt.Sprintf("launchd.%d", pr.pid))
			} else if strings.HasPrefix(pr.name, "containermanager") || pr.name == "SpringBoard" || pr.name == "backboardd" || pr.name == "keybagd" {
				// containermanagerd / SpringBoard / backboardd: at the render stage (waiting
				// on GPU/display) or stuck earlier? keybagd hosts com.apple.mobile.usermanagerd.xpc
				// — containermanagerd's _lock_resync sync-XPCs it for persona attributes and hangs,
				// so unwind keybagd's threads to see why its UserManager handler doesn't reply.
				vm.dumpBlockedThreads(vcpu, pr.task, fmt.Sprintf("GFX.%s.%d", pr.name, pr.pid))
			} else if pr.name != "xpcproxy" && pr.name != "launchd" && pr.name != "" && ctrl < 1 {
				// control: a KNOWN running daemon, for a healthy-thread baseline.
				ctrl++
				vm.dumpBlockedThreads(vcpu, pr.task, fmt.Sprintf("ctl.%s", pr.name))
			}
		}
	}
	// LATEDUMP: after VMM_CFPREFS_BYPASS unblocked backboardd/SpringBoard, they stay alive and
	// no longer register as "blocked", so the dump above never fires for them. Dump the FULL thread
	// backtraces of SpringBoard + backboardd (+ containermanagerd) once, LATE (t>220s), to pin the next
	// blocker toward home-screen pixels (scene arbitration? render/GPU wait? checkin handshake?).
	lateT := 220 * time.Second
	if v, err := strconv.Atoi(os.Getenv("VMM_XNU_LATEDUMP_T")); err == nil && v > 0 {
		lateT = time.Duration(v) * time.Second
	}
	if os.Getenv("VMM_XNU_LATEDUMP") != "" && !vm.lateDumped && time.Since(vm.bootTime) > lateT {
		vm.lateDumped = true
		extra := map[string]bool{}
		for _, n := range strings.Split(os.Getenv("VMM_XNU_LATEDUMP_EXTRA"), ",") { // e.g. "mediaserverd,mediaremoted"
			if n = strings.TrimSpace(n); n != "" {
				extra[n] = true
			}
		}
		for _, pr := range procs {
			if pr.name == "SpringBoard" || pr.name == "backboardd" || strings.HasPrefix(pr.name, "containermanager") || pr.name == "lsd" || extra[pr.name] {
				log.Printf("vmm: LATEDUMP %s pid=%d — full thread backtraces", pr.name, pr.pid)
				vm.dumpAllTaskThreads(vcpu, pr.task, fmt.Sprintf("LATE.%s.%d", pr.name, pr.pid))
			}
		}
	}
}

func (vm *VM) findProc1(vcpu uint64) {
	tbl, ok1 := vm.readKmem(vcpu, 0xfffffff0070ff3c0)
	mask, ok2 := vm.readKmem(vcpu, 0xfffffff0070ff3c8)
	if !ok1 || !ok2 || tbl < 0xfffffff000000000 {
		log.Printf("vmm: FINDPROC1 pidhashtbl=0x%x mask=0x%x unreadable", tbl, mask)
		return
	}
	log.Printf("vmm: FINDPROC1 pidhashtbl=0x%x mask=0x%x — scanning all buckets for PID 1", tbl, mask)
	for b := uint64(0); b <= mask; b++ {
		p, _ := vm.readKmem(vcpu, tbl+b*8)
		for i := 0; i < 40 && p >= 0xfffffff200000000 && p < 0xfffffffe00000000; i++ {
			pid, _ := vm.readKmem(vcpu, p+0x68)
			if uint32(pid) == 1 {
				vm.dumpProc1(vcpu, p)
				return
			}
			p, _ = vm.readKmem(vcpu, p+0xa8)
		}
	}
	log.Printf("vmm: FINDPROC1 PID 1 not found in any bucket (p_pid offset 0x68 may be wrong)")
	// Diagnose the miss: what do the first buckets actually hold?
	for b := uint64(0); b <= mask && b < 6; b++ {
		p, _ := vm.readKmem(vcpu, tbl+b*8)
		log.Printf("vmm: FINDPROC1   bucket[%d]=0x%x", b, p)
		if p >= 0xfffffff200000000 && p < 0xfffffffe00000000 {
			vm.dumpKStruct(vcpu, fmt.Sprintf("bucket%d", b), p, 0x60)
		}
	}
}

// findAllThreads walks the global `threads` queue and dumps every thread's
// scheduler disposition, so the deadlock partner of launchd's frozen thread can
// be identified. Offsets (recovered from thread_create_internal 0x71cbc58):
//
//	global head   = 0xfffffff007838898  (queue_head {next@+0, prev@+8})
//	element link  = thread+0x398        (next@+0x398, prev@+0x3a0)
//	threads_count = [0xfffffff007850e44]
//	state byte    = thread+0xb8, continuation = thread+0xd0, t_tro = thread+0x3b8
func (vm *VM) findAllThreads(vcpu uint64) {
	const head = uint64(0xfffffff007838898)
	cnt, _ := vm.readKmem(vcpu, 0xfffffff007850e44)
	log.Printf("vmm: ALLTHREADS global threads head=0x%x threads_count=0x%x", head, uint32(cnt))
	cur, ok := vm.readKmem(vcpu, head) // head.next = first thread BASE (list stores bases)
	if !ok {
		log.Printf("vmm: ALLTHREADS head unreadable")
		return
	}
	inRange := func(p uint64) bool { return p >= 0xfffffff200000000 && p < 0xfffffffe00000000 }
	taskOf := func(thr uint64) uint64 {
		tro, ok := vm.readKmem(vcpu, thr+0x3b8)
		if !ok || !inRange(tro) {
			return 0
		}
		t, _ := vm.readKmem(vcpu, tro+0x20)
		return t
	}
	n := 0
	seen := map[uint64]bool{}
	// tally by (state,cont) so the population is legible even with many threads.
	type key struct{ st, cont uint64 }
	tally := map[key]int{}
	for i := 0; i < 600 && cur != head && inRange(cur); i++ {
		thr := cur // the list stores thread BASE pointers directly
		if !inRange(thr) || seen[thr] {
			break
		}
		seen[thr] = true
		n++
		st, _ := vm.readKmem(vcpu, thr+0xb8)
		cont, _ := vm.readKmem(vcpu, thr+0xd0)
		f188, _ := vm.readKmem(vcpu, thr+0x188)
		f198, _ := vm.readKmem(vcpu, thr+0x198)
		task := taskOf(thr)
		tally[key{st & 0xff, cont}]++
		// Print the interesting ones in full: anything NOT the common idle state,
		// or belonging to launchd's task, or with a nonzero continuation.
		interesting := cont != 0 || (st&0xff) != 0 || (vm.reapTask != 0 && task == vm.reapTask)
		if interesting || n <= 40 {
			log.Printf("vmm: ALLTHREADS thr=0x%x st(+b8)=0x%x cont(+d0)=0x%x f188=0x%x f198=0x%x task=0x%x", thr, st&0xff, cont, f188, f198, task)
		}
		// Dump the scheduler-linkage field range for RUNNABLE threads (cont==0 — the
		// EL0-poised main thread has a NULL continuation) and launchd's task threads,
		// so runq / chosen_processor / bound_processor can be identified (match against
		// cpu0's processor ptr; a null/cpu1 processor => orphaned enqueue).
		if cont == 0 || (vm.reapTask != 0 && task == vm.reapTask) {
			var b []string
			for off := uint64(0x180); off <= 0x520; off += 8 {
				if v, ok := vm.readKmem(vcpu, thr+off); ok && v != 0 {
					b = append(b, fmt.Sprintf("+0x%x=0x%x", off, v))
				}
			}
			log.Printf("vmm: ALLTHREADS launchd-thr=0x%x sched-fields: %s", thr, strings.Join(b, " "))
		}
		nxt, ok := vm.readKmem(vcpu, thr+0x398)
		if !ok {
			break
		}
		cur = nxt
	}
	log.Printf("vmm: ALLTHREADS walked %d threads (count field=0x%x)", n, uint32(cnt))
	for k, c := range tally {
		log.Printf("vmm: ALLTHREADS tally st=0x%x cont=0x%x -> %d threads", k.st, k.cont, c)
	}
}

func (vm *VM) dumpProc1(vcpu, p uint64) {
	task, _ := vm.readKmem(vcpu, p+0x10)
	log.Printf("vmm: FINDPROC1 *** PID 1 proc=0x%x -> live task=0x%x ***", p, task)
	vm.reapTask = task
	if task < 0xfffffff200000000 || task >= 0xfffffffe00000000 {
		log.Printf("vmm: FINDPROC1 task ptr outside kernel-map range; skipping")
		return
	}
	m, _ := vm.readKmem(vcpu, task+0x28)
	tc, _ := vm.readKmem(vcpu, task+0x20)
	log.Printf("vmm: FINDPROC1 live-task map[+0x28]=0x%x count[+0x20]=0x%x (nonzero map=alive)", m, tc)
	// Enumerate launchd's threads: any heap ptr in the task whose thread->task
	// (+0x3b8) points back to this task IS one of its threads. Report each thread's
	// continuation (blocked-at) and whether it looks runnable.
	// thread->task = [[thread+0x3b8](t_tro) + 0x20]  (from current_task, 2 hops).
	threadTask := func(thr uint64) uint64 {
		tro, ok := vm.readKmem(vcpu, thr+0x3b8)
		if !ok || tro < 0xfffffff200000000 || tro >= 0xfffffffe00000000 {
			return 0
		}
		t, _ := vm.readKmem(vcpu, tro+0x20)
		return t
	}
	found := 0
	seen := map[uint64]bool{}
	for off := uint64(0); off < 0x800; off += 8 {
		P, _ := vm.readKmem(vcpu, task+off)
		if P < 0xfffffff200000000 || P >= 0xfffffffe00000000 {
			continue
		}
		for lk := uint64(0); lk <= 0x60; lk += 8 {
			base := P - lk
			if seen[base] {
				continue
			}
			if threadTask(base) == task {
				seen[base] = true
				found++
				cont, _ := vm.readKmem(vcpu, base+0xd0)
				b8, _ := vm.readKmem(vcpu, base+0xb8)
				ksp, _ := vm.readKmem(vcpu, base+0x1d8)
				if b8 == 0x2 && vm.unparkThread == 0 {
					vm.unparkThread = base
				}
				// SETRUN: capture launchd's post-exec MAIN thread — the runnable
				// (TH_RUN = state+0x198 bit2 set), EL0-poised thread with a NULL
				// continuation and a VALID CpuDatap, that is NOT the currently
				// running (idle) thread. Per the reframed diagnosis this orphaned
				// thread only needs a thread_setrun enqueue onto cpu0.
				if os.Getenv("VMM_XNU_SETRUN") != "" && vm.setrunThread == 0 {
					st198, _ := vm.readKmem(vcpu, base+0x198)
					cpd, _ := vm.readKmem(vcpu, base+0x188)
					runq, _ := vm.readKmem(vcpu, base+0x20)
					tpidr, _ := vcpuGetSysReg(vcpu, 0xc684)
					// CpuDatap may be a STATIC-area pointer (0x780bd80, the boot
					// cpu_data) rather than the dynamic high per-cpu one, so only
					// require it nonzero — task membership already proves it's
					// launchd's thread.
					if st198&0x4 != 0 && cont == 0 && base != tpidr && cpd != 0 {
						el0, _ := vm.readKmem(vcpu, base+0x478)
						vm.setrunThread = base
						log.Printf("vmm: SETRUN candidate captured: thr=0x%x state198=0x%x cont=0x%x CpuDatap=0x%x __runq(+0x20)=0x%x el0(+0x478)=0x%x", base, st198, cont, cpd, runq, el0)
					} else if st198&0x4 != 0 {
						log.Printf("vmm: SETRUN near-miss thr=0x%x state198=0x%x cont=0x%x cpd=0x%x tpidr-match=%v (needs cont==0, cpd!=0, not-current)", base, st198, cont, cpd, base == tpidr)
					}
				}
				log.Printf("vmm: FINDPROC1   LAUNCHD-THREAD=0x%x (task+0x%x, linkoff=0x%x) cont=0x%x b8=0x%x ksp=0x%x", base, off, lk, cont, b8, ksp)
				// dump the thread's struct + its kstack saved-frame (text ptrs = the
				// block call stack) to see WHERE launchd's main thread is stuck.
				vm.dumpKStruct(vcpu, "launchd-thr", base, 0x680)
				if ksp >= 0xfffffff000000000 {
					var lrs []string
					for fo := uint64(0); fo < 0x200; fo += 8 {
						fv, _ := vm.readKmem(vcpu, ksp+fo)
						if fv >= 0xfffffff007148000 && fv < 0xfffffff0077d4000 {
							lrs = append(lrs, fmt.Sprintf("+0x%x=0x%x", fo, fv))
						}
					}
					log.Printf("vmm: FINDPROC1   launchd-thr kstack LRs: %s", strings.Join(lrs, " "))
					var objs []string
					for fo := uint64(0); fo < 0x200; fo += 8 {
						fv, _ := vm.readKmem(vcpu, ksp+fo)
						if fv >= 0xfffffff200000000 && fv < 0xfffffffe00000000 {
							objs = append(objs, fmt.Sprintf("+0x%x=0x%x", fo, fv))
						}
					}
					log.Printf("vmm: FINDPROC1   launchd-thr kstack heap-objs: %s", strings.Join(objs, " "))
				}
				// Reaper-wait fields (calibrated in thread_deallocate_internal /
				// the 0x71cc0d8 context builder): waitq links +0x398/+0x3a0,
				// recover ctx +0x3d0, reaper-flag byte +0x3db, queue link +0x3a8.
				wq, _ := vm.readKmem(vcpu, base+0x398)
				wq2, _ := vm.readKmem(vcpu, base+0x3a0)
				ctx2, _ := vm.readKmem(vcpu, base+0x3d0)
				b3db, _ := vm.readKmem(vcpu, base+0x3d8)
				log.Printf("vmm: FINDPROC1   launchd-thr waitq[+0x398]=0x%x [+0x3a0]=0x%x recoverctx[+0x3d0]=0x%x [+0x3d8]=0x%x", wq, wq2, ctx2, b3db)
				// Dump the waitq anchor (heap waitqs are valid — the reaper waitq is
				// static, but a lck_rw_sleep can anchor on a heap waitq_set) + the
				// sibling link + every heap object found in the saved frame.
				for _, wqp := range []struct {
					tag  string
					addr uint64
				}{{"launchd-wq398", wq}, {"launchd-wq3a0", wq2}, {"launchd-ctx3d0", ctx2}} {
					if wqp.addr >= 0xfffffff200000000 && wqp.addr < 0xfffffffe00000000 {
						vm.dumpKStruct(vcpu, wqp.tag, wqp.addr&^0xf, 0x60)
					}
				}
				// Raw saved frame: every u64 — the callee-saved x19..x28 of
				// lck_rw_sleep_deadline_internal hold the lck/event/deadline args.
				if ksp >= 0xfffffff000000000 {
					var raw []string
					for fo := uint64(0); fo < 0x200; fo += 8 {
						fv, ok := vm.readKmem(vcpu, ksp+fo)
						if !ok {
							break
						}
						raw = append(raw, fmt.Sprintf("+0x%x=0x%x", fo, fv))
					}
					log.Printf("vmm: FINDPROC1   launchd-thr kstack RAW: %s", strings.Join(raw, " "))
				}
				break
			}
		}
	}
	log.Printf("vmm: FINDPROC1 launchd threads found (scan): %d", found)
	// Walk the task's threads queue via the thread link fields at +0x30/+0x38
	// (task_threads queue_chain; the head at task+0x58/0x60 stores element
	// addresses). Enumerates EVERY thread of launchd's task so the stuck one
	// can be told apart from the rest.
	{
		seenW := map[uint64]bool{}
		cur := uint64(0)
		if v, ok := vm.readKmem(vcpu, task+0x58); ok {
			cur = v
		}
		for i := 0; i < 8 && cur >= 0xfffffff200000000 && cur < 0xfffffffe00000000 && !seenW[cur]; i++ {
			seenW[cur] = true
			// cur may be the thread base or &thread->task_threads (base+0x30);
			// try both and pick the one whose fields look thread-like.
			cands := []uint64{cur, cur - 0x30, cur + 0x30}
			for _, th := range cands {
				if th < 0xfffffff200000000 || th >= 0xfffffffe00000000 {
					continue
				}
				contW, _ := vm.readKmem(vcpu, th+0xd0)
				stW, _ := vm.readKmem(vcpu, th+0xb8)
				kspW, _ := vm.readKmem(vcpu, th+0x1d8)
				if (contW == 0 || contW >= 0xfffffff007000000) && stW <= 0x1000 && kspW >= 0xfffffff000000000 {
					f198, _ := vm.readKmem(vcpu, th+0x198)
					b3db, _ := vm.readKmem(vcpu, th+0x3d8)
					nxtW, _ := vm.readKmem(vcpu, th+0x30)
					prvW, _ := vm.readKmem(vcpu, th+0x38)
					tid, _ := vcpuGetSysReg(vcpu, 0xc684)
					tag := ""
					if th == tid {
						tag = " CURRENT"
					}
					log.Printf("vmm: FINDPROC1 TASK-THREAD=0x%x cont=0x%x state=0x%x ksp=0x%x [198]=0x%x [3db]=0x%x link[+0x30]=0x%x [+0x38]=0x%x%s", th, contW, stW, kspW, f198, b3db, nxtW, prvW, tag)
					cur = nxtW
					break
				} else if th == cur {
					log.Printf("vmm: FINDPROC1 TASK-LINK@0x%x not-thread-like: cont=0x%x state=0x%x ksp=0x%x", th, contW, stW, kspW)
				}
			}
		}
	}
	// Dump the queue-head targets at task+0x58/0x60 directly (per-run variance:
	// they hold thread bases whose t_tro may already be released, so the 2-hop
	// check misses them). Classify by state field sanity.
	for _, offQ := range []uint64{0x58, 0x60} {
		hq, _ := vm.readKmem(vcpu, task+offQ)
		if hq < 0xfffffff200000000 || hq >= 0xfffffffe00000000 {
			continue
		}
		cont, _ := vm.readKmem(vcpu, hq+0xd0)
		st, _ := vm.readKmem(vcpu, hq+0xb8)
		wq3, _ := vm.readKmem(vcpu, hq+0x398)
		ctx3, _ := vm.readKmem(vcpu, hq+0x3d0)
		ksp3, _ := vm.readKmem(vcpu, hq+0x1d8)
		log.Printf("vmm: FINDPROC1 Q-HEAD[task+0x%x]=0x%x cont=0x%x state=0x%x waitq=0x%x ctx=0x%x ksp=0x%x", offQ, hq, cont, st, wq3, ctx3, ksp3)
		// FIXCPD: the stuck thread's CpuDatap (thread+0x188 — the field the EL1
		// exception vector derefs as `[tpidr+0x188]->...`) is garbage
		// (0x780bd80, inside global_waitqs), because the thread was committed to
		// phantom CPU1 and never validly set. When 1PROC forces it onto CPU0 and
		// it takes any exception, the vector derefs the bad CpuDatap -> EL1 data
		// abort. Patch it to CPU0's real cpu_data, read LIVE from the current
		// (running) thread's own +0x188.
		if offQ == 0x58 && os.Getenv("VMM_XNU_FIXCPD") != "" && vm.fixcpdThread == 0 {
			cpd, _ := vm.readKmem(vcpu, hq+0x188)
			vm.fixcpdThread = hq // cache; the sampler fixes its CpuDatap every sample
			log.Printf("vmm: FIXCPD cached launchd thread 0x%x (CpuDatap=0x%x)", hq, cpd)
		}
		// One-time: dump the full thread struct (0x680) so the machine-context
		// region (kstackptr / saved-state ptr, past +0x400) is visible, then for
		// every pointer in +0x400..+0x680 that lands in a kernel stack, dump its
		// head as candidate saved-state (the real block PC lives there).
		if offQ == 0x58 && !vm.qHeadDumped && st == 0x2 && cont == 0 {
			vm.qHeadDumped = true
			vm.dumpKStruct(vcpu, "qhead-thr", hq, 0x680)
			for off := uint64(0x400); off < 0x680; off += 8 {
				p, ok := vm.readKmem(vcpu, hq+off)
				if !ok || p < 0xfffffff000000000 {
					continue
				}
				// candidate kstackptr / saved-state buffer: scan a wide window in
				// BOTH directions (kernel stacks grow down; saved callee-state +
				// LR sit above the SP) for kernel-text pointers = the real block
				// call chain (the LR into thread_block's caller = the block PC).
				var hits []string
				for so := -int64(0x200); so < 0x300; so += 8 {
					v, ok := vm.readKmem(vcpu, uint64(int64(p)+so))
					if !ok {
						continue
					}
					if v >= 0xfffffff007148000 && v < 0xfffffff0077d4000 {
						hits = append(hits, fmt.Sprintf("%+d=0x%x", so, v))
					}
				}
				if len(hits) > 0 {
					log.Printf("vmm: FINDPROC1 MACHCTX field+0x%x=0x%x kern-text ptrs: %s", off, p, strings.Join(hits, " "))
				}
			}
		}
		if st == 0x2 && cont == 0 && vm.unparkThread == 0 {
			// The queue-head thread: for VMM_XNU_KILLSENSOR it IS the target —
			// the live temp-sensor watchdog whose non-termination stalls the reap
			// chain (thread_count never drains, exec never creates the main
			// thread). Accept it even though it equals the current thread.
			if os.Getenv("VMM_XNU_KILLSENSOR") != "" {
				vm.unparkThread = hq
				log.Printf("vmm: FINDPROC1 KILLSENSOR candidate captured: 0x%x", hq)
			} else {
				// For UNPARK, skip the CURRENTLY RUNNING thread (TPIDR_EL1) — the
				// queue can surface the live sensor/idle thread whose state field
				// also reads 2 — and require the parked-thread signature: the
				// kstackptr context's resume PC = F2 (0x71bb27c).
				tpidr, _ := vcpuGetSysReg(vcpu, 0xc684)
				f2pc, _ := vm.readKmem(vcpu, ksp3+0x50)
				if hq != tpidr && f2pc == 0xfffffff0071bb27c {
					vm.unparkThread = hq
					log.Printf("vmm: FINDPROC1 UNPARK candidate captured: 0x%x (tpidr=0x%x, ksp pc=0x%x)", hq, tpidr, f2pc)
				} else {
					log.Printf("vmm: FINDPROC1 UNPARK rejected: 0x%x (tpidr=0x%x ksp-pc=0x%x)", hq, tpidr, f2pc)
				}
			}
		}
		vm.dumpKStruct(vcpu, "q-head", hq, 0x400)
	}
	// Definitive: task->threads is a queue at task+0x0 (calibrated). Walk it.
	h0, _ := vm.readKmem(vcpu, task+0x0)
	h1, _ := vm.readKmem(vcpu, task+0x8)
	log.Printf("vmm: FINDPROC1 task->threads head: next=0x%x prev=0x%x (==task 0x%x => EMPTY)", h0, h1, task)
	n := 0
	for t := h0; t >= 0xfffffff200000000 && t < 0xfffffffe00000000 && t != task && n < 20; n++ {
		cont, _ := vm.readKmem(vcpu, t+0xd0)
		tt, _ := vm.readKmem(vcpu, t+0x3b8)
		log.Printf("vmm: FINDPROC1   thread#%d=0x%x cont=0x%x thr->task=0x%x", n, t, cont, tt)
		nt, ok := vm.readKmem(vcpu, t+0x0)
		if !ok || nt == t {
			break
		}
		t = nt
	}
	log.Printf("vmm: FINDPROC1 launchd thread_count (walk)=%d ; task+0x20=0x%x", n, tc)
	vm.dumpKStruct(vcpu, "live-task", task, 0x80)
	// task+0x00 tends to be task->threads.next; dump the first few threads'
	// continuation/task to see if launchd's main thread is runnable or blocked.
	for off := uint64(0); off < 0x30; off += 8 {
		tp, _ := vm.readKmem(vcpu, task+off)
		if tp >= 0xfffffff200000000 && tp < 0xfffffffe00000000 {
			cont, _ := vm.readKmem(vcpu, tp+0xd0)
			ttask, _ := vm.readKmem(vcpu, tp+0x3b8)
			tmap := uint64(0)
			if ttask >= 0xfffffff200000000 && ttask < 0xfffffffe00000000 {
				tmap, _ = vm.readKmem(vcpu, ttask+0x28)
			}
			log.Printf("vmm: FINDPROC1   task+0x%x -> thr?=0x%x cont=0x%x thr->task=0x%x task->map=0x%x", off, tp, cont, ttask, tmap)
		}
	}
}

// walkThreads walks the global thread queue (head 0x780b868, per-thread linkage
// at +0x248) and dumps each thread's continuation + candidate state fields, so the
// launchd/exec thread, the stuck terminating thread, and the reaper daemon can be
// told apart. Best-effort: stops if the chain leaves the heap.
func (vm *VM) walkThreads(vcpu uint64) {
	const head = 0xfffffff00780b868
	const linkOff = 0x248
	cur, ok := vm.readKmem(vcpu, head)
	if !ok {
		log.Printf("vmm: WALK head unreadable")
		return
	}
	log.Printf("vmm: WALK global-threads head=0x%x first-link=0x%x", uint64(head), cur)
	seen := map[uint64]bool{}
	for i := 0; i < 200 && cur != head && cur >= 0xfffffff200000000 && cur < 0xfffffffe00000000; i++ {
		th := cur - linkOff
		if seen[th] {
			break
		}
		seen[th] = true
		cont, _ := vm.readKmem(vcpu, th+0xd0) // continuation (text when blocked)
		s0, _ := vm.readKmem(vcpu, th+0xa0)   // candidate state/flags
		s1, _ := vm.readKmem(vcpu, th+0xb8)   // candidate state/sched
		ksp, _ := vm.readKmem(vcpu, th+0x1d8) // kstackptr
		waD, _ := vm.readKmem(vcpu, th+0x1d0) // [+0x1d4] wait_timer_active
		tag := ""
		if cont >= 0xfffffff007148000 && cont < 0xfffffff0077d4000 {
			tag = " CONT=" + fmt.Sprintf("0x%x", cont)
			if cont == 0xfffffff0071cb118 {
				tag += "(thread_terminate_continue)"
			}
		}
		log.Printf("vmm: WALK thr=0x%x a0=0x%x b8=0x%x ksp=0x%x wtA[1d4]=0x%x%s", th, s0, s1, ksp, uint32(waD>>32), tag)
		nxt, ok := vm.readKmem(vcpu, th+linkOff)
		if !ok {
			break
		}
		cur = nxt
	}
	log.Printf("vmm: WALK done (%d threads)", len(seen))
}

// writeKmem writes a value at a kernel VA through the live TTBR1 (kernel_pmap).
// readKStr reads a NUL-terminated C string from guest kernel VA (up to max bytes).
func (vm *VM) readKStr(vcpu, va uint64, max int) string {
	var b []byte
	for off := 0; off < max; off += 8 {
		v, ok := vm.readKmem(vcpu, va+uint64(off))
		if !ok {
			break
		}
		for j := 0; j < 8; j++ {
			c := byte(v >> (uint(j) * 8))
			if c == 0 {
				return string(b)
			}
			b = append(b, c)
		}
	}
	return string(b)
}

// writeKmemBuf copies data into guest kernel memory starting at VA, translating
// each 16KB page independently (a large kalloc buffer need not be phys-contiguous).
func (vm *VM) writeKmemBuf(vcpu, va uint64, data []byte) bool {
	ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
	total := len(data)
	for len(data) > 0 {
		pa, _, ok := vm.xnuTranslate(ttbr1, va)
		if !ok || pa < xnuRamBase {
			log.Printf("vmm: writeKmemBuf: translate FAILED at va=0x%x (%d/%d bytes written, ttbr1=0x%x)", va, total-len(data), total, ttbr1)
			return false
		}
		off := pa - xnuRamBase
		n := 0x4000 - int(va&0x3fff) // bytes to end of this page
		if n > len(data) {
			n = len(data)
		}
		if off+uint64(n) > uint64(len(vm.ram)) {
			return false
		}
		copy(vm.ram[off:off+uint64(n)], data[:n])
		va += uint64(n)
		data = data[n:]
	}
	return true
}

func (vm *VM) writeKmem(vcpu, va, val uint64, size int) bool {
	ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
	pa, _, ok := vm.xnuTranslate(ttbr1, va)
	if !ok || pa < xnuRamBase || pa-xnuRamBase+uint64(size) > uint64(len(vm.ram)) {
		return false
	}
	off := pa - xnuRamBase
	switch size {
	case 1:
		vm.ram[off] = byte(val)
	case 2:
		binary.LittleEndian.PutUint16(vm.ram[off:], uint16(val))
	case 4:
		binary.LittleEndian.PutUint32(vm.ram[off:], uint32(val))
	default:
		binary.LittleEndian.PutUint64(vm.ram[off:], val)
	}
	return true
}

// dumpKStruct dumps size bytes at kernel VA base as u64 fields, annotating each
// with a guess (kernel-text ptr, heap ptr, small int) so struct fields — task,
// continuation, waitq, wait_event, state — can be identified by inspection.
func (vm *VM) dumpKStruct(vcpu uint64, tag string, base, size uint64) {
	log.Printf("vmm: KSTRUCT[%s] base=0x%x size=0x%x", tag, base, size)
	for off := uint64(0); off < size; off += 8 {
		v, ok := vm.readKmem(vcpu, base+off)
		if !ok {
			log.Printf("vmm: KSTRUCT[%s]  +0x%03x = <unmapped>", tag, off)
			continue
		}
		kind := ""
		switch {
		case v >= 0xfffffff007000000 && v < 0xfffffff008000000:
			kind = " (kernel-text)"
		case v >= 0xfffffff005000000 && v < 0xfffffff007000000:
			kind = " (kext-text)"
		case v >= 0xfffffff200000000 && v < 0xfffffffe00000000:
			kind = " (heap/zone ptr)"
		case v >= 0xfffffff008000000 && v < 0xfffffff010000000:
			kind = " (kdata ptr)"
		case v != 0 && v < 0x100000:
			kind = " (small int)"
		}
		log.Printf("vmm: KSTRUCT[%s]  +0x%03x = 0x%016x%s", tag, off, v, kind)
	}
}

// descType names a descriptor's kind for a given walk level (0=L1,1=L2,2=L3).
func descType(desc uint64, lvl int) string {
	if desc&1 == 0 {
		return "invalid"
	}
	if lvl == 2 {
		return "page" // L3 leaf
	}
	if desc&2 == 0 {
		return "block" // L1/L2 leaf
	}
	return "table"
}

func (vm *VM) translate(pgd, va uint64) (uint64, bool) {
	table := pgd & 0x0000fffffffff000
	for lvl, shift := range []uint{39, 30, 21, 12} {
		idx := (va >> shift) & 0x1ff
		off := table - RamBase + idx*8
		if table < RamBase || off+8 > uint64(len(vm.ram)) {
			return 0, false
		}
		desc := binary.LittleEndian.Uint64(vm.ram[off:])
		if desc&1 == 0 {
			return 0, false
		}
		if desc&2 == 0 || lvl == 3 { // block or L3 page
			blockMask := (uint64(1) << shift) - 1
			return (desc & 0x0000fffffffff000 &^ blockMask) | (va & blockMask), true
		}
		table = desc & 0x0000fffffffff000
	}
	return 0, false
}

// clearPXN walks pgd for va and clears the PXN bit (53) on the final
// block/page descriptor, so the catcher/tramp region (linked into the
// kernel's .data segment, which map_kernel maps PAGE_KERNEL = PXN) stays
// executable after the switch to swapper_pg_dir.
func (vm *VM) clearPXN(pgd, va uint64) {
	table := pgd
	for lvl, shift := range []uint{39, 30, 21, 12} {
		idx := (va >> shift) & 0x1ff
		off := table - RamBase + idx*8
		if table < RamBase || off+8 > uint64(len(vm.ram)) {
			log.Printf("vmm: clearPXN va=0x%x L%d table 0x%x out of ram", va, lvl, table)
			return
		}
		desc := binary.LittleEndian.Uint64(vm.ram[off:])
		if desc&1 == 0 {
			log.Printf("vmm: clearPXN va=0x%x unmapped at L%d", va, lvl)
			return
		}
		if desc&2 == 0 || lvl == 3 { // block or L3 page: final descriptor
			binary.LittleEndian.PutUint64(vm.ram[off:], desc&^(uint64(1)<<53))
			log.Printf("vmm: clearPXN va=0x%x L%d desc 0x%016x -> 0x%016x", va, lvl, desc, desc&^(uint64(1)<<53))
			return
		}
		table = desc & 0x0000fffffffff000
	}
}

// xnuDumpTTBR0Coverage walks the XNU bootstrap TTBR0 (16KB granule, 39-bit VA:
// L1 index bits[38:36] x8 entries -> L2 index bits[35:25] x2048 -> 32MB blocks)
// and logs the contiguous mapped VA ranges. RAM is aliased at 0x7000000000.
func (vm *VM) xnuDumpTTBR0Coverage(ttbr0 uint64) {
	const alias = 0x7000000000
	rd := func(pa uint64) (uint64, bool) {
		if pa < alias || pa-alias+8 > uint64(len(vm.ram)) {
			return 0, false
		}
		return binary.LittleEndian.Uint64(vm.ram[pa-alias:]), true
	}
	l1 := ttbr0 & 0x0000ffffffffc000
	var rangeStart, rangeEnd uint64
	have := false
	flush := func() {
		if have {
			log.Printf("vmm: TTBR0 maps [0x%x, 0x%x)", rangeStart, rangeEnd)
			have = false
		}
	}
	for l1i := uint64(0); l1i < 8; l1i++ {
		d1, ok := rd(l1 + l1i*8)
		if !ok || d1&1 == 0 || d1&2 == 0 {
			continue
		}
		l2 := d1 & 0x0000ffffffffc000
		for l2i := uint64(0); l2i < 2048; l2i++ {
			d2, ok := rd(l2 + l2i*8)
			va := (l1i << 36) | (l2i << 25)
			if ok && d2&1 == 1 {
				if !have {
					rangeStart, have = va, true
				}
				rangeEnd = va + 0x2000000
			} else {
				flush()
			}
		}
	}
	flush()
}

// xnuFindKVA reverse-walks a 16KB-granule TTBR1 (L1 bits[38:36] x8, L2
// bits[35:25] x2048, L3 bits[24:14] x2048, 16KB pages) and logs the first KVA
// whose leaf maps to targetPA's page — i.e. the physmap address for that PA.
func (vm *VM) xnuFindKVA(ttbr1, targetPA uint64) {
	const alias = 0x7000000000
	rd := func(pa uint64) (uint64, bool) {
		if pa >= alias && pa-alias+8 <= uint64(len(vm.ram)) {
			return binary.LittleEndian.Uint64(vm.ram[pa-alias:]), true
		}
		return 0, false
	}
	tgt := targetPA &^ 0x3fff
	l1 := ttbr1 & 0x0000ffffffffc000
	found := 0
	for l1i := uint64(0); l1i < 8 && found < 4; l1i++ {
		d1, ok := rd(l1 + l1i*8)
		if !ok || d1&1 == 0 || d1&2 == 0 {
			continue
		}
		l2 := d1 & 0x0000ffffffffc000
		for l2i := uint64(0); l2i < 2048 && found < 4; l2i++ {
			d2, ok := rd(l2 + l2i*8)
			if !ok || d2&1 == 0 {
				continue
			}
			if d2&2 == 0 { // 32MB block
				if (d2&0x0000fffffe000000)>>0 == tgt&0x0000fffffe000000 {
					kva := 0xffffff8000000000 | (l1i << 36) | (l2i << 25)
					log.Printf("vmm: xnuFindKVA: PA 0x%x in L2 block -> KVA ~0x%x", targetPA, kva)
					found++
				}
				continue
			}
			l3 := d2 & 0x0000ffffffffc000
			for l3i := uint64(0); l3i < 2048 && found < 4; l3i++ {
				d3, ok := rd(l3 + l3i*8)
				if !ok || d3&1 == 0 {
					continue
				}
				if (d3&0x0000ffffffffc000)&^0x3fff == tgt {
					kva := 0xffffff8000000000 | (l1i << 36) | (l2i << 25) | (l3i << 14)
					log.Printf("vmm: xnuFindKVA: PA 0x%x -> KVA 0x%x (d3=0x%x)", targetPA, kva, d3)
					found++
				}
			}
		}
	}
	if found == 0 {
		log.Printf("vmm: xnuFindKVA: PA 0x%x NOT mapped in this TTBR1", targetPA)
	}
}

func vecName(slot uint64) string {
	names := []string{
		"curEL_SP0_sync", "curEL_SP0_irq", "curEL_SP0_fiq", "curEL_SP0_serr",
		"curEL_SPx_sync", "curEL_SPx_irq", "curEL_SPx_fiq", "curEL_SPx_serr",
		"lowEL_a64_sync", "lowEL_a64_irq", "lowEL_a64_fiq", "lowEL_a64_serr",
		"lowEL_a32_sync", "lowEL_a32_irq", "lowEL_a32_fiq", "lowEL_a32_serr",
	}
	if slot < uint64(len(names)) {
		return names[slot]
	}
	return "?"
}

// handleSMC emulates Apple's secure-monitor calls. There is no EL3 monitor in
// this VM; the kernel's monitor_call wrapper (smc #0x11; ret) is used for
// sleep/wake/debug bookkeeping whose callers ignore the return. We return
// success (x0=0) and step past the smc. The exit PC is the smc instruction, so
// advancePC(4) lands on the following ret.
func (vm *VM) handleSMC(vcpu uint64, syndrome uint64) error {
	fn, _ := vcpuGetReg(vcpu, 0)
	if vm.smcSeen == nil {
		vm.smcSeen = make(map[uint64]int)
	}
	if vm.smcSeen[fn] < 2 {
		pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		log.Printf("vmm: SMC fn=0x%x imm=0x%x pc=0x%x -> return 0", fn, syndrome&0xffff, pc)
	}
	vm.smcSeen[fn]++
	if err := vcpuSetReg(vcpu, 0, 0); err != nil {
		return err
	}
	return vm.advancePC(vcpu, 4)
}

// handleEL2Trap emulates the guest's (absent) EL2 exception handler for an EL1->EL2 trap that
// vectored to VBAR_EL2+offset (VBAR_EL2=0, so it surfaced as an IABT in the low page). ESR_EL2 holds
// the real cause. We service it and eret back to EL1 (restore PC from ELR_EL2, CPSR from SPSR_EL2).
// This lets XNU run under EL2 (needed for CNTVCT-trap determinism) while the VMM's hvc-based kernel
// hooks — which trap to EL2 instead of the host once EL2 is enabled — still reach their host handlers.
func (vm *VM) handleEL2Trap(vcpu uint64, vectorIPA uint64) error {
	esr2, _ := vcpuGetSysReg(vcpu, 0xe290)  // ESR_EL2
	elr2, _ := vcpuGetSysReg(vcpu, 0xe201)  // ELR_EL2: the EL1 instruction that trapped
	spsr2, _ := vcpuGetSysReg(vcpu, 0xe200) // SPSR_EL2: the pre-trap EL1 CPSR to restore
	ec := (esr2 >> 26) & 0x3f
	switch ec {
	case ecHVC: // 0x16: guest EL1 executed hvc (a VMM kernel-hook backdoor). Run the existing handler.
		// Reconstruct the EL1-hvc context so the hooks (and their advancePC) operate as at EL1: put the
		// vcpu PC at the hvc instruction, run the hook, then eret (PC is now hvc+4) back to EL1.
		if err := vcpuSetReg(vcpu, HV_REG_PC, elr2); err != nil {
			return err
		}
		imm := esr2 & 0xffff // architectural ESR_EL2.ISS[15:0] = the hvc immediate
		if len(sepTraceOrig) > 0 && vm.sepTraceHVC(vcpu) {
			// handled by the SEP trace hook (it advanced PC itself)
		} else if err := vm.handlePSCI(vcpu, imm); err != nil {
			return err
		}
		return vcpuSetReg(vcpu, HV_REG_CPSR, spsr2) // eret: back to EL1 at hvc+4
	case ecSMC: // 0x17: secure-monitor call that trapped to EL2 instead of the host
		if err := vcpuSetReg(vcpu, HV_REG_PC, elr2); err != nil {
			return err
		}
		if err := vm.handleSMC(vcpu, imm16(esr2)); err != nil {
			return err
		}
		return vcpuSetReg(vcpu, HV_REG_CPSR, spsr2)
	case ecSysReg: // 0x18: trapped MSR/MRS. Determinism traps the time counters here; feed guestTime().
		iss := esr2 & 0x1ffffff
		rt := uint32((iss >> 5) & 0x1f)
		read := iss&1 == 1
		// sysreg id = op0:op1:CRn:CRm:op2 (same packing as iboot.go's idCNTxCT)
		id := ((iss >> 20) & 3 << 16) | ((iss >> 14) & 7 << 12) | ((iss >> 10) & 0xf << 8) | ((iss >> 1) & 0xf << 4) | ((iss >> 17) & 7)
		const idCNTPCT = 3<<16 | 3<<12 | 14<<8 | 0<<4 | 1 // CNTPCT_EL0 (S3_3_c14_c0_1)
		const idCNTVCT = 3<<16 | 3<<12 | 14<<8 | 0<<4 | 2 // CNTVCT_EL0 (S3_3_c14_c0_2)
		switch {
		case read && (id == idCNTPCT || id == idCNTVCT):
			if rt != 31 { // XZR discards
				_ = vcpuSetReg(vcpu, rt, vm.guestTime())
			}
		default:
			log.Printf("vmm: EL2 ec=0x18 unexpected sysreg id=0x%x read=%v rt=%d ELR_EL2=0x%x (only CNTxCT expected)", id, read, rt, elr2)
			return fmt.Errorf("unhandled EL2 sysreg trap id=0x%x elr=0x%x", id, elr2)
		}
		if err := vcpuSetReg(vcpu, HV_REG_PC, elr2+4); err != nil { // step past the trapped MRS
			return err
		}
		return vcpuSetReg(vcpu, HV_REG_CPSR, spsr2) // eret to EL1
	default:
		log.Printf("vmm: unhandled EL2 trap ec=0x%x ESR_EL2=0x%x ELR_EL2=0x%x vec+0x%x", ec, esr2, elr2, vectorIPA)
		return fmt.Errorf("unhandled EL2 trap ec=0x%x elr=0x%x esr=0x%x", ec, elr2, esr2)
	}
}

func imm16(esr uint64) uint64 { return esr & 0xffff }

// mmioLoadWriteback stores a trapped MMIO/sysreg LOAD result into the destination GPR rt, UNLESS rt
// is the zero register. ARM encodes WZR/XZR as register index 31 in the load/store ESR (SRT field),
// but in Apple's hv_reg_t index 31 is HV_REG_PC (vmm.go:27). A blind vcpuSetReg(vcpu,31,v) therefore
// overwrites the guest PC; the dispatcher's following advancePC(vcpu,4) then turns PC=0 into PC=0x4,
// producing a deterministic "Kernel instruction fetch abort" at 0x4. A load into WZR/XZR is defined
// to discard its result, so for rt==31 we write nothing. This guard belongs at every ESR-rt-keyed
// MMIO writeback; direct vcpuSetReg(vcpu, HV_REG_PC, ...) callers (e.g. advancePC) are unaffected.
func mmioLoadWriteback(vcpu uint64, rt uint32, val uint64) error {
	if rt == 31 { // WZR/XZR destination: discard (writing hv_reg 31 == HV_REG_PC would clobber the PC)
		return nil
	}
	return vcpuSetReg(vcpu, rt, val)
}

func (vm *VM) handlePSCI(vcpu uint64, syndrome uint64) error {
	// Apple's HVC exit syndrome carries the hvc immediate in the low 16 bits
	// (unlike the architectural ESR where it sits at bits [20:5]).
	hvcImm := syndrome & 0xffff
	if vm.trace && vm.traps <= 40 {
		pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		x10, _ := vcpuGetReg(vcpu, 10)
		x30, _ := vcpuGetReg(vcpu, 30)
		x0, _ := vcpuGetReg(vcpu, 0)
		log.Printf("vmm[%d]: hvc imm=0x%x pc=0x%x x0=0x%x x10=0x%x x30=0x%x", vm.traps, hvcImm, pc, x0, x10, x30)
	}
	// hvc backdoor ops from patched kernel sites
	switch hvcImm {
	case 0x6c: // GPU_KEXTD powerOn tracer: replaces `ldr w8,[x0,#0x223c]` @0x5c7d014 (post-prologue of
		// RTBuddy::powerOn). Logs the caller; emulates the load and continues.
		x0, _ := vcpuGetReg(vcpu, 0)
		lr, _ := vcpuGetReg(vcpu, 30)
		w8, _ := vm.readKmem(vcpu, x0+0x223c)
		log.Printf("vmm: RTBuddy::powerOn CALLED this=0x%x caller=0x%x [this+0x223c]=0x%x", x0, lr, w8&0xffffffff)
		_ = vcpuSetReg(vcpu, 8, w8&0xffffffff)
		return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff005c7d018)
	case 0x6b: // GPU_KEXTD setCPUControl tracer: replaces `mov x19,x1` @0x5c667dc (post-prologue of
		// setCPUControl, which writes the IOP RUN bit). Logs the caller; emulates and continues.
		x0s, _ := vcpuGetReg(vcpu, 0)
		x1, _ := vcpuGetReg(vcpu, 1)
		lr, _ := vcpuGetReg(vcpu, 30)
		gate, _ := vm.readKmem(vcpu, x0s+0x122)  // the `ldrb w8,[x0,#0x122]; cbz w8,skip` gate on the RUN write
		fbase, _ := vm.readKmem(vcpu, x0s+0x100) // the IOP's MMIO (Fender) base VA; RUN bit goes to [fbase+0x44]
		ttbr1b, _ := vcpuGetSysReg(vcpu, 0xc101)
		var fipa uint64
		if fbase >= 0xfffffff000000000 {
			if p, _, ok := vm.xnuTranslate(ttbr1b, fbase); ok {
				fipa = p
			}
		}
		isGPU := fipa == 0x201E00000
		log.Printf("vmm: setCPUControl CALLED (IOP RUN) this=0x%x x1=0x%x caller=0x%x gate[+0x122]=0x%x fbase=0x%x fIPA=0x%x isGPU=%v", x0s, x1, lr, gate&0xff, fbase, fipa, isGPU)
		_ = vcpuSetReg(vcpu, 19, x1)
		return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff005c667e0)
	case 0x81: // UC-READY writer: @0x6cac0b8 `strb w0,[x19,#0x100]` in IOGPUDeviceUserClient::start — w0 is
		// deviceUserClientStart()'s result; writing UC+0x100=1 is what lets external methods dispatch (else
		// kIOReturnNotReady). Log it, then faithfully emulate the store + continue.
		{
			x19, _ := vcpuGetReg(vcpu, 19)
			w0, _ := vcpuGetReg(vcpu, 0)
			if vm.gpuOpenN < 24 {
				vm.gpuOpenN++
				log.Printf("vmm: UC-READY WRITE @0x6cac0b8: UC=0x%x deviceUserClientStart()->w0=0x%x (writing UC+0x100)", x19, w0&0xff)
			}
			vm.writeKmem(vcpu, x19+0x100, w0&0xff, 1)
			return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006cac0bc)
		}
	case 0x85: // isFirmwareAlive @0x6cef8ec (`ldrb w8,[x0,#0xc55]`): x0=AGX device. The device-appear gate per the
		// scope: [dev+0xc55] (firmware-alive) is set ONLY by the opcode-0 firmware msg; isFirmwareAlive spins
		// (1s x up to 10) if it's 0, which fails setupImmediate -> device nil. Log the flag + call count to
		// CONFIRM the firmware-alive gate is on the device-appear path, then emulate the ldrb + continue.
		{
			x0, _ := vcpuGetReg(vcpu, 0)
			alive, _ := vm.readKmem(vcpu, x0+0xc55)
			// SLICE-1 TEST: emulate the firmware's opcode-0 "init-done" effect that normally sets these (handler
			// 0x6ceec48): [dev+0xc55]=1 (alive), [dev+0x1e8]=1, [dev+0xc58]=1. Makes isFirmwareAlive fast-return
			// true so submitDeviceControl (and setupImmediate) proceed past the firmware-alive gate. Pragmatic
			// probe to confirm the gate + see if a ring completion is additionally needed (then build it faithfully).
			if alive&0xff == 0 {
				vm.writeKmem(vcpu, x0+0xc55, 1, 1)
				vm.writeKmem(vcpu, x0+0x1e8, 1, 1)
				vm.writeKmem(vcpu, x0+0xc58, 1, 4)
			}
			if vm.gpuFwN < 24 {
				vm.gpuFwN++
				pc, _ := vcpuGetReg(vcpu, 30)
				log.Printf("vmm: isFirmwareAlive(dev=0x%x) [dev+0xc55] was 0x%x -> forced ALIVE caller=0x%x", x0, alive&0xff, pc)
			}
			_ = vcpuSetReg(vcpu, 8, 1) // emulate `ldrb w8,[x0,#0xc55]` with the now-forced alive=1 -> fast-return
			return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006cef8f0)
		}
	case 0x83: // IOUserClient::externalMethod ENTRY @0x7756a60 (`mov x19,x2`): all GPU externalMethod tail-calls
		// land here. If this is our GPU UC, record the selector(x1) + args(x2) so the ret hook (#0x84) can log
		// the per-selector KERN result (and robustly inject getDriverInfo's features string AFTER the handler).
		{
			x0, _ := vcpuGetReg(vcpu, 0)
			if vm.gpuUC != 0 && x0 == vm.gpuUC {
				x1, _ := vcpuGetReg(vcpu, 1)
				x2, _ := vcpuGetReg(vcpu, 2)
				vm.gpuSel = x1 & 0xffffffff
				vm.gpuArgs = x2
				vm.gpuInExt = true
			}
			x2, _ := vcpuGetReg(vcpu, 2)
			_ = vcpuSetReg(vcpu, 19, x2) // emulate `mov x19,x2`
			return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff007756a64)
		}
	case 0x84: // IOUserClient::externalMethod RET @0x7756bf4 (`ret`): w0 = KERN result. For the in-flight GPU
		// external method, log (selector, result). For sel 39 (getDriverInfo), re-read structureOutput+0xE8
		// (resolves whether the entry-inject survived the handler) then write a non-empty features string there
		// (robust: AFTER the handler, before the MIG copyout) so checkDeviceConnectionSanity sees it non-empty.
		{
			if vm.gpuInExt {
				w0, _ := vcpuGetReg(vcpu, 0)
				if vm.gpuSel == 0x27 {
					structOut, ok := vm.readKmem(vcpu, vm.gpuArgs+0x58)
					pre := uint64(0xdead)
					if ok && structOut >= 0xfffffff000000000 {
						pre, _ = vm.readKmem(vcpu, structOut+0xe8)
						feat := []byte("gpu-release\x00")
						for i, b := range feat {
							vm.writeKmem(vcpu, structOut+0xe8+uint64(i), uint64(b), 1)
						}
					}
					log.Printf("vmm: EXTRESULT sel=39(getDriverInfo) r=0x%x structOut=0x%x pre[+0xE8]=0x%x (handler-wrote=%v) -> post-handler injected features", w0&0xffffffff, structOut, pre&0xff, pre&0xff != 0)
				} else if vm.gpuRetN < 40 {
					vm.gpuRetN++
					log.Printf("vmm: EXTRESULT sel=%d r=0x%x%s", vm.gpuSel, w0&0xffffffff, map[bool]string{true: " **FAIL**", false: ""}[w0&0xffffffff != 0])
				}
				vm.gpuInExt = false
			}
			lr, _ := vcpuGetReg(vcpu, 30)
			return vcpuSetReg(vcpu, HV_REG_PC, lr) // emulate `ret`
		}
	case 0x82: // externalMethod GATE: @0x6cad19c `mov w8,#0x2c2` (entry of IOGPUDeviceUserClient::externalMethod).
		// Next instrs: movk w8,#0xe000; ldrb w9,[x0,#0x100]; cbz w9 -> kIOReturnNotReady. Log the UC, selector
		// (x1), and UC+0x100 so we see whether the readiness gate trips (and whether THIS externalMethod runs).
		{
			x0, _ := vcpuGetReg(vcpu, 0)
			x1, _ := vcpuGetReg(vcpu, 1)
			x2, _ := vcpuGetReg(vcpu, 2)
			vm.gpuUC = x0 // remember the GPU user-client for the IOUserClient::externalMethod result filter (#0x83/#0x84)
			ready, _ := vm.readKmem(vcpu, x0+0x100)
			// GETDRIVERINFO FIX: selector 39 (0x27). checkDeviceConnectionSanity sets w25=0 (=> MTLDevice nil)
			// when the KMD features string at getDriverInfo's structureOutput+0xE8 is empty. Our emulated AGX
			// provides no capability data so the real handler leaves it 0. Inject a non-empty feature-token
			// string into args->structureOutput (= [x2+0x58]) +0xE8 before dispatch; the handler does not write
			// that field, so it survives to the userspace read -> w25=1 -> live MTLDevice.
			if x1&0xffffffff == 0x27 {
				if structOut, ok := vm.readKmem(vcpu, x2+0x58); ok && structOut >= 0xfffffff000000000 {
					feat := []byte("gpu-release\x00") // non-empty + the "release" token (clears the UMD/KMD mode note)
					for i, b := range feat {
						vm.writeKmem(vcpu, structOut+0xe8+uint64(i), uint64(b), 1)
					}
					log.Printf("vmm: GETDRIVERINFO(sel 0x27): injected features string %q at structOut=0x%x +0xE8", string(feat[:len(feat)-1]), structOut)
				}
			}
			if vm.gpuExtN < 28 {
				vm.gpuExtN++
				log.Printf("vmm: EXTMETHOD @0x6cad19c: UC=0x%x selector=%d UC.ready[+0x100]=0x%x %s", x0, x1&0xffffffff, ready&0xff, map[bool]string{true: "=> NotReady BAIL", false: "=> dispatch"}[ready&0xff == 0])
			}
			_ = vcpuSetReg(vcpu, 8, 0x2c2) // emulate `mov w8,#0x2c2`
			return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006cad1a0)
		}
	case 0x80: // newUserClient SUCCESS: @0x6cc06e0 (mov w0,#0; str x21,[x20]) — the AGX user-client open returned
		// KERN_SUCCESS with *handler set. If this fires but MTL is still nil, the kernel open SUCCEEDED and the
		// blocker is the userspace AGXA9Device init (initWithAcceleratorPort:/setupCompiler:).
		if vm.gpuOpenN < 16 {
			vm.gpuOpenN++
			x21, _ := vcpuGetReg(vcpu, 21)
			log.Printf("vmm: OPEN-SUCCESS newUserClient returned KERN_SUCCESS: client(UC)=0x%x — kernel GPU open SUCCEEDED", x21)
		}
		_ = vcpuSetReg(vcpu, 0, 0) // mov w0,#0
		return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006cc06e4)
	case 0x6a: // IOServiceOpen filter: base IOService::newUserClient(5-arg) @0x76fc024 (mov x20,x5). This fires
		// for EVERY IOServiceOpen; log only when the target service (x0) is our AGXAccelerator (vm.gpuAccel).
		// Tells us whether Metal's open reaches the kernel for the GPU at all (if this fires but the 4-arg
		// override #0x66 @0x6cc05e8 does not, the base bails before dispatching; if this never fires, the open
		// is blocked earlier — MIG/sandbox — or Metal never calls IOServiceOpen on the GPU).
		{
			x0, _ := vcpuGetReg(vcpu, 0)
			if vm.gpuAccel != 0 && x0 == vm.gpuAccel && vm.gpuOpenN < 12 {
				vm.gpuOpenN++
				x1, _ := vcpuGetReg(vcpu, 1)
				x3, _ := vcpuGetReg(vcpu, 3)
				log.Printf("vmm: OPEN-BASE newUserClient(5-arg) on AGXAccelerator: service=0x%x task=0x%x type=0x%x", x0, x1, x3&0xffffffff)
			}
			x5, _ := vcpuGetReg(vcpu, 5)
			_ = vcpuSetReg(vcpu, 20, x5)
			return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff0076fc028)
		}
	case 0x66: // OPEN-FUNNEL: newUserClient @0x6cc05e8 (mov x19,x0) — is the kernel open reached at all?
		{
			x0, _ := vcpuGetReg(vcpu, 0)
			x1, _ := vcpuGetReg(vcpu, 1)
			x2, _ := vcpuGetReg(vcpu, 2)
			x3, _ := vcpuGetReg(vcpu, 3)
			if vm.gpuGateN < 24 {
				vm.gpuGateN++
				log.Printf("vmm: OPEN-FUNNEL newUserClient: device(x0)=0x%x x1=0x%x x2=0x%x type(x3)=0x%x", x0, x1, x2, x3)
			}
			_ = vcpuSetReg(vcpu, 19, x0)
			return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006cc05ec)
		}
	case 0x67: // OPEN-FUNNEL: deviceUserClientStart @0x6cacee8 (mov x19,x0) — did UC::start reach here?
		{
			x0, _ := vcpuGetReg(vcpu, 0)
			if vm.gpuGateN < 24 {
				vm.gpuGateN++
				log.Printf("vmm: OPEN-FUNNEL deviceUserClientStart: UC(x0)=0x%x", x0)
			}
			_ = vcpuSetReg(vcpu, 19, x0)
			return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006caceec)
		}
	case 0x69: // OPEN-FUNNEL: createDevice @0x6cc09d8 (mov x22,x0) — did deviceUserClientStart reach createDevice?
		{
			x0, _ := vcpuGetReg(vcpu, 0)
			x20, _ := vcpuGetReg(vcpu, 20)
			x21, _ := vcpuGetReg(vcpu, 21)
			if vm.gpuGateN < 24 {
				vm.gpuGateN++
				log.Printf("vmm: OPEN-FUNNEL createDevice: device(x0)=0x%x arg2(x20)=0x%x arg1(x21)=0x%x", x0, x20, x21)
			}
			_ = vcpuSetReg(vcpu, 22, x0)
			return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006cc09dc)
		}
	case 0x64: // MTL-gate trace: `blr x8` @0x6d00fb0 inside AGXShared::init — x8 = (*(*0x6ff1de0 + 0x90)),
		// the AGX HAL "create GPU context / register client" call whose w0==0 blocks device creation. Log the
		// resolved callee + args + singleton, then faithfully emulate the blr (LR=0x6d00fb4, PC=x8).
		{
			x8, _ := vcpuGetReg(vcpu, 8)
			x0, _ := vcpuGetReg(vcpu, 0)
			x1, _ := vcpuGetReg(vcpu, 1)
			x2, _ := vcpuGetReg(vcpu, 2)
			singleton, _ := vm.readKmem(vcpu, 0xfffffff006ff1de0)
			if vm.gpuGateN < 10 {
				vm.gpuGateN++
				log.Printf("vmm: MTL-GATE #%d AGXShared::init +0x90 blr: callee(x8)=0x%x this(AGXShared,x0)=0x%x device(x1)=0x%x task(x2)=0x%x *0x6ff1de0=0x%x", vm.gpuGateN, x8, x0, x1, x2, singleton)
			}
			_ = vcpuSetReg(vcpu, 30, 0xfffffff006d00fb4) // LR = return addr (the cbz)
			return vcpuSetReg(vcpu, HV_REG_PC, x8)       // call the HAL method
		}
	case 0x65: // MTL-gate verdict: `cbz w0,0x6d0102c` @0x6d00fb4 — w0 is the HAL method's return (0 => fail =>
		// createDevice NULL => IOServiceOpen fails => MTL nil). Log it, then emulate the branch.
		{
			w0, _ := vcpuGetReg(vcpu, 0)
			if vm.gpuGateN <= 11 {
				log.Printf("vmm: MTL-GATE verdict: AGXShared::init +0x90 returned w0=0x%x (%s)", w0&0xffffffff, map[bool]string{true: "FAIL->device NULL->MTL nil", false: "PASS"}[w0&0xffffffff == 0])
			}
			if w0&0xffffffff == 0 {
				return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006d0102c) // cbz taken (fail leg)
			}
			return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006d00fb8) // fall through (success)
		}
	case 0x68: // GPU_PWRON (makeUsable): replaces `mov w0,#1` @0x6cf4154 — right AFTER AGXAccelerator's
		// registerService (it is now published and in the IOKit PM tree, x19=accel). Issue the faithful
		// power-ON request a client (the display) would make: AGXAccelerator->makeUsable() -> highest power
		// state -> AGXAccelerator's setPowerState(ON) creates the AppleA7IOP nub + RTBuddy and boots the IOP
		// (setCPUControl RUN -> 0x201E00044 -> gpu.go HELLO->Running). Then restore w0=1 and return from start.
		const (
			pubHook   = 0xfffffff006cf4154
			fnMakeUse = 0xfffffff00771ceac // IOService::makeUsable()
		)
		switch vm.gpuPwrState {
		case 0:
			accel, _ := vcpuGetReg(vcpu, 19)
			vm.gpuAccel = accel // remember for the IOServiceOpen (base newUserClient) filter hook #0x6a
			log.Printf("vmm: GPU_PWRON: AGXAccelerator published (accel=0x%x); calling makeUsable() to request power-ON", accel)
			vm.gpuPwrState = 1
			_ = vcpuSetReg(vcpu, 0, accel)
			_ = vcpuSetReg(vcpu, 30, pubHook)
			return vcpuSetReg(vcpu, HV_REG_PC, fnMakeUse)
		case 1:
			log.Printf("vmm: GPU_PWRON: makeUsable() returned; GPU power-ON requested (boot proceeds async on the PM thread)")
			vm.gpuPwrState = 2
			_ = vcpuSetReg(vcpu, 0, 1) // emulate `mov w0,#1`
			return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006cf4158)
		default:
			_ = vcpuSetReg(vcpu, 0, 1)
			return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006cf4158)
		}
	case 0x6d: // GPU_PWRON injection: at @0x6cf4098 the AGXAccelerator::start helper has returned (w0=1,
		// x19=accel, the GPU IOP is set up by loadFirmware). Drive the faithful IOP boot that the UI/display
		// stack would otherwise request: setStatus(C,4=WaitVer) then startCPU(N,0,0) -> setCPUControl writes
		// the RUN bit to 0x201E00044 -> gpu.go started-edge -> HELLO->Running + AIC 172. C(fwc)=[[accel+0x3f0]
		// +0x1c8], N(nub)=[C+0xb8] (vtable 0x6d72e18). Then restore w0=1 and let the outer start publish.
		const (
			pwrHook    = 0xfffffff006cf4098
			fnSetStat  = 0xfffffff005c7d4c0 // RTBuddy setStatus(this, w1)
			fnStartCPU = 0xfffffff005c6372c // AppleA7IOP::startCPU(this, options, flags)
			nubVtable  = 0xfffffff006d72e18
			publishPC  = 0xfffffff006cf409c // fall-through (w0!=0): set Metal props + registerService
		)
		switch vm.gpuPwrState {
		case 0: // find N (GPU AppleA7IOP nub) + C (RTBuddy controller) by SCANNING, then boot the IOP
			accel, _ := vcpuGetReg(vcpu, 19)
			m, _ := vm.readKmem(vcpu, accel+0x3f0)
			ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
			var n, c uint64
			// GPU nub N: an object whose field +0x100 is a kernel VA mapping to the GPU Fender IPA
			// 0x201E00000 (the definitive signal; the vtable-ptr encoding is unreliable under prelink).
			isN := func(p uint64) bool {
				if p < 0xfffffff000000000 {
					return false
				}
				base, ok := vm.readKmem(vcpu, p+0x100)
				if !ok || base < 0xfffffff000000000 {
					return false
				}
				ipa, _, ok2 := vm.xnuTranslate(ttbr1, base)
				return ok2 && ipa == 0x201E00000
			}
			// direct scan of accel+M, then one level deep through their kernel-pointer fields
			scan1 := func(b uint64) {
				for off := uint64(0); off < 0x6000 && n == 0; off += 8 {
					if p, ok := vm.readKmem(vcpu, b+off); ok && isN(p) {
						n = p
					}
				}
			}
			scan1(accel)
			scan1(m)
			if n == 0 {
				for _, b := range []uint64{accel, m} {
					for off := uint64(0); off < 0x4000 && n == 0; off += 8 {
						q, ok := vm.readKmem(vcpu, b+off)
						if !ok || q < 0xfffffff000000000 {
							continue
						}
						for o2 := uint64(0); o2 < 0x400 && n == 0; o2 += 8 {
							if p, ok := vm.readKmem(vcpu, q+o2); ok && isN(p) {
								n = p
							}
						}
					}
				}
			}
			if n != 0 { // controller C: [C+0xb8]==N
				for _, b := range []uint64{accel, m} {
					for off := uint64(0); off < 0x2800 && c == 0; off += 8 {
						p, ok := vm.readKmem(vcpu, b+off)
						if ok && p >= 0xfffffff000000000 {
							if v, _ := vm.readKmem(vcpu, p+0xb8); v == n {
								c = p
							}
						}
					}
				}
			}
			log.Printf("vmm: GPU_PWRON: scan accel=0x%x M=0x%x -> N(nub)=0x%x C(ctrl)=0x%x", accel, m, n, c)
			if n == 0 {
				log.Printf("vmm: GPU_PWRON: GPU nub not found by scan — skipping, just publishing")
				vm.gpuPwrState = 3
				_ = vcpuSetReg(vcpu, 0, 1)
				return vcpuSetReg(vcpu, HV_REG_PC, publishPC)
			}
			vm.gpuPwrC, vm.gpuPwrN = c, n
			vm.writeKmem(vcpu, n+0x122, 1, 1) // ensure cpu-ctrl gate set (else the RUN store is skipped)
			if c != 0 {                       // setStatus(C,4=WaitVer) first so the driver accepts HELLO
				vm.gpuPwrState = 1
				_ = vcpuSetReg(vcpu, 0, c)
				_ = vcpuSetReg(vcpu, 1, 4)
				_ = vcpuSetReg(vcpu, 30, pwrHook)
				return vcpuSetReg(vcpu, HV_REG_PC, fnSetStat)
			}
			// no controller found: go straight to startCPU(N,0,0)
			vm.gpuPwrState = 2
			_ = vcpuSetReg(vcpu, 0, n)
			_ = vcpuSetReg(vcpu, 1, 0)
			_ = vcpuSetReg(vcpu, 2, 0)
			_ = vcpuSetReg(vcpu, 30, pwrHook)
			log.Printf("vmm: GPU_PWRON: (no C) startCPU(N,0,0)")
			return vcpuSetReg(vcpu, HV_REG_PC, fnStartCPU)
		case 1: // startCPU(N, options=0, flags=0) — enables mailbox IRQ/doorbell then writes RUN
			vm.gpuPwrState = 2
			_ = vcpuSetReg(vcpu, 0, vm.gpuPwrN)
			_ = vcpuSetReg(vcpu, 1, 0)
			_ = vcpuSetReg(vcpu, 2, 0) // flags bit0 MUST be 0
			_ = vcpuSetReg(vcpu, 30, pwrHook)
			log.Printf("vmm: GPU_PWRON: startCPU(N,0,0) -> RUN write @0x201E00044 -> gpu.go HELLO->Running")
			return vcpuSetReg(vcpu, HV_REG_PC, fnStartCPU)
		case 2: // startCPU returned; restore helper w0=1 and publish AGXAccelerator (guest AIC-172 finishes handshake)
			w0, _ := vcpuGetReg(vcpu, 0)
			iopst, _ := vm.readKmem(vcpu, vm.gpuPwrC+0x148)
			log.Printf("vmm: GPU_PWRON: startCPU ret=%d iopStatus[C+0x148]=0x%x; publishing AGXAccelerator", w0&0xffffffff, iopst&0xffffffff)
			vm.gpuPwrState = 3
			_ = vcpuSetReg(vcpu, 0, 1)
			return vcpuSetReg(vcpu, HV_REG_PC, publishPC)
		default:
			_ = vcpuSetReg(vcpu, 0, 1)
			return vcpuSetReg(vcpu, HV_REG_PC, publishPC)
		}
	case 0x87, 0x88, 0x89, 0x8a: // VMM_DISP_SWAPTRACE (xnu.go): kernel swap-path stage counters.
		vm.swapTraceN[hvcImm-0x87]++
		n := vm.swapTraceN[hvcImm-0x87]
		x0, _ := vcpuGetReg(vcpu, 0)
		x1, _ := vcpuGetReg(vcpu, 1)
		var site uint64
		var name string
		switch hvcImm {
		case 0x87:
			site, name = 0xfffffff005f163d0, "DisplayPipe::swap_begin_gated"
			vcpuSetReg(vcpu, 19, x0) // emulate mov x19,x0
		case 0x88:
			site, name = 0xfffffff005f0d054, "ADBE0::swap_begin_gated"
			vcpuSetReg(vcpu, 19, x0)
		case 0x89:
			site, name = 0xfffffff005f03508, "programFifoPacket_gated"
			vcpuSetReg(vcpu, 19, x0)
		case 0x8a:
			site, name = 0xfffffff005ee7488, "IOMFBLegacy::swap_submit"
			vcpuSetReg(vcpu, 8, 0xfffffff006e15000) // emulate adrp x8,#0xfffffff006e15000
		}
		if n <= 10 || n%100 == 0 {
			lr, _ := vcpuGetReg(vcpu, 30)
			extra := ""
			if hvcImm == 0x87 { // AppleDisplayPipe object: the swap_begin_gated gates
				fe4, _ := vm.readKmem32(vcpu, x0+0xfe4)       // device power (0 => swap_begin returns early)
				f8c, _ := vm.readKmem(vcpu, x0+0x88)          // byte @+0x8c = power-change capability
				e80, _ := vm.readKmem(vcpu, x0+0xe80)         // swap in flight
				e88, _ := vm.readKmem(vcpu, x0+0xe88)         // pending swap
				b36e, _ := vm.readKmem(vcpu, x0+0x108f+0x2df) // byte: alt power gate
				extra = fmt.Sprintf(" fe4(power)=%#x f8c=%#x e80(cur)=%#x e88(pend)=%#x b136e=%#x", fe4, (f8c>>32)&0xff, e80, e88, b36e&0xff)
			}
			log.Printf("vmm: SWAPTRACE %s #%d this=%#x x1=%#x lr=%#x [submit=%d dp_begin=%d adbe_begin=%d fifo=%d]%s", name, n, x0, x1, lr,
				vm.swapTraceN[3], vm.swapTraceN[0], vm.swapTraceN[1], vm.swapTraceN[2], extra)
		}
		return vcpuSetReg(vcpu, HV_REG_PC, site+4)
	case 0x86: // DISP gate trace (VMM_DISP_NOMASK): replaces `tbnz w0,#0,0x5ee16b4` @0x5ee1698 —
		// IOMobileFramebufferLegacy::start's gate on AppleMobileADBE0::start_hardware's return (w0).
		// bit0 set => success -> registerService(0)@0x5ee1820 publishes the IOMobileFramebuffer nub
		// (userspace then enumerates a display, GetDisplaySize=640x1136); bit0 clear => "start_hardware
		// failed", no publish, GetDisplaySize stays 0. This one bit is the whole compositor bisection.
		w0g, _ := vcpuGetReg(vcpu, 0)
		log.Printf("vmm: DISP start_hardware GATE @0x5ee1698 -> w0=0x%x (bit0=%d; 1=>registerService/display publishes, 0=>FAIL no display)", w0g&0xffffffff, w0g&1)
		if w0g&1 == 1 {
			return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff005ee16b4) // tbnz taken: success path
		}
		return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff005ee169c) // fall-through: fail path
	case 0x6e: // GPU_KEXTD loadFirmware-result tracer: replaces `tbz w23,#0,0x6ccdf00` @0x6ccde5c. w23 =
		// loadFirmware (M->vtbl[0xc8]) return. bit0 clear => exit path; set => continue (-> RTBuddy/Fender).
		w23, _ := vcpuGetReg(vcpu, 23)
		log.Printf("vmm: AGXAccel loadFirmware -> w23=0x%x (bit0 %d; 0=>exit 0x6ccdf00)", w23&0xffffffff, w23&1)
		if w23&1 == 0 {
			return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006ccdf00)
		}
		return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006ccde60)
	case 0x70: // GPU_KEXTD success-path tracer: replaces `cbz w0,0x6ccdef0` @0x6ccde08 (after
		// useFirmwareService(M,svc)). Log the result + emulate the cbz.
		w0, _ := vcpuGetReg(vcpu, 0)
		log.Printf("vmm: AGXAccel useFirmwareService -> w0=%d (0=>error path)", w0&0xffffffff)
		if w0&0xffffffff == 0 {
			return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006ccdef0)
		}
		return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006ccde0c)
	case 0x6f: // GPU_KEXTD success-path tracer: replaces `cbz w0,0x6ccdef0` @0x6ccde28 (after
		// this->vtbl[0x810](svc,...)). Log the result + emulate the cbz.
		w0, _ := vcpuGetReg(vcpu, 0)
		log.Printf("vmm: AGXAccel vtbl[0x810] -> w0=%d (0=>error path)", w0&0xffffffff)
		if w0&0xffffffff == 0 {
			return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006ccdef0)
		}
		return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006ccde2c)
	case 0x74: // GPU_KEXTD wait-success tracer: replaces `mov x22,x0` @0x6ccdde8 (AGXAccelerator::start's
		// found-service path). If this fires, waitForMatchingService resolved AGX and start is proceeding.
		x0, _ := vcpuGetReg(vcpu, 0)
		log.Printf("vmm: AGXAccel WAIT SUCCEEDED -> proceeding; svc=0x%x", x0)
		_ = vcpuSetReg(vcpu, 22, x0) // emulate `mov x22,x0`
		return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006ccddec)
	case 0x79: // GPU_KEXTD start-tracer: replaces `mov x19,x0` @0x6676084 (post-prologue of
		// AGXFirmwareKextG5P::start). x30 still = the caller. Logs every start() call + caller so we can see
		// if the real IOKit match instantiates AGX; then emulates `mov x19,x0` and continues.
		lr, _ := vcpuGetReg(vcpu, 30)
		x0, _ := vcpuGetReg(vcpu, 0)
		log.Printf("vmm: AGXFW::start CALLED  this=0x%x  caller(LR)=0x%x", x0, lr)
		_ = vcpuSetReg(vcpu, 19, x0) // emulate `mov x19,x0`
		return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff006676088)
	case 0x7a: // GPU_KEXTD (recipe 6): replaces `mov w0,#1` @0x77d40c0, right before the boot's own
		// `bl sendAllKextPersonalitiesToCatalog`. AGXFirmwareKextG5P's prelinked OSKext exists in sKextsByID
		// but has requireExplicitLoad set (bit6 @OSKext+0x81, because it lacks OSBundleRequired), so the send
		// omits its IOResources personality. We clear that bit for just this kext, so the REAL in-kernel
		// catalogue+match+start brings it up fully (proper boot thread/timing) -> AGXAccelerator::start's
		// waitForMatchingService later finds the genuine service and its success path (useFirmwareService/
		// loadFirmware) works -> RTBuddy -> Fender 0x44 -> gpu.go HELLO->Running -> MTL device.
		// Recipe 7: force AGX's catalogue+match EARLY here (on the normal boot thread, before AGXAccelerator
		// ever runs), via lookupKextWithIdentifier -> sendPersonalitiesToCatalog(startMatching=1). This is the
		// SAME call recipe 2 used, but recipe 2 ran it LATE on AGXAccelerator's about-to-block config thread;
		// running it early at the boot-send site gives the match the proper thread/timing (like the sibling
		// IOResources kexts that DO register). Then emulate `mov w0,#1` and let the normal boot send proceed.
		// Recipe 8: OSUnserializeXML(staged AGX personality XML) -> OSArray, then
		// gIOCatalogue->addDrivers(arr, startMatching=1). Builds the personality array EXPLICITLY (not via the
		// kext's copyPersonalitiesArray, which appears to yield nothing for AGX), catalogued + matched EARLY on
		// the boot thread, before AGXAccelerator runs.
		const (
			kextdSiteVA = 0xfffffff0077d40c0 // the patched `mov w0,#1`
			xmlVA       = 0xfffffff007d83000 // the staged personality-XML C-string (__PRELINK_INFO null tail)
			fnUnserXML  = 0xfffffff0076cd8a0 // OSUnserializeXML(const char*, OSString**)
			fnAddDrv    = 0xfffffff00772080c // IOCatalogue::addDrivers(OSArray*, bool startMatching)
			gIOCatPtr   = 0xfffffff007859370 // _gIOCatalogue (global ptr; deref for the instance)
			loadEnByte2 = 0xfffffff0077ff338 // sKernelKextLoadingEnabled
		)
		switch vm.kextdState {
		case 0: // OSUnserializeXML(xmlVA, NULL) -> OSArray* of the AGX personality
			vm.kextdState = 1
			vm.writeKmem(vcpu, loadEnByte2, 1, 1)
			_ = vcpuSetReg(vcpu, 0, xmlVA)
			_ = vcpuSetReg(vcpu, 1, 0)
			_ = vcpuSetReg(vcpu, 30, kextdSiteVA)
			log.Printf("vmm: GPU_KEXTD8: OSUnserializeXML(staged AGX personality)")
			return vcpuSetReg(vcpu, HV_REG_PC, fnUnserXML)
		case 1: // ARR in x0 -> addDrivers(gIOCatalogue, ARR, startMatching=1)
			arr, _ := vcpuGetReg(vcpu, 0)
			cat, _ := vm.readKmem(vcpu, gIOCatPtr)
			log.Printf("vmm: GPU_KEXTD8: OSUnserializeXML -> OSArray*=0x%x ; gIOCatalogue=0x%x ; addDrivers(arr,1)", arr, cat)
			if arr == 0 || cat == 0 {
				vm.kextdState = 3
				_ = vcpuSetReg(vcpu, 0, 1)
				return vcpuSetReg(vcpu, HV_REG_PC, kextdSiteVA+4)
			}
			vm.kextdState = 2
			_ = vcpuSetReg(vcpu, 0, cat)
			_ = vcpuSetReg(vcpu, 1, arr)
			_ = vcpuSetReg(vcpu, 2, 1) // startMatching=true
			_ = vcpuSetReg(vcpu, 30, kextdSiteVA)
			return vcpuSetReg(vcpu, HV_REG_PC, fnAddDrv)
		case 2: // addDrivers returned; emulate `mov w0,#1` and let the normal boot send proceed
			w0, _ := vcpuGetReg(vcpu, 0)
			vm.kextdState = 3
			log.Printf("vmm: GPU_KEXTD8: addDrivers -> %d (AGX personality catalogued+matched directly)", w0&1)
			_ = vcpuSetReg(vcpu, 0, 1)
			return vcpuSetReg(vcpu, HV_REG_PC, kextdSiteVA+4)
		default:
			_ = vcpuSetReg(vcpu, 0, 1)
			return vcpuSetReg(vcpu, HV_REG_PC, kextdSiteVA+4)
		}
	case 0x7f: // GPU_KEXTD: replaces `mov x0,x21` @0x6ccdd94 (AGXAccelerator::start's waitForMatchingService
		// loop head). Our minimal ramdisk never runs kextd, so AGXFirmwareKextG5P's IOResources personality
		// is never catalogued/matched and the wait spins forever. Act as kextd: the FIRST time, redirect this
		// thread to OSKextLoadKextWithIdentifier("com.apple.AGXFirmwareKextG5P") (the kext is already
		// prelinked, so this catalogues its personality, matches + starts it -> registerService). It returns
		// to the hvc (LR), where we emulate the replaced `mov x0,x21` and fall through to the real wait, which
		// now finds the service and lets start() proceed -> loadFirmware -> RTBuddy -> Fender 0x44 -> gpu.go
		// HELLO->Running -> AGXAccelerator publishes -> MTLCreateSystemDefaultDevice succeeds.
		// AGXFirmwareKextG5P's IOResources personality was filtered out of gIOCatalogue at boot
		// (requireExplicitLoad, because it lacks OSBundleRequired), and our minimal ramdisk has no kextd to
		// send it. Rather than fight the catalogue/matching path, directly reproduce what IOKit matching would
		// do for this IOResources driver — construct the real AGXFirmwareKextG5P and run its genuine start():
		//   alloc (MetaClass factory) -> IOService::init -> IOService::attach(gIOResources)
		//   -> AGXFirmwareKextG5P::start (super::start + registerService(0) -> publishes the service).
		// Then the real waitForMatchingService(serviceMatching("AGXFirmwareKextG5P")) finds it and start()
		// proceeds -> loadFirmware -> RTBuddy -> Fender 0x44 -> gpu.go HELLO->Running -> AGXAccelerator
		// publishes -> MTLCreateSystemDefaultDevice succeeds. x21 (the match dict) is callee-saved across all
		// four calls; inst/provider are stashed VM-side so no guest callee-saved reg is clobbered.
		const (
			kextdHookVA  = 0xfffffff006ccdd94 // the patched `mov x0,x21`
			fnAlloc      = 0xfffffff00667612c // AGXFirmwareKextG5P::MetaClass::alloc() -> new instance in x0
			fnInit       = 0xfffffff0076f9318 // IOService::init(OSDictionary*)
			fnAttach     = 0xfffffff0076fab5c // IOService::attach(IOService* provider)
			fnStart      = 0xfffffff006676078 // AGXFirmwareKextG5P::start(IOService* provider)
			fnRegister   = 0xfffffff0076f9b14 // IOService::registerService(IOOptionBits)
			gIOResources = 0xfffffff007884c38 // deref -> IOResources* provider
		)
		switch vm.kextdState {
		case 0: // read the provider, then call the MetaClass factory alloc()
			vm.kextdState = 1
			prov, _ := vm.readKmem(vcpu, gIOResources)
			vm.kextdProvider = prov
			log.Printf("vmm: GPU_KEXTD: step0 gIOResources=0x%x; step1 alloc AGXFirmwareKextG5P", prov)
			_ = vcpuSetReg(vcpu, 0, 0)
			_ = vcpuSetReg(vcpu, 30, kextdHookVA)
			return vcpuSetReg(vcpu, HV_REG_PC, fnAlloc)
		case 1: // alloc returned the instance -> init(inst, NULL)
			inst, _ := vcpuGetReg(vcpu, 0)
			vm.kextdInst = inst
			log.Printf("vmm: GPU_KEXTD: step1 inst=0x%x; step2 IOService::init", inst)
			if inst == 0 || vm.kextdProvider == 0 {
				vm.kextdState = 5
				x21, _ := vcpuGetReg(vcpu, 21)
				_ = vcpuSetReg(vcpu, 0, x21)
				return vcpuSetReg(vcpu, HV_REG_PC, kextdHookVA+4)
			}
			vm.kextdState = 2
			_ = vcpuSetReg(vcpu, 0, inst)
			_ = vcpuSetReg(vcpu, 1, 0)
			_ = vcpuSetReg(vcpu, 30, kextdHookVA)
			return vcpuSetReg(vcpu, HV_REG_PC, fnInit)
		case 2: // init done -> attach(inst, gIOResources)
			vm.kextdState = 3
			_ = vcpuSetReg(vcpu, 0, vm.kextdInst)
			_ = vcpuSetReg(vcpu, 1, vm.kextdProvider)
			_ = vcpuSetReg(vcpu, 30, kextdHookVA)
			return vcpuSetReg(vcpu, HV_REG_PC, fnAttach)
		case 3: // attach done -> start(inst, gIOResources) = the REAL kext start -> registerService
			w0, _ := vcpuGetReg(vcpu, 0)
			log.Printf("vmm: GPU_KEXTD: step3 attach->%d; step4 AGXFirmwareKextG5P::start", w0&1)
			vm.kextdState = 4
			_ = vcpuSetReg(vcpu, 0, vm.kextdInst)
			_ = vcpuSetReg(vcpu, 1, vm.kextdProvider)
			_ = vcpuSetReg(vcpu, 30, kextdHookVA)
			return vcpuSetReg(vcpu, HV_REG_PC, fnStart)
		case 4: // start done -> hand the real service DIRECTLY to start()'s success path (0x6ccdde8 `mov x22,x0`),
			// bypassing the registry lookup (which can't find it without kextd/catalogue cataloguing). x19
			// (AGXAccelerator this) and the stack are intact (callee-saved across the 4 calls), so the success
			// path runs normally: useFirmwareService(M, svc) -> loadFirmware -> RTBuddy -> Fender 0x44 RUN ->
			// gpu.go HELLO->Running -> AGXAccelerator publishes -> MTLCreateSystemDefaultDevice succeeds.
			const kextdSuccessVA = 0xfffffff006ccdde8 // the `mov x22,x0` at the head of start()'s found-service path
			w0, _ := vcpuGetReg(vcpu, 0)
			log.Printf("vmm: GPU_KEXTD: step4 start->%d; handing svc=0x%x to the success path (bypassing registry lookup)", w0&1, vm.kextdInst)
			vm.kextdState = 5
			_ = vcpuSetReg(vcpu, 0, vm.kextdInst) // x0 = the AGXFirmwareKextG5P service; 0x6ccdde8 does `mov x22,x0`
			return vcpuSetReg(vcpu, HV_REG_PC, kextdSuccessVA)
		case 5: // (reached only if AGXAccelerator loops back to 0x6ccdd94 later) behave as original `mov x0,x21`
			x21, _ := vcpuGetReg(vcpu, 21)
			_ = vcpuSetReg(vcpu, 0, x21)
			return vcpuSetReg(vcpu, HV_REG_PC, kextdHookVA+4)
		default: // later wait-loop iterations: behave exactly as the original `mov x0,x21`
			x21, _ := vcpuGetReg(vcpu, 21)
			_ = vcpuSetReg(vcpu, 0, x21)
			return vcpuSetReg(vcpu, HV_REG_PC, kextdHookVA+4)
		}
	case 0x7e: // GPU_BLR_PROBE: replaces `blr x8` @0x6ced7c4. Capture x8 (the real branch target) + the
		// object/vtable chain AT THE BLR (vs panic time), then faithfully emulate the blr and continue.
		x8, _ := vcpuGetReg(vcpu, 8)
		x0, _ := vcpuGetReg(vcpu, 0)
		x1, _ := vcpuGetReg(vcpu, 1)
		x19, _ := vcpuGetReg(vcpu, 19)
		vtbl, _ := vm.readKmem(vcpu, x0)
		slot20, _ := vm.readKmem(vcpu, vtbl+0x20)
		o10, _ := vm.readKmem(vcpu, x0+0x10)
		if vm.gpuBlrProbeN < 6 {
			vm.gpuBlrProbeN++
			log.Printf("vmm: GPU_BLR_PROBE #%d @0x6ced7c4 blr x8: x8(target)=0x%x x0(obj)=0x%x x1=0x%x x19=0x%x [obj]=vtbl=0x%x [vtbl+0x20]=0x%x [obj+0x10]=0x%x", vm.gpuBlrProbeN, x8, x0, x1, x19, vtbl, slot20, o10)
			vm.exitRingArmed = true // ring-buffer exit PCs so the panic dump shows the last ~96 exits before 0x4
		}
		// faithfully emulate `blr x8`: set LR=return addr (0x6ced7c8), branch to x8
		_ = vcpuSetReg(vcpu, 30, 0xfffffff006ced7c8)
		return vcpuSetReg(vcpu, HV_REG_PC, x8)
	case 0x7b: // GPU_ALLOCHOOK: AGXMetaFirmwareG5::alloc just returned M in x0 (pre-ctor, replaces `mov x19,x0`)
		m, _ := vcpuGetReg(vcpu, 0)
		_ = vcpuSetReg(vcpu, 19, m) // replay the patched `mov x19, x0`
		if vm.gpuAllocHookN < 4 {
			vm.gpuAllocHookN++
			nz := 0
			var w0, w178 uint64
			for q := uint64(0); q < 0x400; q += 8 {
				if v, ok := vm.readKmem(vcpu, m+q); ok {
					if v != 0 {
						nz++
					}
					if q == 0 {
						w0 = v
					}
					if q == 0x178 {
						w178 = v
					}
				}
			}
			log.Printf("vmm: GPU_ALLOCHOOK M=0x%x RAW zalloc result: %d/128 words nonzero, [M+0]=0x%x [M+0x178]=0x%x (#%d)", m, nz, w0, w178, vm.gpuAllocHookN)
		}
		return vm.advancePC(vcpu, 4)
	case 0x7c: // GPU_ALLOCHOOK store-probe: just after `str x0,[x19,#0x3f0]` (replaces `ldr x8,[x19]`)
		x19, _ := vcpuGetReg(vcpu, 19) // accel
		x0, _ := vcpuGetReg(vcpu, 0)   // value stored into accel+0x3f0 (= factory result M)
		if x8v, ok := vm.readKmem(vcpu, x19); ok {
			_ = vcpuSetReg(vcpu, 8, x8v) // replay `ldr x8,[x19]`
		}
		if vm.gpuAllocHookN < 8 {
			vm.gpuAllocHookN++
			f3f0, _ := vm.readKmem(vcpu, x19+0x3f0)
			log.Printf("vmm: GPU_ALLOCHOOK store: accel(x19)=0x%x M-stored(x0)=0x%x [accel+0x3f0]=0x%x (#%d)", x19, x0, f3f0, vm.gpuAllocHookN)
		}
		// PASSIVE watch (default, non-perturbing): capture accel+0x3f0's guest-physical at
		// the store, so the panic dump can later read that physical DIRECTLY (no watchpoint,
		// no single-step) and compare — distinguishing a clobber (phys holds garbage) from a
		// translation drift (phys still clean but the guest read got garbage).
		if vm.gpuAccelPhys == 0 && x19 >= 0xfffffff000000000 {
			ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
			if phys, _, ok := vm.xnuTranslate(ttbr1, x19+0x3f0); ok && phys >= xnuRamBase && phys-xnuRamBase < uint64(len(vm.ram)) {
				vm.gpuAccelPhys = phys
				vm.gpuAccelVA = x19 + 0x3f0
				vm.gpuAccelClean = x0
				log.Printf("vmm: GPU_PWATCH captured accel+0x3f0 VA 0x%x -> phys 0x%x cleanVal 0x%x", vm.gpuAccelVA, phys, x0)
			}
		}
		// Optional ACTIVE stage-2 watchpoint (perturbing; only if explicitly requested).
		if os.Getenv("VMM_GPU_S2WP") != "" && !vm.s2wpArmed && x19 >= 0xfffffff000000000 {
			ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
			if phys, _, ok := vm.xnuTranslate(ttbr1, x19+0x3f0); ok && phys >= xnuRamBase {
				vm.s2wpDwordIPA = phys &^ uint64(7)
				vm.s2wpPageIPA = phys &^ uint64(0x3fff)
				vm.s2wpCleanVal = x0
				if e := vmProtect(vm.s2wpPageIPA, 0x4000, MemoryRead|MemoryExec); e == nil {
					vm.s2wpArmed = true
					log.Printf("vmm: S2WP armed RO-trap page IPA 0x%x (dword 0x%x cleanVal 0x%x)", vm.s2wpPageIPA, vm.s2wpDwordIPA, x0)
				}
			}
		}
		return vm.advancePC(vcpu, 4)
	case 0x7d: // GPU_ALLOCHOOK read-probe: replaces `ldr x0,[x19,#0x3f0]` at 0x6ccdd60
		x19, _ := vcpuGetReg(vcpu, 19) // accel at the read
		m, _ := vm.readKmem(vcpu, x19+0x3f0)
		_ = vcpuSetReg(vcpu, 0, m) // replay `ldr x0,[x19,#0x3f0]`
		if vm.gpuAllocHookN < 14 {
			vm.gpuAllocHookN++
			log.Printf("vmm: GPU_ALLOCHOOK read: accel(x19)=0x%x [accel+0x3f0]=0x%x (#%d)", x19, m, vm.gpuAllocHookN)
		}
		return vm.advancePC(vcpu, 4)
	case 0x42: // boot progress probe: log the probe site and continue
		pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		lr, _ := vcpuGetReg(vcpu, 30)
		log.Printf("vmm: probe reached 0x%x (lr=0x%x)", pc, lr)
		if pc >= 0x40000000 && pc < 0x42000000 {
			// inline probe at idmap_cpu_replace_ttbr1 entry: instruction
			// fetches past this point hang (the tramp/vector VAs aren't
			// walkable here), so emulate the whole function instead of
			// resuming into the body: install the new swapper pgd in
			// TTBR1_EL1 and return directly to the caller via x30.
			x0, _ := vcpuGetReg(vcpu, 0)
			x30, _ := vcpuGetReg(vcpu, 30)
			// catcher (0x...983b800) and tramps (0x...983be00-0x983c000)
			// share one 2MB .data block; clear PXN on both 2MB slots the
			// region could span, then verify.
			vm.clearPXN(x0, 0xffff80000983b800)
			vm.clearPXN(x0, 0xffff80000983c000)
			vm.walkPT("swapper-vbar", x0, 0xffff80000983b800)
			if err := vcpuSetSysReg(vcpu, 0xc101, x0); err != nil { // TTBR1_EL1
				log.Printf("vmm: set ttbr1: %v", err)
			}
			if err := vcpuSetReg(vcpu, HV_REG_PC, x30); err != nil {
				log.Printf("vmm: set pc=lr: %v", err)
			}
			log.Printf("vmm: idmap emulated: ttbr1=0x%x resume pc=0x%x", x0, x30)
		}
		return nil
	case 0x71: // IOSurface create probe (VMM_XNU_SURFLOG): log every surface's dimensions.
		// Hooked at the `b 0x...b04` in the create/parse fn, AFTER width->[x19+0x90] and
		// height->[x19+0x94] are stored (x19 = the IOSurface obj). Gating test for the
		// software-compositor path: does SpringBoard/backboardd allocate SCREEN-SIZED layer
		// backing stores (i.e. is the UI being CPU-rendered at all)? Read-only + emulate
		// the branch (set PC to its target) so behaviour is unchanged.
		x19, _ := vcpuGetReg(vcpu, 19)
		w, wok := vm.readKmem32(vcpu, x19+0x90)
		h, hok := vm.readKmem32(vcpu, x19+0x94)
		if wok && hok && w > 0 && h > 0 && w < 0x4000 && h < 0x4000 {
			px := uint64(w) * uint64(h)
			vm.surfBig++ // total surfaces seen through this path
			if px >= 100*100 || vm.surfLogged < 60 {
				log.Printf("vmm: SURF create %dx%d (px=%d, #%d)", w, h, px, vm.surfBig)
				vm.surfLogged++
			}
		} else if vm.surfLogged < 60 {
			log.Printf("vmm: SURF create (no-wh) x19=0x%x wok=%v hok=%v w=%d h=%d", x19, wok, hok, w, h)
			vm.surfLogged++
		}
		return vcpuSetReg(vcpu, HV_REG_PC, 0xfffffff005dcfb04) // emulate `b 0x...b04`
	case 0x72: // IOSurface BINARY-create probe (the CoreAnimation/IOSurfaceCreate path).
		// Hooked at `mov x0,x20` @0x5dd692c, right after width->[x19+0x90] & height->
		// [x19+0x94] were stored. x19 = surface obj. Emulate the reg copy + advance.
		x19b, _ := vcpuGetReg(vcpu, 19)
		w, wok := vm.readKmem32(vcpu, x19b+0x90)
		h, hok := vm.readKmem32(vcpu, x19b+0x94)
		if wok && hok && w > 0 && h > 0 && w < 0x4000 && h < 0x4000 {
			px := uint64(w) * uint64(h)
			vm.surfBig++
			if px >= 100*100 || vm.surfLogged < 80 {
				log.Printf("vmm: SURF(bin) %dx%d (px=%d, #%d)", w, h, px, vm.surfBig)
				vm.surfLogged++
			}
		}
		x20b, _ := vcpuGetReg(vcpu, 20)
		if err := vcpuSetReg(vcpu, 0, x20b); err != nil { // emulate `mov x0,x20`
			return err
		}
		return vm.advancePC(vcpu, 4)
	case 0x76: // CM_DECMPFS: decmpfs pagein decompression hook. Cold-patched at
		// 0xfffffff00735ac34 (`mov x21,x0`), the instruction right after the per-type
		// decompressor `blr x8` inside decmpfs_fetch_uncompressed_data. At this point the
		// plaintext page has just been written into the ubc_upl_map'd page-cache buffer:
		//   x19 = decmpfs_vector*  (*(x19) = buf = the mapped kernel VA of the page)
		//   x25 = decoded byte length (callee-saved)
		//   x0  = decoder status (0 = success)
		// We scan the freshly-decompressed bytes for containermanagerd's persona-query
		// signature and rewrite the blocking `bl objc_msgSend` -> `mov x0,#0` IN the
		// page-cache page BEFORE it is unmapped/mapped-executable. Race-free (the buffer IS
		// the page every fault maps) and cheap (one small bytes.Index per real pagein, no
		// continuous full-RAM scan -> no ApplePMGR perf-state watchdog trip). Then emulate
		// the replaced `mov x21,x0` and advance.
		x0d, _ := vcpuGetReg(vcpu, 0)
		// INERT until kbSeDone: cold-patched from t=0 (I-cache-safe), but the EXPENSIVE
		// buffer read+scan must NOT run during early-IOKit driver matching — that grind is
		// what lost the AppleS8000AESAccelerator<->IOAESAccelerator publish race.
		// Before kbSeDone (and after we've patched CM, cmDecmpfsDone) just emulate + advance,
		// so early/late decompressions cost only a bare VM-exit. keybagd being up (kbSeDone)
		// means IOKit root matching is finished; CM launches right after, so the scan window
		// opens exactly when needed.
		if vm.kbSeDone && !vm.cmDecmpfsDone {
			vm.decmpfsHits++
			if vm.decmpfsHits == 1 {
				log.Printf("vmm: CM_DECMPFS scan ACTIVE (first post-kbSeDone decompress at t=%.1fs)", time.Since(vm.bootTime).Seconds())
			}
			if x0d == 0 {
				x19d, _ := vcpuGetReg(vcpu, 19)
				x25d, _ := vcpuGetReg(vcpu, 25)
				if bufPtr, ok := vm.readKmem(vcpu, x19d); ok {
					before := vm.cmDecmpfsPatched
					vm.decmpfsPatchCM(vcpu, bufPtr, x25d)
					if vm.cmDecmpfsPatched > before {
						// Patched containermanagerd's live page. DISARM: restore the original
						// `mov x21,x0` at 0x735ac34 so decmpfs stops trapping for the rest of
						// boot (the per-decompress overhead is no longer needed). Even if the
						// guest I-cache serves the stale hvc for a moment, cmDecmpfsDone keeps
						// the handler inert until the line refills.
						if vm.writeKmem(vcpu, 0xfffffff00735ac34, 0xaa0003f5, 4) {
							vm.cmDecmpfsDone = true
							log.Printf("vmm: CM_DECMPFS disarmed hvc @0x735ac34 after %d active hit(s) — CM page patched, hook removed", vm.decmpfsHits)
						}
					}
				}
			}
		}
		if err := vcpuSetReg(vcpu, 21, x0d); err != nil { // emulate `mov x21,x0`
			return err
		}
		return vm.advancePC(vcpu, 4)
	case 0x73: // setConsoleInfo probe: a driver is registering a console framebuffer.
		// x1 = PE_Video* {baseAddr@0, rowBytes@8, width@0x10, height@0x18, depth@0x20}.
		// Logs it so we can capture kernel/verbose text drawn to that FB (GPU-free).
		x1c, _ := vcpuGetReg(vcpu, 1)
		x2c, _ := vcpuGetReg(vcpu, 2)
		base, _ := vm.readKmem(vcpu, x1c)
		rb, _ := vm.readKmem(vcpu, x1c+8)
		wv, _ := vm.readKmem(vcpu, x1c+0x10)
		hv, _ := vm.readKmem(vcpu, x1c+0x18)
		dp, _ := vm.readKmem(vcpu, x1c+0x20)
		lr, _ := vcpuGetReg(vcpu, 30)
		log.Printf("vmm: setConsoleInfo base=0x%x rowBytes=%d %dx%d depth=%d op=%d lr=0x%x", base, rb, wv, hv, dp, x2c, lr)
		if err := vcpuSetReg(vcpu, 0, x1c); err != nil { // emulate `mov x0,x1`
			return err
		}
		return vm.advancePC(vcpu, 4)
	case 0x75: // DISP_FORCE: supply "display-timing-info" (640x1136) to startWithIBoot.
		// Replaces `bl readDataInEDT` @0x5f0c8c4. Args as set up: x4 = out buffer
		// (8 x uint32). The struct: out[0]=width, out[4]=height (rest = h/v timing).
		// Fill it with a 640x1136 mode and return w0=1 (success) so the display object
		// gets valid dimensions -> CoreDisplay can build a 640x1136 UIScreen.
		x4t, _ := vcpuGetReg(vcpu, 4)
		var tb [32]byte
		binary.LittleEndian.PutUint32(tb[0:], 640)   // out[0] width
		binary.LittleEndian.PutUint32(tb[4:], 16)    // h front porch-ish
		binary.LittleEndian.PutUint32(tb[8:], 4)     // h sync
		binary.LittleEndian.PutUint32(tb[12:], 20)   // h back porch
		binary.LittleEndian.PutUint32(tb[16:], 1136) // out[4] height
		binary.LittleEndian.PutUint32(tb[20:], 8)    // v front porch
		binary.LittleEndian.PutUint32(tb[24:], 2)    // v sync
		binary.LittleEndian.PutUint32(tb[28:], 10)   // v back porch
		ok := vm.writeKmemBuf(vcpu, x4t, tb[:])
		if vm.dispISRLogged < 5 {
			log.Printf("vmm: DISP_FORCE supplied 640x1136 timing to buf x4=0x%x (ok=%v)", x4t, ok)
			vm.dispISRLogged++
		}
		if err := vcpuSetReg(vcpu, 0, 1); err != nil { // return true
			return err
		}
		return vm.advancePC(vcpu, 4)
	case 0x63: // emulated CNTVCT_EL0 read: VMM-provided guest time
		val := machTime() - vm.machBoot
		if vm.detMode {
			val = vm.guestTime()
		}
		if err := vcpuSetReg(vcpu, 0, val); err != nil {
			return err
		}
		return nil
	case 0x62: // msr vbar_el1 probe: log installed vector base, emulate the write
		pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		lr, _ := vcpuGetReg(vcpu, 30)
		var xs [6]uint64
		for i := uint32(0); i < 6; i++ {
			xs[i], _ = vcpuGetReg(vcpu, i)
		}
		// the vector base is whichever operand register holds a kernel VA
		// (>= 0xffff000000000000); default to x0 (the common encoding).
		val := xs[0]
		for _, v := range xs {
			if v >= 0xffff000000000000 {
				val = v
				break
			}
		}
		log.Printf("vmm: VBAR-WRITE pc=0x%x lr=0x%x -> 0x%x (x0=0x%x x1=0x%x x2=0x%x x3=0x%x)", pc, lr, val, xs[0], xs[1], xs[2], xs[3])
		if err := vcpuSetSysReg(vcpu, 0xc600, val); err != nil {
			log.Printf("vmm: set vbar: %v", err)
		}
		return nil
	case 0x43: // hot-path probe (fdt_next_node): count only
		vm.bump(&vm.probeHot)
		return nil
	case 0x44: // fdt_get_mem_rsv count
		vm.bump(&vm.probeHot2)
		return nil
	case 0x45: // memblock_reserve count
		vm.bump(&vm.probeHot3)
		return nil
	case 0x46: // map_kernel_segment count
		vm.bump(&vm.probeHot4)
		return nil
	case 0x47: // __set_fixmap count
		vm.bump(&vm.probeHot5)
		return nil
	case 0x48: // __create_pgd_mapping count
		vm.bump(&vm.probeHot6)
		return nil
	case 0x49: // __apply_alternatives count
		vm.bump(&vm.probeHot7)
		return nil
	case 0x4a: // __early_ioremap count
		vm.bump(&vm.probeHot8)
		return nil
	case 0x4b: // ldxr loop count
		vm.bump(&vm.probeHot9)
		return nil
	case 0x4c: // fdt_next_property_offset count
		vm.bump(&vm.probeHot10)
		return nil
	case 0x4d: // fdt_get_name count
		vm.bump(&vm.probeHot11)
		return nil
	case 0x4e: // early_init_dt_alloc_memory_arch: log size/align
		vm.bump(&vm.probeHot12)
		x0, _ := vcpuGetReg(vcpu, 0)
		x1, _ := vcpuGetReg(vcpu, 1)
		log.Printf("vmm: dt_alloc size=0x%x align=0x%x", x0, x1)
		return nil
	case 0x4f: // 2nd unflatten_dt_nodes call count
		vm.bump(&vm.probeHot13)
		return nil
	case 0x50: // __unflatten memset: log x2 (size)
		x2, _ := vcpuGetReg(vcpu, 2)
		log.Printf("vmm: unflatten memset size x2=0x%x", x2)
		return nil
	case 0x51: // memblock_find_in_range_node count
		vm.bump(&vm.probeHot14)
		return nil
	case 0x52: // __next_mem_range count
		vm.bump(&vm.probeHot15)
		return nil
	case 0x53: // post-alloc (log + count)
		vm.bump(&vm.probeHot16)
		return nil
	case 0x54: // memblock_alloc_try_nid count
		vm.bump(&vm.probeHot17)
		return nil
	case 0x55: // memblock_alloc_internal count
		vm.bump(&vm.probeHot18)
		return nil
	case 0x56: // slab_is_available count
		vm.bump(&vm.probeHot19)
		return nil
	case 0x57: // memblock_alloc_range_nid count
		vm.bump(&vm.probeHot20)
		return nil
	case 0x58: // kmemleak_alloc_phys count
		vm.bump(&vm.probeHot21)
		return nil
	case 0x59: // fdt_getprop_by_offset count
		vm.bump(&vm.probeHot22)
		return nil
	case 0x5a: // __next_mem_range_rev count
		vm.bump(&vm.probeHot23)
		return nil
	case 0x5b: // kobject_init count
		vm.bump(&vm.probeHot24)
		return nil
	case 0x5c: // reverse_nodes count
		vm.bump(&vm.probeHot25)
		return nil
	case 0x5d: // internal 2nd range_nid count
		vm.bump(&vm.probeHot26)
		return nil
	case 0x5e: // blr x20 probe: log the idmap call target
		x0, _ := vcpuGetReg(vcpu, 0)
		x1, _ := vcpuGetReg(vcpu, 1)
		x20, _ := vcpuGetReg(vcpu, 20)
		lr, _ := vcpuGetReg(vcpu, 30)
		log.Printf("vmm: idmap blr: x0=0x%x x1=0x%x x20=0x%x lr=0x%x", x0, x1, x20, lr)
		if vm.noGic {
			if err := vtimerWatchdogNoGic(vcpu, machTime()-vm.machBoot); err != nil {
				log.Printf("vmm: arm vtimer: %v", err)
			}
			vm.vtimerArmed = true
		}
		return nil
	case 0x5f: // idmap mid-function probe (msr ttbr1_el1, x3)
		pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		lr, _ := vcpuGetReg(vcpu, 30)
		x3, _ := vcpuGetReg(vcpu, 3)
		log.Printf("vmm: idmap mid: pc=0x%x lr=0x%x x3=0x%x", pc, lr, x3)
		return nil
	case 0x60: // idmap ret probe
		pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
		lr, _ := vcpuGetReg(vcpu, 30)
		log.Printf("vmm: idmap ret: pc=0x%x lr=0x%x", pc, lr)
		return nil
	case 0x78: // XNU illegal-PA probe: dump the PA (on the stack) and phys range
		sp, _ := vcpuGetSysReg(vcpu, 0xc208)
		rdRam := func(off uint64) uint64 {
			if off+8 <= uint64(len(vm.ram)) {
				return binary.LittleEndian.Uint64(vm.ram[off:])
			}
			return 0
		}
		rdGuest := func(a uint64) uint64 {
			if o := a & 0x7fffffffff; o >= 0x7000000000 {
				return rdRam(o - 0x7000000000)
			}
			return 0
		}
		var stk []string
		for i := uint64(0); i < 0x30; i += 8 {
			stk = append(stk, fmt.Sprintf("[sp+0x%x]=0x%x", i, rdGuest(sp+i)))
		}
		x30, _ := vcpuGetReg(vcpu, 30)
		log.Printf("vmm: XNU PAPROBE lr(caller)=0x%x phys_base=0x%x size=0x%x sp=0x%x %s",
			x30, rdRam(0x71167e0), rdRam(0x70cb650), sp, strings.Join(stk, " "))
		vm.halted = true
		return nil
	case 0x77: // XNU vector probe: guest took a native EL1 exception; dump it
		slot, _ := vcpuGetReg(vcpu, 10)
		elr, _ := vcpuGetSysReg(vcpu, 0xc201)
		esr1, _ := vcpuGetSysReg(vcpu, 0xc290) // ESR_EL1
		esr2, _ := vcpuGetSysReg(vcpu, 0xc290) // ESR (catcher form)
		far, _ := vcpuGetSysReg(vcpu, 0xc300)  // FAR_EL1
		spsr, _ := vcpuGetSysReg(vcpu, 0xc200)
		ttbr0, _ := vcpuGetSysReg(vcpu, 0xc100)
		ttbr1, _ := vcpuGetSysReg(vcpu, 0xc101)
		sctlr, _ := vcpuGetSysReg(vcpu, 0xc080)
		sp1, _ := vcpuGetSysReg(vcpu, 0xc208)
		ec := (esr1 >> 26) & 0x3f
		if ec == 0 {
			ec = (esr2 >> 26) & 0x3f
		}
		var regs []string
		for r := 0; r <= 30; r++ {
			if v, e := vcpuGetReg(vcpu, uint32(r)); e == nil {
				regs = append(regs, fmt.Sprintf("x%d=0x%x", r, v))
			}
		}
		instrAtElr, _ := vm.readInstrAt(vcpu, elr)
		log.Printf("vmm: XNU VECPROBE slot=%d (vec %s) ec=0x%x elr=0x%x instr@elr=0x%08x esr1=0x%x esr2=0x%x far=0x%x spsr=0x%x",
			slot, vecName(slot), ec, elr, instrAtElr, esr1, esr2, far, spsr)
		log.Printf("vmm: XNU VECPROBE ttbr0=0x%x ttbr1=0x%x sctlr=0x%x sp_el1=0x%x", ttbr0, ttbr1, sctlr, sp1)
		// Walk the guest TTBR1 for elr with 16KB-granule / T1SZ=25 geometry
		// (L1=VA[38:36], L2=VA[35:25], 32MB blocks) and compare the physical it
		// maps to against where we actually loaded that VA (ram[elr-virtBase]).
		{
			v := elr & 0x7fffffffff
			l1base := ttbr1 & 0x0000ffffffffc000
			rd := func(pa uint64) (uint64, bool) {
				if pa >= 0x7000000000 && pa-0x7000000000+8 <= uint64(len(vm.ram)) {
					return binary.LittleEndian.Uint64(vm.ram[pa-0x7000000000:]), true
				}
				return 0, false
			}
			d1, ok1 := rd(l1base + ((v>>36)&0x7)*8)
			mapped, want := uint64(0), 0x7000000000+(elr-0xfffffff007004000)
			gotinstr := uint32(0)
			if ok1 && d1&1 == 1 {
				if d1&2 == 0 { // L1 block (unlikely)
					mapped = (d1 & 0x0000fffffffff000) | (v & 0xfffffffff)
				} else {
					l2 := d1 & 0x0000ffffffffc000
					l2d := l2 + ((v>>25)&0x7ff)*8
					if d2, ok2 := rd(l2d); ok2 && d2&1 == 1 {
						mapped = (d2 & 0x0000fffffe000000) | (v & 0x1ffffff)
						if gi, ok := rd(mapped &^ 7); ok {
							gotinstr = uint32(gi >> ((mapped & 4) * 8))
						}
						log.Printf("vmm: XNU TTBR1 detail l1d=0x%x l2desc@0x%x=0x%x", d1, l2d, d2)
					}
				}
			}
			log.Printf("vmm: XNU TTBR1 walk elr=0x%x -> mapped_pa=0x%x (want 0x%x) guest-fetches=0x%08x", elr, mapped, want, gotinstr)
		}
		if ec == 0x24 || ec == 0x25 {
			vm.xnuDumpTTBR0Coverage(ttbr0)
		}
		log.Printf("vmm: XNU VECPROBE regs: %s", strings.Join(regs, " "))
		if os.Getenv("VMM_XNU_ILCLEAR") == "1" && ec == 0 {
			// Experiment: clear PSTATE.IL and resume the faulting instruction. If
			// the guest then makes progress, the EC-0 was an illegal-execution-
			// state set by the ret into high-VA execution.
			newspsr := spsr &^ (1 << 20) // clear IL
			_ = vcpuSetReg(vcpu, HV_REG_CPSR, newspsr)
			_ = vcpuSetReg(vcpu, HV_REG_PC, elr)
			if vm.ilClears < 8 {
				log.Printf("vmm: XNU ILCLEAR resume elr=0x%x spsr 0x%x->0x%x", elr, spsr, newspsr)
			}
			vm.ilClears++
			return nil
		}
		vm.halted = true
		return nil
	case 0x41: // hyp-panic entry probe: report the caller (x30) and halt
		lr, _ := vcpuGetReg(vcpu, 30)
		var regs []string
		for r := 0; r <= 5; r++ {
			if v, err := vcpuGetReg(vcpu, uint32(r)); err == nil {
				regs = append(regs, fmt.Sprintf("x%d=0x%x", r, v))
			}
		}
		log.Printf("vmm: *** ENTERED HYP PANIC: lr=0x%x %s", lr, strings.Join(regs, " "))
		vm.halted = true
		return nil
	case 0x40: // eret emulation: jump to x30 (the kernel's lr; ELR_EL1 is clobbered)
		ret, err := vcpuGetReg(vcpu, 30)
		if err != nil {
			return err
		}
		if vm.trace && vm.traps <= 40 {
			log.Printf("vmm[%d]: eret backdoor -> 0x%x", vm.traps, ret)
		}
		// secondaries resume directly at x30: the catcher-eret dance faults
		// on them (illegal-execution-state exception taken at the eret)
		if vm.cpuID(vcpu) != 0 {
			if err := vcpuSetSysReg(vcpu, 0xc200, 0x3c5); err != nil { // EL1h, DAIF masked
				return err
			}
			return vcpuSetReg(vcpu, HV_REG_PC, ret)
		}
		// primary: resume via the catcher's own eret with DAIF cleared so the
		// vtimer PPI can interrupt the guest afterwards
		if err := vcpuSetSysReg(vcpu, 0xc201, ret); err != nil { // ELR_EL1
			return err
		}
		spsr := uint64(0x5) // EL1h, DAIF unmasked
		if err := vcpuSetSysReg(vcpu, 0xc200, spsr); err != nil {
			return err
		}
		return vcpuSetReg(vcpu, HV_REG_PC, vm.catcherPA+4*0x80+8)
	case hvcSetSCTLR:
		x0, err := vcpuGetReg(vcpu, 0)
		if err != nil {
			return err
		}
		if err := vcpuSetSysReg(vcpu, 0xc080, x0); err != nil {
			return err
		}
		return vm.advancePC(vcpu, 4)
	case hvcGetSCTLR:
		v, err := vcpuGetSysReg(vcpu, 0xc080)
		if err != nil {
			return err
		}
		if err := vcpuSetReg(vcpu, 0, v); err != nil {
			return err
		}
		return vm.advancePC(vcpu, 4)
	}

	// check whether this hvc came from our trap catcher (pc inside catcher,
	// PA form before the MMU is on, VA form after)
	if pc, err := vcpuGetReg(vcpu, HV_REG_PC); err == nil {
		inCatcher := pc >= vm.catcherPA && pc < vm.catcherPA+catcherSize
		if !inCatcher {
			inCatcher = pc >= vm.catcherVA && pc < vm.catcherVA+catcherSize
		}
		if inCatcher {
			slot, _ := vcpuGetReg(vcpu, 10)
			esr, _ := vcpuGetSysReg(vcpu, 0xc290)

			if vm.trace && vm.traps <= 30 {
				spsr, _ := vcpuGetSysReg(vcpu, 0xc200)
				elr, _ := vcpuGetSysReg(vcpu, 0xc201)
				instr, _ := vm.readInstr(elr)
				lr, _ := vcpuGetReg(vcpu, 30)
				sp1, e_sp := vcpuGetSysReg(vcpu, 0xe208)
				sctlr, e_sc := vcpuGetSysReg(vcpu, 0xc080)
				ttbr1, e_t1 := vcpuGetSysReg(vcpu, 0xc101)
				ttbr0, e_t0 := vcpuGetSysReg(vcpu, 0xc100)
				tcr, e_tc := vcpuGetSysReg(vcpu, 0xc102)
				mair, e_ma := vcpuGetSysReg(vcpu, 0xc510)
				x29, _ := vcpuGetReg(vcpu, 29)
				fp := x29 - 0xffff800008000000 + 0x40080000
				fpstr := ""
				if fp >= RamBase && fp+0x40 <= RamBase+uint64(len(vm.ram)) {
					for i := uint64(0); i < 0x40; i += 8 {
						fpstr += fmt.Sprintf(" %016x", binary.LittleEndian.Uint64(vm.ram[fp-RamBase+i:fp-RamBase+i+8]))
					}
				}
				log.Printf("vmm[%d]: catcher slot=%d spsr=0x%x elr=0x%x instr=0x%08x lr=0x%x esr=0x%x x29=0x%x sp_el1=0x%x(%v) sctlr=0x%x(%v) ttbr0=0x%x(%v) ttbr1=0x%x(%v) tcr=0x%x(%v) mair=0x%x(%v) fp%s", vm.traps, slot, spsr, elr, instr, lr, esr, x29, sp1, e_sp, sctlr, e_sc, ttbr0, e_t0, ttbr1, e_t1, tcr, e_tc, mair, e_ma, fpstr)
			}

			// IRQ/FIQ/SError vectors: resume (delivered interrupts, nothing to emulate)
			if slot != 8 && slot != 12 {
				elr, _ := vcpuGetSysReg(vcpu, 0xc201)
				if vm.cpuID(vcpu) != 0 {
					esrD, _ := vcpuGetSysReg(vcpu, 0xc290)
					esrD2, _ := vcpuGetSysReg(vcpu, 0xc290)
					farD, _ := vcpuGetSysReg(vcpu, 0xc300)
					spsrD, _ := vcpuGetSysReg(vcpu, 0xc200)
					log.Printf("vmm[cpu%d]: CATCHER slot=%d elr=0x%x esr(0xc290)=0x%x esr(0xc110)=0x%x far=0x%x spsr=0x%x", vm.cpuID(vcpu), slot, elr, esrD, esrD2, farD, spsrD)
				}
				if vm.stepFile != nil {
					var b [8]byte
					binary.LittleEndian.PutUint64(b[:], elr)
					vm.stepFile.Write(b[:])
					vm.stepCount++
					if vm.stepCount%100000 == 0 {
						log.Printf("vmm: sampled %d, pc=0x%x", vm.stepCount, elr)
					}
				}
				if vm.trace {
					vm.traps++
					if vm.traps <= 3000 {
						log.Printf("vmm[s%d]: pc=0x%x", vm.traps, elr)
					}
					// clear the vtimer PPI's pending bit so it only fires
					// again at the next CVAL expiry (else it re-delivers
					// immediately since the guest never EOIs it)
					if !vm.noGic {
						if err := gicClearVtimerPending(vcpu); err != nil {
							return err
						}
					}
					// re-arm the vtimer for the next ~33ms sample window
					guestNow := machTime() - vm.machBoot
					if err := vtimerRearm(vcpu, guestNow); err != nil {
						return err
					}
				}
				vm.irqSeeded = true
				// clear the seeded vIRQ line so it doesn't re-deliver
				// immediately on every subsequent run
				if err := vcpuSetPendingIRQ(vcpu, false); err != nil {
					log.Printf("vmm: clear pending irq: %v", err)
				}
				// resume via the catcher's own eret with I and F cleared in
				// SPSR_EL1 so the vtimer PPI keeps delivering afterwards
				// (exception entry masks DAIF; a plain PC-set keeps I set)
				spsr, err := vcpuGetSysReg(vcpu, 0xc200)
				if err != nil {
					return err
				}
				spsr &^= 0xC0
				if err := vcpuSetSysReg(vcpu, 0xc200, spsr); err != nil {
					return err
				}
				if err := vcpuSetSysReg(vcpu, 0xc201, elr); err != nil {
					return err
				}
				pc, err := vcpuGetReg(vcpu, HV_REG_PC)
				if err != nil {
					return err
				}
				// resume at the catcher's eret: use the VA form once the
				// guest MMU is on (the interrupted elr is a VA then)
				if elr >= 0xffff000000000000 {
					slotNo := (pc - vm.catcherVA) / 0x80
					return vcpuSetReg(vcpu, HV_REG_PC, vm.catcherVA+slotNo*0x80+8)
				}
				slotNo := (pc - vm.catcherPA) / 0x80
				return vcpuSetReg(vcpu, HV_REG_PC, vm.catcherPA+slotNo*0x80+8)
			}

			// software step: record PC, resume at ELR
			ec := (esr >> 26) & 0x3f
			if ec == 0x32 || ec == 0x33 {
				elr, _ := vcpuGetSysReg(vcpu, 0xc201)
				if vm.stepFile != nil {
					var b [8]byte
					binary.LittleEndian.PutUint64(b[:], elr)
					vm.stepFile.Write(b[:])
					vm.stepCount++
					if vm.stepCount%100000 == 0 {
						log.Printf("vmm: stepped %d instructions, last pc=0x%x", vm.stepCount, elr)
					}
				}
				return vcpuSetReg(vcpu, HV_REG_PC, elr)
			}

			// sysreg trap: emulate the instruction and resume
			if (esr>>26)&0x3f == 0x18 {
				return vm.emulateSysregTrap(vcpu, esr)
			}

			// injected undefined-instruction trap (EC 0): decode + emulate
			if (esr>>26)&0x3f == 0x00 {
				elr, err := vcpuGetSysReg(vcpu, 0xc201)
				if err != nil {
					return err
				}
				instr, err := vm.readInstr(elr)
				if err != nil {
					return err
				}
				// eret: return to the kernel's LR via the catcher's own eret.
				// Its ELR_EL1 was clobbered by the trap entry; the return
				// target lived in x30 (the kernel did msr elr_el1, lr).
				if instr == 0xd69f03e0 {
					ret, err := vcpuGetReg(vcpu, 30)
					if err != nil {
						return err
					}
					if vm.trace && vm.traps <= 40 {
						log.Printf("vmm[%d]: eret emulated -> 0x%x", vm.traps, ret)
					}
					spsr := uint64(0x3C5) // EL1h, DAIF masked (kernel INIT_PSTATE)
					if vm.trace {
						spsr &^= 0x3C0
					}
					if err := vcpuSetSysReg(vcpu, 0xc201, ret); err != nil { // ELR_EL1
						return err
					}
					if err := vcpuSetSysReg(vcpu, 0xc200, spsr); err != nil { // SPSR_EL1
						return err
					}
					pc, err := vcpuGetReg(vcpu, HV_REG_PC)
					if err != nil {
						return err
					}
					slot := (pc - vm.catcherPA) / 0x80
					return vcpuSetReg(vcpu, HV_REG_PC, vm.catcherPA+slot*0x80+8)
				}
				op := (instr >> 20) & 0xfff
				if op == 0xd53 || op == 0xd51 {
					return vm.emulateSysregInstr(vcpu, elr, instr)
				}
				// DC ZVA (0xd50b7420|Rt): zero the 64-byte block at Xt. XNU's page-zero
				// fast path (fillPage/bzero) is a hardcoded `dc zva,Xt; add Xt,#0x40` loop
				// that does NOT check DCZID.DZP, so it runs even though we report DZP=1.
				// A VM MUST actually perform the zero — no-op'ing it (as the generic case
				// below did) leaves Z_ZERO/zero-fill pages dirty, so later allocations come
				// back holding stale heap pointers (e.g. AGXMetaFirmwareG5+0x178 -> GPU
				// instruction-fetch-abort panic). Must precede the generic dc/ic/tlbi no-op.
				if instr&0xffffffe0 == 0xd50b7420 {
					rt := instr & 0x1f
					if rt != 31 {
						if va, err := vcpuGetReg(vcpu, uint32(rt)); err == nil {
							vm.writeKmemBuf(vcpu, va&^63, make([]byte, 64))
						}
					}
					if vm.dczvaN < 8 {
						vm.dczvaN++
						rt2 := instr & 0x1f
						va, _ := vcpuGetReg(vcpu, uint32(rt2))
						log.Printf("vmm: DC ZVA emulated (zero 64B) va=0x%x pc=0x%x (#%d)", va&^63, elr, vm.dczvaN)
					}
					return vm.resumeFromException(vcpu, elr+4)
				}
				// dc/ic/at/tlbi system instructions: functional no-ops in a VM
				if instr&0xfff00000 == 0xd5000000 {
					if crn := (instr >> 12) & 0xf; crn == 0x8 && vm.tlbiNoopN < 40 {
						// TLBI (CRn=8): no-oping this breaks TLB coherency after the guest
						// remaps a page -> stale translation -> reads the OLD physical.
						vm.tlbiNoopN++
						pc, _ := vcpuGetReg(vcpu, HV_REG_PC)
						log.Printf("vmm: TLBI-noop#%d instr=0x%08x pc=0x%x op1=%d CRm=%d op2=%d", vm.tlbiNoopN, instr, pc, (instr>>16)&0x7, (instr>>8)&0xf, (instr>>5)&0x7)
					}
					return vm.resumeFromException(vcpu, elr+4)
				}
				// cache maintenance by set/way (0xd50b7520-0xd50bfa20 range)
				if instr&0xfff00000 == 0xd50b0000 {
					return vm.resumeFromException(vcpu, elr+4)
				}
			}

			elr, e1 := vcpuGetSysReg(vcpu, 0xc201)
			esr, e2 := vcpuGetSysReg(vcpu, 0xc290)
			far, e3 := vcpuGetSysReg(vcpu, 0xc300)
			spsr, e4 := vcpuGetSysReg(vcpu, 0xc200)
			ttbr0, e5 := vcpuGetSysReg(vcpu, 0xc100)
			ttbr1, e6 := vcpuGetSysReg(vcpu, 0xc101)
			sctlr, e7 := vcpuGetSysReg(vcpu, 0xc080)
			sysregErrs := fmt.Sprintf("elr:%v esr:%v far:%v spsr:%v ttbr0:%v ttbr1:%v sctlr:%v", e1, e2, e3, e4, e5, e6, e7)
			var regs []string
			for r := 0; r <= 30; r++ {
				if v, err := vcpuGetReg(vcpu, uint32(r)); err == nil {
					regs = append(regs, fmt.Sprintf("x%d=0x%x", r, v))
				}
			}
			sp1, _ := vcpuGetSysReg(vcpu, 0xe208)
			stack := ""
			if sp1 >= RamBase && sp1+0x80 <= RamBase+uint64(len(vm.ram)) {
				for i := uint64(0); i < 0x80; i += 8 {
					stack += fmt.Sprintf(" %016x", binary.LittleEndian.Uint64(vm.ram[sp1-RamBase+i:sp1-RamBase+i+8]))
				}
			}
			code := ""
			if elr >= RamBase && elr+16 <= RamBase+uint64(len(vm.ram)) {
				for i := uint64(0); i < 16; i += 4 {
					code += fmt.Sprintf(" %08x", binary.LittleEndian.Uint32(vm.ram[elr-RamBase+i:elr-RamBase+i+4]))
				}
			}
			pre := ""
			if elr >= RamBase+0x20 && elr <= RamBase+uint64(len(vm.ram)) {
				for i := uint64(0x20); i > 0; i -= 4 {
					pre += fmt.Sprintf(" %08x", binary.LittleEndian.Uint32(vm.ram[elr-RamBase-i:elr-RamBase-i+4]))
				}
			}
			return fmt.Errorf("guest EL1 exception caught (vector slot %d):\n"+
				"  elr_el1=0x%x esr_el1=0x%x far_el1=0x%x\n"+
				"  spsr=0x%x ttbr0=0x%x ttbr1=0x%x sctlr=0x%x\n"+
				"  sysreg-read-errors: %s\n"+
				"  code before:%s\n"+
				"  code at elr:%s\n"+
				"  sp_el1=0x%x stack:%s\n"+
				"  %s", slot, elr, esr, far, spsr, ttbr0, ttbr1, sctlr, sysregErrs, pre, code, sp1, stack, strings.Join(regs, " "))
		}
	}

	x0, err := vcpuGetReg(vcpu, 0)
	if err != nil {
		return err
	}

	if vm.psciLog < 60 {
		x1, _ := vcpuGetReg(vcpu, 1)
		lr, _ := vcpuGetReg(vcpu, 30)
		log.Printf("vmm: PSCI fn=0x%x x1=0x%x lr=0x%x", x0, x1, lr)
		vm.bump(&vm.psciLog)
	}

	var result uint64 = 0xffffffffffffffff
	switch x0 {
	case 0x84000000: // PSCI_VERSION
		result = 0x00020000 // v2.0
	case 0x84000002: // CPU_OFF
		result = 0
	case 0xc4000003: // CPU_ON
		// x1 = target MPIDR (aff0 = cpu index), x2 = entry PA, x3 = context
		x1, _ := vcpuGetReg(vcpu, 1)
		x2, _ := vcpuGetReg(vcpu, 2)
		x3, _ := vcpuGetReg(vcpu, 3)
		idx := int(x1 & 0xff)
		if idx < len(vm.vcpus) && idx > 0 {
			s := &vm.vcpus[idx]
			s.mu.Lock()
			s.bootPC = x2
			s.bootX0 = x3
			select {
			case <-s.released:
			default:
				close(s.released)
			}
			s.mu.Unlock()
			log.Printf("vmm: PSCI CPU_ON cpu=%d entry=0x%x ctx=0x%x", idx, x2, x3)
			result = 0
		} else {
			log.Printf("vmm: PSCI CPU_ON invalid cpu=%d", idx)
			result = 0xffffffffffffffff
		}
	case 0x84000006: // MIGRATE_INFO_TYPE
		result = 2 // no trusted OS
	case 0x84000007: // MIGRATE_INFO_UP_CPU
		result = 0
	case 0x84000008: // SYSTEM_OFF
		log.Println("vmm: guest requested poweroff")
		vm.halted = true
		return nil
	case 0x84000009: // SYSTEM_RESET
		log.Println("vmm: guest requested reset")
		vm.halted = true
		return nil
	case 0x8400000A: // PSCI_FEATURES
		result = 0xffffffffffffffff
	}

	if err := vcpuSetReg(vcpu, 0, result); err != nil {
		return err
	}
	// Apple reports the HVC exit PC at hvc+4 already; resume there.
	return nil
}

// readKmem32 reads a 32-bit word from a kernel VA via the guest page tables.
func (vm *VM) readKmem32(vcpu, va uint64) (uint32, bool) {
	if v, ok := vm.readKmem(vcpu, va); ok {
		return uint32(v), true
	}
	return 0, false
}
