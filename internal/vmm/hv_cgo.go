package vmm

/*
#cgo LDFLAGS: -framework Hypervisor -framework Foundation
#include <Hypervisor/hv_vcpu.h>
#include <Hypervisor/hv_vcpu_config.h>
#include <Hypervisor/hv_vm.h>
#include <Hypervisor/hv_vm_config.h>
#include <Hypervisor/hv_types.h>
#include <Hypervisor/hv_gic.h>
#include <Hypervisor/hv_gic_config.h>
#include <mach/mach_time.h>
#include <stdio.h>
#include <os/object.h>
#include <stdlib.h>

static hv_vcpu_exit_t *g_exit;

static hv_vcpu_exit_t *g_exit;

static hv_return_t vmm_vm_create(void) {
	hv_vm_config_t config = hv_vm_config_create();
	if (config == NULL) {
		return HV_BAD_ARGUMENT;
	}
	// widen the IPA space to the max the host allows: XNU's kernel VAs live
	// at 0xfffffff007004000 and we identity-map them into the IPA space
	uint32_t max_ipa = 0;
	if (hv_vm_config_get_max_ipa_size(&max_ipa) == HV_SUCCESS && max_ipa > 0) {
		hv_vm_config_set_ipa_size(config, max_ipa);
		fprintf(stderr, "vmm: ipa_size set to %u bits\n", max_ipa);
	}
	// EL2 guest (for running EL3/EL2 firmware like iBoot with real EL1/EL0 beneath it) when
	// VMM_EL2=1; otherwise EL1-only (the XNU path). Apple HV EL2-guest support is chip/OS-gated.
	bool want_el2 = (getenv("VMM_EL2") != NULL);
	hv_return_t ret = hv_vm_config_set_el2_enabled(config, want_el2);
	fprintf(stderr, "vmm: set_el2_enabled(%d) -> 0x%x\n", want_el2, ret);
	if (ret != HV_SUCCESS) {
		os_release(config);
		return ret;
	}
	bool enabled = true;
	ret = hv_vm_config_get_el2_enabled(config, &enabled);
	fprintf(stderr, "vmm: el2_enabled after set -> %d (ret 0x%x)\n", enabled, ret);
	ret = hv_vm_create(config);
	os_release(config);
	return ret;
}

static hv_return_t vmm_gic_create(void) {
	hv_gic_config_t cfg = hv_gic_config_create();
	if (cfg == NULL) {
		return HV_BAD_ARGUMENT;
	}
	hv_gic_config_set_distributor_base(cfg, 0x08000000);
	hv_gic_config_set_redistributor_base(cfg, 0x080A0000);
	hv_return_t ret = hv_gic_create(cfg);
	os_release(cfg);
	return ret;
}

static hv_return_t vmm_config_feature_reg(hv_feature_reg_t reg, uint64_t *value) {
	hv_vcpu_config_t config = hv_vcpu_config_create();
	if (config == NULL) {
		return HV_BAD_ARGUMENT;
	}
	hv_return_t ret = hv_vcpu_config_get_feature_reg(config, reg, value);
	os_release(config);
	return ret;
}

static hv_return_t vmm_gic_enable_vtimer(void) {
	hv_return_t ret = hv_gic_set_distributor_reg(HV_GIC_DISTRIBUTOR_REG_GICD_CTLR, 3);
	if (ret != HV_SUCCESS) {
		return ret;
	}
	ret = hv_gic_set_distributor_reg(HV_GIC_DISTRIBUTOR_REG_GICD_ISENABLER0, 1u << 27);
	if (ret != HV_SUCCESS) {
		return ret;
	}
	ret = hv_gic_set_distributor_reg(HV_GIC_DISTRIBUTOR_REG_GICD_IPRIORITYR6, 0x80000000);
	return ret;
}

static hv_return_t vmm_gic_enable_vtimer_ppi(hv_vcpu_t vcpu) {
	hv_return_t ret = hv_gic_set_redistributor_reg(vcpu, HV_GIC_REDISTRIBUTOR_REG_GICR_ISENABLER0, 1u << 27);
	if (ret != HV_SUCCESS) {
		return ret;
	}
	ret = hv_gic_set_redistributor_reg(vcpu, HV_GIC_REDISTRIBUTOR_REG_GICR_IPRIORITYR6, 0x80000000);
	return ret;
}

static hv_return_t vmm_gic_clear_vtimer_pending(hv_vcpu_t vcpu) {
	return hv_gic_set_redistributor_reg(vcpu, HV_GIC_REDISTRIBUTOR_REG_GICR_ICPENDR0, 1u << 27);
}

// vmm_gic_set_sgi_pending asserts SGI `sgi` (0-15) pending on this vCPU's own
// redistributor. Used by the smart kicker as a hand-off nudge: an edge SGI wakes
// a WFE-parked lock-waiter through the interrupt path and auto-clears on the
// guest's EOI, so no manual deassert is needed.
static hv_return_t vmm_gic_set_sgi_pending(hv_vcpu_t vcpu, uint32_t sgi) {
	return hv_gic_set_redistributor_reg(vcpu, HV_GIC_REDISTRIBUTOR_REG_GICR_ISPENDR0, 1u << sgi);
}

static hv_return_t vmm_gic_set_spi(uint32_t intid, bool level) {
	return hv_gic_set_spi(intid, level);
}

static hv_return_t vmm_vcpu_set_vtimer_offset(hv_vcpu_t vcpu, uint64_t offset) {
	return hv_vcpu_set_vtimer_offset(vcpu, offset);
}

static hv_return_t vmm_vcpu_get_vtimer_offset(hv_vcpu_t vcpu, uint64_t *offset) {
	return hv_vcpu_get_vtimer_offset(vcpu, offset);
}

static hv_return_t vmm_vcpus_exit(hv_vcpu_t vcpu) {
	hv_vcpu_t vcpus[1] = { vcpu };
	return hv_vcpus_exit(vcpus, 1);
}

static hv_return_t vmm_vcpu_create(hv_vcpu_exit_t **exit_out, hv_vcpu_t *vcpu) {
	hv_vcpu_exit_t *e = malloc(sizeof(hv_vcpu_exit_t));
	if (e == NULL) {
		return HV_BAD_ARGUMENT;
	}
	hv_return_t ret = hv_vcpu_create(vcpu, &e, NULL);
	if (ret != HV_SUCCESS) {
		free(e);
		return ret;
	}
	*exit_out = e;
	return ret;
}

static hv_return_t vmm_vcpu_run(hv_vcpu_t vcpu) {
	return hv_vcpu_run(vcpu);
}

static uint32_t vmm_exit_reason(hv_vcpu_exit_t *e) {
	if (e == NULL) return (uint32_t)-1;
	return e->reason;
}

static uint64_t vmm_exit_syndrome(hv_vcpu_exit_t *e) {
	if (e == NULL) return 0;
	return e->exception.syndrome;
}

static uint64_t vmm_exit_vaddr(hv_vcpu_exit_t *e) {
	if (e == NULL) return 0;
	return e->exception.virtual_address;
}

static uint64_t vmm_exit_paddr(hv_vcpu_exit_t *e) {
	if (e == NULL) return 0;
	return e->exception.physical_address;
}

// Invalidate the host instruction cache for a range of the guest RAM backing,
// so a runtime code patch written via the mmap is seen by the guest vCPU (the
// guest runs on the same physical cores; without this the stale I-cache line
// keeps executing the old instruction — self-modifying-code coherence).
extern void sys_icache_invalidate(void *start, size_t len);
static void vmm_icache_flush(void *p, size_t n) { sys_icache_invalidate(p, n); }
*/
import "C"

import (
	"fmt"
	"unsafe"
)

const (
	ExitReasonCanceled        = 0
	ExitReasonException       = 1
	ExitReasonVtimerActivated = 2
	ExitReasonUnknown         = 3

	MemoryRead  = 1
	MemoryWrite = 2
	MemoryExec  = 4
)

type ExitInfo struct {
	Reason          uint32
	Syndrome        uint64
	VirtualAddress  uint64
	PhysicalAddress uint64
}

func errStr(ret C.hv_return_t) string {
	if ret == 0 {
		return "success"
	}
	return fmt.Sprintf("hv error 0x%x", uint32(ret))
}

func vmCreate() error {
	if ret := C.vmm_vm_create(); ret != 0 {
		return fmt.Errorf("hv_vm_create: %s", errStr(ret))
	}
	return nil
}

func gicCreate() error {
	if ret := C.vmm_gic_create(); ret != 0 {
		return fmt.Errorf("hv_gic_create: %s", errStr(ret))
	}
	return nil
}

func configFeatureReg(reg uint32) (uint64, error) {
	var value C.uint64_t
	if ret := C.vmm_config_feature_reg(C.hv_feature_reg_t(reg), &value); ret != 0 {
		return 0, fmt.Errorf("hv_vcpu_config_get_feature_reg: %s", errStr(ret))
	}
	return uint64(value), nil
}

func vmDestroy() error {
	if ret := C.hv_vm_destroy(); ret != 0 {
		return fmt.Errorf("hv_vm_destroy: %s", errStr(ret))
	}
	return nil
}

func vmMap(buf []byte, ipa uint64, flags uint64) error {
	if len(buf) == 0 {
		return fmt.Errorf("vmMap: empty buffer")
	}
	ret := C.hv_vm_map(unsafe.Pointer(&buf[0]), C.hv_ipa_t(ipa), C.size_t(len(buf)), C.hv_memory_flags_t(flags))
	if ret != 0 {
		return fmt.Errorf("hv_vm_map(ipa=0x%x size=%d): %s", ipa, len(buf), errStr(ret))
	}
	return nil
}

func vmUnmap(ipa uint64, size uint64) error {
	if ret := C.hv_vm_unmap(C.hv_ipa_t(ipa), C.size_t(size)); ret != 0 {
		return fmt.Errorf("hv_vm_unmap: %s", errStr(ret))
	}
	return nil
}

// vmProtect changes the stage-2 permissions of an already-mapped IPA range
// (MemoryRead/Write/Exec flags). Used to RO-trap a page for a physical watchpoint.
func vmProtect(ipa uint64, size uint64, flags uint64) error {
	if ret := C.hv_vm_protect(C.hv_ipa_t(ipa), C.size_t(size), C.hv_memory_flags_t(flags)); ret != 0 {
		return fmt.Errorf("hv_vm_protect(ipa=0x%x size=%d flags=%d): %s", ipa, size, flags, errStr(ret))
	}
	return nil
}

func vcpuCreate() (uint64, unsafe.Pointer, error) {
	var vcpu C.hv_vcpu_t
	var exitPtr *C.hv_vcpu_exit_t
	if ret := C.vmm_vcpu_create(&exitPtr, &vcpu); ret != 0 {
		return 0, nil, fmt.Errorf("hv_vcpu_create: %s", errStr(ret))
	}
	return uint64(vcpu), unsafe.Pointer(exitPtr), nil
}

func vcpuDestroy(vcpu uint64) error {
	if ret := C.hv_vcpu_destroy(C.hv_vcpu_t(vcpu)); ret != 0 {
		return fmt.Errorf("hv_vcpu_destroy: %s", errStr(ret))
	}
	return nil
}

func vcpuRun(vcpu uint64, exitPtr unsafe.Pointer) (ExitInfo, error) {
	var exit ExitInfo
	if ret := C.vmm_vcpu_run(C.hv_vcpu_t(vcpu)); ret != 0 {
		return exit, fmt.Errorf("hv_vcpu_run: %s", errStr(ret))
	}
	e := (*C.hv_vcpu_exit_t)(exitPtr)
	exit.Reason = uint32(C.vmm_exit_reason(e))
	exit.Syndrome = uint64(C.vmm_exit_syndrome(e))
	exit.VirtualAddress = uint64(C.vmm_exit_vaddr(e))
	exit.PhysicalAddress = uint64(C.vmm_exit_paddr(e))
	return exit, nil
}

func vcpusExit(vcpu uint64) error {
	if ret := C.vmm_vcpus_exit(C.hv_vcpu_t(vcpu)); ret != 0 {
		return fmt.Errorf("hv_vcpus_exit: %s", errStr(ret))
	}
	return nil
}

func vcpuKick(vcpu uint64) error {
	var masked C.bool
	if ret := C.hv_vcpu_get_vtimer_mask(C.hv_vcpu_t(vcpu), &masked); ret != 0 {
		return fmt.Errorf("hv_vcpu_get_vtimer_mask: %s", errStr(ret))
	}
	if masked {
		if ret := C.hv_vcpu_set_vtimer_mask(C.hv_vcpu_t(vcpu), C.bool(false)); ret != 0 {
			return fmt.Errorf("hv_vcpu_set_vtimer_mask: %s", errStr(ret))
		}
	}
	return nil
}

func vcpuSetSysReg(vcpu uint64, reg uint32, value uint64) error {
	ret := C.hv_vcpu_set_sys_reg(C.hv_vcpu_t(vcpu), C.hv_sys_reg_t(reg), C.uint64_t(value))
	if ret != 0 {
		return fmt.Errorf("hv_vcpu_set_sys_reg(0x%x): %s", reg, errStr(ret))
	}
	return nil
}

func vcpuGetSysReg(vcpu uint64, reg uint32) (uint64, error) {
	var value C.uint64_t
	ret := C.hv_vcpu_get_sys_reg(C.hv_vcpu_t(vcpu), C.hv_sys_reg_t(reg), &value)
	if ret != 0 {
		return 0, fmt.Errorf("hv_vcpu_get_sys_reg(0x%x): %s", reg, errStr(ret))
	}
	return uint64(value), nil
}

// gicSetSPI asserts/deasserts a level-sensitive SPI interrupt (INTID
// numbering: SPI n = INTID 32+n). The UART RX interrupt is SPI 1 = INTID 33.
func gicSetSPI(intid uint32, level bool) error {
	var v C.bool
	if level {
		v = true
	}
	if ret := C.vmm_gic_set_spi(C.uint32_t(intid), v); ret != 0 {
		return fmt.Errorf("hv_gic_set_spi(%d): %s", intid, errStr(ret))
	}
	return nil
}

// vcpuSetSGIPending asserts an SGI (0-15) pending on the vCPU's redistributor.
func vcpuSetSGIPending(vcpu uint64, sgi uint32) error {
	if ret := C.vmm_gic_set_sgi_pending(C.hv_vcpu_t(vcpu), C.uint32_t(sgi)); ret != 0 {
		return fmt.Errorf("hv_gic set sgi %d pending: %s", sgi, errStr(ret))
	}
	return nil
}

func vcpuSetPendingIRQ(vcpu uint64, pending bool) error {
	var v C.bool
	if pending {
		v = true
	}
	if ret := C.hv_vcpu_set_pending_interrupt(C.hv_vcpu_t(vcpu), C.HV_INTERRUPT_TYPE_IRQ, v); ret != 0 {
		return fmt.Errorf("hv_vcpu_set_pending_interrupt: %s", errStr(ret))
	}
	return nil
}

func vcpuSetPendingFIQ(vcpu uint64, pending bool) error {
	var v C.bool
	if pending {
		v = true
	}
	if ret := C.hv_vcpu_set_pending_interrupt(C.hv_vcpu_t(vcpu), C.HV_INTERRUPT_TYPE_FIQ, v); ret != 0 {
		return fmt.Errorf("hv_vcpu_set_pending_interrupt: %s", errStr(ret))
	}
	return nil
}

func vcpuSetTrapDebugExceptions(vcpu uint64, value bool) error {
	var v C.bool
	if value {
		v = true
	}
	if ret := C.hv_vcpu_set_trap_debug_exceptions(C.hv_vcpu_t(vcpu), v); ret != 0 {
		return fmt.Errorf("hv_vcpu_set_trap_debug_exceptions: %s", errStr(ret))
	}
	return nil
}

func machTime() uint64 {
	return uint64(C.mach_absolute_time())
}

func vtimerWatchdog(vcpu uint64, guestNow uint64) error {
	if err := vcpuSetSysReg(vcpu, 0xdf19, 1); err != nil { // CNTV_CTL_EL0: enable, unmasked
		return err
	}
	// fire 33ms from now in guest time (24MHz tick rate)
	if err := vcpuSetSysReg(vcpu, 0xdf1a, guestNow+0x80000); err != nil { // CNTV_CVAL_EL0
		return err
	}
	if ret := C.vmm_gic_enable_vtimer(); ret != 0 {
		return fmt.Errorf("gic enable vtimer: %s", errStr(ret))
	}
	if ret := C.vmm_gic_enable_vtimer_ppi(C.hv_vcpu_t(vcpu)); ret != 0 {
		return fmt.Errorf("gic enable vtimer ppi: %s", errStr(ret))
	}
	return vtimerUnmask(vcpu)
}

// vtimerWatchdogNoGic arms the vtimer without the GIC: when it expires the
// vCPU should exit with VTIMER_ACTIVATED regardless of the guest's DAIF.
func vtimerWatchdogNoGic(vcpu uint64, guestNow uint64) error {
	if err := vcpuSetSysReg(vcpu, 0xdf19, 1); err != nil { // CNTV_CTL_EL0: enable, unmasked
		return err
	}
	if err := vcpuSetSysReg(vcpu, 0xdf1a, guestNow+0x80000); err != nil { // CNTV_CVAL_EL0
		return err
	}
	return vtimerUnmask(vcpu)
}

func vtimerRearm(vcpu uint64, guestNow uint64) error {
	if err := vcpuSetSysReg(vcpu, 0xdf19, 1); err != nil { // CNTV_CTL_EL0
		return err
	}
	if err := vcpuSetSysReg(vcpu, 0xdf1a, guestNow+0x80000); err != nil { // CNTV_CVAL_EL0
		return err
	}
	return vtimerUnmask(vcpu)
}

func vtimerUnmask(vcpu uint64) error {
	var masked C.bool
	if ret := C.hv_vcpu_get_vtimer_mask(C.hv_vcpu_t(vcpu), &masked); ret != 0 {
		return fmt.Errorf("hv_vcpu_get_vtimer_mask: %s", errStr(ret))
	}
	if masked {
		if ret := C.hv_vcpu_set_vtimer_mask(C.hv_vcpu_t(vcpu), C.bool(false)); ret != 0 {
			return fmt.Errorf("hv_vcpu_set_vtimer_mask: %s", errStr(ret))
		}
	}
	return nil
}

func gicClearVtimerPending(vcpu uint64) error {
	if ret := C.vmm_gic_clear_vtimer_pending(C.hv_vcpu_t(vcpu)); ret != 0 {
		return fmt.Errorf("gic clear vtimer pending: %s", errStr(ret))
	}
	return nil
}

func vcpuSetReg(vcpu uint64, reg uint32, value uint64) error {
	ret := C.hv_vcpu_set_reg(C.hv_vcpu_t(vcpu), C.hv_reg_t(reg), C.uint64_t(value))
	if ret != 0 {
		return fmt.Errorf("hv_vcpu_set_reg(%d): %s", reg, errStr(ret))
	}
	return nil
}

func vcpuGetReg(vcpu uint64, reg uint32) (uint64, error) {
	var value C.uint64_t
	ret := C.hv_vcpu_get_reg(C.hv_vcpu_t(vcpu), C.hv_reg_t(reg), &value)
	if ret != 0 {
		return 0, fmt.Errorf("hv_vcpu_get_reg(%d): %s", reg, errStr(ret))
	}
	return uint64(value), nil
}

func gicEnableVtimerPPI(vcpu uint64) error {
	if ret := C.vmm_gic_enable_vtimer_ppi(C.hv_vcpu_t(vcpu)); ret != 0 {
		return fmt.Errorf("hv_gic_set_redistributor_reg: %s", errStr(ret))
	}
	return nil
}

func vcpuSetVtimerOffset(vcpu uint64, offset uint64) error {
	if ret := C.vmm_vcpu_set_vtimer_offset(C.hv_vcpu_t(vcpu), C.uint64_t(offset)); ret != 0 {
		return fmt.Errorf("hv_vcpu_set_vtimer_offset: %s", errStr(ret))
	}
	return nil
}

func vcpuGetVtimerOffset(vcpu uint64) (uint64, error) {
	var off C.uint64_t
	if ret := C.vmm_vcpu_get_vtimer_offset(C.hv_vcpu_t(vcpu), &off); ret != 0 {
		return 0, fmt.Errorf("hv_vcpu_get_vtimer_offset: %s", errStr(ret))
	}
	return uint64(off), nil
}

func vcpuGetVtimerMask(vcpu uint64, masked *bool) error {
	var m C.bool
	if ret := C.hv_vcpu_get_vtimer_mask(C.hv_vcpu_t(vcpu), &m); ret != 0 {
		return fmt.Errorf("hv_vcpu_get_vtimer_mask: %s", errStr(ret))
	}
	*masked = bool(m)
	return nil
}

func vcpuSetVtimerMask(vcpu uint64, masked bool) error {
	var m C.bool
	if masked {
		m = true
	}
	if ret := C.hv_vcpu_set_vtimer_mask(C.hv_vcpu_t(vcpu), m); ret != 0 {
		return fmt.Errorf("hv_vcpu_set_vtimer_mask: %s", errStr(ret))
	}
	return nil
}

func gicGetRedistributorReg(vcpu uint64, reg string) (uint64, error) {
	var r C.hv_gic_redistributor_reg_t
	switch reg {
	case "TYPER":
		r = C.HV_GIC_REDISTRIBUTOR_REG_GICR_TYPER
	case "ISENABLER0":
		r = C.HV_GIC_REDISTRIBUTOR_REG_GICR_ISENABLER0
	default:
		return 0, fmt.Errorf("unknown redistributor reg %s", reg)
	}
	var val C.uint64_t
	if ret := C.hv_gic_get_redistributor_reg(C.hv_vcpu_t(vcpu), r, &val); ret != 0 {
		return 0, fmt.Errorf("hv_gic_get_redistributor_reg(%s): %s", reg, errStr(ret))
	}
	return uint64(val), nil
}

// icacheFlush invalidates the host I-cache for n bytes at host pointer p,
// making a runtime patch to the guest RAM backing visible to the guest CPU.
func icacheFlush(p unsafe.Pointer, n int) {
	C.vmm_icache_flush(p, C.size_t(n))
}
