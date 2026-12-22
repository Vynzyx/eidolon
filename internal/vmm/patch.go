package vmm

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

type patchKind int

const (
	patchSetZero     patchKind = iota // in-place: movz Rt, #0
	patchSetImm                       // in-place: movz Rt, #imm16
	patchSetVal64                     // tramp: movz+movk+b back
	patchAliasCNTVCT                  // tramp: mrs Rt, CNTVCT_EL0; b back
	patchReplace                      // in-place: replace with fixed instruction (Rt preserved)
	patchHvcWrite                     // tramp: mov x0, Rt; hvc #imm (VMM writes sysreg from x0)
	patchHvcRead                      // tramp: hvc #imm; mov Rt, x0 (VMM reads sysreg into x0)
	patchHvcBare                      // tramp: hvc #imm; b back
	patchVbarCatcher                  // tramp: movz+movk x3 Rt=catcherVA; msr VBAR_EL1, Rt; b back
	patchHvcInline                    // in-place: replace instruction with hvc #imm (no tramp; for idmap code)
)

// hvc backdoor immediates
const (
	hvcSetSCTLR = 0x20
	hvcGetSCTLR = 0x21
)

// catcher layout: the catcher lives at image offset 0x17bb800 (PA RamBase+
// TEXT_OFFSET+0x17bb800, 2KB aligned, below __bss_start). The kernel's
// runtime VA space = link + TEXT_OFFSET (kaslr-seed is zero), so after the
// MMU is on the catcher is at VA 0xffff80000983b800 and VBAR_EL1 must point
// there for the vectors to stay fetchable.
const (
	catcherVAOffset  = 0x17bb800
	catcherVARuntime = 0xffff80000983b800
)

type patchRule struct {
	value    uint32 // instruction with Rt bits zeroed (or mask-applied)
	mask     uint32 // default 0xffffffe0 (Rt-preserving); 0 means use default
	atOffset int64  // if >= 0, only match at this exact file offset
	kind     patchKind
	val64    uint64
	repl     uint32 // for patchReplace
	hvcImm   uint32 // for patchHvcWrite/Read
	replay   bool   // for patchHvcBare: re-execute the original instruction after the hvc
}

// mrs encodings of system registers Apple's Hypervisor.framework does not
// virtualize; guest accesses to these fault, so we patch them out.
// In-place movz patches are safe; tramps are used only when a value does not
// fit in 16 bits (CNTFRQ). msr SCTLR_EL1 is intentionally NOT patched: the
// VMM emulates it before the guest installs its own vectors.
var patchRules = []patchRule{
	{value: 0xd53b0020, kind: patchSetZero},                   // MRS Rt, CTR_EL0
	{value: 0xd53be000, kind: patchSetVal64, val64: 24000000}, // MRS Rt, CNTFRQ_EL0
	//{value: 0xd518c000, kind: patchReplace, repl: 0xd503201f},                   // MSR VBAR_EL1, Rt -> nop (keep our catcher forever)
	{value: 0xd5200240, kind: patchReplace, repl: 0xd503201f},                   // MSR MDSCR_EL1, Rt -> nop (keep single-step armed)
	{value: 0xd5300240, kind: patchSetZero},                                     // MRS Rt, MDSCR_EL1 -> 0
	{value: 0xd503400f, mask: 0xfffff0ff, kind: patchReplace, repl: 0xd503201f}, // MSR DAIFSet, #imm -> nop (keep IRQs on for sampling)
	{value: 0xd5034fdf, mask: 0xffffffff, kind: patchReplace, repl: 0xd503201f}, // MSR DAIFSet, #0xf -> nop
	{value: 0xd50343df, mask: 0xffffffff, kind: patchReplace, repl: 0xd503201f}, // kernel PMR-style irq mask -> nop
	//{value: 0xd69f03e0, mask: 0xffffffff, kind: patchHvcBare, hvcImm: 0x40},                     // eret -> hvc backdoor
	{value: 0xd69f03e0, mask: 0xffffffff, atOffset: 0xc1b030, kind: patchHvcBare, hvcImm: 0x40}, // init_kernel_el eret -> hvc backdoor
	//{value: 0x90003380, mask: 0xffffffff, atOffset: 0xc14f10, kind: patchHvcBare, hvcImm: 0x41}, // __guest_exit_panic entry probe
	{value: 0xd518c000, mask: 0xffffffe0, atOffset: 0x10b0370, kind: patchVbarCatcher}, // __primary_switched's msr VBAR_EL1 -> catcher VA (post-MMU)
	// global VBAR-write probe: every msr vbar_el1 EXCEPT __primary_switched's
	// (0x10b0370, handled above) becomes hvc #0x62 so the VMM logs the value
	// the kernel installs and emulates the write. NOTE: no .text msr vbar_el1
	// fires post-__primary_switched, yet VBAR still ends up at MODULES_VADDR+
	// 0x800 (unmapped) — the write is in .head/.idmap asm outside .text, or a
	// sysreg context restore. Re-enable to catch any .text vbar write.
	//{value: 0xd518c000, mask: 0xffffffe0, kind: patchHvcInline, hvcImm: 0x62},
	// boot progress probes (hvc #0x42)
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10b90f4, kind: patchHvcBare, hvcImm: 0x42}, // smp_setup_processor_id entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10c51d8, kind: patchHvcBare, hvcImm: 0x42}, // boot_cpu_init entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10ccc2c, kind: patchHvcBare, hvcImm: 0x42}, // setup_log_buf entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10d4038, kind: patchHvcBare, hvcImm: 0x42}, // cgroup_init_early entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10b92ec, kind: patchHvcBare, hvcImm: 0x42}, // setup_arch entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10b9e6c, kind: patchHvcBare, hvcImm: 0x42}, // time_init entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10b8138, kind: patchHvcBare, hvcImm: 0x42}, // init_IRQ entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10cd2f0, kind: patchHvcBare, hvcImm: 0x42}, // console_init entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10bb314, kind: patchHvcBare, hvcImm: 0x42}, // init_cpu_features entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10bbe70, kind: patchHvcBare, hvcImm: 0x42}, // smp_prepare_boot_cpu entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10bff14, kind: patchHvcBare, hvcImm: 0x42}, // arm64_memblock_init entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10c03c4, kind: patchHvcBare, hvcImm: 0x42}, // bootmem_init entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10ec4ac, kind: patchHvcBare, hvcImm: 0x42}, // sparse_init
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10e5c48, kind: patchHvcBare, hvcImm: 0x42}, // free_area_init
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10d012c, kind: patchHvcBare, hvcImm: 0x42}, // dma_contiguous_reserve
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x114d720, kind: patchHvcBare, hvcImm: 0x42}, // arch_numa_init
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10c2194, kind: patchHvcBare, hvcImm: 0x42}, // arm64_hugetlb_cma_reserve
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10cfde4, kind: patchHvcBare, hvcImm: 0x42}, // dma_pernuma_cma_reserve
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10c2c30, kind: patchHvcBare, hvcImm: 0x42}, // kvm_hyp_reserve
	//{value: 0xd503233f, mask: 0xffffffff, atOffset: 0x623534, kind: patchHvcBare, hvcImm: 0x5b}, // kobject_init count
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x9b6d60, kind: patchHvcBare, hvcImm: 0x5c}, // reverse_nodes count
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10c0ad8, kind: patchHvcBare, hvcImm: 0x42},  // early_fixmap_init entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10c1488, kind: patchHvcBare, hvcImm: 0x42},  // paging_init entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x11678cc, kind: patchHvcBare, hvcImm: 0x42},  // early_init_fdt_scan_reserved_mem entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x1167cd8, kind: patchHvcBare, hvcImm: 0x42},  // early_init_dt_scan_root entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x1167e34, kind: patchHvcBare, hvcImm: 0x42},  // early_init_dt_scan_chosen entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x1168700, kind: patchHvcBare, hvcImm: 0x42},  // early_init_dt_scan_chosen_stdout entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x1168b30, kind: patchHvcBare, hvcImm: 0x42},  // __fdt_scan_reserved_mem entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x116b234, kind: patchHvcBare, hvcImm: 0x42},  // fdt_init_reserved_mem entry
	{value: 0xd53b4222, mask: 0xffffffff, atOffset: 0xc1b52c, kind: patchHvcInline, hvcImm: 0x42}, // idmap_cpu_replace_ttbr1 entry: hvc inline (mrs x2,daif -> VMM restores x2)
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x111a378, kind: patchHvcBare, hvcImm: 0x42},  // acpi_table_upgrade entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10becbc, kind: patchHvcBare, hvcImm: 0x42},  // acpi_boot_table_init entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x1169a78, kind: patchHvcBare, hvcImm: 0x42},  // unflatten_device_tree entry
	//{value: 0xf946e2a2, mask: 0xffffffff, atOffset: 0x10c1b8c, kind: patchHvcBare, hvcImm: 0x42, replay: true}, // paging_init tail start
	{value: 0xd5182000, mask: 0xffffffff, atOffset: 0x10c1bc0, kind: patchHvcBare, hvcImm: 0x42, replay: true}, // msr ttbr0_el1 (idmap)
	{value: 0x97eca9c2, mask: 0xffffffff, atOffset: 0x10c1c44, kind: patchHvcBare, hvcImm: 0x42, replay: true}, // bl set_swapper-ish
	{value: 0xd63f0280, mask: 0xffffffff, atOffset: 0x10c1c4c, kind: patchHvcBare, hvcImm: 0x5e, replay: true}, // blr x20 (idmap_cpu_replace_ttbr1) - log x20/x0/x1
	{value: 0xf946e2a0, mask: 0xffffffff, atOffset: 0x10c1c50, kind: patchHvcBare, hvcImm: 0x42, replay: true}, // post-blr
	//{value: 0xd2906dc0, mask: 0xffffffff, atOffset: 0x10c1d70, kind: patchHvcBare, hvcImm: 0x42, replay: true}, // b.eq target
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x9b6fb0, kind: patchHvcBare, hvcImm: 0x42}, // unflatten_dt_nodes entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x9b7480, kind: patchHvcBare, hvcImm: 0x42}, // __unflatten_device_tree entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x1671d4, kind: patchHvcBare, hvcImm: 0x42}, // early_init_dt_alloc_memory_arch entry
	//{value: 0xc85f7c01, mask: 0xffffffff, atOffset: 0x9b75f4, kind: patchHvcBare, hvcImm: 0x4b}, // __unflatten's ldxr count
	//{value: 0xd503233f, mask: 0xffffffff, atOffset: 0x61cfa0, kind: patchHvcBare, hvcImm: 0x4c}, // fdt_next_property_offset count
	//{value: 0xd503233f, mask: 0xffffffff, atOffset: 0x61cc60, kind: patchHvcBare, hvcImm: 0x4d}, // fdt_get_name count
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x11671d4, kind: patchHvcBare, hvcImm: 0x4e},              // early_init_dt_alloc_memory_arch count
	//{value: 0x97fffea0, mask: 0xffffffff, atOffset: 0x9b7530, kind: patchHvcBare, hvcImm: 0x4f, replay: true}, // __unflatten's 2nd unflatten_dt_nodes call count
	//{value: 0x97f1869c, mask: 0xffffffff, atOffset: 0x9b7510, kind: patchHvcBare, hvcImm: 0x50, replay: true}, // __unflatten's memset call
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x34f0c0, kind: patchHvcBare, hvcImm: 0x51}, // memblock_find_in_range_node count
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x34ebe0, kind: patchHvcBare, hvcImm: 0x52}, // __next_mem_range count
	//{value: 0xaa0003f4, mask: 0xffffffff, atOffset: 0x9b7500, kind: patchHvcBare, hvcImm: 0x53, replay: true}, // post-alloc
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10e7dd0, kind: patchHvcBare, hvcImm: 0x54}, // memblock_alloc_try_nid entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10e7718, kind: patchHvcBare, hvcImm: 0x55}, // memblock_alloc_internal entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x30a7e0, kind: patchHvcBare, hvcImm: 0x56}, // slab_is_available count
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10e73b4, kind: patchHvcBare, hvcImm: 0x57}, // memblock_alloc_range_nid entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0xbfcfa4, kind: patchHvcBare, hvcImm: 0x58}, // kmemleak_alloc_phys count
	//{value: 0x97d4c411, mask: 0xffffffff, atOffset: 0x10e7f3c, kind: patchHvcBare, hvcImm: 0x5b, replay: true}, // try_nid memset call
	//{value: 0x97fffefa, mask: 0xffffffff, atOffset: 0x10e77cc, kind: patchHvcBare, hvcImm: 0x5c, replay: true}, // internal's 1st range_nid call
	//{value: 0x97fffeeb, mask: 0xffffffff, atOffset: 0x10e7808, kind: patchHvcBare, hvcImm: 0x5d, replay: true}, // internal's 2nd range_nid call
	//{value: 0xd503233f, mask: 0xffffffff, atOffset: 0x61d570, kind: patchHvcBare, hvcImm: 0x59}, // fdt_getprop_by_offset count
	//{value: 0x97f1869c, mask: 0xffffffff, atOffset: 0x9b7510, kind: patchHvcBare, hvcImm: 0x50, replay: true}, // __unflatten's memset call (log size x2)
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x34ee24, kind: patchHvcBare, hvcImm: 0x5a},               // __next_mem_range_rev count
	//{value: 0xaa1503e2, mask: 0xffffffff, atOffset: 0x9b7330, kind: patchHvcBare, hvcImm: 0x5a}, // unflatten name-scan loop count
	//{value: 0xaa0003f4, mask: 0xffffffff, atOffset: 0x9b7500, kind: patchHvcBare, hvcImm: 0x53, replay: true}, // post-alloc (mov x20,x0)
	//{value: 0xd503233f, mask: 0xffffffff, atOffset: 0x61be60, kind: patchHvcBare, hvcImm: 0x43},               // fdt_next_node entry
	//{value: 0xd503233f, mask: 0xffffffff, atOffset: 0x61cb70, kind: patchHvcBare, hvcImm: 0x44},               // fdt_get_mem_rsv entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x34fc70, kind: patchHvcBare, hvcImm: 0x45},               // memblock_reserve entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x10c10d4, kind: patchHvcBare, hvcImm: 0x46}, // map_kernel_segment entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x3f6d4, kind: patchHvcBare, hvcImm: 0x47},                // __set_fixmap entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x3f960, kind: patchHvcBare, hvcImm: 0x48},                // __create_pgd_mapping entry
	//{value: 0xd503201f, mask: 0xffffffff, atOffset: 0x299b0, kind: patchHvcBare, hvcImm: 0x49},                 // __apply_alternatives entry
	//{value: 0x97bd3e7f, mask: 0xffffffff, atOffset: 0x10efcd8, kind: patchHvcBare, hvcImm: 0x4a, replay: true}, // __early_ioremap call site
	{value: 0xd53b00e0, kind: patchSetImm, val64: 0x10}, // MRS Rt, DCZID_EL0 (DZP=1)
	{value: 0xd5380000, kind: patchSetZero},             // MRS Rt, MIDR_EL1
	{value: 0xd53800a0, kind: patchSetZero},             // MRS Rt, MPIDR_EL1
	{value: 0xd5384240, kind: patchSetImm, val64: 0x4},  // MRS Rt, CurrentEL -> EL1
}

type tramp struct {
	site        uint64 // absolute VA of the patched instruction
	rt          uint32
	code        []uint32
	replayInstr uint32 // if nonzero, execute this after the hvc (observational probes)
}

func patchKernel(kernel []byte, loadAddr uint64) ([]byte, []string, error) {
	var patches []string
	var tramps []tramp

	// only patch executable code: derive .text bounds from the PE header
	textStart := uint64(0)
	textSize := uint64(len(kernel))
	if len(kernel) > 0x40 && binary.LittleEndian.Uint32(kernel[0x38:0x3c]) == 0x644d5241 {
		eLfanew := binary.LittleEndian.Uint32(kernel[0x3c:0x40])
		if eLfanew+40+4 <= uint32(len(kernel)) {
			numSections := binary.LittleEndian.Uint16(kernel[eLfanew+6 : eLfanew+8])
			optSize := binary.LittleEndian.Uint16(kernel[eLfanew+20 : eLfanew+22])
			secTable := uint64(eLfanew) + 24 + uint64(optSize)
			for i := 0; i < int(numSections); i++ {
				off := secTable + uint64(i)*40
				if off+40 > uint64(len(kernel)) {
					break
				}
				name := string(kernel[off : off+8])
				if idx := bytes.IndexByte(kernel[off:off+8], 0); idx >= 0 {
					name = name[:idx]
				}
				if name == ".text" {
					textStart = uint64(binary.LittleEndian.Uint32(kernel[off+12 : off+16])) // VirtualAddress
					textSize = uint64(binary.LittleEndian.Uint32(kernel[off+8 : off+12]))   // VirtualSize
					break
				}
			}
		}
	}
	textEnd := textStart + textSize
	if textEnd > uint64(len(kernel)) {
		textEnd = uint64(len(kernel))
	}

	for off := textStart; off+4 <= textEnd; off += 4 {
		instr := binary.LittleEndian.Uint32(kernel[off : off+4])
		rt := instr & 0x1f
		for _, rule := range patchRules {
			if rule.atOffset != 0 && int64(off) != rule.atOffset {
				continue
			}
			m := rule.mask
			if m == 0 {
				m = 0xffffffe0
			}
			if instr&m != rule.value {
				continue
			}
			site := loadAddr + uint64(off)
			switch rule.kind {
			case patchSetZero:
				binary.LittleEndian.PutUint32(kernel[off:off+4], 0xd2800000|rt) // movz Rt, #0
			case patchSetImm:
				if rule.val64 > 0xffff {
					return nil, nil, fmt.Errorf("imm too large for in-place patch")
				}
				binary.LittleEndian.PutUint32(kernel[off:off+4], 0xd2800000|(uint32(rule.val64)<<5)|rt)
			case patchSetVal64:
				tramps = append(tramps, tramp{site: site, rt: rt, code: []uint32{
					0xd2800000 | ((uint32(rule.val64) & 0xffff) << 5) | rt,     // movz lo
					0xf2800000 | ((uint32(rule.val64>>16) & 0xffff) << 5) | rt, // movk hi, lsl 16
				}})
			case patchAliasCNTVCT:
				tramps = append(tramps, tramp{site: site, rt: rt, code: []uint32{
					0xd53be040 | rt, // mrs Rt, CNTVCT_EL0
				}})
			case patchReplace:
				binary.LittleEndian.PutUint32(kernel[off:off+4], rule.repl|rt)
			case patchHvcWrite:
				tramps = append(tramps, tramp{site: site, rt: rt, code: []uint32{
					0xaa0003e0 | (rt << 16),         // mov x0, Rt
					0xd4000002 | (rule.hvcImm << 5), // hvc #imm
				}})
			case patchHvcRead:
				tramps = append(tramps, tramp{site: site, rt: rt, code: []uint32{
					0xd4000002 | (rule.hvcImm << 5), // hvc #imm
					0xaa0003e0 | (rt << 16),         // mov Rt, x0
				}})
			case patchHvcBare:
				t := tramp{site: site, rt: rt, code: []uint32{
					0xd4000002 | (rule.hvcImm << 5), // hvc #imm
				}}
				if rule.replay {
					t.replayInstr = instr
				}
				tramps = append(tramps, t)
			case patchHvcInline:
				binary.LittleEndian.PutUint32(kernel[off:off+4], 0xd4000002|(rule.hvcImm<<5))
			case patchVbarCatcher:
				tramps = append(tramps, tramp{site: site, rt: rt, code: []uint32{
					0xd2800000 | (uint32(catcherVARuntime&0xffff) << 5) | rt,       // movz lo
					0xf2800000 | (uint32((catcherVARuntime>>16)&0xffff) << 5) | rt, // movk lsl 16
					0xf2c00000 | (uint32((catcherVARuntime>>32)&0xffff) << 5) | rt, // movk lsl 32
					0xf2e00000 | (uint32((catcherVARuntime>>48)&0xffff) << 5) | rt, // movk lsl 48
					0xd518c000 | rt, // msr VBAR_EL1, Rt
				}})
			}
			patches = append(patches, fmt.Sprintf("0x%x: 0x%08x -> %s", site, instr, ruleName(rule)))
			break
		}
	}

	if len(tramps) == 0 {
		return kernel, patches, nil
	}

	// trampolines live inside the catcher's 2KB page (slots 12-15, the unused
	// EL0-32 vectors): catcherVAOffset + 0x600. This keeps them inside the
	// kernel's swapper mapping so they stay executable after the MMU is on.
	trampBase := loadAddr + catcherVAOffset + 0x600
	var trampCode []byte
	offset := uint64(0)
	for i, t := range tramps {
		entry := trampBase + offset

		// replay the original instruction after the hvc so observational
		// probes don't skip it; relocate BL immediates to the tramp address
		if t.replayInstr != 0 {
			ri := t.replayInstr
			if (ri>>26)&0x3f == 0x25 { // BL
				imm := int32(ri&0x3ffffff) << 6 >> 6
				target := int64(t.site) + int64(imm)*4
				blPC := int64(entry) + int64(len(tramps[i].code))*4
				newImm := (target - blPC) / 4
				if newImm < -0x2000000 || newImm > 0x3ffffff {
					return nil, nil, fmt.Errorf("tramp replay BL out of range")
				}
				ri = 0x94000000 | uint32(newImm&0x3ffffff)
			}
			tramps[i].code = append(tramps[i].code, ri)
		}

		// back-branch from end of tramp to site+4
		backPC := entry + uint64(len(tramps[i].code))*4
		back := int64(t.site+4) - int64(backPC)
		if back%4 != 0 {
			return nil, nil, fmt.Errorf("tramp back-branch not aligned")
		}
		imm := back / 4
		if imm > 0x3ffffff || imm < -0x2000000 {
			return nil, nil, fmt.Errorf("tramp back-branch out of range")
		}
		tramps[i].code = append(tramps[i].code, 0x14000000|uint32(imm&0x3ffffff)) // b site+4

		// forward branch from site to tramp (b executes at t.site,
		// so the target is t.site + imm*4)
		fwd := (int64(entry) - int64(t.site)) / 4
		if fwd > 0x3ffffff || fwd < -0x2000000 {
			return nil, nil, fmt.Errorf("tramp fwd-branch out of range")
		}
		siteOff := t.site - loadAddr
		if t.site == loadAddr+0xc14d7c {
			fmt.Printf("PATCHDBG site=0x%x entry=0x%x fwd=0x%x trampBase=0x%x\n", t.site, entry, fwd, trampBase)
		}
		binary.LittleEndian.PutUint32(kernel[siteOff:siteOff+4], 0x14000000|uint32(fwd&0x3ffffff))

		for _, w := range tramps[i].code {
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], w)
			trampCode = append(trampCode, b[:]...)
		}
		offset += uint64(len(tramps[i].code)) * 4
	}

	// pad the kernel so the tramp code lands at its branch targets
	pad := trampBase - loadAddr - uint64(len(kernel))
	out := make([]byte, 0, len(kernel)+int(pad)+len(trampCode))
	out = append(out, kernel...)
	if pad > 0 {
		out = append(out, make([]byte, pad)...)
	}
	out = append(out, trampCode...)
	return out, patches, nil
}

func ruleName(r patchRule) string {
	switch r.kind {
	case patchSetZero:
		return "movz Rt,#0"
	case patchSetImm:
		return fmt.Sprintf("movz Rt,#0x%x", r.val64)
	case patchSetVal64:
		return fmt.Sprintf("movz+movk Rt,#0x%x", r.val64)
	case patchAliasCNTVCT:
		return "alias CNTVCT_EL0"
	case patchReplace:
		return fmt.Sprintf("replace 0x%08x", r.repl)
	case patchHvcWrite, patchHvcRead:
		return fmt.Sprintf("hvc backdoor 0x%x", r.hvcImm)
	}
	return "?"
}
