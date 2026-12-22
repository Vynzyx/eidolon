package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/Vynzyx/eidolon/internal/vmm"
)

func main() {
	ramMB := flag.Int("ram", 1536, "guest RAM in MB")
	quiet := flag.Bool("quiet", false, "suppress vmm logs")
	trace := flag.Bool("trace", false, "trace guest traps")
	nopatch := flag.Bool("nopatch", false, "do not patch the kernel")
	nogic := flag.Bool("nogic", false, "skip platform VGIC (vtimer expires via VTIMER_ACTIVATED exits)")
	step := flag.String("step", "", "single-step trace output file (binary u64 pc stream)")
	noss := flag.Bool("noss", false, "step mode without MDSCR.SS (IRQ-only sampling)")
	dumpKernel := flag.String("dumpkernel", "", "write the patched kernel image to this file and exit")
	sample := flag.Bool("sample", false, "periodically sample the guest PC to locate trap-free native spins")
	samplems := flag.Int("samplems", 0, "sampler interval in ms (0 = default 25ms)")
	xnu := flag.String("xnu", "", "boot an XNU kernelcache (Mach-O, decrypted) instead of a Linux Image")
	iboot := flag.String("iboot", "", "boot a decrypted iBoot image first (Phase A: real boot chain); -xnu gives the kernelcache it loads")
	initrd := flag.String("initrd", "", "cpio (newc) initramfs to load into guest RAM")
	smp := flag.Int("smp", 1, "number of vCPUs")
	flag.Parse()

	if *iboot != "" {
		if err := vmm.BootIBoot(*iboot, *xnu); err != nil {
			fmt.Fprintln(os.Stderr, "iboot error:", err)
			os.Exit(1)
		}
		return
	}

	if *xnu != "" {
		if err := vmm.BootXNU(*xnu, 0, *quiet, *trace, *step); err != nil {
			fmt.Fprintln(os.Stderr, "vmm error:", err)
			os.Exit(1)
		}
		return
	}

	if flag.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: vmboot [-ram MB] [-trace] [-nopatch] [-step file] <aarch64-kernel-image>")
		os.Exit(1)
	}

	err := vmm.BootWithOptions(vmm.BootOptions{
		KernelPath:   flag.Arg(0),
		RamSize:      uint64(*ramMB) << 20,
		Quiet:        *quiet,
		Trace:        *trace,
		NoPatch:      *nopatch,
		NoGic:        *nogic,
		NoSS:         *noss,
		StepTrace:    *step,
		DumpKernelTo: *dumpKernel,
		Sample:       *sample,
		SampleMs:     *samplems,
		Initrd:       *initrd,
		SMP:          *smp,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "vmm error:", err)
		os.Exit(1)
	}
}
