<picture>
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcset="assets/banner-dark-still.svg">
  <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: light)" srcset="assets/banner-light-still.svg">
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
  <img src="assets/banner-light.svg" width="100%" alt="Eidolon">
</picture>

A virtual iPhone on Apple Silicon.

EIDOLON is a small type-2 hypervisor built on Apple's Hypervisor.framework. It boots a real,
decrypted iOS boot chain and kernel, models the hardware the kernel expects, and runs the
guest to userspace. The target is iPhone8,4 (A9) with iOS 15.8.8: its boot chain has
public keys and its 32-bit SEP can be emulated.

This is research code. It boots far enough to be useful and not far enough to be a product.

## Status

Working and verified:

- XNU boots, starts its scheduler and mounts an HFS restore ramdisk
- launchd reaches EL0 and runs its full startup plus `restored_external`
- iBoot runs as the first stage and hands off to the kernel
- SEP co-execution through [CONCLAVE](https://github.com/Vynzyx/conclave), from SEPROM
  handoff to mailbox init
- Video console, framebuffer capture, and a local viewer
- Device models: AIC, UART, PMGR, display/DCP, GPU/AKF, SEP mailbox

Current frontier:

- Booting the sealed system volume reaches PID 1 exec of launchd, then `ENOEXEC`. The cause
  is APFS `cluster_read` returning `EINVAL` for kernel-buffer reads of the exec image.
  [`docs/full-os-boot-progress.md`](docs/full-os-boot-progress.md) has the trace.
- The SEP keystore endpoint still stalls. CONCLAVE's README has the details.
- GPU bring-up stops at `AGXAccelerator::probe()`.

The most useful result so far is documented in
[`docs/el0-breakthrough.md`](docs/el0-breakthrough.md): a PAN mismatch between ARMv8.0
guest kernels and the host's `FEAT_PAN` that kept launchd from running. A bug in
the fault decoder had hidden it.

## How it works

Hypervisor.framework is used with EL2 disabled, so the guest runs at EL1 and exits to the
VMM on stage-2 faults and trapped system registers. One vCPU, stage-2 RAM, a platform VGIC,
virtual timers, and a device tree assembled for the target.

Devices the kernel needs early are modeled at their real addresses with MMIO dispatch:
AIC interrupt controller, S8000 UART, PMGR clock/power, the display pipeline, the GPU and
its AKF mailbox, and the SEP mailbox. The kernel is patched in memory for the handful of
host/guest mismatches that cannot be modeled (PAN, vector tables, md0 size), never on disk.

The SEP mailbox is bridged to CONCLAVE, which runs the actual SEPOS over Unicorn and
returns frames on a dedicated thread.

## Requirements

- Apple Silicon Mac
- macOS with Hypervisor.framework
- Xcode Command Line Tools
- A decrypted iBoot and kernelcache for iPhone8,4 19H422, obtained from an IPSW you own
- Optional: an APFS root volume built with [LATHE](https://github.com/Vynzyx/lathe)

The binaries are ad-hoc signed with the Hypervisor entitlement by `make build`.

## Build

```bash
make build
```

This writes `bin/vmboot` and `bin/viewer` and signs `vmboot` with
[`entitlements.plist`](entitlements.plist).

## Firmware

Extract the kernelcache and iBoot from a 19H422 IPSW with the `ipsw` CLI, then decrypt
them with the public keys. The VMM takes paths, so keep them wherever you like.

```bash
./bin/vmboot -xnu kernelcache.release.iPhone8,4
./bin/vmboot -iboot iBoot.n69u.bin -xnu kernelcache.release.iPhone8,4
```

Flags:

| Flag | Meaning |
|---|---|
| `-xnu FILE` | boot a decrypted kernelcache |
| `-iboot FILE` | run a decrypted iBoot first, then hand off |
| `-trace` | trace guest traps |
| `-quiet` | hide VMM logs |

Given a plain arm64 Linux `Image` instead of `-xnu`, `vmboot` boots that. The `-ram`, `-smp`,
`-initrd` and `-dumpkernel` flags apply only to Linux guests.

## Environment

The VMM is steered by environment variables so experiments do not need rebuilds. The
boot script sets a working combination. The ones you are most likely to need:

| Variable | Effect |
|---|---|
| `SEP_IMAGE` | decrypted SEPOS image for CONCLAVE |
| `VMM_XNU_ROOTFS` | APFS root image served as md0 |
| `VMM_XNU_VARDISK` | writable `/var` image served as md1 |
| `VMM_XNU_SEP` | enable the SEP device and CONCLAVE bridge |
| `VMM_SEP_COEXEC` | run CONCLAVE instead of the local mailbox fake |
| `VMM_XNU_DISP`, `VMM_XNU_FB` | enable the display/framebuffer path |
| `VMM_XNU_KLOG` | guest kernel log to stderr |

`grep -rn 'os.Getenv("VMM_' internal/vmm` lists all of them.

## Scripts

`scripts/fastboot.sh` starts a boot, waits for a log marker, settles, and stops the VM. It reads
these paths through [`scripts/common.sh`](scripts/common.sh):

```
KC        decrypted kernelcache
ROOTFS    root image
VARDISK   /var image
LOG       log path
```

Example:

```bash
KC=~/fw/kernelcache.release.iPhone8,4 ./scripts/fastboot.sh BOOTDONE 150 3
```

The script enables several workarounds that skip services the VMM does not provide yet, so it
is a development boot, not a faithful one.

## Viewer

```bash
./bin/viewer -dir .
```

Serves the newest frame PNG on `127.0.0.1:8888` inside an iPhone frame. Clicking the screen
posts a touch to the VMM when `-touch` is set.

## Layout

```
internal/vmm     hypervisor, device models, kernel patches, boot chain
cmd/vmboot       entry point
cmd/viewer       local frame viewer
scripts/         development boot script
docs/            write-ups and a captured boot log
```

## Docs

- [`docs/el0-breakthrough.md`](docs/el0-breakthrough.md): the PAN fix
- [`docs/full-os-boot-progress.md`](docs/full-os-boot-progress.md): sealed-volume boot
- [`docs/xnu-serial-boot.txt`](docs/xnu-serial-boot.txt): captured serial boot

## Credits

The design follows Asahi Linux's m1n1. Firmware parsing uses
[blacktop/ipsw](https://github.com/blacktop/ipsw). The SEP bridge is
[CONCLAVE](https://github.com/Vynzyx/conclave), which links
[Unicorn](https://github.com/unicorn-engine/unicorn). CONCLAVE and this VMM are original.

iOS and its firmware are Apple's. Nothing here redistributes them.

## License

GPL-2.0, because EIDOLON links CONCLAVE and Unicorn. See [`LICENSE`](LICENSE).
