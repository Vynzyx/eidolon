# launchd at EL0

launchd (PID 1) runs at EL0. It finishes its boot sequence and spawns
`restored_external`, which runs its full restore-daemon lifecycle. This had blocked
bring-up for some time.

Only launchd's own code can emit the string `com.apple.xpc.launchd pid: 1`. The sequence
below reproduces across boots, including a plain `-sample` boot with no injection and no
manual context switching.

```
com.apple.xpc.launchd|... <Notice>: launchd logging initialized. name: com.apple.xpc.launchd pid: 1
com.apple.xpc.launchd|... <Notice>: Early boot complete. Continuing system boot.
com.apple.xpc.launchd|... (system) <Notice>: entering bootstrap mode
... Successfully spawned restored_external[3] because speculative
... xpcproxy spawned with pid 3
restored_external[5:381] getDisplayListNumber: 1
```

## Root cause

Two problems stacked, and the first hid the second.

### 1. ESR_EL1 and FAR_EL1 were read from the wrong sysreg IDs

Every fault dump read `ESR_EL1` from hv_sys_reg `0xc110` and `FAR_EL1` from `0xc112`. The
Hypervisor.framework encoding is `op0<<14 | op1<<11 | CRn<<7 | CRm<<3 | op2`. The correct
values are:

| Register | Correct ID | Was |
|---|---|---|
| ESR_EL1 | `0xc290` | `0xc110` |
| FAR_EL1 | `0xc300` | `0xc112` |
| ELR_EL1 | `0xc201` | `0xc201` |
| SPSR_EL1 | `0xc200` | `0xc200` |

With ESR and FAR misread, every fault printed `ESR=0, ec=0, FAR=0`. The "orphaned thread"
deadlock theory survived because the fault never had a name.

### 2. PAN mismatch

With ESR read correctly, launchd's post-exec `copyin` from its own user stack faults:

```
ESR=0x9600000f -> EC=0x25 (data abort, same EL), DFSC=0x0F (permission fault, level 3)
FAR=<user stack addr>, SPSR.PAN=1
```

The A9 is ARMv8.0 and predates `FEAT_PAN`, so its `copyio` has no PAN handling. `copyin`
validates the range and `bcopy`s from user memory (`_copyin` at `0x729d458` to `bcopy` at
`0x715794c`). The host CPU does implement PAN, and the guest runs with
`SCTLR_EL1.SPAN=0` (`0x3454599d`). Exception entry therefore sets `PSTATE.PAN=1`, the
kernel never clears it, and the copyin faults forever.

## Fix

PANFIX matches real A9 semantics. It forces `SCTLR_EL1.SPAN=1` on every VM exit so
exception entry does not set `PSTATE.PAN`, and clears a live PAN or SPSR PAN in the
sampler. On by default for XNU boots; `VMM_XNU_NOPANFIX=1` disables it.

The earlier thread injection, manual context switching, `thread_setrun` and `kresume`
work was treating the symptom. One PSTATE bit was the defect.

Code is in `internal/vmm/vmm.go`, at the two `PANFIX` sites and the corrected
`0xc290`/`0xc300` reads.

## Reproduce

```sh
make build
KC=/path/to/kernelcache.release.iPhone8,4
./bin/vmboot -sample -xnu "$KC" 2>&1 | grep -a "com.apple.xpc.launchd pid: 1"
```

A hit means launchd is at EL0.

## Where the boot ends

This kernelcache boots the restore ramdisk. `restored_external` runs its full checkpoint
sequence (umask, setvbuf, kernel_logger_thread, set_progress, start_gasgauge_thread,
listen_for_log_client, create_listen_socket, update_root_mount, disable_watchdog),
tolerates the missing hardware services, then prints:

```
restored exited normally with status 1 - rebooting
```

That is expected. A restore ramdisk waits for a restore host, and with no host and no
writable NVRAM it exits and asks for a reboot. Going further means booting the full root
filesystem or implementing the restore-host protocol, both separate projects.
