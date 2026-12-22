# Booting the full iOS system volume

The restore ramdisk is small and boots to userspace. The next target is the multi-gigabyte
APFS system volume from the same IPSW. These are the problems on that path, in the order they
appear. Addresses are for the 19H422 kernelcache.

## Serving the volume

The system image expands to 7.42 GB. It is mapped file-backed directly after guest RAM, so
the host never holds all of it in memory, and it is presented to the kernel as `md0`.

XNU expects a bare volume there. With the whole GPT disk attached, APFS reads the wrong block
for its superblock and fails with `EFTYPE` (79). Serving only the APFS partition fixes that.

## The 32-bit size

`md0` first appeared as 3.13 GB, which is 7.42 GB with the upper 32 bits lost. XNU's memory
disk was written for small ramdisks and narrows the size on the way in. The VMM corrects the
block count at runtime, after the driver stores it and before the media object is built.

## The root snapshot

iOS boots a named snapshot of the system volume, and the install image does not contain one.
The mount then stops with `ENEEDAUTH` (81), because the value it checks comes from a signed boot
manifest that iBoot would normally supply. That check is in the kernel and is patched in
memory. [LATHE](https://github.com/Vynzyx/lathe) can add a snapshot to an image.

With those three fixes, the system volume mounts.

## Starting launchd

The kernel finds `/sbin/launchd` and fails with `ENOEXEC`. System binaries are stored
compressed, and reading the compressed data returns `EINVAL`, so the kernel sees an invalid
file. Storing uncompressed copies of `launchd` and `dyld` in the image gets past this:
`launchd` starts and `dyld` runs.

`dyld` then needs the shared cache. On an image restored by Apple's tools, `cluster_read` returned
`EINVAL` about 20 MB into the cache. After copying every file into a fresh volume, the same read
got to about 512 MB. The failing offset is aligned, mapped and contiguous on disk, which rules
out the simple explanations.

## Open problem

The cause of that `cluster_read` failure is not known. Reads from a kernel buffer, including
the read of the `launchd` image itself, fail the same way.

## Relevant settings

| Variable | Effect |
|---|---|
| `VMM_XNU_ROOTFS` | bare APFS container to serve as `md0` |
| `VMM_XNU_ROOT_SNAPSHOT` | snapshot name passed in the device tree |
| `VMM_XNU_BOOTARGS_EXTRA` | extra kernel boot arguments |
| `VMM_XNU_READDBG` | trace the failing read |
