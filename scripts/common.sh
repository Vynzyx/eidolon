#!/bin/zsh
# Shared paths for the boot scripts. Override KC, VARDISK, ROOTFS, LOG or VMMBOOT in the
# environment when your files live elsewhere.

ROOT="${0:A:h:h}"
: "${KC:=$HOME/.ipswlab/extracted/iPhone8,4/19H422/kernelcache/kernelcache.release.iPhone8,4}"
: "${VARDISK:=$HOME/.ipswlab/var.raw}"
: "${ROOTFS:=$HOME/.ipswlab/container_md1.img}"
: "${LOG:=/tmp/eidolon.log}"
VMMBOOT="${VMMBOOT:-$ROOT/bin/vmboot}"

[ -x "$VMMBOOT" ] || { echo "missing $VMMBOOT - run make build first" >&2; exit 1; }
[ -f "$KC" ] || { echo "missing kernelcache at $KC - set KC" >&2; exit 1; }
