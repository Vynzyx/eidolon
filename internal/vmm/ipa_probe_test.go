package vmm

import (
	"syscall"
	"testing"
)

func TestIpaProbe(t *testing.T) {
	buf, err := syscall.Mmap(-1, 0, 65536, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Munmap(buf)
	if err := vmCreate(); err != nil {
		// A plain test binary has no Hypervisor entitlement.
		t.Skip("needs the Hypervisor entitlement: ", err)
	}
	defer vmDestroy()
	for _, ipa := range []uint64{
		0x800000000,        // old low base (worked)
		0x1000000000,       // 36 bits
		0x4000000000,       // 38 bits
		0x80000000000,      // 39 bits
		0xfffffff000000000, // the A9 high alias (36 bits, high pattern)
		0xff000000000,      // 40-bit boundary edge
	} {
		if err := vmMap(buf, ipa, MemoryRead|MemoryWrite|MemoryExec); err != nil {
			t.Logf("ipa=0x%x FAILED: %v", ipa, err)
		} else {
			t.Logf("ipa=0x%x OK", ipa)
			vmUnmap(ipa, 65536)
		}
	}
}
