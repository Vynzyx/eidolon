package vmm

import (
	"encoding/binary"
	"fmt"
)

const (
	fdtMagic   = 0xd00dfeed
	fdtVersion = 17
	fdtCompat  = 16

	tokBeginNode = 0x1
	tokEndNode   = 0x2
	tokProp      = 0x3
	tokNop       = 0x4
	tokEnd       = 0x9
)

type fdtBuilder struct {
	structs  []byte
	strings  []byte
	stringID map[string]uint32
}

func newFDT() *fdtBuilder {
	b := &fdtBuilder{stringID: map[string]uint32{}}
	b.addString("")
	return b
}

func (b *fdtBuilder) addString(s string) uint32 {
	if id, ok := b.stringID[s]; ok {
		return id
	}
	id := uint32(len(b.strings))
	b.stringID[s] = id
	b.strings = append(b.strings, s...)
	b.strings = append(b.strings, 0)
	return id
}

func (b *fdtBuilder) pad4() {
	for len(b.structs)%4 != 0 {
		b.structs = append(b.structs, 0)
	}
}

func (b *fdtBuilder) beginNode(name string) {
	b.pad4()
	var t [4]byte
	binary.BigEndian.PutUint32(t[:], tokBeginNode)
	b.structs = append(b.structs, t[:]...)
	b.structs = append(b.structs, name...)
	b.structs = append(b.structs, 0)
}

func (b *fdtBuilder) endNode() {
	b.pad4()
	var t [4]byte
	binary.BigEndian.PutUint32(t[:], tokEndNode)
	b.structs = append(b.structs, t[:]...)
}

func (b *fdtBuilder) prop(name string, value []byte) {
	b.pad4()
	var t [4]byte
	binary.BigEndian.PutUint32(t[:], tokProp)
	b.structs = append(b.structs, t[:]...)

	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:4], uint32(len(value)))
	binary.BigEndian.PutUint32(hdr[4:8], b.addString(name))
	b.structs = append(b.structs, hdr[:]...)
	b.structs = append(b.structs, value...)
}

func (b *fdtBuilder) propU32(name string, values ...uint32) {
	var buf []byte
	for _, v := range values {
		var u [4]byte
		binary.BigEndian.PutUint32(u[:], v)
		buf = append(buf, u[:]...)
	}
	b.prop(name, buf)
}

func (b *fdtBuilder) propU64(name string, values ...uint64) {
	var buf []byte
	for _, v := range values {
		var u [8]byte
		binary.BigEndian.PutUint64(u[:], v)
		buf = append(buf, u[:]...)
	}
	b.prop(name, buf)
}

func (b *fdtBuilder) propString(name, value string) {
	b.prop(name, append([]byte(value), 0))
}

func (b *fdtBuilder) propStrings(name string, values ...string) {
	var buf []byte
	for _, v := range values {
		buf = append(buf, v...)
		buf = append(buf, 0)
	}
	b.prop(name, buf)
}

func (b *fdtBuilder) build(reservations [][2]uint64) []byte {
	reserveSize := (len(reservations) + 1) * 16 // entries + (0,0) terminator
	b.pad4()
	var t [4]byte
	binary.BigEndian.PutUint32(t[:], tokEnd)
	b.structs = append(b.structs, t[:]...)

	for len(b.structs)%4 != 0 {
		b.structs = append(b.structs, 0)
	}
	for len(b.strings)%4 != 0 {
		b.strings = append(b.strings, 0)
	}

	total := 40 + reserveSize + len(b.structs) + len(b.strings)
	out := make([]byte, 0, total)

	var hdr [40]byte
	binary.BigEndian.PutUint32(hdr[0:4], fdtMagic)
	binary.BigEndian.PutUint32(hdr[4:8], uint32(total))
	binary.BigEndian.PutUint32(hdr[8:12], uint32(40+reserveSize))                 // off_dt_struct
	binary.BigEndian.PutUint32(hdr[12:16], uint32(40+reserveSize+len(b.structs))) // off_dt_strings
	binary.BigEndian.PutUint32(hdr[16:20], 40)                                    // off_mem_rsvmap
	binary.BigEndian.PutUint32(hdr[20:24], fdtVersion)
	binary.BigEndian.PutUint32(hdr[24:28], fdtCompat)
	binary.BigEndian.PutUint32(hdr[28:32], 0) // boot_cpuid_phys
	binary.BigEndian.PutUint32(hdr[32:36], uint32(len(b.strings)))
	binary.BigEndian.PutUint32(hdr[36:40], uint32(len(b.structs)))

	out = append(out, hdr[:]...)
	rsv := make([]byte, reserveSize)
	for i, r := range reservations {
		binary.BigEndian.PutUint64(rsv[i*16:], r[0])
		binary.BigEndian.PutUint64(rsv[i*16+8:], r[1])
	}
	out = append(out, rsv...)
	out = append(out, b.structs...)
	out = append(out, b.strings...)
	return out
}

// buildDeviceTree mirrors QEMU's virt machine device tree (the layout this
// kernel was built against), adapted for our VMM.
func buildDeviceTree(bootargs string, ramBase, ramSize uint64, uartBase uint64, initrdStart, initrdSize uint64, numCPUs int) []byte {
	b := newFDT()
	b.beginNode("")
	b.propU32("#address-cells", 2)
	b.propU32("#size-cells", 2)
	b.propU32("interrupt-parent", 0x8002)
	b.propString("model", "linux,dummy-virt")
	b.propString("compatible", "linux,dummy-virt")

	b.beginNode("aliases")
	b.propString("serial0", "/pl011@9000000")
	b.endNode()

	b.beginNode("chosen")
	b.propString("bootargs", bootargs)
	b.propString("stdout-path", "/pl011@9000000")
	b.propU32("kaslr-seed", 0, 0)
	if initrdSize > 0 {
		b.propU64("linux,initrd-start", initrdStart)
		b.propU64("linux,initrd-end", initrdStart+initrdSize)
	}
	b.propU32("rng-seed",
		0x9b19aa93, 0x03f72c67, 0xa4c2bc16, 0x7ef4d42b,
		0x3e9ce21a, 0x2e9ffa5c, 0xb2b16e71, 0x0f6f64a8)
	b.endNode()

	b.beginNode("cpus")
	b.propU32("#address-cells", 1)
	b.propU32("#size-cells", 0)
	for i := 0; i < numCPUs; i++ {
		b.beginNode(fmt.Sprintf("cpu@%d", i))
		b.propString("device_type", "cpu")
		b.propString("compatible", "arm,armv8")
		b.propU32("reg", uint32(i))
		b.propString("enable-method", "psci")
		b.endNode()
	}
	b.endNode()

	b.beginNode("psci")
	b.propU32("migrate", 0xc4000005)
	b.propU32("cpu_on", 0xc4000003)
	b.propU32("cpu_off", 0x84000002)
	b.propU32("cpu_suspend", 0xc4000001)
	b.propString("method", "hvc")
	b.propStrings("compatible", "arm,psci-1.0", "arm,psci-0.2", "arm,psci")
	b.endNode()

	b.beginNode("memory@40000000")
	b.propString("device_type", "memory")
	b.propU64("reg", ramBase, ramSize)
	b.endNode()

	b.beginNode("timer")
	b.propU32("interrupts", 1, 13, 4, 1, 14, 4, 1, 11, 4, 1, 10, 4)
	b.propU32("clock-frequency", 24000000) // authoritative rate (arch_timer reads this before CNTFRQ)
	b.propString("always-on", "")
	b.propStrings("compatible", "arm,armv8-timer", "arm,armv7-timer")
	b.endNode()

	b.beginNode("apb-pclk")
	b.propU32("phandle", 0x8000)
	b.propString("clock-output-names", "clk24mhz")
	b.propU32("clock-frequency", 24000000)
	b.propU32("#clock-cells", 0)
	b.propString("compatible", "fixed-clock")
	b.endNode()

	b.beginNode("intc@8000000")
	b.propU32("phandle", 0x8002)
	b.propU64("reg", 0x08000000, 0x10000, 0x080A0000, 0xF60000)
	b.propU32("#redistributor-regions", 1)
	b.propStrings("compatible", "arm,gic-v3")
	b.propString("ranges", "")
	b.propU32("#size-cells", 2)
	b.propU32("#address-cells", 2)
	b.propString("interrupt-controller", "")
	b.propU32("#interrupt-cells", 3)
	b.endNode()

	b.beginNode("pl011@9000000")
	b.propStrings("compatible", "arm,pl011", "arm,primecell")
	b.propU64("reg", uartBase, 0x1000)
	b.propU32("interrupts", 0, 1, 4) // SPI 1
	b.propU32("clocks", 0x8000, 0x8000)
	b.propStrings("clock-names", "uartclk", "apb_pclk")
	b.endNode()

	b.endNode()
	// the memory reservation block must end with a (0,0) terminator entry
	// (16 zero bytes), otherwise the kernel's /memreserve/ scan reads into
	// the struct block and loops forever reserving garbage
	// reserve the VMM's vector-forwarding scratch pages (L3 table + fwd page)
	// so memblock never hands them to the kernel as free RAM, and reserve
	// the initrd region so memblock cannot reuse it before the unpack
	resv := [][2]uint64{{vecScratchPA, 0x2000}}
	if initrdSize > 0 {
		resv = append(resv, [2]uint64{initrdStart, initrdSize})
	}
	return b.build(resv)
}
