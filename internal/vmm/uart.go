package vmm

import (
	"os"
	"sync"
)

const (
	uartBase = 0x0900_0000
	uartSize = 0x1000

	// UART RX interrupt: SPI 1 per the device tree ("interrupts = <0 1 4>")
	uartIRQIntID = 33 // SPI 1 = INTID 32+1
)

type uartPL011 struct {
	out *os.File

	mu     sync.Mutex
	rxFIFO []byte
	imsc   uint32 // UARTIMSC: RXIM = bit 4
}

func (u *uartPL011) pushRX(b byte) {
	u.mu.Lock()
	u.rxFIFO = append(u.rxFIFO, b)
	u.mu.Unlock()
}

func (u *uartPL011) rxEmpty() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.rxFIFO) == 0
}

func (u *uartPL011) popRX() byte {
	u.mu.Lock()
	if len(u.rxFIFO) == 0 {
		u.mu.Unlock()
		return 0
	}
	b := u.rxFIFO[0]
	u.rxFIFO = u.rxFIFO[1:]
	empty := len(u.rxFIFO) == 0
	u.mu.Unlock()
	if empty {
		gicSetSPI(uartIRQIntID, false) // level SPI deasserts once drained
	}
	return b
}

func (u *uartPL011) read(offset uint64) uint32 {
	switch offset {
	case 0x00: // UARTDR
		return uint32(u.popRX())
	case 0x18: // UARTFR: RXFE(4)=rx fifo empty, TXFE(7)=1, RXFF(6)=0, BUSY=0
		fr := uint32(1 << 7)
		if u.rxEmpty() {
			fr |= 1 << 4
		}
		return fr
	case 0x30: // UARTCR: UARTEN|TXE|RXE
		return 0x301
	case 0x38: // UARTIMSC
		u.mu.Lock()
		defer u.mu.Unlock()
		return u.imsc
	case 0x3c: // UARTRIS: RX interrupt raw status = bit 4
		if u.rxEmpty() {
			return 0
		}
		return 1 << 4
	case 0x40: // UARTMIS: RX interrupt masked status = bit 4 when RXIM set
		u.mu.Lock()
		defer u.mu.Unlock()
		if len(u.rxFIFO) > 0 && u.imsc&(1<<4) != 0 {
			return 1 << 4
		}
		return 0
	// AMBA PrimeCell identification: the amba bus reads these to match the
	// pl011 driver (periphid 0x00041011, cellid 0xb105f00d). Without them the
	// tty port never registers and /dev/console can't be opened by init.
	case 0xFE0: // UARTPeriphID0
		return 0x11
	case 0xFE4: // UARTPeriphID1
		return 0x10
	case 0xFE8: // UARTPeriphID2
		return 0x04
	case 0xFEC: // UARTPeriphID3
		return 0x00
	case 0xFF0: // UARTPCellID0
		return 0x0D
	case 0xFF4: // UARTPCellID1
		return 0xF0
	case 0xFF8: // UARTPCellID2
		return 0x05
	case 0xFFC: // UARTPCellID3
		return 0xB1
	default:
		return 0
	}
}

func (u *uartPL011) write(offset uint64, value uint32) {
	switch offset {
	case 0x00: // UARTDR
		u.out.Write([]byte{byte(value & 0xff)})
	case 0x38: // UARTIMSC
		u.mu.Lock()
		u.imsc = value
		u.mu.Unlock()
	case 0x44: // UARTICR: acknowledge the RX interrupt
		gicSetSPI(uartIRQIntID, false)
	default:
	}
}
