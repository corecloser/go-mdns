package transport

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"syscall"
	"unsafe"
)

// controlSize is room for what the system says of a packet.
const controlSize = 128

// WSAEMSGSIZE and MSG_TRUNC, which package syscall does not name.
const (
	errMessageSize = syscall.Errno(10040)
	truncated      = 0x0100
)

// oversized says whether a read was of a datagram larger than its
// buffer: the system then fails the read, with the datagram gone. A read
// that hands over what fits and says it cut, as the other systems do, is
// one too.
func oversized(flags int, err error) bool {
	return errors.Is(err, errMessageSize) || flags&truncated != 0
}

// The option that has the system say where a packet came in, which is
// also the kind of what it then says, for both families.
const (
	optPacketInfo4  = 19
	optPacketInfo6  = 19
	cmsgPacketInfo4 = 19
	cmsgPacketInfo6 = 19
)

// skipped says whether an interface is one Multicast DNS is not spoken
// on, by its name. There is none here.
func skipped(string) bool { return false }

// share lets other programs have the port too.
func share(handle uintptr) error {
	return setInt(handle, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
}

func setInt(handle uintptr, level, option, value int) error {
	if err := syscall.SetsockoptInt(syscall.Handle(handle), level, option, value); err != nil {
		return fmt.Errorf("setting socket option %d: %w", option, err)
	}

	return nil
}

// byIndex names an interface by its index where the system asks for
// one of its addresses: an address whose first byte is zero is read as
// the index the other three are.
func byIndex(index int) ([4]byte, error) {
	const widest = 1<<24 - 1

	if index <= 0 || index > widest {
		return [4]byte{}, fmt.Errorf("naming interface %d: %w", index, syscall.EINVAL)
	}

	return [4]byte{0, byte(index >> 16), byte(index >> 8), byte(index)}, nil // #nosec G115 -- each a byte of it
}

// setMember4 joins the IPv4 group on the interface of an index, or
// leaves it.
func setMember4(handle uintptr, index int, join bool) error {
	option := syscall.IP_DROP_MEMBERSHIP
	if join {
		option = syscall.IP_ADD_MEMBERSHIP
	}

	named, err := byIndex(index)
	if err != nil {
		return err
	}

	member := &syscall.IPMreq{Multiaddr: Group(IPv4).As4(), Interface: named}

	if err = syscall.SetsockoptIPMreq(syscall.Handle(handle), syscall.IPPROTO_IP, option, member); err != nil {
		return fmt.Errorf("setting socket option %d: %w", option, err)
	}

	return nil
}

// setMulticast4 has what is sent to an IPv4 group leave by the
// interface of an index.
func setMulticast4(handle uintptr, index int) error {
	named, err := byIndex(index)
	if err != nil {
		return err
	}

	if err = syscall.SetsockoptInet4Addr(
		syscall.Handle(handle),
		syscall.IPPROTO_IP,
		syscall.IP_MULTICAST_IF,
		named,
	); err != nil {
		return fmt.Errorf("setting socket option %d: %w", syscall.IP_MULTICAST_IF, err)
	}

	return nil
}

func setMember6(handle uintptr, option int, member *syscall.IPv6Mreq) error {
	if err := syscall.SetsockoptIPv6Mreq(syscall.Handle(handle), syscall.IPPROTO_IPV6, option, member); err != nil {
		return fmt.Errorf("setting socket option %d: %w", option, err)
	}

	return nil
}

// What the system says of a packet is a header, a length the size of a
// pointer and then a level and a kind, and after it, where a pointer
// would be aligned, the address the packet was sent to and the
// interface: four bytes of address for IPv4, sixteen for IPv6.
const (
	word       = int(unsafe.Sizeof(uintptr(0)))
	headerSize = word + 8
	addr4Size  = 4
	addr6Size  = 16
	indexSize  = 4
)

// departure is what tells the system the interface a packet leaves by
// and the address it leaves from: the same it says of one that came in.
// With no address, the system chooses one.
func departure(family Family, index int, from netip.Addr) []byte {
	level, kind, size := uint32(syscall.IPPROTO_IP), uint32(cmsgPacketInfo4), addr4Size
	if family == IPv6 {
		level, kind, size = syscall.IPPROTO_IPV6, cmsgPacketInfo6, addr6Size
	}

	length := headerSize + size + indexSize
	said := make([]byte, (length+word-1)/word*word)

	if word == 8 {
		binary.NativeEndian.PutUint64(said, uint64(length)) // #nosec G115 -- a few bytes
	} else {
		binary.NativeEndian.PutUint32(said, uint32(length)) // #nosec G115 -- a few bytes
	}

	binary.NativeEndian.PutUint32(said[word:], level)
	binary.NativeEndian.PutUint32(said[word+4:], kind)
	binary.NativeEndian.PutUint32(said[headerSize+size:], uint32(index)) // #nosec G115 -- an interface's index

	if from.IsValid() {
		copy(said[headerSize:], from.AsSlice())
	}

	return said
}

// arrival is the interface a packet came in on and the address it was
// sent to, from what the system says of it.
func arrival(family Family, oob []byte) (int, netip.Addr, bool) {
	level, kind, size := uint32(syscall.IPPROTO_IP), uint32(cmsgPacketInfo4), addr4Size
	if family == IPv6 {
		level, kind, size = syscall.IPPROTO_IPV6, cmsgPacketInfo6, addr6Size
	}

	for len(oob) >= headerSize {
		length := int(
			binary.NativeEndian.Uint64(append(oob[:word:word], make([]byte, 8-word)...)),
		) // #nosec G115 -- a length within oob, checked below
		if length < headerSize || length > len(oob) {
			return 0, netip.Addr{}, false
		}

		data := oob[headerSize:length]

		if binary.NativeEndian.Uint32(oob[word:]) == level && binary.NativeEndian.Uint32(oob[word+4:]) == kind &&
			len(data) >= size+indexSize {
			dest, _ := netip.AddrFromSlice(data[:size])

			return int(binary.NativeEndian.Uint32(data[size:])), dest, true
		}

		// The next begins where a pointer would be aligned.
		oob = oob[min(len(oob), (length+word-1)/word*word):]
	}

	return 0, netip.Addr{}, false
}
