package transport

import (
	"encoding/binary"
	"fmt"
	"strings"
	"syscall"
)

// The options that have the system say where a packet came in, and the
// kinds of what it then says. The IPv6 ones are RFC 3542's, which the
// syscall package does not name here.
const (
	optPacketInfo4  = syscall.IP_RECVPKTINFO
	optPacketInfo6  = 0x3d
	cmsgPacketInfo4 = syscall.IP_PKTINFO
	cmsgPacketInfo6 = 0x2e
)

// RFC 3678's options, which join a group and leave it on an interface
// named by its index, and which the syscall package does not name here.
// What they take is the index, then the group as a socket's address in
// room for one of any family.
const (
	optJoinGroup  = 80
	optLeaveGroup = 81
	indexSize     = 4
	addressRoom   = 128
)

// setMember4 joins the IPv4 group on the interface of an index, or
// leaves it.
func setMember4(handle uintptr, index int, join bool) error {
	option := optLeaveGroup
	if join {
		option = optJoinGroup
	}

	// The address: its length, its family, a port of two bytes, and it.
	const length, family, addr = indexSize, indexSize + 1, indexSize + 4

	group := Group(IPv4).As4()
	said := make([]byte, indexSize+addressRoom)
	binary.NativeEndian.PutUint32(said, uint32(index)) // #nosec G115 -- an interface's index
	said[length], said[family] = syscall.SizeofSockaddrInet4, syscall.AF_INET
	copy(said[addr:], group[:])

	// As a string: the syscall package hands a socket no other bytes of
	// a caller's own.
	if err := syscall.SetsockoptString(
		int(handle),
		syscall.IPPROTO_IP,
		option,
		string(said),
	); err != nil { // #nosec G115 -- a descriptor
		return fmt.Errorf("setting socket option %d: %w", option, err)
	}

	return nil
}

// setMulticast4 has what is sent to an IPv4 group leave by the
// interface of an index.
func setMulticast4(handle uintptr, index int) error {
	return setInt(handle, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IFINDEX, index)
}

// share lets other programs have the port too: the system's own
// responder, and any other of this kind. Here that takes both the
// address and the port said to be reused.
func share(handle uintptr) error {
	for _, option := range []int{syscall.SO_REUSEADDR, syscall.SO_REUSEPORT} {
		if err := setInt(handle, syscall.SOL_SOCKET, option, 1); err != nil {
			return err
		}
	}

	return nil
}

// skipped says whether an interface is one Multicast DNS is not spoken
// on, by its name: Apple's wireless direct links, which a packet sent
// to wakes up, and which the system's own responder handles its own
// way.
func skipped(name string) bool {
	return strings.HasPrefix(name, "awdl") || strings.HasPrefix(name, "llw")
}
