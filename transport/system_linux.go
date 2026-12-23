package transport

import (
	"fmt"
	"syscall"
)

// The options that have the system say where a packet came in, and the
// kinds of what it then says.
const (
	optPacketInfo4  = syscall.IP_PKTINFO
	optPacketInfo6  = syscall.IPV6_RECVPKTINFO
	cmsgPacketInfo4 = syscall.IP_PKTINFO
	cmsgPacketInfo6 = syscall.IPV6_PKTINFO
)

// share lets other programs have the port too: the system's own
// responder, and any other of this kind. For a datagram socket here,
// reusing the address is what that takes.
func share(handle uintptr) error {
	return setInt(handle, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
}

// setMember4 joins the IPv4 group on the interface of an index, or
// leaves it.
func setMember4(handle uintptr, index int, join bool) error {
	option := syscall.IP_DROP_MEMBERSHIP
	if join {
		option = syscall.IP_ADD_MEMBERSHIP
	}

	member := &syscall.IPMreqn{
		Multiaddr: Group(IPv4).As4(),
		Ifindex:   int32(index),
	} // #nosec G115 -- an interface's index

	if err := syscall.SetsockoptIPMreqn(
		int(handle),
		syscall.IPPROTO_IP,
		option,
		member,
	); err != nil { // #nosec G115 -- a descriptor
		return fmt.Errorf("setting socket option %d: %w", option, err)
	}

	return nil
}

// setMulticast4 has what is sent to an IPv4 group leave by the
// interface of an index.
func setMulticast4(handle uintptr, index int) error {
	chosen := &syscall.IPMreqn{Ifindex: int32(index)} // #nosec G115 -- an interface's index

	if err := syscall.SetsockoptIPMreqn(
		int(handle),
		syscall.IPPROTO_IP,
		syscall.IP_MULTICAST_IF,
		chosen,
	); err != nil { // #nosec G115 -- a descriptor
		return fmt.Errorf("setting socket option %d: %w", syscall.IP_MULTICAST_IF, err)
	}

	return nil
}

// skipped says whether an interface is one Multicast DNS is not spoken
// on, by its name. There is none here.
func skipped(string) bool { return false }
