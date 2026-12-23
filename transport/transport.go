// Package transport is where a peer's packets go and come from: the
// links of a host, one for each of its interfaces and each of IPv4 and
// IPv6, and nothing above them. Package mdns speaks the protocol over
// whatever Network it is given; System is the host's own, and a program
// that has a network stack of its own, in user space or in a test,
// brings another.
//
// A Link is the answer to the one question the protocol cannot do
// without: which interface did this packet come in on, and which does
// that one go out on. A packet read from a link came in on it; a packet
// written to a link goes out on it. How that is had is the Network's
// affair, and is not the same on every system.
package transport

import (
	"context"
	"net/netip"
)

// Family is IPv4 or IPv6.
type Family uint8

// The families. As a set, in a configuration, none is both.
const (
	IPv4 Family = 1 << iota
	IPv6
)

// Interface names a network interface of the host, as the host does.
type Interface struct {
	// Index is the host's number for it, above zero.
	Index int
	// Name is the host's name for it: "en0", "eth0".
	Name string
}

// Port is the port Multicast DNS is spoken on.
const Port = 5353

// Group is the group Multicast DNS is spoken to, for a family:
// 224.0.0.251 for IPv4, ff02::fb for IPv6. For anything but one of the
// two it is the zero address.
func Group(family Family) netip.Addr {
	switch family {
	case IPv4:
		return netip.MustParseAddr("224.0.0.251")
	case IPv6:
		return netip.MustParseAddr("ff02::fb")
	default:
		return netip.Addr{}
	}
}

// MaxPacket is the largest packet Multicast DNS allows, its IP and UDP
// headers included (RFC 6762, section 17). A buffer of this size holds
// any message there is to read. What may be sent is less: the headers
// are part of it, and a message of more than one record keeps to the
// link's MTU.
const MaxPacket = 9000

// Network is a host's links, as they come and go.
type Network interface {
	// Watch tells handle first every link there is, each as up, then
	// that this is all of them, as Settled, once; and then every link
	// that comes up, changes its addresses or goes down, for as long as
	// ctx lasts. Events come one at a time. It returns ctx's error when
	// ctx ends, or sooner with why the links can no longer be told of.
	Watch(ctx context.Context, handle func(Event)) error
}

// Event is a link come up, changed or gone down; or, with no link, the
// word that every link there was has been told of.
type Event struct {
	// Link is the link. Once it is told of as down it has been closed.
	// There is none with Settled.
	Link Link
	// Change is what happened to it.
	Change Change
}

// Change is what happened to a link.
type Change uint8

// The changes.
const (
	// Up: the link is there, and can be read and written.
	Up Change = iota + 1
	// Changed: its addresses are no longer what they were.
	Changed
	// Down: the link is gone.
	Down
	// Settled: every link there was when Watch began has been told of.
	// What is opened on a Network waits for this, so that what is asked
	// of it first is asked on the links there are, and not on none.
	Settled
)

// Link is one interface of the host, for one family: where Multicast DNS
// is heard and said on it. Its methods may be called from several
// goroutines. A Link is told from another by ==, and stays the same
// value for as long as it is up.
//
//nolint:interfacebloat // what a link is, where it is and what it does: none of the nine is another's
type Link interface {
	// Interface is the interface the link is on.
	Interface() Interface
	// Family is the family it carries: one of IPv4 and IPv6.
	Family() Family
	// Addrs is the interface's addresses of that family, each with the
	// prefix it is on: what the host can be reached at on this link, and
	// what tells a neighbour from a stranger. A prefix holds no zone:
	// that of an IPv6 link-local address is the link's own interface.
	Addrs() []netip.Prefix
	// MTU is the largest IP packet the interface carries whole, headers
	// included: what a message of more than one record has to fit in.
	MTU() int
	// Shared reports whether another program of the host had port 5353
	// when the link's network began to be watched. What is sent to this
	// host alone, and not to the group, is then handed to one of them,
	// which may never be this link (RFC 6762, section 15.1): nothing is
	// asked to be answered so on a link that is shared. A program that
	// comes to the port later is not told of.
	Shared() bool
	// Read waits for the next packet sent to port 5353 on this link and
	// copies it into p, which holds MaxPacket bytes. It says who sent
	// it, and from which port; and whether it was sent to the group or
	// to this host alone. A link does not read what it sent itself; it
	// does read what another program on the host sent. After Close it
	// returns an error.
	Read(p []byte) (n int, from netip.AddrPort, group bool, err error)
	// Multicast sends p to the family's group, on this link, from port
	// 5353, with an IP TTL or hop limit of 255: older listeners drop
	// anything else.
	Multicast(p []byte) error
	// Unicast sends p to one address and port on this link, from port
	// 5353, with an IP TTL or hop limit of 255. It leaves by the link's
	// interface or not at all, whatever other way the host has to the
	// address, and from an address of the link: on the host's own
	// network, the one of the prefix the address is in, and for an
	// address in none, one the system chooses. An address of the host
	// itself is the exception: where the system reaches it inside the
	// host, as macOS does an IPv4 one, the packet gets there by no
	// interface, and from an address that may not be the link's.
	Unicast(p []byte, to netip.AddrPort) error
	// Close gives the link up. A Read under way returns.
	Close() error
}
