package transport_test

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/forkcloser/go-mdns/transport"
)

// Linux hands a socket on the port what is sent to any group a program
// on the host has joined. A packet to another group than Multicast
// DNS's is read as sent to this host alone, not to all: what was sent
// to the group is taken to come from the link, whoever sent it (RFC
// 6762 section 11).
func TestAPacketToAnotherGroupIsNotToAll(t *testing.T) {
	t.Parallel()

	listening := run(t)

	if len(listening.links) == 0 {
		unablef(t, "the host has no interface that carries multicast")
	}

	for at, link := range listening.links {
		network, group := "udp4", netip.MustParseAddr("239.255.251.251")
		level, hops := syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL

		if at.family == transport.IPv6 {
			network, group = "udp6", netip.MustParseAddr("ff02::fbfb")
			level, hops = syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_HOPS
		}

		iface, err := net.InterfaceByIndex(link.Interface().Index)
		if err != nil {
			t.Fatal(err)
		}

		to := &net.UDPAddr{IP: group.AsSlice(), Port: transport.Port, Zone: iface.Name}
		if at.family == transport.IPv4 {
			to.Zone = ""
		}

		// Another program that has joined the other group there.
		joined, err := net.ListenMulticastUDP(network, iface, to)
		if err != nil {
			t.Fatalf("joining %s on %s: %v", group, iface.Name, err)
		}

		// And one that says to that group, from the link's address so
		// that it leaves by the link's interface; with no hop to go, so
		// that the host hears it and the network does not.
		from := &net.UDPAddr{IP: link.Addrs()[0].Addr().AsSlice(), Zone: to.Zone}

		sender, err := net.DialUDP(network, from, to)
		if err != nil {
			t.Fatalf("sending to %s on %s: %v", group, iface.Name, err)
		}

		raw, err := sender.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}

		var set error

		err = raw.Control(func(handle uintptr) { set = syscall.SetsockoptInt(int(handle), level, hops, 0) })
		if err = errors.Join(err, set); err != nil {
			t.Fatalf("keeping what is said to %s on the host: %v", group, err)
		}

		said := question(t)
		if _, err := sender.Write(said); err != nil {
			t.Fatalf("sending to %s on %s: %v", group, iface.Name, err)
		}

		read, got := heard(link, said, 3*time.Second)
		if !got || read.group {
			t.Errorf("on %s for family %d: heard %t, to all %t", iface.Name, at.family, got, read.group)
		}

		_ = sender.Close()
		_ = joined.Close()
	}
}
