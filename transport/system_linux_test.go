package transport_test

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"go.farcloser.world/mdns/internal/hosttest"
	"go.farcloser.world/mdns/transport"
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
		hosttest.Unablef(t, "the host has no interface that carries multicast")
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

// A look at the host's interfaces that cannot be made is no word that
// they went: with no file descriptor to be had to ask the system with,
// the links stay as they are.
//
//nolint:paralleltest // the limit it takes away is the whole program's
func TestALookThatCannotBeMadeTakesNoLinkDown(t *testing.T) {
	watching := run(t)

	if len(watching.links) == 0 {
		hosttest.Unablef(t, "the host has no interface that carries multicast")
	}

	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}

	none := limit
	none.Cur = 0

	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &none); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit) })

	// What the test stands on: the interfaces cannot be listed now.
	_, listing := net.Interfaces()

	// The time of two looks, and more.
	var down []string

	for over := time.After(5 * time.Second); over != nil; {
		select {
		case event := <-watching.later:
			if event.Change == transport.Down {
				down = append(down, event.Link.Interface().Name)
			}
		case <-over:
			over = nil
		}
	}

	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}

	if listing == nil {
		t.Fatal("the interfaces could be listed with no file descriptor to be had")
	}

	if len(down) > 0 {
		t.Errorf("links went down whose interfaces had not gone: %v", down)
	}
}
