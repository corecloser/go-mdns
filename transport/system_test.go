//go:build linux || darwin || windows

package transport_test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"maps"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"go.farcloser.world/mdns/internal/hosttest"
	"go.farcloser.world/mdns/internal/wire"
	"go.farcloser.world/mdns/transport"
)

// program is the host's network as one program sees it: its links, by
// interface and family.
type program struct {
	// later is what the host tells of after it said that was all.
	later chan transport.Event
	links map[where]transport.Link
	ended chan error
	stop  context.CancelFunc
}

type where struct {
	index  int
	family transport.Family
}

// run watches the host's own network as a program of its own, and
// waits for its links to be told of.
func run(t *testing.T) *program {
	t.Helper()

	ctx, stop := context.WithCancel(context.WithoutCancel(t.Context()))
	events := make(chan transport.Event, 256)
	running := &program{links: map[where]transport.Link{}, ended: make(chan error, 1), stop: stop}

	go func() {
		running.ended <- transport.System().Watch(ctx, func(event transport.Event) { events <- event })
	}()

	t.Cleanup(func() {
		stop()

		if err := <-running.ended; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("the watch ended with %v", err)
		}
	})

	// The host's links, until it says that is all of them.
	for {
		select {
		case event := <-events:
			switch event.Change {
			case transport.Up:
				running.links[where{event.Link.Interface().Index, event.Link.Family()}] = event.Link
			case transport.Settled:
				running.later = events

				return running
			case transport.Changed, transport.Down:
			}
		case err := <-running.ended:
			t.Fatalf("watching the host's network: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("the host never said that was all its links")
		}
	}
}

// told is what the host tells of during a time, once it has said that
// was all its links.
func (p *program) told(during time.Duration) []transport.Event {
	var events []transport.Event

	passed := time.After(during)

	for {
		select {
		case event := <-p.later:
			events = append(events, event)
		case <-passed:
			return events
		}
	}
}

// question is a question no host has an answer to: a packet that can go
// out on a real network and that no one will mind.
func question(t *testing.T) []byte {
	t.Helper()

	unique := make([]byte, 8)
	if _, err := rand.Read(unique); err != nil {
		t.Fatal(err)
	}

	message := wire.NewBuilder(nil, wire.Header{}, wire.Options{})

	name := []string{"_go-mdns-test-" + hex.EncodeToString(unique), "_udp", "local"}
	if err := message.Question(wire.Question{Name: name, Type: wire.TypePTR, Class: wire.ClassIN}); err != nil {
		t.Fatal(err)
	}

	return message.Bytes()
}

// reading is a packet a link read: who sent it, and whether to all.
type reading struct {
	from  netip.AddrPort
	group bool
}

// heard reads a link until it reads a packet, among whatever else the
// network has to say, or a time has passed.
func heard(link transport.Link, packet []byte, within time.Duration) (reading, bool) {
	got := make(chan reading, 1)
	done := make(chan struct{})

	defer close(done)

	go func() {
		buf := make([]byte, transport.MaxPacket)

		for {
			size, from, group, err := link.Read(buf)
			if err != nil {
				return
			}

			if bytes.Equal(buf[:size], packet) {
				got <- reading{from: from, group: group}

				return
			}

			select {
			case <-done:
				return
			default:
			}
		}
	}()

	select {
	case found := <-got:
		return found, true
	case <-time.After(within):
		return reading{}, false
	}
}

// The host's own interfaces, as links: each on an interface that has a
// name and a number, for one family, with addresses of that family and
// room for a packet. They go when the watch does.
func TestTheHostsOwnLinks(t *testing.T) {
	t.Parallel()

	running := run(t)

	if len(running.links) == 0 {
		hosttest.Unablef(t, "the host has no interface that carries multicast")
	}

	for at, link := range running.links {
		addrs := link.Addrs()

		if link.Interface().Index != at.index || link.Interface().Name == "" || link.Family() != at.family ||
			link.MTU() < 576 ||
			len(addrs) == 0 {
			t.Errorf(
				"a link on %+v, of family %d, carrying %d bytes, at %v",
				link.Interface(),
				link.Family(),
				link.MTU(),
				addrs,
			)
		}

		for _, addr := range addrs {
			if addr.Addr().Is4() != (at.family == transport.IPv4) || addr.Addr().Zone() != "" ||
				addr.Addr().IsLoopback() {
				t.Errorf("a link of family %d on %s at %s", at.family, link.Interface().Name, addr)
			}
		}
	}

	// That was all of them: the next look, two seconds later, finds no
	// link that was there and not told of. A link that changes or goes
	// meanwhile is the host's doing, and no fault.
	for _, event := range running.told(2500 * time.Millisecond) {
		switch event.Change {
		case transport.Up:
			t.Errorf("told of a link on %s after the host said that was all", event.Link.Interface().Name)
		case transport.Settled:
			t.Error("the host said twice that was all its links")
		case transport.Changed, transport.Down:
		}
	}

	running.stop()

	if err := <-running.ended; !errors.Is(err, context.Canceled) {
		t.Errorf("the watch ended with %v", err)
	}

	running.ended <- nil

	for _, link := range running.links {
		if _, _, _, err := link.Read(make([]byte, transport.MaxPacket)); !errors.Is(err, net.ErrClosed) {
			t.Errorf("reading from a link of a watch that ended: %v", err)
		}

		if err := link.Multicast(question(t)); !errors.Is(err, net.ErrClosed) {
			t.Errorf("sending on a link of a watch that ended: %v", err)
		}
	}
}

// A link its consumer closes (Link, Close: "gives the link up. A Read
// under way returns") reads and says nothing more, and that is all that
// comes of it: the host's other links say as they did, and the watch
// goes on with the interface held, so that the next look does not take
// it for one that came.
func TestALinkItsConsumerCloses(t *testing.T) {
	t.Parallel()

	running := run(t)

	if len(running.links) == 0 {
		hosttest.Unablef(t, "the host has no interface that carries multicast")
	}

	closed := slices.MinFunc(slices.Collect(maps.Values(running.links)), func(one, other transport.Link) int {
		return cmp.Or(
			cmp.Compare(one.Interface().Index, other.Interface().Index),
			cmp.Compare(one.Family(), other.Family()),
		)
	})
	place := where{closed.Interface().Index, closed.Family()}
	on := closed.Interface().Name

	read := make(chan error, 1)

	go func() {
		buf := make([]byte, transport.MaxPacket)

		for {
			if _, _, _, err := closed.Read(buf); err != nil {
				read <- err

				return
			}
		}
	}()

	// Long enough for the read to be under way.
	time.Sleep(100 * time.Millisecond)

	for range 2 {
		if err := closed.Close(); err != nil {
			t.Errorf("closing the link on %s: %v", on, err)
		}
	}

	select {
	case err := <-read:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("a read under way on %s when the link was closed: %v", on, err)
		}
	case <-time.After(time.Second):
		t.Errorf("a read under way on %s did not return when the link was closed", on)
	}

	if err := closed.Multicast(question(t)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("sending to the group on a closed link on %s: %v", on, err)
	}

	to := netip.AddrPortFrom(closed.Addrs()[0].Addr(), transport.Port)
	if err := closed.Unicast(question(t), to); !errors.Is(err, net.ErrClosed) {
		t.Errorf("sending to %s on a closed link on %s: %v", to, on, err)
	}

	// Whether the environment lets a packet out is not asked here: only
	// that the link is not one that was closed.
	for at, link := range running.links {
		if err := link.Multicast(question(t)); at != place && errors.Is(err, net.ErrClosed) {
			t.Errorf("the link on %s for family %d was closed with another: %v", link.Interface().Name, at.family, err)
		}
	}

	for _, event := range running.told(2500 * time.Millisecond) {
		switch event.Change {
		case transport.Up:
			if (where{event.Link.Interface().Index, event.Link.Family()}) == place {
				t.Errorf("the interface of a closed link, %s, was taken for one that came", on)
			}
		case transport.Changed:
			if event.Link == closed {
				t.Errorf("a closed link on %s was told of as changed", on)
			}
		case transport.Down, transport.Settled:
		}
	}
}

// Two programs on the host share the port, and the second is told so
// (Link, Shared: "whether another program of the host had port 5353 when
// the link's network began to be watched"): what one says to the group
// on an interface the other hears on that interface, from the first's
// address there and as said to all; and the one that said it does not
// hear itself.
func TestTwoProgramsOnTheHost(t *testing.T) {
	t.Parallel()

	one, other := run(t), run(t)

	if len(one.links) == 0 {
		hosttest.Unablef(t, "the host has no interface that carries multicast")
	}

	for at, link := range one.links {
		listener, has := other.links[at]
		if !has {
			t.Errorf("the second program has no link on %s for family %d", link.Interface().Name, at.family)

			continue
		}

		// The first had the port when the second came.
		if !listener.Shared() {
			t.Errorf("the second program's link on %s for family %d is not shared", link.Interface().Name, at.family)
		}

		said := question(t)

		err := link.Multicast(said)
		hosttest.Refused(t, err)

		if err != nil {
			t.Errorf("sending on %s for family %d: %v", link.Interface().Name, at.family, err)

			continue
		}

		read, got := heard(listener, said, 3*time.Second)
		own := slices.ContainsFunc(
			link.Addrs(),
			func(addr netip.Prefix) bool { return addr.Addr() == read.from.Addr().WithZone("") },
		)

		if !got || !read.group || read.from.Port() != transport.Port || !own {
			t.Errorf(
				"on %s for family %d: heard %t, to all %t, from %s",
				link.Interface().Name,
				at.family,
				got,
				read.group,
				read.from,
			)
		}

		// Its own word does not come back to it.
		if _, got = heard(link, said, 300*time.Millisecond); got {
			t.Errorf("on %s for family %d: a link heard itself", link.Interface().Name, at.family)
		}
	}
}

// Programs that begin together each come to the same links, on a port
// they all have; and of a link, one of them at most is told it had the
// port alone.
func TestProgramsThatBeginTogether(t *testing.T) {
	t.Parallel()

	const (
		programs = 8
		rounds   = 100
	)

	type told struct {
		// shared is each link, and whether it is shared.
		shared map[where]bool
		err    error
	}

	for range rounds {
		ctx, stop := context.WithCancel(context.WithoutCancel(t.Context()))
		begin := make(chan struct{})
		tellings := make(chan told, programs)

		var ended sync.WaitGroup

		for range programs {
			ended.Go(func() {
				var once sync.Once

				shared := map[where]bool{}

				<-begin

				err := transport.System().Watch(ctx, func(event transport.Event) {
					switch event.Change {
					case transport.Up:
						shared[where{event.Link.Interface().Index, event.Link.Family()}] = event.Link.Shared()
					case transport.Settled:
						once.Do(func() { tellings <- told{shared: maps.Clone(shared)} })
					case transport.Changed, transport.Down:
					}
				})

				once.Do(func() { tellings <- told{err: err} })
			})
		}

		close(begin)

		var first map[where]bool

		alone := map[where]int{}

		for range programs {
			select {
			case one := <-tellings:
				if one.err != nil {
					t.Errorf("a program that began with others could not watch: %v", one.err)

					continue
				}

				if first == nil {
					first = one.shared
				}

				if !maps.EqualFunc(first, one.shared, func(bool, bool) bool { return true }) {
					t.Errorf(
						"two programs that began together: one has %d links, another %d",
						len(first),
						len(one.shared),
					)
				}

				for at, shared := range one.shared {
					if !shared {
						alone[at]++
					}
				}
			case <-time.After(5 * time.Second):
				t.Error("a program that began with others never said that was all its links")
			}
		}

		stop()
		ended.Wait()

		for at, count := range alone {
			if count > 1 {
				t.Errorf("%d programs were told they had the port alone, for family %d", count, at.family)
			}
		}
	}
}

// A datagram larger than MaxPacket ("the largest packet Multicast DNS
// allows") is not read, in whole or cut to what fits, and does not keep
// what comes after it from being read at once.
func TestADatagramTooLargeIsNotRead(t *testing.T) {
	t.Parallel()

	one, other := run(t), run(t)

	if len(one.links) == 0 {
		hosttest.Unablef(t, "the host has no interface that carries multicast")
	}

	for at, link := range one.links {
		listener, has := other.links[at]
		if !has {
			continue
		}

		heard, cut, err := afterTooLarge(t, link, listener)

		hosttest.Refused(t, err)

		if err != nil {
			t.Errorf("sending on %s for family %d: %v", link.Interface().Name, at.family, err)

			continue
		}

		if cut > 0 {
			t.Errorf("on %s for family %d: %d datagrams too large were read, cut to what fits",
				link.Interface().Name, at.family, cut)
		}

		if heard < pairs {
			t.Errorf("on %s for family %d: %d of %d questions, each sent after a datagram too large, were read in %s",
				link.Interface().Name, at.family, heard, pairs, allPairs)
		}
	}
}

// A datagram too large and a question after it, as many times, the next
// pair sent once the question was read. One pair at a time: a burst may
// overflow what a socket holds, and lose a question with nothing wrong in
// the reader, and what a socket drops for want of room a reader does not
// wait after. A reader that waits a tenth of a second after each
// datagram too large takes five seconds over them all.
const (
	pairs    = 50
	allPairs = 4 * time.Second
)

// afterTooLarge sends the pairs on one link and tells how many of the
// questions another link read in the time given, and how many times it
// read what fits of the datagram too large.
func afterTooLarge(t *testing.T, link, listener transport.Link) (heard, cut int, err error) {
	t.Helper()

	// A question with zeros after it: a packet no one minds, of one byte
	// more than Multicast DNS allows.
	large := make([]byte, transport.MaxPacket+1)
	copy(large, question(t))

	said := make(map[string]int, pairs)
	for len(said) < pairs {
		said[string(question(t))] = len(said)
	}

	// What was read: which question, or -1 for what fits of the datagram
	// too large.
	read := make(chan int, 4*pairs)
	done := make(chan struct{})

	defer close(done)

	go func() {
		buf := make([]byte, transport.MaxPacket)

		for {
			size, _, _, closed := listener.Read(buf)
			if closed != nil {
				return
			}

			which, asked := said[string(buf[:size])]

			switch {
			case asked:
			case bytes.Equal(buf[:size], large[:transport.MaxPacket]):
				which = -1
			default:
				continue
			}

			select {
			case read <- which:
			case <-done:
				return
			}
		}
	}()

	late := time.After(allPairs)

	for each, which := range said {
		if err = link.Multicast(large); err != nil {
			return heard, cut, err
		}

		if err = link.Multicast([]byte(each)); err != nil {
			return heard, cut, err
		}

		for got := -1; got != which; {
			select {
			case got = <-read:
				if got < 0 {
					cut++
				}
			case <-late:
				return heard, cut, nil
			}
		}

		heard++
	}

	return heard, cut, nil
}

// What a link says to one address gets there: a resolver at an address
// of the link's interface, on a port of its own, hears it from port 5353
// and from an address of the host. Which one is not held: the resolver
// is at an address of the host itself, the one place a test has for it,
// and what gets there inside the host may come from an address of
// another interface, as it does to a Docker bridge's own on Linux.
func TestALinkSpeaksToOneAddress(t *testing.T) {
	t.Parallel()

	running := run(t)

	if len(running.links) == 0 {
		hosttest.Unablef(t, "the host has no interface that carries multicast")
	}

	every, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}

	var hosts []netip.Addr

	for _, one := range every {
		if has, err := netip.ParsePrefix(one.String()); err == nil {
			hosts = append(hosts, has.Addr().Unmap())
		}
	}

	for at, link := range running.links {
		for _, prefix := range link.Addrs() {
			local := prefix.Addr()

			// A link-local address is one of an interface.
			zone := ""
			if local.Is6() && local.IsLinkLocalUnicast() {
				zone = link.Interface().Name
			}

			resolver, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local.WithZone(zone), 0)))
			if err != nil {
				t.Errorf("a resolver at %s on %s: %v", local, link.Interface().Name, err)

				continue
			}

			said := question(t)
			port := netip.MustParseAddrPort(resolver.LocalAddr().String()).Port()

			err = link.Unicast(said, netip.AddrPortFrom(local, port))
			hosttest.Refused(t, err)

			if err != nil {
				t.Errorf("sending to %s on %s for family %d: %v", local, link.Interface().Name, at.family, err)
			}

			buf := make([]byte, transport.MaxPacket)
			_ = resolver.SetReadDeadline(time.Now().Add(3 * time.Second))

			size, from, err := resolver.ReadFromUDPAddrPort(buf)
			_ = resolver.Close()

			own := slices.Contains(hosts, from.Addr().Unmap().WithZone(""))

			if err != nil || !bytes.Equal(buf[:size], said) || from.Port() != transport.Port || !own {
				t.Errorf("at %s on %s for family %d: read %v, the packet %t, from %s",
					local, link.Interface().Name, at.family, err, bytes.Equal(buf[:size], said), from)
			}
		}
	}
}

// And by no other: a resolver the host reaches by another interface
// than a link's, the loopback one, which is no link's, hears nothing of
// what that link says to it, whatever the host's routes.
func TestALinkSpeaksByItsInterfaceAlone(t *testing.T) {
	t.Parallel()

	running := run(t)

	if len(running.links) == 0 {
		hosttest.Unablef(t, "the host has no interface that carries multicast")
	}

	for at, link := range running.links {
		local := netip.AddrFrom4([4]byte{127, 0, 0, 1})
		if at.family == transport.IPv6 {
			local = netip.IPv6Loopback()
		}

		// macOS keeps its route to an IPv4 address of the host itself
		// whatever interface a packet is to leave by: this resolver
		// tells nothing there.
		if runtime.GOOS == "darwin" && at.family == transport.IPv4 {
			continue
		}

		resolver, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
		if err != nil {
			t.Logf("no resolver at %s: %v", local, err)

			continue
		}

		said := question(t)
		port := netip.MustParseAddrPort(resolver.LocalAddr().String()).Port()

		// Refused, or sent where no one is: the system's to choose.
		sent := link.Unicast(said, netip.AddrPortFrom(local, port))

		buf := make([]byte, transport.MaxPacket)
		_ = resolver.SetReadDeadline(time.Now().Add(500 * time.Millisecond))

		size, from, err := resolver.ReadFromUDPAddrPort(buf)
		_ = resolver.Close()

		if err == nil && bytes.Equal(buf[:size], said) {
			t.Errorf("on %s for family %d: what was said to %s arrived there, from %s (the send returned %v)",
				link.Interface().Name, at.family, local, from, sent)
		}
	}
}
