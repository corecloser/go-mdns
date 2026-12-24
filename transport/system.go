//go:build linux || darwin || windows

package transport

import (
	"context"
	"errors"
	"fmt"
	"hash/maphash"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"go.farcloser.world/mdns/internal/another"
)

// System is the host's own network: every interface that is up and
// carries multicast, for each family it has an address of. The loopback
// and point-to-point links are left out, and on macOS Apple's wireless
// direct links (awdl, llw). It shares port 5353 with the system's own
// responder, when there is one: its links are then Shared, and what is
// sent to the host alone, a question as an answer, is the system's to
// hand to either, which on macOS is never this one.
//
// It looks at the host's interfaces every two seconds: one that comes,
// goes or changes its addresses is told of within that time.
//
// A link that may have become another is told of as down, and then up as
// a link that is new: what was heard on it is forgotten, and what was
// claimed on it is claimed again (RFC 6762, sections 8 and 10.3). That
// is every link of an interface whose addresses of one family have all
// moved to other subnets, and every link there is when the host has
// slept, or the program was held, for more than six seconds. The network
// behind an interface is not looked at: two that hand out the same
// subnet are not told apart.
//
//nolint:iface // a Network, whatever it is made of on each system: the API's word for it
func System() Network { return system{} }

type system struct{}

// How the host's network is looked at.
const (
	// every is how often the interfaces are looked at.
	every = 2 * time.Second
	// waiting is how many packets wait for a link's reader before the
	// next is lost.
	waiting = 256
	// recently is how long a packet a link sent is known for its own
	// when it comes back, and remembered how many of them are.
	recently   = 2 * time.Second
	remembered = 64
	// asleep is how long after a look, by the clock on the wall, the next
	// tells that the host slept.
	asleep = 3 * every
	// readAgain is how long a socket that gave an error is left alone.
	readAgain = 100 * time.Millisecond
	// A port that is refused is asked for again this many times, this
	// long apart.
	bindTries = 20
	bindAgain = time.Millisecond
	// hops is the IP TTL and the hop limit everything is sent with: RFC
	// 6762 section 11.
	hops = 255
)

// errNoSocket is a host on which no socket could be opened on the port.
var errNoSocket = errors.New("no socket on the Multicast DNS port")

// Watch is Network's. Each Watch has sockets of its own.
func (system) Watch(ctx context.Context, handle func(Event)) error {
	watched := &watch{
		handle: handle, sockets: map[Family]*socket{}, links: map[where]*hostLink{},
		refused: map[where]Interface{}, seen: map[where]*seen{},
	}

	var opening error

	for _, family := range []Family{IPv4, IPv6} {
		opened, err := open(ctx, family)
		if err != nil {
			opening = errors.Join(opening, err)

			continue
		}

		watched.sockets[family] = opened
		watched.reading.Go(func() { watched.read(opened) })
	}

	if len(watched.sockets) == 0 {
		return fmt.Errorf("%w: %w", errNoSocket, opening)
	}

	// A family is not asked for again: its socket is opened here or never.
	if opening != nil {
		slog.WarnContext(ctx, "no socket for one family: Multicast DNS is spoken on the other alone", "error", opening)
	}

	defer watched.end()

	look := time.NewTicker(every)
	defer look.Stop()

	watched.look()
	handle(Event{Change: Settled})

	for looked := time.Now(); ; looked = time.Now() {
		select {
		case <-ctx.Done():
			return fmt.Errorf("watching the host's links: %w", context.Cause(ctx))
		case <-look.C:
			// Kept until a look that can be made: the links are told then.
			watched.woke = watched.woke || another.Slept(looked, time.Now(), asleep)

			watched.look()
		}
	}
}

// name is a family as the log has it.
func name(family Family) string {
	if family == IPv6 {
		return "IPv6"
	}

	return "IPv4"
}

// where is what makes a link: an interface and a family.
type where struct {
	index  int
	family Family
}

// watch is one Watch under way.
type watch struct {
	handle  func(Event)
	sockets map[Family]*socket
	reading sync.WaitGroup
	// mu guards links, which the readers look packets up in.
	mu    sync.RWMutex
	links map[where]*hostLink
	// refused is the interfaces that could not join the group at the last
	// look, each where it was.
	refused map[where]Interface
	// seen is what each interface's addresses of a family were last on,
	// kept while the interface stays, with a link for that family or not.
	seen map[where]*seen
	// woke is a sleep of the host that the links have not been told of
	// yet. It is Watch's own, and no one else's.
	woke bool
}

// seen is an interface, and the subnets its addresses of one family
// were last on.
type seen struct {
	iface   Interface
	subnets another.Subnets
}

// end closes the sockets, which ends the readers, and the links.
func (w *watch) end() {
	for _, opened := range w.sockets {
		_ = opened.conn.Close()
	}

	w.reading.Wait()

	w.mu.Lock()
	defer w.mu.Unlock()

	for _, link := range w.links {
		link.end()
	}
}

// found is an interface as it is found, for one family.
type found struct {
	iface Interface
	addrs []netip.Prefix
	mtu   int
}

// look brings the links to what the host's interfaces now are, and
// tells of each that came, changed or went.
func (w *watch) look() {
	// What could not be looked at has not gone: its links stay as they
	// are until a look that can be made.
	now, unseen, seen := interfaces()
	if !seen {
		return
	}

	events, said := w.settle(now, unseen, w.woke)
	w.woke = false

	// Said once the lock is given back: every packet read waits for it, and
	// a log may be slow.
	for _, turned := range said {
		turned.say()
	}

	// In the order of the interfaces, those that went first.
	slices.SortStableFunc(events, func(one, other Event) int {
		if one.Change == Down || other.Change == Down {
			return int(other.Change) - int(one.Change)
		}

		return one.Link.Interface().Index - other.Link.Interface().Index
	})

	for _, event := range events {
		w.handle(event)
	}
}

// settle has the links be those of the interfaces found, and returns
// what came of it: the events to tell of, and what there is to say of an
// interface and the group.
func (w *watch) settle(now map[where]found, unseen []int, woke bool) ([]Event, []turn) {
	w.mu.Lock()
	defer w.mu.Unlock()

	var (
		events []Event
		said   []turn
	)

	w.forget(now, unseen)

	moved := w.moves(now, unseen, woke)

	for place, link := range w.links {
		shape, still := now[place]

		switch {
		case !woke && slices.Contains(unseen, place.index):
		// A link that may be another goes as one that went, and comes
		// back below as a link that is new, which joins the group again:
		// the network it is on now has not heard it join.
		case woke || !still || shape.iface != link.iface || moved[place.index]:
			link.end()
			delete(w.links, place)

			events = append(events, Event{Link: link, Change: Down})
		case link.readdress(shape):
			events = append(events, Event{Link: link, Change: Changed})
		}
	}

	for place, shape := range now {
		opened := w.sockets[place.family]
		if w.links[place] != nil || opened == nil {
			continue
		}

		link := &hostLink{
			socket: opened, iface: shape.iface, family: place.family, addrs: shape.addrs, mtu: shape.mtu,
			queue: make(chan packet, waiting), closed: make(chan struct{}),
		}

		// An interface that cannot be joined now is looked at again.
		if !w.joins(place, link, &said) {
			continue
		}

		w.links[place] = link

		events = append(events, Event{Link: link, Change: Up})
	}

	return events, said
}

// moves takes the addresses each interface has now, and returns the
// interfaces that moved: one whose addresses of a family did is on
// another network with its other family too.
func (w *watch) moves(now map[where]found, unseen []int, woke bool) map[int]bool {
	// What an interface was on goes with the interface, and not with a
	// family's last address: a host between two networks has none for a
	// while. What could not be looked at has not gone.
	maps.DeleteFunc(w.seen, func(place where, kept *seen) bool {
		return !slices.Contains(unseen, place.index) &&
			now[where{index: place.index, family: IPv4}].iface != kept.iface &&
			now[where{index: place.index, family: IPv6}].iface != kept.iface
	})

	moved := map[int]bool{}

	for place, shape := range now {
		kept := w.seen[place]
		if kept == nil {
			kept = &seen{iface: shape.iface}
			w.seen[place] = kept
		}

		if kept.subnets.Moved(shape.addrs) {
			moved[place.index] = true
		}
	}

	// An interface taken as another is told of once: what a family of
	// it was on before would have the addresses it is given next, on
	// the network it is on already, tell of it again.
	for place, kept := range w.seen {
		if woke || moved[place.index] {
			kept.subnets.Anew(now[place].addrs)
		}
	}

	return moved
}

// forget drops the refusal of an interface that went, or whose number is
// another's now: the one found there next is asked afresh. What could
// not be looked at has not gone.
func (w *watch) forget(now map[where]found, unseen []int) {
	maps.DeleteFunc(w.refused, func(place where, refusing Interface) bool {
		return !slices.Contains(unseen, place.index) && now[place].iface != refusing
	})
}

// turn is an interface that begins to refuse the group, with the error
// it gives, or that no longer does.
type turn struct {
	iface  string
	family Family
	err    error
}

func (t turn) say() {
	// It was failing when it no longer is, and the other way around.
	failing := t.err == nil

	told(
		&failing, t.err,
		"an interface cannot join the Multicast DNS group, and is asked again",
		"an interface that could not join the Multicast DNS group has joined it",
		"interface", t.iface, "family", name(t.family),
	)
}

// joins has a link join the group and says whether it did. An interface
// that begins to refuse, which is looked at again, or that no longer
// does, is added to what there is to say.
func (w *watch) joins(place where, link *hostLink, said *[]turn) bool {
	err := link.join()

	if _, refusing := w.refused[place]; (err != nil) != refusing {
		*said = append(*said, turn{iface: link.iface.Name, family: link.family, err: err})

		if err != nil {
			w.refused[place] = link.iface
		} else {
			delete(w.refused, place)
		}
	}

	return err == nil
}

// told says in the log that something begins to fail, or that it no
// longer does, and nothing for as long as it stays as it was: a host
// that hears nothing on an interface or a family should know why, and
// not in every line of its log.
func told(failing *bool, err error, begun, ended string, about ...any) {
	if (err != nil) == *failing {
		return
	}

	*failing = err != nil

	if err != nil {
		slog.Warn(begun, append(about, "error", err)...) //nolint:sloglint // a literal at each caller.

		return
	}

	slog.Info(ended, about...) //nolint:sloglint // a literal at each caller.
}

// interfaces is the host's interfaces that Multicast DNS is spoken on,
// each for the families it has an address of; the numbers of those
// whose addresses could not be looked at; and whether the interfaces
// could be at all.
func interfaces() (map[where]found, []int, bool) {
	var unseen []int

	usable := map[where]found{}

	all, err := net.Interfaces()
	if err != nil {
		return nil, nil, false
	}

	for _, one := range all {
		const wanted, unwanted = net.FlagUp | net.FlagMulticast, net.FlagLoopback | net.FlagPointToPoint

		if one.Flags&wanted != wanted || one.Flags&unwanted != 0 || skipped(one.Name) {
			continue
		}

		addrs, seen := prefixes(&one)
		if !seen {
			unseen = append(unseen, one.Index)

			continue
		}

		for _, prefix := range addrs {
			place := where{index: one.Index, family: IPv6}
			if prefix.Addr().Is4() {
				place.family = IPv4
			}

			shape := usable[place]
			shape.iface, shape.mtu = Interface{Index: one.Index, Name: one.Name}, one.MTU
			shape.addrs = append(shape.addrs, prefix)
			usable[place] = shape
		}
	}

	return usable, unseen, true
}

// prefixes is an interface's addresses, each with the prefix it is on;
// and whether they could be looked at.
func prefixes(one *net.Interface) ([]netip.Prefix, bool) {
	addrs, err := one.Addrs()
	if err != nil {
		return nil, false
	}

	var found []netip.Prefix

	for _, addr := range addrs {
		network, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}

		if host, ok := netip.AddrFromSlice(network.IP); ok {
			ones, _ := network.Mask.Size()
			found = append(found, netip.PrefixFrom(host.Unmap(), ones))
		}
	}

	return found, true
}

// read hands each packet a socket receives to the link of the interface
// it came in on.
func (w *watch) read(from *socket) {
	buf := make([]byte, MaxPacket)
	oob := make([]byte, controlSize)

	var failing bool

	for {
		size, received, flags, source, err := from.conn.ReadMsgUDPAddrPort(buf, oob)

		switch {
		// A datagram the buffer does not hold is none of Multicast DNS's,
		// and is gone once read: there is nothing to wait for.
		case oversized(flags, err):
			continue
		case errors.Is(err, net.ErrClosed):
			return
		}

		// Asked once what is oversized is passed over, which is an error on
		// one system: anyone on the link sends one, as often as they like.
		told(
			&failing, err,
			"a Multicast DNS socket cannot be read, and is read again",
			"a Multicast DNS socket that could not be read is read again",
			"family", name(from.family),
		)

		if err != nil {
			// An error that stays is not to be read in a spin.
			time.Sleep(readAgain)

			continue
		}

		index, dest, ok := arrival(from.family, oob[:received])
		if !ok {
			continue
		}

		w.mu.RLock()
		link := w.links[where{index: index, family: from.family}]
		w.mu.RUnlock()

		// Nothing is kept for a link no one reads any more.
		if link == nil || link.shutDown() {
			continue
		}

		sender := netip.AddrPortFrom(source.Addr().Unmap(), source.Port())

		// A link does not read what it sent itself, which the system
		// hands back to it so that other programs on the host hear it.
		// And a packet is copied only to be kept: this reader alone
		// fills the link's queue, so room seen is room had.
		if link.sent(buf[:size], sender) || len(link.queue) == cap(link.queue) {
			continue
		}

		link.queue <- packet{bytes: slices.Clone(buf[:size]), from: sender, group: dest == Group(from.family)}
	}
}

// packet is a packet on its way to a link's reader.
type packet struct {
	bytes []byte
	from  netip.AddrPort
	group bool
}

// hostLink is a Link on one of the host's interfaces.
type hostLink struct {
	socket *socket
	iface  Interface
	family Family
	queue  chan packet
	closed chan struct{}
	once   sync.Once

	// mu guards what follows: the addresses, and what was sent of late.
	mu     sync.Mutex
	addrs  []netip.Prefix
	mtu    int
	joined bool
	sends  []sending
}

// sending is a packet the link sent: what it hashes to, and when.
type sending struct {
	sum  uint64
	when time.Time
}

var _ Link = (*hostLink)(nil)

var seed = maphash.MakeSeed() //nolint:gochecknoglobals // one seed for the process, as maphash means it

func (l *hostLink) Interface() Interface { return l.iface }
func (l *hostLink) Family() Family       { return l.family }

func (l *hostLink) Addrs() []netip.Prefix {
	l.mu.Lock()
	defer l.mu.Unlock()

	return slices.Clone(l.addrs)
}

func (l *hostLink) MTU() int {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.mtu
}

func (l *hostLink) Shared() bool { return l.socket.shared }

//revive:disable-next-line:function-result-limit // Link's Read, which says who sent and how
func (l *hostLink) Read(p []byte) (int, netip.AddrPort, bool, error) {
	// A link that is closed reads nothing, whatever had arrived.
	if !l.shutDown() {
		select {
		case arrived := <-l.queue:
			return copy(p, arrived.bytes), arrived.from, arrived.group, nil
		case <-l.closed:
		}
	}

	return 0, netip.AddrPort{}, false, fmt.Errorf("reading from %s: %w", l.iface.Name, net.ErrClosed)
}

func (l *hostLink) Multicast(p []byte) error {
	l.mu.Lock()

	if l.shutDown() {
		l.mu.Unlock()

		return fmt.Errorf("sending on %s: %w", l.iface.Name, net.ErrClosed)
	}

	l.sends = append(l.sends, sending{sum: maphash.Bytes(seed, p), when: time.Now()})
	l.sends = l.sends[max(0, len(l.sends)-remembered):]
	l.mu.Unlock()

	return l.socket.multicast(p, l.iface)
}

func (l *hostLink) Unicast(p []byte, dest netip.AddrPort) error {
	if l.shutDown() {
		return fmt.Errorf("sending on %s: %w", l.iface.Name, net.ErrClosed)
	}

	// By this link's interface, whatever the routing table has for the
	// address: an address that is not reached by it is not sent to, but
	// for one of the host itself, which the system reaches inside the
	// host. The address to send from is said too, for an address the
	// link has a prefix for: left out, Windows sends to one of the host
	// itself from none. The address goes with no zone: the interface
	// said by its index is its scope, and a zone is a name, which Go
	// reads an index for from what it knew up to a minute ago.
	_, _, err := l.socket.conn.WriteMsgUDPAddrPort(
		p,
		departure(l.family, l.iface.Index, l.source(dest.Addr())),
		netip.AddrPortFrom(dest.Addr().WithZone(""), dest.Port()),
	)
	if err != nil {
		return fmt.Errorf("sending on %s: %w", l.iface.Name, err)
	}

	return nil
}

func (l *hostLink) Close() error {
	l.end()

	return nil
}

// source is the address of the link that what is said to an address
// leaves from: the one whose prefix holds it, the narrowest when more
// than one does. It is none where no prefix does: the system then
// chooses.
func (l *hostLink) source(dest netip.Addr) netip.Addr {
	l.mu.Lock()
	defer l.mu.Unlock()

	dest = dest.Unmap().WithZone("")

	var held netip.Prefix

	for _, prefix := range l.addrs {
		if prefix.Contains(dest) && (!held.IsValid() || prefix.Bits() > held.Bits()) {
			held = prefix
		}
	}

	return held.Addr()
}

// end leaves the group, when the link had joined it, and closes the
// link, as one: a link is never seen out of the group and not closed.
func (l *hostLink) end() {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.joined {
		_ = l.socket.member(l.iface, false)
		l.joined = false
	}

	l.once.Do(func() { close(l.closed) })
}

func (l *hostLink) shutDown() bool {
	select {
	case <-l.closed:
		return true
	default:
		return false
	}
}

// join joins the group on the link's interface.
func (l *hostLink) join() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	err := l.socket.member(l.iface, true)
	l.joined = err == nil

	return err
}

// readdress takes the addresses an interface now has, and says whether
// they are not what the link had.
func (l *hostLink) readdress(shape found) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	// A link its consumer closed has left the group: it follows nothing
	// of what its interface becomes, and is kept so that the interface
	// is not taken for a new one.
	if l.shutDown() {
		return false
	}

	l.mtu = shape.mtu

	if slices.Equal(l.addrs, shape.addrs) {
		return false
	}

	l.addrs = shape.addrs

	return true
}

// sent says whether a packet is one the link sent a moment ago, come
// back: from one of its own addresses and the port, with the bytes of
// one it sent. What was sent is not forgotten when it first comes back:
// a switch or a base station may hand the same packet back once more,
// later, and that one is no more another host's than the first. So a
// program on the host that says the very same within two seconds is
// taken for the link itself, and a question of its that the link had
// just asked, and holds the answer to, is not answered.
func (l *hostLink) sent(arrived []byte, from netip.AddrPort) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	own := func(prefix netip.Prefix) bool { return prefix.Addr() == from.Addr().WithZone("") }
	if from.Port() != Port || !slices.ContainsFunc(l.addrs, own) {
		return false
	}

	sum, now := maphash.Bytes(seed, arrived), time.Now()

	return slices.ContainsFunc(
		l.sends,
		func(one sending) bool { return one.sum == sum && now.Sub(one.when) < recently },
	)
}

// socket is a socket on the port, for one family and every interface.
type socket struct {
	family Family
	conn   *net.UDPConn
	// shared says another program had the port when this one was opened.
	shared bool
	// sending is held while a packet goes to the group: which interface
	// it leaves by is the socket's to say, one packet at a time.
	sending sync.Mutex
}

// open opens a socket on the port that other programs can share, and
// has it say, for each packet, which interface it came in on.
func open(ctx context.Context, family Family) (*socket, error) {
	network, address := "udp4", "0.0.0.0"
	if family == IPv6 {
		network, address = "udp6", "[::]"
	}

	listening, shared, err := bind(ctx, network, fmt.Sprintf("%s:%d", address, Port))
	if err != nil {
		return nil, err
	}

	conn, ok := listening.(*net.UDPConn)
	if !ok {
		_ = listening.Close()

		return nil, fmt.Errorf("listening on %s: %w", network, errNoSocket)
	}

	opened := &socket{family: family, conn: conn, shared: shared}

	if err = opened.configure(); err != nil {
		_ = conn.Close()

		return nil, fmt.Errorf("configuring the %s socket: %w", network, err)
	}

	return opened, nil
}

// bind has the port, and says whether another program had it first.
func bind(ctx context.Context, network, local string) (net.PacketConn, bool, error) {
	// RFC 6762 section 15.1's test: a port another program has is not had
	// without the options that share it. One that is had so is kept, and
	// shared once configured: given back and asked for again, two
	// programs that begin together would each find it free.
	if alone, err := (&net.ListenConfig{}).ListenPacket(ctx, network, local); err == nil {
		return alone, false, nil
	}

	sharing := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error { return control(raw, share) }}

	// A program that has just had the port alone does not share it yet,
	// and which error that gives is each system's own: any is asked
	// about again.
	for tries := 1; ; tries++ {
		listening, err := sharing.ListenPacket(ctx, network, local)
		if err == nil {
			return listening, true, nil
		}

		if tries == bindTries || ctx.Err() != nil {
			return nil, false, fmt.Errorf("listening on %s: %w", network, err)
		}

		time.Sleep(bindAgain)
	}
}

// configure has the socket share its port, say where packets come in,
// and send with the TTL the protocol asks for, to the group on the host
// itself as well.
func (s *socket) configure() error {
	raw, err := s.conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("reaching the socket: %w", err)
	}

	return control(raw, func(handle uintptr) error {
		// The socket that had the port alone was bound without the
		// options that share it.
		if err := share(handle); err != nil {
			return err
		}

		options := map[int]int{
			optPacketInfo4:            1,
			syscall.IP_TTL:            hops,
			syscall.IP_MULTICAST_TTL:  hops,
			syscall.IP_MULTICAST_LOOP: 1,
		}
		level := syscall.IPPROTO_IP

		if s.family == IPv6 {
			options = map[int]int{
				optPacketInfo6:              1,
				syscall.IPV6_UNICAST_HOPS:   hops,
				syscall.IPV6_MULTICAST_HOPS: hops,
				syscall.IPV6_MULTICAST_LOOP: 1,
			}
			level = syscall.IPPROTO_IPV6
		}

		for option, value := range options {
			if err := setInt(handle, level, option, value); err != nil {
				return err
			}
		}

		return nil
	})
}

// member joins the group on an interface, or leaves it. The interface
// is named by its index in both families, never by an address: one that
// is gone names no interface, and macOS then leaves the group on the
// first that had joined it.
func (s *socket) member(iface Interface, join bool) error {
	raw, err := s.conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("reaching the socket: %w", err)
	}

	return control(raw, func(handle uintptr) error {
		if s.family == IPv4 {
			return setMember4(handle, iface.Index, join)
		}

		option := syscall.IPV6_LEAVE_GROUP
		if join {
			option = syscall.IPV6_JOIN_GROUP
		}

		member := &syscall.IPv6Mreq{
			Multiaddr: Group(IPv6).As16(),
			Interface: uint32(iface.Index),
		} // #nosec G115 -- an interface's index

		return setMember6(handle, option, member)
	})
}

// multicast sends a packet to the group by one interface.
func (s *socket) multicast(p []byte, iface Interface) error {
	raw, err := s.conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("reaching the socket: %w", err)
	}

	s.sending.Lock()
	defer s.sending.Unlock()

	dest := netip.AddrPortFrom(Group(s.family), Port)

	err = control(raw, func(handle uintptr) error {
		if s.family == IPv4 {
			return setMulticast4(handle, iface.Index)
		}

		return setInt(handle, syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_IF, iface.Index)
	})
	if err != nil {
		return fmt.Errorf("sending on %s: %w", iface.Name, err)
	}

	// To the group with no zone, as to one address: the interface just
	// set is its scope.
	if _, err = s.conn.WriteToUDPAddrPort(p, dest); err != nil {
		return fmt.Errorf("sending on %s: %w", iface.Name, err)
	}

	return nil
}

// control does something to a socket's descriptor.
func control(raw syscall.RawConn, do func(handle uintptr) error) error {
	var done error

	if err := raw.Control(func(handle uintptr) { done = do(handle) }); err != nil {
		return fmt.Errorf("reaching the socket: %w", err)
	}

	return done
}
