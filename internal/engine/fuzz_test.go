package engine_test

import (
	"context"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"go.farcloser.world/mdns/internal/engine"
	"go.farcloser.world/mdns/internal/wire"
	"go.farcloser.world/mdns/mdnstest"
	"go.farcloser.world/mdns/transport"
)

// What the host of the fuzz target does while a packet comes: it holds
// a name alone and lists an instance of a type, and it asks for the
// instances of another type.
func askedName() []string { return []string{"_ipp", "_tcp", "local"} }

// printer is an instance of the type asked for, as a neighbour says it.
func printer(instance string, ttl uint32) wire.Record {
	return wire.Record{
		Name: askedName(), Class: wire.ClassIN, TTL: ttl,
		Data: wire.Pointer{Kind: wire.TypePTR, Target: []string{instance, "_ipp", "_tcp", "local"}},
	}
}

// written is a message of the sections given: answers, authorities and
// additionals, in that order.
func written(tb testing.TB, header wire.Header, questions []wire.Question, sections ...[]wire.Record) []byte {
	tb.Helper()

	message := wire.NewBuilder(nil, header, wire.Options{})
	add := []func(wire.Record) error{message.Answer, message.Authority, message.Additional}

	for _, question := range questions {
		if err := message.Question(question); err != nil {
			tb.Fatal(err)
		}
	}

	for section, records := range sections {
		for _, record := range records {
			if err := add[section](record); err != nil {
				tb.Fatal(err)
			}
		}
	}

	return message.Bytes()
}

// folded is a name as DNS compares it: ASCII letters without their
// case, every other byte as it is.
func folded(name []string) string {
	lowered := func(char rune) rune {
		if char >= 'A' && char <= 'Z' {
			return char + 'a' - 'A'
		}

		return char
	}

	return strings.Map(lowered, strings.Join(name, "\x00"))
}

// identity is what makes a record the same record said again: its
// name, its type and its data.
func identity(t *testing.T, record wire.Record) string {
	t.Helper()

	data, err := wire.AppendData(nil, record.Data)
	if err != nil {
		t.Fatalf("a record that was read cannot be written: %v", err)
	}

	return folded(record.Name) + "\x00\x00" + string(rune(record.Type())) + string(data)
}

// spoken is a message heard on the wire of the fuzz target, when, from
// whom, and whether it was said to all or to a resolver's socket.
type spoken struct {
	wire.Message

	at       time.Time
	from     netip.AddrPort
	group    bool
	resolver bool
	// unread is why it could not be read, when it could not.
	unread error
}

// ear is a neighbour that keeps all it hears, however much. One of the
// harness keeps a thousand messages and reads no more until they are
// taken: the next ones would be heard late, and a host in rule would
// seem to have said them too soon after.
type ear struct {
	link transport.Link

	mu    sync.Mutex
	heard []spoken
}

// listen puts such a neighbour on the wire, at 192.0.2.2.
func listen(t *testing.T, network *mdnstest.Network) *ear {
	t.Helper()

	ctx, stop := context.WithCancel(context.WithoutCancel(t.Context()))
	up := make(chan transport.Link, 1)

	var running sync.WaitGroup

	running.Go(func() {
		_ = network.Host(port("en0", lan, 2)).Watch(ctx, func(event transport.Event) {
			if event.Change == transport.Up {
				up <- event.Link
			}
		})
	})

	listening := &ear{link: <-up}

	running.Go(func() {
		buf := make([]byte, transport.MaxPacket)

		for {
			size, from, group, err := listening.link.Read(buf)
			if err != nil {
				return
			}

			listening.keep(buf[:size], spoken{at: time.Now(), from: from, group: group})
		}
	})

	t.Cleanup(func() {
		stop()
		running.Wait()
	})

	return listening
}

// keep keeps a packet that was heard, if it can be read: what the fuzz
// target sends is heard too, and need not be.
func (e *ear) keep(packet []byte, as spoken) {
	message, err := wire.Parse(packet)
	if err != nil {
		as.unread = err
	}

	as.Message = message

	e.mu.Lock()
	defer e.mu.Unlock()

	e.heard = append(e.heard, as)
}

// take is what was heard since it was last taken.
func (e *ear) take() []spoken {
	e.mu.Lock()
	defer e.mu.Unlock()

	taken := e.heard
	e.heard = nil

	return taken
}

// arriving is how a packet comes to the host: from a resolver's port
// rather than from 5353, and to the host alone rather than to all.
type arriving struct {
	packet        []byte
	legacy, alone bool
	// again is how long after it comes a second time; zero is never.
	again time.Duration
}

// sender is what has a neighbour send the packet, each time it is
// called. What a resolver's socket is answered is heard as what the
// neighbour hears is.
func (a arriving) sender(t *testing.T, network *mdnstest.Network, other *ear) func() error {
	t.Helper()

	host := netip.AddrFrom4([4]byte{192, 0, 2, 1})

	switch {
	case !a.legacy && a.alone:
		return func() error { return other.link.Unicast(a.packet, netip.AddrPortFrom(host, transport.Port)) }
	case !a.legacy:
		return func() error { return other.link.Multicast(a.packet) }
	}

	socket, err := network.Host(port("en0", lan, 7)).Socket(netip.MustParseAddrPort("192.0.2.7:49152"))
	if err != nil {
		t.Fatal(err)
	}

	var reading sync.WaitGroup

	reading.Go(func() {
		buf := make([]byte, transport.MaxPacket)

		for {
			size, from, err := socket.Read(buf)
			if err != nil {
				return
			}

			other.keep(buf[:size], spoken{at: time.Now(), from: from, resolver: true})
		}
	})

	t.Cleanup(func() {
		_ = socket.Close()

		reading.Wait()
	})

	if a.alone {
		return func() error { return socket.Unicast(a.packet, host) }
	}

	return func() error { return socket.Multicast(a.packet) }
}

// watched is what the host said and told since a packet came.
type watched struct {
	// host is the host's address, names the names it has a reason to
	// say, own its records, and learnt what the packet may teach it.
	host   netip.Addr
	names  []string
	own    map[string]bool
	learnt map[string]bool
	// asked is the questions of the packet.
	asked []wire.Question
	// last is when each of its records was last said to all.
	last map[string]time.Time
	// found is the answers its Ask holds.
	found map[string]bool
	// taken says the packet is one an answer may be learnt from, and
	// apart is how long the host leaves between two times it says a
	// record to all, given what the packet is.
	taken bool
	apart time.Duration
}

// look reads what the neighbour heard and what the Ask told since it
// last did, and holds each to what the host promises.
func (w *watched) look(t *testing.T, other *ear, asking *asker) {
	t.Helper()

	synctest.Wait()

	// The neighbour hears what a resolver says to all as well.
	for _, message := range other.take() {
		if message.from.Addr().WithZone("") == w.host {
			w.said(t, message)
		}
	}

	for len(asking.told) > 0 {
		w.told(t, <-asking.told)
	}
}

// said holds one message of the host's to what it promises. It asks
// for its own names and for what it asks for, and says a question again
// only to the resolver that asked it. In an answer it says its own
// records, and which types its names have not; with a question, what it
// learnt of the answer, or what it means to say of a name. And it says
// no record of its own to all twice in a second, or in the time between
// two probes to a host that asks for a name as one that means to take
// it.
func (w *watched) said(t *testing.T, message spoken) {
	t.Helper()

	if message.unread != nil {
		t.Errorf("the host said what cannot be read: %v", message.unread)

		return
	}

	answers := message.Header.Response

	for _, question := range message.Questions {
		repeated := answers && message.resolver &&
			slices.ContainsFunc(w.asked, func(asked wire.Question) bool { return reflect.DeepEqual(asked, question) })

		if !repeated && (answers || !slices.Contains(w.names, folded(question.Name))) {
			t.Errorf("the host said a question for %q, which nothing has it ask", question.Name)
		}
	}

	for section, records := range [][]wire.Record{message.Answers, message.Authorities, message.Additionals} {
		for _, record := range records {
			which := identity(t, record)
			denial := record.Type() == wire.TypeNSEC && slices.Contains(w.names[:2], folded(record.Name))

			// What it knows of an answer goes with the question, in
			// the first section.
			if !w.own[which] && (!answers || !denial) && (answers || section != 0 || !w.learnt[which]) {
				t.Errorf("the host said %+v, which is no record of its own, nor one it learnt and asks about", record)
			}

			// A goodbye is said when it is due, whatever was said before.
			if !answers || !message.group || record.TTL == 0 {
				continue
			}

			if before, was := w.last[which]; was && message.at.Sub(before) < w.apart {
				t.Errorf(
					"the host said %q (type %d) to all twice in %s",
					record.Name,
					record.Type(),
					message.at.Sub(before),
				)
			}

			w.last[which] = message.at
		}
	}
}

// told holds one thing the Ask was told to what the host promises: an
// answer to what was asked, learnt from a packet it may be learnt from,
// and lost only once found.
func (w *watched) told(t *testing.T, change told) {
	t.Helper()

	record := change.answer.Record
	which := identity(t, record)

	if folded(record.Name) != folded(askedName()) || record.Type() != wire.TypePTR {
		t.Errorf("told of %q (type %d), which is not what was asked", record.Name, record.Type())
	}

	switch change.change {
	case engine.Found:
		if !w.taken {
			t.Errorf("told of %+v, from a packet nothing is to be learnt from", record)
		}

		if w.found[which] {
			t.Errorf("told of %+v as found, twice", record)
		}

		w.found[which] = true
	case engine.Changed, engine.Lost:
		if !w.found[which] {
			t.Errorf("told of change %d for %+v, which was never found", change.change, record)
		}

		if change.change == engine.Lost {
			delete(w.found, which)
		}
	}
}

// through has the host of the fuzz target take one packet, and holds
// what it does of it to what it promises, until nothing a packet said
// can still be remembered.
func through(t *testing.T, came arriving) {
	t.Helper()

	var network mdnstest.Network

	other := listen(t, &network)
	host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})
	set := []wire.Record{address(1, true), pointer("Kitchen", 4500)}

	if result := <-publish(t, host, engine.Set{Records: set}); result.err != nil {
		t.Fatal(result.err)
	}

	asking := ask(t, host, engine.Question{Name: askedName(), Type: wire.TypePTR})

	// Past the three times the set is said, and the two seconds an
	// answer sent to the host alone is taken in after it asked for one
	// as it came to the link.
	time.Sleep(10 * time.Second)
	synctest.Wait()
	other.take()

	read, err := wire.Parse(came.packet)
	watching := &watched{
		host:   netip.AddrFrom4([4]byte{192, 0, 2, 1}),
		names:  []string{folded(hostName()), folded(typeName()), folded(askedName())},
		own:    map[string]bool{},
		learnt: map[string]bool{},
		asked:  read.Questions,
		last:   map[string]time.Time{},
		found:  map[string]bool{},
		taken: err == nil && read.Header.Response && read.Header.Opcode == 0 && read.Header.RCode == 0 &&
			!came.legacy && !came.alone,
		apart: time.Second,
	}

	for _, record := range set {
		watching.own[identity(t, record)] = true
	}

	if watching.taken {
		for _, record := range slices.Concat(read.Answers, read.Authorities, read.Additionals) {
			watching.learnt[identity(t, record)] = true
		}
	}

	// A question that comes with records is a host's that means to
	// take their names: it is answered as often as it asks.
	if err == nil && !read.Header.Response && len(read.Authorities) > 0 {
		watching.apart = 250 * time.Millisecond
	}

	send := came.sender(t, &network, other)
	if err := send(); err != nil {
		t.Fatal(err)
	}

	if came.again > 0 {
		time.Sleep(came.again)
		watching.look(t, other, asking)

		if err := send(); err != nil {
			t.Fatal(err)
		}
	}

	// A tenth of a second at a time while the host answers, then an
	// hour at a time past the longest a record is remembered.
	const (
		answering = 100
		week      = 7 * 24
	)

	for range answering {
		time.Sleep(100 * time.Millisecond)
		watching.look(t, other, asking)
	}

	for range week + 1 {
		time.Sleep(time.Hour)
		watching.look(t, other, asking)
	}

	if len(watching.found) != 0 {
		t.Errorf("%d answers are still held a week after the one packet that said them", len(watching.found))
	}

	if err := host.Close(); err != nil {
		t.Errorf("the host closed with %v", err)
	}
}

// Whatever a neighbour sends, once or twice, from whatever port, to all
// or to the host alone: the host says no name but its own and what it
// asks for, says no record of its own to all twice in a second, a
// probe's answer aside, tells an Ask only what answers it and only
// from an answer said to all from port 5353, and forgets all of it in
// the end.
func FuzzAPacketFromTheLink(f *testing.F) {
	kitchen := wire.Question{Name: hostName(), Type: wire.TypeANY, Class: wire.ClassIN}
	listed := wire.Question{Name: typeName(), Type: wire.TypePTR, Class: wire.ClassIN}
	wanted := wire.Question{Name: askedName(), Type: wire.TypePTR, Class: wire.ClassIN}
	answer := wire.Header{Response: true, Authoritative: true}

	rival := address(9, true)
	alone := kitchen
	alone.Unicast = true

	for _, seed := range [][]byte{
		// An instance of what is asked for, one that says goodbye, and
		// one in a letter case of its own.
		written(f, answer, nil, []wire.Record{printer("Office", 4500), printer("Hall", 1)}),
		written(f, answer, nil, []wire.Record{printer("Office", 0)}),
		written(f, answer, nil, []wire.Record{{
			Name: []string{"_IPP", "_TCP", "LOCAL"}, Class: wire.ClassIN, TTL: 10,
			Data: wire.Pointer{Kind: wire.TypePTR, Target: []string{"Attic", "_ipp", "_tcp", "local"}},
		}}),
		// A question for what the host has, for all and for the asker
		// alone, with what the asker knows, and cut short.
		written(f, wire.Header{}, []wire.Question{kitchen, listed}),
		written(f, wire.Header{}, []wire.Question{alone}),
		written(f, wire.Header{}, []wire.Question{listed}, []wire.Record{pointer("Kitchen", 4500)}),
		written(f, wire.Header{Truncated: true}, []wire.Question{listed}, []wire.Record{pointer("Garden", 4500)}),
		written(f, wire.Header{ID: 7, RecursionDesired: true}, []wire.Question{kitchen}),
		// Another host that wants the host's name, and one that has it.
		written(f, wire.Header{}, []wire.Question{alone}, nil, []wire.Record{rival}),
		written(f, wire.Header{}, []wire.Question{kitchen}, nil, []wire.Record{rival}),
		written(f, answer, nil, []wire.Record{rival}),
		written(f, answer, nil, []wire.Record{address(1, true)}, nil, []wire.Record{pointer("Kitchen", 60)}),
		// What nothing is to be learnt from: what an asker says it
		// knows, and answers that are not Multicast DNS's.
		written(f, wire.Header{}, []wire.Question{wanted}, []wire.Record{printer("Cellar", 4500)}),
		written(f, wire.Header{Response: true, RCode: 3}, nil, []wire.Record{printer("Cellar", 4500)}),
		written(f, wire.Header{Response: true, Opcode: 1}, nil, []wire.Record{printer("Cellar", 4500)}),
		// A record that says it is good for longer than any is kept.
		written(f, answer, nil, []wire.Record{printer("Vault", 1<<32-1)}),
	} {
		for how := range uint8(4) {
			f.Add(seed, how, uint8(0))
			f.Add(seed, how, uint8(10))
		}
	}

	f.Fuzz(func(t *testing.T, packet []byte, how, again uint8) {
		const legacy, alone = 1, 2

		if len(packet) > transport.MaxPacket-64 {
			return
		}

		synctest.Test(t, func(t *testing.T) {
			through(t, arriving{
				packet: packet, legacy: how&legacy != 0, alone: how&alone != 0,
				again: time.Duration(again) * 10 * time.Millisecond,
			})
		})
	})
}
