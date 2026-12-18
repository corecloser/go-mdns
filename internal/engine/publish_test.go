package engine_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"go.farcloser.world/mdns/internal/engine"
	"go.farcloser.world/mdns/internal/wire"
	"go.farcloser.world/mdns/mdnstest"
	"go.farcloser.world/mdns/transport"
)

func instanceName() []string { return []string{"Kitchen", "_http", "_tcp", "local"} }

// service is the records of a service: the PTR others may say too, and
// the SRV and TXT records that are its own.
func service() []wire.Record {
	return []wire.Record{
		pointer("Kitchen", 4500),
		{
			Name:  instanceName(),
			Class: wire.ClassIN,
			TTL:   120,
			Flush: true,
			Data:  wire.Service{Port: 8080, Target: hostName()},
		},
		{
			Name:  instanceName(),
			Class: wire.ClassIN,
			TTL:   4500,
			Flush: true,
			Data:  wire.Text{Strings: []string{"path=/"}},
		},
	}
}

// denial is the record that says the host has an IPv4 address and no
// other record.
func denial() wire.Record {
	return wire.Record{
		Name: hostName(), Class: wire.ClassIN, TTL: 120, Flush: true,
		Data: wire.NSEC{Next: hostName(), Types: []uint16{wire.TypeA}},
	}
}

func query(name []string, kind uint16) wire.Question {
	return wire.Question{Name: name, Type: kind, Class: wire.ClassIN}
}

// asks and answers are the headers of a question and of an answer.
func asks() wire.Header    { return wire.Header{} }
func answers() wire.Header { return wire.Header{Response: true, Authoritative: true} }

// RFC 6762 section 8: a name that is to be this host's alone is asked
// for three times, 250 ms apart, after up to as long, saying what is
// meant to be said of it; then its records are said, and said again a
// second and three seconds later, and not again.
func TestANameIsAskedForAndTaken(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})
		start := time.Now()
		publishing := publish(t, host, engine.Set{Records: []wire.Record{address(1, true)}})

		last := start

		for index := range 3 {
			probe := other.next()
			want := wire.Message{
				Header: asks(),
				Questions: []wire.Question{
					{Name: hostName(), Type: wire.TypeANY, Class: wire.ClassIN, Unicast: true},
				},
				Authorities: []wire.Record{address(1, false)},
			}

			if !reflect.DeepEqual(probe.Message, want) || !probe.group {
				t.Fatalf("asked for the name with %+v", probe.Message)
			}

			if gap := probe.at.Sub(
				last,
			); index == 0 && gap > 250*time.Millisecond ||
				index > 0 && gap != 250*time.Millisecond {
				t.Fatalf("asked for the name a time %d after %s", index+1, gap)
			}

			last = probe.at
		}

		for index, gap := range []time.Duration{250 * time.Millisecond, time.Second, 2 * time.Second} {
			said := other.next()
			want := wire.Message{
				Header:      answers(),
				Answers:     []wire.Record{address(1, true)},
				Additionals: []wire.Record{denial()},
			}

			if !reflect.DeepEqual(said.Message, want) || said.at.Sub(last) != gap || !said.group {
				t.Fatalf("said a time %d after %s: %+v", index+1, said.at.Sub(last), said.Message)
			}

			// Publish comes back when the records are first said.
			if index == 0 {
				if done := <-publishing; done.err != nil || !done.at.Equal(said.at) {
					t.Fatalf("published after %s, %v", done.at.Sub(start), done.err)
				}
			}

			last = said.at
		}

		other.quiet(t, 3*time.Hour)
	})
}

// What others may say too is no one's to ask for: it is said at once.
func TestWhatOthersMaySayIsNotAskedFor(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})
		start := time.Now()

		if done := <-publish(
			t,
			host,
			engine.Set{Records: []wire.Record{pointer("Kitchen", 4500)}},
		); done.err != nil ||
			!done.at.Equal(start) {
			t.Fatalf("published after %s, %v", done.at.Sub(start), done.err)
		}

		want := wire.Message{Header: answers(), Answers: []wire.Record{pointer("Kitchen", 4500)}}
		if said := other.next(); !reflect.DeepEqual(said.Message, want) || !said.at.Equal(start) {
			t.Errorf("said after %s: %+v", said.at.Sub(start), said.Message)
		}

		// An address others may say too is no one's name alone: nothing
		// is said of what other records the name has not.
		settled(t, host, other, engine.Set{Records: []wire.Record{address(1, false)}})
		other.ask(t, query(hostName(), wire.TypeA))

		if said := other.next(); !reflect.DeepEqual(
			said.Message,
			wire.Message{Header: answers(), Answers: []wire.Record{address(1, false)}},
		) {
			t.Errorf("answered with %+v", said.Message)
		}

		other.ask(t, query(hostName(), wire.TypeAAAA))
		other.quiet(t, time.Minute)
	})
}

// Section 8.1: a name another host has is not taken; the same record
// from another host is no one having it (section 9).
func TestANameThatIsTaken(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		// Said before the name is asked for: not an answer to anything.
		other.answer(t, "en0", address(9, true))

		publishing := publish(t, host, engine.Set{Records: []wire.Record{address(1, true)}})

		other.next()
		other.answer(t, "en0", address(1, true))
		other.next()

		// Any record of the name, of any type, is someone having it.
		other.answer(t, "en0", wire.Record{Name: hostName(), Class: wire.ClassIN, TTL: 120, Data: wire.Text{}})

		if done := <-publishing; !errors.Is(done.err, engine.ErrConflict) || done.Publication != nil {
			t.Fatalf("published: %v", done.err)
		}

		// Nothing was said, and so nothing is taken back.
		other.quiet(t, time.Hour)
	})
}

// Section 8.2: of two hosts asking for a name at the same moment, the
// one whose records come first yields, and asks again a second later.
func TestTwoAskForANameAtOnce(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})
		publishing := publish(t, host, engine.Set{Records: []wire.Record{address(100, true)}})

		first := other.next()

		// One that comes first: ours stays, and goes on as it was.
		other.claim(t, true, address(99, false))

		if second := other.next(); second.at.Sub(first.at) != 250*time.Millisecond {
			t.Fatalf("asked again after %s", second.at.Sub(first.at))
		}

		// One that comes later: ours yields, and starts over in a second.
		// Told again while it waits, it does not start the wait over.
		yielded := time.Now()

		other.claim(t, true, address(101, false))
		time.Sleep(500 * time.Millisecond)
		other.claim(t, true, address(101, false))

		for index, after := range []time.Duration{time.Second, 1250 * time.Millisecond, 1500 * time.Millisecond} {
			if probe := other.next(); probe.at.Sub(yielded) != after || probe.Header.Response {
				t.Fatalf("asked a time %d %s after yielding: %+v", index+1, probe.at.Sub(yielded), probe.Message)
			}
		}

		// The other host did not take the name after all.
		if done := <-publishing; done.err != nil || done.at.Sub(yielded) != 1750*time.Millisecond {
			t.Errorf("published %s after yielding, %v", done.at.Sub(yielded), done.err)
		}

		// How two sets of records are told apart (8.2.1): by type before
		// data, and the one that runs out first comes first.
		_ = host.Close()

		text := wire.Record{Name: hostName(), Class: wire.ClassIN, TTL: 120, Data: wire.Text{}}

		for what, row := range map[string]struct {
			theirs []wire.Record
			yields bool
		}{
			"the same record":              {theirs: []wire.Record{address(100, false)}},
			"a type that comes later":      {theirs: []wire.Record{text}, yields: true},
			"the same record and one more": {theirs: []wire.Record{address(100, false), address(101, false)}, yields: true},
		} {
			second := open(t, engine.Config{Network: network.Host(port("en0", lan, 50))})

			other.drain()

			claiming := publish(t, second, engine.Set{Records: []wire.Record{address(100, true)}})
			first := other.next()

			other.claim(t, true, row.theirs...)

			if next := other.next(); (next.at.Sub(first.at) == time.Second) != row.yields {
				t.Errorf("%s: asked again %s later", what, next.at.Sub(first.at))
			}

			if done := <-claiming; done.err != nil {
				t.Errorf("%s: %v", what, done.err)
			}

			_ = second.Close()
		}
	})
}

// Section 6: what is this host's alone is answered at once and what
// others may say too after 20 to 120 ms; not to who says it knows, for
// half its life or more (7.1); not twice in a second (6); and for a
// type the name has not, that it has not (6.1).
func TestQuestionsAreAnswered(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		settled(t, host, other, engine.Set{Records: append(service(), address(1, true))})

		asked := func(question wire.Question, known ...wire.Record) (heard, time.Duration) {
			began := time.Now()

			other.ask(t, question, known...)

			said := other.next()

			return said, said.at.Sub(began)
		}

		// The host's address, at once, with the word that it has no other.
		said, after := asked(query(hostName(), wire.TypeA))
		if want := (wire.Message{Header: answers(), Answers: []wire.Record{address(1, true)}, Additionals: []wire.Record{denial()}}); after != 0 ||
			!reflect.DeepEqual(said.Message, want) ||
			!said.group {
			t.Errorf("the address, %s later: %+v", after, said.Message)
		}

		// An address of the other family: that there is none. Asked in
		// another case, and for any class; and a second later, since that
		// word went along with the address, to all.
		time.Sleep(time.Second)

		said, after = asked(wire.Question{Name: []string{"KITCHEN", "Local"}, Type: wire.TypeAAAA, Class: 255})
		if want := (wire.Message{Header: answers(), Answers: []wire.Record{denial()}}); after != 0 ||
			!reflect.DeepEqual(said.Message, want) {
			t.Errorf("no IPv6 address, %s later: %+v", after, said.Message)
		}

		// A service of the type: after a while, with what will be asked
		// for next.
		service := service()

		time.Sleep(time.Second)

		said, after = asked(query(typeName(), wire.TypePTR))
		if want := (wire.Message{Header: answers(), Answers: service[:1], Additionals: []wire.Record{service[1], service[2], address(1, true), denial()}}); after < 20*time.Millisecond ||
			after > 120*time.Millisecond ||
			!reflect.DeepEqual(said.Message, want) {
			t.Errorf("the service, %s later: %+v", after, said.Message)
		}

		// Everything of a name.
		time.Sleep(time.Second)

		said, after = asked(query(instanceName(), wire.TypeANY))
		if want := (wire.Message{Header: answers(), Answers: service[1:], Additionals: []wire.Record{address(1, true), denial()}}); after != 0 ||
			!reflect.DeepEqual(said.Message, want) {
			t.Errorf("everything of the instance, %s later: %+v", after, said.Message)
		}

		// Asked again at once: not said twice in a second.
		if _, after = asked(query(instanceName(), wire.TypeSRV)); after != time.Second {
			t.Errorf("said again %s later", after)
		}

		time.Sleep(time.Second)

		// To who knows it for half its life or more, nothing; for less,
		// again.
		known := service[1]
		known.TTL, known.Flush = 60, false
		other.ask(t, query(instanceName(), wire.TypeSRV), known)
		other.quiet(t, time.Second)

		known.TTL = 59
		if _, after = asked(query(instanceName(), wire.TypeSRV), known); after != 0 {
			t.Errorf("said to who knows it for under half its life %s later", after)
		}

		// Two questions in one message, of which one is for no one here:
		// someone else may answer the other, and this host waits.
		time.Sleep(time.Second)

		began := time.Now()

		for _, message := range messages(t, asks(), []wire.Question{query(hostName(), wire.TypeA), query([]string{"garden", "local"}, wire.TypeA)}) {
			if err := other.link(t, "en0").Multicast(message); err != nil {
				t.Fatal(err)
			}
		}

		if said := other.next(); !between(said.at, began, 20*time.Millisecond, 120*time.Millisecond) {
			t.Errorf("answered one question of two %s later", said.at.Sub(began))
		}

		// A name that is no one's here, a class that is not the
		// Internet's: nothing.
		other.ask(t, query([]string{"garden", "local"}, wire.TypeA))
		other.ask(t, wire.Question{Name: hostName(), Type: wire.TypeA, Class: 3})
		other.drain()
		other.quiet(t, time.Second)
	})
}

// Section 5.4: a question that would take an answer of its own gets
// one, when the record was said to all within a quarter of its life;
// and is answered to all otherwise.
func TestAnAnswerToTheAskerAlone(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		third := join(t, &network, port("en0", lan, 3))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		settled(t, host, other, engine.Set{Records: []wire.Record{address(1, true)}})
		third.drain()

		question := wire.Question{Name: hostName(), Type: wire.TypeA, Class: wire.ClassIN, Unicast: true}

		other.ask(t, question)
		third.next()

		if said := other.next(); said.group || !reflect.DeepEqual(said.Answers, []wire.Record{address(1, true)}) {
			t.Errorf("answered to all, or not: %+v", said)
		}

		third.quiet(t, 25*time.Second)

		// Thirty seconds after it was last said to all: to all again.
		time.Sleep(6 * time.Second)
		other.ask(t, question)
		third.next()

		if said := third.next(); !said.group || !reflect.DeepEqual(said.Answers, []wire.Record{address(1, true)}) {
			t.Errorf("not answered to all: %+v", said)
		}

		// To all, and so not to the asker alone as well.
		other.next()
		other.quiet(t, time.Second)

		// Asked of this host alone, from the link: answered to the asker
		// alone, with or without the asking (5.5). From off it: not at
		// all.
		far := join(
			t,
			&network,
			mdnstest.Port{Interface: "en0", Wire: lan, Addrs: []netip.Prefix{netip.MustParsePrefix("198.51.100.9/24")}},
		)
		question.Unicast = false

		for _, message := range messages(t, asks(), []wire.Question{question}) {
			for _, from := range []*neighbour{far, other} {
				if err := from.link(t, "en0").Unicast(message, netip.MustParseAddrPort("192.0.2.1:5353")); err != nil {
					t.Fatal(err)
				}
			}
		}

		if said := other.next(); said.group || !reflect.DeepEqual(said.Answers, []wire.Record{address(1, true)}) {
			t.Errorf("answered to all, or not: %+v", said)
		}

		far.quiet(t, time.Minute)
		third.quiet(t, time.Minute)
	})
}

// Section 7.2: a question cut short is answered after 400 to 500 ms,
// and not with what its asker says it knows in what follows. Section
// 7.4: what another host has just said need not be said again.
func TestWhatNeedNotBeSaid(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		settled(t, host, other, engine.Set{Records: []wire.Record{pointer("Kitchen", 4500), pointer("Garden", 4500)}})

		cut := func(known ...wire.Record) {
			for _, message := range messages(t, wire.Header{Truncated: true}, []wire.Question{query(typeName(), wire.TypePTR)}, known...) {
				if err := other.link(t, "en0").Multicast(message); err != nil {
					t.Fatal(err)
				}
			}
		}

		began := time.Now()

		cut()
		time.Sleep(100 * time.Millisecond)

		// The rest of what it knows, with no question: the kitchen.
		for _, message := range messages(t, asks(), nil, pointer("Kitchen", 4500)) {
			if err := other.link(t, "en0").Multicast(message); err != nil {
				t.Fatal(err)
			}
		}

		other.drain()

		if said := other.next(); !between(said.at, began, 400*time.Millisecond, 500*time.Millisecond) ||
			!reflect.DeepEqual(said.Answers, []wire.Record{pointer("Garden", 4500)}) {
			t.Errorf("answered %s later with %+v", said.at.Sub(began), said.Answers)
		}

		// Another host says the garden before this one does: only the
		// kitchen is left to say.
		time.Sleep(2 * time.Second)
		other.ask(t, query(typeName(), wire.TypePTR))
		other.answer(t, "en0", pointer("Garden", 4500))
		other.drain()

		if said := other.next(); !reflect.DeepEqual(said.Answers, []wire.Record{pointer("Kitchen", 4500)}) {
			t.Errorf("answered with %+v", said.Answers)
		}

		// Said by another for less long than this host says it, it is
		// still this host's to say.
		time.Sleep(2 * time.Second)
		other.ask(t, query(typeName(), wire.TypePTR))
		other.answer(t, "en0", pointer("Garden", 4499))

		if said := other.next(); !reflect.DeepEqual(
			said.Answers,
			[]wire.Record{pointer("Kitchen", 4500), pointer("Garden", 4500)},
		) {
			t.Errorf("answered with %+v", said.Answers)
		}

		// Said by another for half as long or more, nothing; for less,
		// it is said again, so that no one forgets it early (6.6).
		time.Sleep(2 * time.Second)
		other.answer(t, "en0", pointer("Garden", 2250))
		other.quiet(t, time.Minute)

		again := time.Now()

		other.answer(t, "en0", pointer("Garden", 2249))

		if said := other.next(); !said.at.Equal(again) ||
			!reflect.DeepEqual(said.Answers, []wire.Record{pointer("Garden", 4500)}) {
			t.Errorf("said again %s later: %+v", said.at.Sub(again), said.Answers)
		}

		// A question cut short twice: the wait starts over with the
		// second.
		time.Sleep(2 * time.Second)

		began = time.Now()

		cut()
		time.Sleep(300 * time.Millisecond)

		// More of what it knows, itself cut short, and no question.
		for _, message := range messages(t, wire.Header{Truncated: true}, nil, pointer("Cellar", 4500)) {
			if err := other.link(t, "en0").Multicast(message); err != nil {
				t.Fatal(err)
			}
		}

		if said := other.next(); !between(said.at, began, 700*time.Millisecond, 800*time.Millisecond) {
			t.Errorf("answered %s after a question cut short twice", said.at.Sub(began))
		}
	})
}

// Section 6.7: a resolver that is not a Multicast DNS one is answered
// where it asked from, as a DNS server would: its question and its
// number said again, nothing to remember over ten seconds, nothing
// marked as this host's alone.
func TestAResolverOfAnotherKind(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		resolver := network.Host(port("en0", lan, 7))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		settled(t, host, other, engine.Set{Records: append(service(), address(1, true))})

		socket, err := resolver.Socket(netip.MustParseAddrPort("192.0.2.7:49152"))
		if err != nil {
			t.Fatal(err)
		}

		defer func() { _ = socket.Close() }()

		question := query(instanceName(), wire.TypeSRV)
		message := wire.NewBuilder(nil, wire.Header{ID: 0x1234, RecursionDesired: true}, wire.Options{})

		if err = message.Question(question); err != nil {
			t.Fatal(err)
		}

		if err = socket.Multicast(message.Bytes()); err != nil {
			t.Fatal(err)
		}

		buf := make([]byte, transport.MaxPacket)

		size, from, err := socket.Read(buf)
		if err != nil || from != netip.MustParseAddrPort("192.0.2.1:5353") {
			t.Fatalf("answered from %s, %v", from, err)
		}

		short := func(record wire.Record) wire.Record {
			record.Flush, record.TTL = false, min(record.TTL, 10)

			return record
		}

		want := wire.Message{
			Header:      wire.Header{ID: 0x1234, Response: true, Authoritative: true, RecursionDesired: true},
			Questions:   []wire.Question{question},
			Answers:     []wire.Record{short(service()[1])},
			Additionals: []wire.Record{short(address(1, true)), short(denial())},
		}

		if got, err := wire.Parse(buf[:size]); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("answered with\n%+v\nwant\n%+v, %v", got, want, err)
		}

		// The target written in full: a resolver of 1996 reads no other.
		if full := "\x00\x00\x00\x00\x1f\x90\x07kitchen\x05local\x00"; !bytes.Contains(buf[:size], []byte(full)) {
			t.Errorf("the target is not written in full in %q", buf[:size])
		}

		// And no one else was told anything, but the question.
		if overheard := other.next(); overheard.Header.Response {
			t.Errorf("said to all: %+v", overheard.Message)
		}

		other.quiet(t, time.Second)
	})
}

// Section 10.1: what is withdrawn is said goodbye to; and everything
// is, when the Engine closes.
func TestAGoodbyeIsSaid(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})
		first := settled(t, host, other, engine.Set{Records: []wire.Record{address(1, true)}})

		settled(t, host, other, engine.Set{Records: []wire.Record{pointer("Kitchen", 4500)}})

		gone := func(record wire.Record) wire.Record {
			record.TTL, record.Flush = 0, false

			return record
		}

		if first.Err() != nil {
			t.Fatalf("a publication that stands has ended: %v", first.Err())
		}

		if err := first.Close(); err != nil {
			t.Fatal(err)
		}

		<-first.Done()

		if said := other.next(); !reflect.DeepEqual(
			said.Message,
			wire.Message{Header: answers(), Answers: []wire.Record{gone(address(1, true))}},
		) ||
			!errors.Is(first.Err(), engine.ErrClosed) {
			t.Errorf("withdrawn with %+v, %v", said.Message, first.Err())
		}

		// Closed twice, nothing more is said; and it is answered for no
		// more.
		_ = first.Close()

		other.ask(t, query(hostName(), wire.TypeA))
		other.quiet(t, time.Second)

		if err := host.Close(); err != nil {
			t.Fatal(err)
		}

		if said := other.next(); !reflect.DeepEqual(said.Answers, []wire.Record{gone(pointer("Kitchen", 4500))}) {
			t.Errorf("left with %+v", said.Message)
		}

		if _, err := host.Publish(
			t.Context(),
			engine.Set{Records: []wire.Record{address(1, true)}},
		); !errors.Is(
			err,
			engine.ErrClosed,
		) {
			t.Errorf("publishing on an Engine that is closed: %v", err)
		}
	})
}

// Section 9: when another host says a record of a name this host holds,
// the name is asked for again; kept when no one answers, and lost when
// the other does.
func TestANameIsContested(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})
		publication := settled(t, host, other, engine.Set{Records: append(service(), address(1, true))})

		// A record of another type, a goodbye: no one having the name.
		other.answer(t, "en0", wire.Record{Name: hostName(), Class: wire.ClassIN, TTL: 120, Data: wire.Text{}})
		other.answer(
			t,
			"en0",
			wire.Record{
				Name:  hostName(),
				Class: wire.ClassIN,
				TTL:   0,
				Data:  wire.Address{Addr: netip.MustParseAddr("192.0.2.9")},
			},
		)
		other.quiet(t, time.Second)

		// Another address under the name: asked for again, with all that
		// is this host's alone; and while it is, not answered for.
		contested := time.Now()

		other.answer(t, "en0", address(9, true))

		for index := range 3 {
			// For the two names that are this host's alone, and not for
			// the one others may say too.
			if probe := other.next(); probe.Header.Response || len(probe.Questions) != 2 ||
				len(probe.Authorities) != 3 ||
				probe.at.Sub(contested) > time.Duration(250*(index+1))*time.Millisecond {
				t.Fatalf("not asked for again, a time %d: %+v", index+1, probe.Message)
			}

			other.ask(t, query(hostName(), wire.TypeA))
		}

		// No one answers: the name is kept, and said again.
		if said := other.next(); !said.Header.Response || len(said.Answers) != 4 || publication.Err() != nil {
			t.Fatalf("not said again: %+v, %v", said.Message, publication.Err())
		}

		time.Sleep(4 * time.Second)
		other.drain()

		// Again, and this time the other host answers: the name is lost.
		// What was said is said goodbye to, the service's own records
		// included, whose name no one took; the address under the name
		// that was taken is no longer this host's to speak of.
		other.answer(t, "en0", address(9, true))
		other.next()
		other.answer(t, "en0", address(9, true))

		<-publication.Done()

		if !errors.Is(publication.Err(), engine.ErrConflict) {
			t.Errorf("ended with %v", publication.Err())
		}

		goodbyes := service()
		for index := range goodbyes {
			goodbyes[index].TTL, goodbyes[index].Flush = 0, false
		}

		if said := other.next(); !reflect.DeepEqual(said.Answers, goodbyes) {
			t.Errorf("left with %+v", said.Answers)
		}

		other.quiet(t, time.Hour)
	})
}

// Section 10.1: a record that is this host's alone and is dropped with
// nothing in its place is said goodbye to; one that another takes the
// place of is not, the other being said in a way that has it forgotten.
func TestARecordDroppedWithNothingInItsPlace(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})
		publication := settled(t, host, other, engine.Set{Records: service()})

		replaced := service()[2]
		replaced.Data = wire.Text{Strings: []string{"path=/new"}}

		if err := publication.Update([]wire.Record{service()[0], service()[1], replaced}); err != nil {
			t.Fatal(err)
		}

		if said := other.next(); !reflect.DeepEqual(said.Answers, []wire.Record{replaced}) {
			t.Errorf("another text in its place: said %+v", said.Answers)
		}

		time.Sleep(10 * time.Second)
		other.drain()

		dropped := replaced
		dropped.TTL, dropped.Flush = 0, false

		if err := publication.Update(service()[:2]); err != nil {
			t.Fatal(err)
		}

		if said := other.next(); !reflect.DeepEqual(said.Answers, []wire.Record{dropped}) {
			t.Errorf("no text in its place: said %+v", said.Answers)
		}

		// One that others may say too is not said in a way that has
		// another forgotten: the one it takes the place of is said
		// goodbye to.
		if err := publication.Update([]wire.Record{service()[0], service()[1], replaced}); err != nil {
			t.Fatal(err)
		}

		time.Sleep(10 * time.Second)
		other.drain()

		shared := replaced
		shared.Flush = false
		shared.Data = wire.Text{Strings: []string{"path=/shared"}}

		if err := publication.Update([]wire.Record{service()[0], service()[1], shared}); err != nil {
			t.Fatal(err)
		}

		if said := other.next(); !reflect.DeepEqual(said.Answers, []wire.Record{dropped}) {
			t.Errorf("one others may say too in its place: said %+v", said.Answers)
		}
	})
}

// goodbyes is the records a neighbour has heard taken back, under a
// name and under any other, that has not been taken yet.
func (n *neighbour) goodbyes(name []string) (under, others int) {
	for _, message := range n.all() {
		for _, record := range message.Answers {
			switch {
			case record.TTL != 0:
			case slices.Equal(record.Name, name):
				under++
			default:
				others++
			}
		}
	}

	return under, others
}

// A name another host takes is that host's to speak of wherever it was
// heard to take it: on every link of the wire, and not only on the one
// that heard it last. On a wire it is not on, no one else takes back
// what this host said of the name. Said goodbye to on the other link of
// the wire, the name was spoken of after it was lost.
func TestANameLostWhereTheHostHasTwoLinks(t *testing.T) {
	t.Parallel()

	for _, row := range []struct {
		wire     string
		farewell bool
	}{{lan, false}, {wifi, true}} {
		synctest.Test(t, func(t *testing.T) {
			var network mdnstest.Network

			other := join(t, &network, port("en0", lan, 2))
			far := join(t, &network, port("en0", wifi, 12))
			host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1), port("en1", row.wire, 11))})

			result := <-publish(t, host, engine.Set{Records: service(), Host: hostName()})
			if result.err != nil {
				t.Fatal(result.err)
			}

			time.Sleep(4 * time.Second)
			other.drain()
			far.drain()

			other.answer(t, "en0", address(9, true))
			time.Sleep(600 * time.Millisecond)
			other.answer(t, "en0", address(9, true))

			<-result.Done()
			time.Sleep(time.Second)
			synctest.Wait()

			if under, others := other.goodbyes(hostName()); under != 0 || others == 0 {
				t.Errorf("where the name was taken: %d goodbyes under it, %d under others", under, others)
			}

			if under, _ := far.goodbyes(hostName()); (under > 0) != row.farewell {
				t.Errorf("the other link on %s: %d goodbyes under the name", row.wire, under)
			}
		})
	}
}

// Another host that takes two of the set's names in one message is left
// both to speak of, whichever it says first and whether it said the
// second before. The second, heard while the first had the names asked
// for again or after the first had ended the set, was not counted as
// taken, and was said goodbye to.
func TestTwoNamesTakenInOneMessage(t *testing.T) {
	t.Parallel()

	theirs := service()[1]
	theirs.Data = wire.Service{Port: 9999, Target: []string{"elsewhere", "local"}}

	for what, said := range map[string][2][]wire.Record{
		"both, twice":             {{address(9, true), theirs}, {address(9, true), theirs}},
		"one, then both":          {{address(9, true)}, {address(9, true), theirs}},
		"one, then the other one": {{address(9, true)}, {theirs, address(9, true)}},
	} {
		synctest.Test(t, func(t *testing.T) {
			var network mdnstest.Network

			other := join(t, &network, port("en0", lan, 2))
			host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})
			publication := settled(t, host, other, engine.Set{Records: append(service(), address(1, true))})

			other.answer(t, "en0", said[0]...)
			time.Sleep(600 * time.Millisecond)
			other.answer(t, "en0", said[1]...)

			<-publication.Done()
			time.Sleep(time.Second)
			synctest.Wait()

			// The pointer, which others may say too, and nothing else.
			if under, others := other.goodbyes(hostName()); under != 0 || others != 1 {
				t.Errorf("%s: %d goodbyes under the host's name, %d under others", what, under, others)
			}
		})
	}
}

// What Update puts another record in the place of while the names are
// asked for again is not taken back then: the one in its place is its
// goodbye once the names are held, and it is said goodbye to if they
// are lost. Taken back at once, it was said goodbye to and its name and
// type said again a moment later, from one Update.
func TestARecordReplacedWhileItsNamesAreAskedForAgain(t *testing.T) {
	t.Parallel()

	for _, lost := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			var network mdnstest.Network

			other := join(t, &network, port("en0", lan, 2))
			host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})
			publication := settled(t, host, other, engine.Set{Records: append(service(), address(1, true))})

			replaced := service()[2]
			replaced.Data = wire.Text{Strings: []string{"path=/new"}}

			other.answer(t, "en0", address(9, true))
			synctest.Wait()

			if err := publication.Update(
				[]wire.Record{service()[0], service()[1], replaced, address(1, true)},
			); err != nil {
				t.Fatal(err)
			}

			if lost {
				time.Sleep(600 * time.Millisecond)
				other.answer(t, "en0", address(9, true))
			}

			time.Sleep(10 * time.Second)
			synctest.Wait()

			// Held again: no goodbye at all. Lost: the pointer, the
			// SRV record and the text that was said, and nothing under
			// the name that was taken.
			want := 0
			if lost {
				want = 3
			}

			if under, others := other.goodbyes(hostName()); under != 0 || others != want {
				t.Errorf("lost %t: %d goodbyes under the host's name, %d under others", lost, under, others)
			}
		})
	}
}

// What Update drops while the names are asked for again is said goodbye
// to as well: at once under a name no one said was its own, and under
// the one another host did once it is this host's again. Dropped then,
// it was never taken back, and stood with its hearers for as long as it
// was good for.
func TestARecordDroppedWhileItsNamesAreAskedForAgain(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		second := address(1, true)
		second.Data = wire.Address{Addr: netip.MustParseAddr("fe80::1")}

		publication := settled(t, host, other, engine.Set{Records: append(service(), address(1, true), second)})

		other.answer(t, "en0", address(9, true))
		synctest.Wait()

		if err := publication.Update([]wire.Record{service()[0], service()[1], address(1, true)}); err != nil {
			t.Fatal(err)
		}

		synctest.Wait()

		// The text, whose name no one disputes, at once; the address not
		// before the name is held again.
		if under, others := other.goodbyes(hostName()); under != 0 || others != 1 {
			t.Errorf("while asked for again: %d goodbyes under the host's name, %d under others", under, others)
		}

		time.Sleep(10 * time.Second)
		synctest.Wait()

		if under, others := other.goodbyes(hostName()); under != 1 || others != 0 || publication.Err() != nil {
			t.Errorf(
				"held again: %d goodbyes under the host's name, %d under others, %v",
				under,
				others,
				publication.Err(),
			)
		}

		other.quiet(t, time.Hour)
	})
}

// Section 6.1: that a name has no record of a type is this host's to say
// while the name is its own. What it was about to say of one that comes
// to be contested is not said: until it has asked again, the name may
// be another's.
func TestWhatANameHasNotIsNotSaidWhileItIsContested(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})
		settled(t, host, other, engine.Set{Records: append(service(), address(1, true))})

		// A type the host's name has not, asked for with what others may
		// say too: the answer waits (6).
		ask := func() {
			time.Sleep(time.Minute)
			other.drain()

			questions := []wire.Question{query(hostName(), wire.TypeTXT), query(typeName(), wire.TypePTR)}
			for _, message := range messages(t, asks(), questions) {
				if err := other.link(t, "en0").Multicast(message); err != nil {
					t.Fatal(err)
				}
			}

			synctest.Wait()
		}

		ask()

		said := other.next()
		if !said.Header.Response ||
			!slices.ContainsFunc(said.Answers, func(one wire.Record) bool { return reflect.DeepEqual(one, denial()) }) {
			t.Fatalf("not told the name has no such record: %+v", said.Message)
		}

		// Again, and before the answer goes another host says an address
		// under the name: nothing is said of the name until it has been
		// asked for three times.
		ask()
		other.answer(t, "en0", address(9, true))

		for index := range 3 {
			if probe := other.next(); probe.Header.Response {
				t.Fatalf("said of a contested name, before it was asked for a time %d: %+v", index+1, probe.Message)
			}
		}
	})
}

// And what another name of this host's has not is said all the same:
// that one is not contested.
func TestWhatANameHasNotIsSaidWhileAnotherIsContested(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})
		settled(t, host, other, engine.Set{Records: append(service(), address(1, true))})

		pantry := []string{"pantry", "local"}
		settled(t, host, other, engine.Set{Records: []wire.Record{
			{Name: pantry, Class: wire.ClassIN, TTL: 120, Flush: true, Data: wire.Text{Strings: []string{"shelf=2"}}},
		}})

		time.Sleep(time.Minute)
		other.drain()

		questions := []wire.Question{query(pantry, wire.TypeSRV), query(typeName(), wire.TypePTR)}
		for _, message := range messages(t, asks(), questions) {
			if err := other.link(t, "en0").Multicast(message); err != nil {
				t.Fatal(err)
			}
		}

		synctest.Wait()
		other.answer(t, "en0", address(9, true))

		want := wire.Record{
			Name: pantry, Class: wire.ClassIN, TTL: 120, Flush: true,
			Data: wire.NSEC{Next: pantry, Types: []uint16{wire.TypeTXT}},
		}

		// The first thing said, whenever the contested name is asked for.
		said := other.next()
		for !said.Header.Response {
			said = other.next()
		}

		if !reflect.DeepEqual(said.Answers, []wire.Record{want}) {
			t.Fatalf("not told the other name has no such record: %+v", said.Message)
		}
	})
}

// Section 8.1: a host that asks for a name this one holds is told so at
// once, and to it alone, however long ago the record was last said: it
// has 750 ms to learn of it. And all are told again, should it have
// been long enough (5.4); twice in a row, not sooner than 250 ms apart
// (6).
func TestANameIsDefended(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		third := join(t, &network, port("en0", lan, 3))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		settled(t, host, other, engine.Set{Records: []wire.Record{address(1, true)}})
		time.Sleep(time.Minute)
		third.drain()

		// Asking for an answer of its own: it gets one, and all are told,
		// the record having been said a minute ago.
		asked := time.Now()

		other.claim(t, true, address(9, false))
		third.next()

		for _, told := range []heard{other.next(), other.next(), third.next()} {
			if !told.at.Equal(asked) || !reflect.DeepEqual(told.Answers, []wire.Record{address(1, true)}) {
				t.Errorf("told %s later: %+v", told.at.Sub(asked), told.Answers)
			}
		}

		// Asking again at once: its own answer and no more, all having
		// just been told.
		other.claim(t, true, address(9, false))

		if told := other.next(); told.group || !told.at.Equal(asked) {
			t.Errorf("told %s later, to all %t", told.at.Sub(asked), told.group)
		}

		third.next()
		third.quiet(t, time.Minute)

		// Asking all, twice in a row: all are told twice, 250 ms apart,
		// where any other question would wait a second.
		asked = time.Now()

		for _, after := range []time.Duration{0, 250 * time.Millisecond} {
			other.claim(t, false, address(9, false))
			third.next()

			if told := third.next(); !told.group || told.at.Sub(asked) != after {
				t.Errorf("all told %s later", told.at.Sub(asked))
			}
		}

		// Asked of all, the name's holder answers all, and not the asker
		// alone as well.
		other.drain()

		time.Sleep(time.Minute)
		other.claim(t, false, address(9, false))

		if told := other.next(); !told.group {
			t.Error("an asker that did not ask for an answer of its own got one")
		}

		other.quiet(t, time.Minute)
	})
}

// What defends a name waits for nothing (section 6.3): a host that asks
// for two names in one message, one of them held here, is answered for
// that one at once, where the answer to any other question of several
// waits 20 to 120 ms; and at once too when it says its message goes on,
// where any other waits for the rest.
func TestADefenceWaitsForNothing(t *testing.T) {
	t.Parallel()

	for what, row := range map[string]struct{ alone, cut bool }{
		"asking all":                      {},
		"asking for an answer of its own": {alone: true},
		"saying there is more":            {cut: true},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				var network mdnstest.Network

				other := join(t, &network, port("en0", lan, 2))
				host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

				settled(t, host, other, engine.Set{Records: []wire.Record{address(1, true)}})
				time.Sleep(time.Minute)
				other.drain()

				message := wire.NewBuilder(nil, wire.Header{Truncated: row.cut}, wire.Options{})

				var failed error

				for _, name := range [][]string{hostName(), {"pantry", "local"}} {
					failed = errors.Join(failed, message.Question(
						wire.Question{Name: name, Type: wire.TypeANY, Class: wire.ClassIN, Unicast: row.alone},
					))
				}

				if err := errors.Join(
					failed, message.Authority(address(9, false)), message.Authority(named("pantry", 120)),
				); err != nil {
					t.Fatal(err)
				}

				asked := time.Now()

				if err := other.link(t, "en0").Multicast(message.Bytes()); err != nil {
					t.Fatal(err)
				}

				time.Sleep(time.Second)
				synctest.Wait()

				// To all, the record having been said a minute ago; and to
				// the asker alone as well when it asked for that.
				want := 1
				if row.alone {
					want = 2
				}

				if len(other.heard) != want {
					t.Errorf("answered %d times, want %d", len(other.heard), want)
				}

				for len(other.heard) > 0 {
					if told := <-other.heard; !told.at.Equal(asked) ||
						!reflect.DeepEqual(told.Answers, []wire.Record{address(1, true)}) {
						t.Errorf("told %s later, to all %t: %+v", told.at.Sub(asked), told.group, told.Answers)
					}
				}
			})
		})
	}
}

// A question that comes with a record that does not answer it, of
// another name or of another type, is no claim to the name it asks for
// (section 6): it is answered as any question is, to all once a second.
func TestARecordThatDoesNotAnswerIsNoClaim(t *testing.T) {
	t.Parallel()

	for what, proposed := range map[string]wire.Record{
		"of another name": named("pantry", 120),
		"of another type": {Name: hostName(), Class: wire.ClassIN, TTL: 120, Data: sized(1)},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				var network mdnstest.Network

				other := join(t, &network, port("en0", lan, 2))
				host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

				settled(t, host, other, engine.Set{Records: []wire.Record{address(1, true)}})
				time.Sleep(time.Minute)
				other.drain()

				message := wire.NewBuilder(nil, wire.Header{}, wire.Options{})
				if err := errors.Join(
					message.Question(wire.Question{Name: hostName(), Type: wire.TypeA, Class: wire.ClassIN}),
					message.Authority(proposed),
				); err != nil {
					t.Fatal(err)
				}

				if told := saidTo(
					t,
					other,
					message.Bytes(),
				); !reflect.DeepEqual(
					told,
					[]time.Duration{0, time.Second},
				) {
					t.Errorf("all told %v after the first question, want at once and a second later", told)
				}
			})
		})
	}
}

// A name is the same name in other letters: one asked for in capitals,
// with a record proposed in others, is defended as any is, four times
// in a second.
func TestANameClaimedInOtherLettersIsDefended(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		settled(t, host, other, engine.Set{Records: []wire.Record{address(1, true)}})
		time.Sleep(time.Minute)
		other.drain()

		theirs := address(9, false)
		theirs.Name = []string{"KITCHEN", "LOCAL"}

		message := wire.NewBuilder(nil, wire.Header{}, wire.Options{})
		if err := errors.Join(
			message.Question(
				wire.Question{Name: []string{"Kitchen", "Local"}, Type: wire.TypeANY, Class: wire.ClassIN},
			),
			message.Authority(theirs),
		); err != nil {
			t.Fatal(err)
		}

		if told, want := saidTo(t, other, message.Bytes()), []time.Duration{
			0, 250 * time.Millisecond, 500 * time.Millisecond, 750 * time.Millisecond,
		}; !reflect.DeepEqual(told, want) {
			t.Errorf("all told %v after the first question, want %v", told, want)
		}
	})
}

// What others may say too is no name to defend: asked for with a record
// proposed, it is answered as it is to any question, after 20 to 120 ms
// and once a second.
func TestARecordOthersMaySayIsNotDefended(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		settled(t, host, other, engine.Set{Records: []wire.Record{pointer("Kitchen", 4500)}})
		time.Sleep(time.Minute)
		other.drain()

		message := wire.NewBuilder(nil, wire.Header{}, wire.Options{})
		if err := errors.Join(
			message.Question(wire.Question{Name: typeName(), Type: wire.TypePTR, Class: wire.ClassIN}),
			message.Authority(pointer("Garden", 4500)),
		); err != nil {
			t.Fatal(err)
		}

		told := saidTo(t, other, message.Bytes())
		if len(told) != 2 || told[0] < 20*time.Millisecond || told[0] > 120*time.Millisecond ||
			told[1] != told[0]+time.Second {
			t.Errorf("all told %v after the first question, want after 20 to 120 ms and a second later", told)
		}
	})
}

// saidTo sends a neighbour's message four times, 250 ms apart, and is
// how long after the first each thing it then heard came.
func saidTo(t *testing.T, other *neighbour, message []byte) []time.Duration {
	t.Helper()

	asked := time.Now()

	for range 4 {
		if err := other.link(t, "en0").Multicast(message); err != nil {
			t.Fatal(err)
		}

		time.Sleep(250 * time.Millisecond)
	}

	time.Sleep(time.Minute)
	synctest.Wait()

	var told []time.Duration

	for len(other.heard) > 0 {
		told = append(told, (<-other.heard).at.Sub(asked))
	}

	return told
}

// A host's name is at other addresses on each link: each interface's
// own, said there and nowhere else (section 6.2), and said again when
// they change (8.4). On two interfaces of one wire, a host hears itself
// and is no one to lose its name to (14).
func TestAHostsAddresses(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("eth0", lan, 2), port("eth1", wifi, 12))
		machine := network.Host(port("en0", lan, 1), port("en1", wifi, 11), port("en2", lan, 21))
		host := open(t, engine.Config{Network: machine})

		only := func(_ transport.Interface, addr netip.Addr) bool {
			return addr != netip.MustParseAddr("192.0.2.66")
		}

		start := time.Now()

		// Within a second: an interface that hears another of the host's
		// ask for the name does not yield to it.
		if done := <-publish(
			t,
			host,
			engine.Set{Host: hostName(), Addresses: only},
		); done.err != nil ||
			done.at.Sub(start) > time.Second {
			t.Fatalf("published after %s: %v", done.at.Sub(start), done.err)
		}

		time.Sleep(4 * time.Second)

		// Said on each link: the addresses of the interfaces there, and
		// no other. Two of them are on one wire, and hear each other.
		said := map[string][]string{}

		for len(other.heard) > 0 {
			message := <-other.heard

			for _, record := range message.Answers {
				if data, ok := record.Data.(wire.Address); ok &&
					!slices.Contains(said[message.on], data.Addr.String()) {
					said[message.on] = append(said[message.on], data.Addr.String())
				}
			}
		}

		slices.Sort(said["eth0"])

		if want := map[string][]string{
			"eth0": {"192.0.2.1", "192.0.2.21"},
			"eth1": {"192.0.2.11"},
		}; !reflect.DeepEqual(
			said,
			want,
		) {
			t.Errorf("said %v, want %v", said, want)
		}

		// Other addresses on an interface: said there, at once, with no
		// asking; one that is not to be said is not. The address of the
		// other family comes with its own link, a moment after, and the
		// first, which was said that moment, is not said with it.
		changed := time.Now()

		machine.Plug(mdnstest.Port{Interface: "en1", Wire: wifi, Addrs: []netip.Prefix{
			netip.MustParsePrefix(
				"192.0.2.12/24",
			),
			netip.MustParsePrefix("192.0.2.66/24"),
			netip.MustParsePrefix("2001:db8::12/64"),
		}})

		ipv6 := unique(wire.Record{
			Name:  hostName(),
			Class: wire.ClassIN,
			TTL:   120,
			Data:  wire.Address{Addr: netip.MustParseAddr("2001:db8::12")},
		})

		for _, want := range []wire.Message{
			{Header: answers(), Answers: []wire.Record{address(12, true)}, Additionals: []wire.Record{denial()}},
			{Header: answers(), Answers: []wire.Record{ipv6}},
		} {
			if got := other.next(); got.on != "eth1" || !got.at.Equal(changed) ||
				!reflect.DeepEqual(got.Message, want) {
				t.Errorf("said on %s, %s later: %+v", got.on, got.at.Sub(changed), got.Message)
			}
		}
	})
}

// Addresses that change while the name is still asked for are not said
// before it is taken. And what another host says to this one alone was
// not said to all: it is still this host's to say (7.4).
func TestWhileANameIsAskedFor(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		machine := network.Host(port("en0", lan, 1))
		host := open(t, engine.Config{Network: machine})

		settled(t, host, other, engine.Set{Records: []wire.Record{pointer("Kitchen", 4500)}})

		publishing := publish(t, host, engine.Set{Host: hostName()})

		other.next()
		machine.Plug(port("en0", lan, 5))

		// Asked a question while it asks for its name: the answer it is
		// about to give is said to it alone by another, which it takes,
		// having just asked for answers of its own.
		other.ask(t, query(typeName(), wire.TypePTR))
		other.answerTo(t, netip.MustParseAddr("192.0.2.5"), pointer("Kitchen", 4500))

		if said := other.next(); !said.Header.Response ||
			!reflect.DeepEqual(said.Answers, []wire.Record{pointer("Kitchen", 4500)}) {
			t.Fatalf("answered with %+v", said.Message)
		}

		for range 2 {
			if probe := other.next(); probe.Header.Response ||
				!reflect.DeepEqual(probe.Authorities, []wire.Record{address(5, false)}) {
				t.Fatalf("not asked for with the address it now has: %+v", probe.Message)
			}
		}

		if said := other.next(); !said.Header.Response ||
			!reflect.DeepEqual(said.Answers, []wire.Record{address(5, true)}) {
			t.Errorf("said %+v", said.Message)
		}

		if done := <-publishing; done.err != nil {
			t.Error(done.err)
		}
	})
}

// An interface that comes up later is published on as the others were,
// when it is one of those chosen.
func TestALinkThatComesLater(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("eth0", lan, 2), port("eth1", wifi, 12))
		machine := network.Host()
		host := open(t, engine.Config{Network: machine})
		chosen := func(candidate transport.Interface) bool { return candidate.Name == "en1" }

		// With no link to say it on, a set is published at once.
		start := time.Now()

		done := <-publish(t, host, engine.Set{Records: []wire.Record{address(1, true)}, Interfaces: chosen})
		if done.err != nil || !done.at.Equal(start) {
			t.Fatalf("published after %s, %v", done.at.Sub(start), done.err)
		}

		machine.Plug(port("en0", lan, 1))
		machine.Plug(port("en1", wifi, 11))

		for index := range 4 {
			if said := other.next(); said.on != "eth1" || said.Header.Response != (index == 3) {
				t.Fatalf("message %d on %s: %+v", index, said.on, said.Message)
			}
		}

		// The link goes: nothing is said on it, and the set stands.
		machine.Unplug("en1")
		other.quiet(t, time.Hour)

		if done.Err() != nil {
			t.Errorf("ended with %v", done.Err())
		}
	})
}

// A set brought to more interfaces is published on those as it was on
// the first, and no one waits less for it; brought to fewer, it is said
// goodbye to on those it leaves.
func TestASetReachesOtherInterfaces(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("eth0", lan, 2), port("eth1", wifi, 12))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1), port("en1", wifi, 11))})
		set := settled(t, host, other, engine.Set{Records: []wire.Record{address(40, true)}, Interfaces: only("en0")})

		start := time.Now()
		said := set.Reach(nil)

		// Asked for three times where it was not, then said; and nothing
		// where it already was.
		for index := range 4 {
			if got := other.next(); got.on != "eth1" || got.Header.Response != (index == 3) {
				t.Fatalf("message %d on %s: %+v", index, got.on, got.Message)
			}

			// The Engine has done all it does on saying it.
			synctest.Wait()

			select {
			case <-said:
				if index < 3 {
					t.Fatalf("said to have reached with message %d, %s on", index, time.Since(start))
				}
			default:
				if index == 3 {
					t.Fatal("not said to have reached once it was said")
				}
			}
		}

		time.Sleep(4 * time.Second)
		other.drain()

		// To one alone: goodbye on the other, at once, and no more.
		<-set.Reach(only("en1"))

		got := other.next()
		if got.on != "eth0" || len(got.Answers) != 1 || got.Answers[0].TTL != 0 {
			t.Fatalf("on %s: %+v; want a goodbye on eth0", got.on, got.Message)
		}

		other.quiet(t, time.Hour)

		if set.Err() != nil {
			t.Errorf("ended with %v", set.Err())
		}
	})
}

// A set brought to a link where another host has its name ends, as one
// published there would not have been: everywhere.
func TestASetReachesALinkWhereItsNameIsTaken(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("eth0", lan, 2), port("eth1", wifi, 12))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1), port("en1", wifi, 11))})
		set := settled(t, host, other, engine.Set{Records: []wire.Record{address(40, true)}, Interfaces: only("en0")})

		said := set.Reach(nil)

		// The name is asked for, and another host says it has it.
		if got := other.next(); got.on != "eth1" || got.Header.Response {
			t.Fatalf("on %s: %+v; want the name asked for on eth1", got.on, got.Message)
		}

		other.answer(t, "eth1", address(9, true))

		<-said

		if err := set.Err(); !errors.Is(err, engine.ErrConflict) {
			t.Errorf("ended with %v, want ErrConflict", err)
		}

		// And one that has ended reaches nothing.
		<-set.Reach(only("en0"))

		if err := set.Err(); !errors.Is(err, engine.ErrConflict) {
			t.Errorf("brought elsewhere once ended, it ended with %v", err)
		}
	})
}

// A set taken back from a link before it was said there: what waited
// for that waits no more, and nothing more is heard of it on the link.
func TestASetLeavesALinkItWasReaching(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("eth0", lan, 2), port("eth1", wifi, 12))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1), port("en1", wifi, 11))})
		set := settled(t, host, other, engine.Set{Records: []wire.Record{address(40, true)}, Interfaces: only("en0")})

		said := set.Reach(nil)

		if got := other.next(); got.on != "eth1" || got.Header.Response {
			t.Fatalf("on %s: %+v; want the name asked for on eth1", got.on, got.Message)
		}

		<-set.Reach(only("en0"))
		<-said

		other.quiet(t, time.Hour)

		if set.Err() != nil {
			t.Errorf("ended with %v", set.Err())
		}
	})
}

// A set whose records change while it is brought to other interfaces:
// both are done, in whichever order.
func TestASetChangesAsItReaches(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("eth0", lan, 2), port("eth1", wifi, 12))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1), port("en1", wifi, 11))})
		set := settled(t, host, other, engine.Set{Records: []wire.Record{address(40, true)}, Interfaces: only("en0")})

		changed := make(chan error, 1)

		go func() { changed <- set.Update([]wire.Record{address(41, true)}) }()

		<-set.Reach(nil)

		if err := <-changed; err != nil {
			t.Fatal(err)
		}

		time.Sleep(10 * time.Second)
		synctest.Wait()

		// The last word on each link is the record as it now is.
		last := map[string]wire.Record{}

		for len(other.heard) > 0 {
			if got := <-other.heard; got.Header.Response && len(got.Answers) > 0 {
				last[got.on] = got.Answers[len(got.Answers)-1]
			}
		}

		for _, on := range []string{"eth0", "eth1"} {
			if got, want := last[on], address(41, true); got.TTL == 0 || got.Data != want.Data {
				t.Errorf("on %s, said last: %+v", on, got)
			}
		}
	})
}

// announced is how many times each record was said to all, as an
// answer, in what a neighbour heard since it was last looked at; and
// how many times it was taken back.
func (n *neighbour) announced() map[string]int {
	synctest.Wait()

	counts := map[string]int{}

	for _, message := range n.all() {
		for _, answer := range message.Answers {
			what := fmt.Sprintf("%d %v", answer.Type(), answer.Data)
			if answer.TTL == 0 {
				what = "goodbye " + what
			}

			counts[what]++
		}
	}

	return counts
}

// Section 8.4: what changes is announced, three times, and nothing
// else is: not the records that stay as they were, nor what another set
// says already; and each still three times when another change comes
// before the third, or when it was said as it was a moment before.
func TestOnlyWhatChangedIsAnnounced(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		machine := network.Host(port("en0", lan, 1))
		host := open(t, engine.Config{Network: machine})
		publication := settled(t, host, other, engine.Set{Records: service(), Host: hostName()})

		text := func(value string) wire.Record {
			changed := service()[2]
			changed.Data = wire.Text{Strings: []string{value}}

			return changed
		}

		what := func(record wire.Record) string { return fmt.Sprintf("%d %v", record.Type(), record.Data) }

		// One record of four.
		if err := publication.Update([]wire.Record{service()[0], service()[1], text("path=/new")}); err != nil {
			t.Fatal(err)
		}

		time.Sleep(10 * time.Second)

		if said := other.announced(); !reflect.DeepEqual(said, map[string]int{what(text("path=/new")): 3}) {
			t.Errorf("after one record changed, said %v", said)
		}

		// A record that says the same for another time.
		if err := publication.Update(
			[]wire.Record{pointer("Kitchen", 120), service()[1], text("path=/new")},
		); err != nil {
			t.Fatal(err)
		}

		time.Sleep(10 * time.Second)

		if said := other.announced(); !reflect.DeepEqual(said, map[string]int{what(pointer("Kitchen", 120)): 3}) {
			t.Errorf("after a record's life changed, said %v", said)
		}

		// A record, and before it is said a second time an address of
		// the host: the address is said with the one the host had, which
		// is of its name and type.
		if err := publication.Update(
			[]wire.Record{pointer("Kitchen", 120), service()[1], text("path=/last")},
		); err != nil {
			t.Fatal(err)
		}

		time.Sleep(300 * time.Millisecond)

		machine.Plug(mdnstest.Port{Interface: "en0", Wire: lan, Addrs: []netip.Prefix{
			netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("192.0.2.3/24"),
		}})

		time.Sleep(10 * time.Second)

		if said := other.announced(); !reflect.DeepEqual(said, map[string]int{
			what(text("path=/last")): 3, what(address(1, true)): 3, what(address(3, true)): 3,
		}) {
			t.Errorf("after a record and then an address changed, said %v", said)
		}

		// An address goes, and another of its family stays: the one that
		// stays is said, which has the other forgotten, and nothing is
		// taken back.
		machine.Plug(port("en0", lan, 1))
		time.Sleep(10 * time.Second)

		if said := other.announced(); !reflect.DeepEqual(said, map[string]int{what(address(1, true)): 3}) {
			t.Errorf("after one address of two went, said %v", said)
		}

		// A record said in an answer, and half a second later its life
		// changes: what was heard was not what it now says.
		other.ask(t, query(typeName(), wire.TypePTR))
		time.Sleep(500 * time.Millisecond)

		if said := other.announced(); !reflect.DeepEqual(said, map[string]int{what(pointer("Kitchen", 120)): 1}) {
			t.Fatalf("asked for the type, told %v", said)
		}

		if err := publication.Update(
			[]wire.Record{pointer("Kitchen", 240), service()[1], text("path=/last")},
		); err != nil {
			t.Fatal(err)
		}

		time.Sleep(10 * time.Second)

		if said := other.announced(); !reflect.DeepEqual(said, map[string]int{what(pointer("Kitchen", 240)): 3}) {
			t.Errorf("after a record just said changed its life, said %v", said)
		}

		// Another set with a record this one says already, and one of
		// its own: its own is said.
		if done := <-publish(
			t,
			host,
			engine.Set{Records: []wire.Record{pointer("Kitchen", 240), pointer("Shed", 4500)}},
		); done.err != nil {
			t.Fatal(done.err)
		}

		time.Sleep(10 * time.Second)

		if said := other.announced(); !reflect.DeepEqual(said, map[string]int{what(pointer("Shed", 4500)): 3}) {
			t.Errorf("after another set with a record already said, said %v", said)
		}

		// A set drops one of two records of a name and a type that are
		// its alone: as for the address, the one that stays is said and
		// nothing is taken back.
		at := func(port uint16) wire.Record {
			return wire.Record{
				Name: []string{"Shed", "_http", "_tcp", "local"}, Class: wire.ClassIN, TTL: 120, Flush: true,
				Data: wire.Service{Port: port, Target: hostName()},
			}
		}

		shed := settled(t, host, other, engine.Set{Records: []wire.Record{at(8080), at(9090)}})

		if err := shed.Update([]wire.Record{at(9090)}); err != nil {
			t.Fatal(err)
		}

		time.Sleep(10 * time.Second)

		if said := other.announced(); !reflect.DeepEqual(said, map[string]int{what(at(9090)): 3}) {
			t.Errorf("after a set dropped one record of two, said %v", said)
		}
	})
}

// Section 8.4: records that change are said again, without asking for
// their names again; what others may say too is said goodbye to first;
// and not more than ten times a minute.
func TestRecordsChange(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})
		publication := settled(t, host, other, engine.Set{Records: service()})

		text := func(value string) wire.Record {
			return wire.Record{
				Name:  instanceName(),
				Class: wire.ClassIN,
				TTL:   4500,
				Flush: true,
				Data:  wire.Text{Strings: []string{value}},
			}
		}

		changed := []wire.Record{pointer("Kitchen", 4500), service()[1], text("path=/new")}

		began := time.Now()

		if err := publication.Update(changed); err != nil {
			t.Fatal(err)
		}

		if said := other.next(); !said.at.Equal(began) || !reflect.DeepEqual(said.Answers, changed[2:]) {
			t.Errorf("said %s later: %+v", said.at.Sub(began), said.Answers)
		}

		// Twice more in a row: said once, six seconds after the first,
		// as they then stand; with a goodbye, at once, for what others
		// may say too and is no more.
		last := []wire.Record{service()[1], text("path=/last")}

		for _, next := range [][]wire.Record{{service()[1], text("path=/between")}, last} {
			if err := publication.Update(next); err != nil {
				t.Fatal(err)
			}
		}

		if said := other.next(); !said.at.Equal(began) ||
			!reflect.DeepEqual(said.Answers, []wire.Record{pointer("Kitchen", 0)}) {
			t.Errorf("said goodbye %s later with %+v", said.at.Sub(began), said.Answers)
		}

		for range 2 {
			other.next()
		}

		if said := other.next(); said.at.Sub(began) != 6*time.Second || !reflect.DeepEqual(said.Answers, last[1:]) {
			t.Errorf("said %s later: %+v", said.at.Sub(began), said.Answers)
		}

		// A name that was not asked for cannot be slipped in; nor a
		// record that cannot be said.
		other.drain()

		for what, refused := range map[string][]wire.Record{
			"a name not asked for": {address(1, true)},
			"a record of no data":  {{Name: instanceName(), TTL: 1}},
			"nothing":              nil,
		} {
			if err := publication.Update(refused); !errors.Is(err, engine.ErrInvalid) {
				t.Errorf("%s: %v", what, err)
			}
		}

		_ = publication.Close()

		if err := publication.Update(last); !errors.Is(err, engine.ErrClosed) {
			t.Errorf("changing what is withdrawn: %v", err)
		}
	})
}

// What a host answers for answers its own questions; and a Publish that
// is given up says nothing.
func TestWhatIsPublishedIsKnown(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})
		asking := ask(t, host, engine.Question{Name: hostName(), Type: wire.TypeANY})

		asking.nothing(t)

		// Known when the name is taken, and not while it is asked for.
		taken := <-publish(t, host, engine.Set{Records: []wire.Record{address(1, true)}})
		publication := taken.Publication

		found := asking.next(t, engine.Found)
		if !found.at.Equal(taken.at) || !reflect.DeepEqual(found.answer.Record, address(1, true)) ||
			names(found.answer.Interfaces) != "en0 " {
			t.Errorf("found %+v, %s before it was published", found.answer, taken.at.Sub(found.at))
		}

		time.Sleep(4 * time.Second)

		_ = publication.Close()

		asking.next(t, engine.Lost)
		asking.nothing(t)
		asking.stop()
		other.drain()

		// Given up while the name is asked for.
		ctx, stop := context.WithCancel(t.Context())
		done := make(chan error, 1)

		go func() {
			_, err := host.Publish(ctx, engine.Set{Records: []wire.Record{address(1, true), pointer("Kitchen", 4500)}})
			done <- err
		}()

		for len(other.heard) == 0 {
			time.Sleep(10 * time.Millisecond)
		}

		other.drain()
		stop()

		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("a Publish given up: %v", err)
		}

		other.quiet(t, time.Hour)

		for what, refused := range map[string]engine.Set{
			"nothing":              {},
			"a record with no TTL": {Records: []wire.Record{{Name: hostName(), Data: wire.Text{}}}},
			"a record of no name":  {Records: []wire.Record{{TTL: 1, Data: wire.Text{}}}},
			"a host of no name":    {Host: []string{}},
			"a host of a bad name": {Host: []string{""}},
		} {
			if _, err := host.Publish(t.Context(), refused); !errors.Is(err, engine.ErrInvalid) {
				t.Errorf("%s: %v", what, err)
			}
		}
	})
}

// What comes from another port than 5353 is not Multicast DNS: an
// answer from there is not taken (section 6), and a question from there
// is not one that others answer to all, so it does not stand for this
// host's own (7.3).
func TestWhatComesFromAnotherPort(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		resolver := network.Host(port("en0", lan, 7))
		asking := ask(t, open(t, engine.Config{Network: network.Host(port("en0", lan, 1))}), browse())

		socket, err := resolver.Socket(netip.MustParseAddrPort("192.0.2.7:49152"))
		if err != nil {
			t.Fatal(err)
		}

		defer func() { _ = socket.Close() }()

		first := other.next()

		for _, message := range messages(t, answers(), nil, pointer("Kitchen", 4500)) {
			if err = socket.Multicast(message); err != nil {
				t.Fatal(err)
			}
		}

		other.next()
		asking.nothing(t)

		time.Sleep(500 * time.Millisecond)

		for _, message := range messages(t, asks(), []wire.Question{query(typeName(), wire.TypePTR)}) {
			if err = socket.Multicast(message); err != nil {
				t.Fatal(err)
			}
		}

		other.next()

		if again := other.next(); again.at.Sub(first.at) != time.Second {
			t.Errorf("asked again %s after the first", again.at.Sub(first.at))
		}
	})
}

// types is the record that lists the type of the services: one that
// every service of the type says (RFC 6763 section 9).
func types() wire.Record {
	return wire.Record{
		Name: []string{"_services", "_dns-sd", "_udp", "local"}, Class: wire.ClassIN, TTL: 4500,
		Data: wire.Pointer{Kind: wire.TypePTR, Target: typeName()},
	}
}

// pointed is how often each pointer was said in what a neighbour heard
// in the ten seconds that follow, by the first label of what it points
// to, and with what life.
func pointed(other *neighbour) map[string][]uint32 {
	time.Sleep(10 * time.Second)
	synctest.Wait()

	lives := map[string][]uint32{}

	for len(other.heard) > 0 {
		for _, answer := range (<-other.heard).Answers {
			if target, ok := answer.Data.(wire.Pointer); ok {
				lives[target.Target[0]] = append(lives[target.Target[0]], answer.TTL)
			}
		}
	}

	return lives
}

// A record others may say too that two sets hold is one record on a
// link: a question for it is answered with it once, and it is said
// goodbye to when the last of the sets that have it is withdrawn, not
// the first. Two services of one type hold such a record, the one that
// lists their type (RFC 6763 section 9).
func TestARecordTwoSetsSayIsOneRecord(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		types := types()

		kitchen := settled(t, host, other, engine.Set{Records: []wire.Record{types, pointer("Kitchen", 4500)}})
		garden := settled(t, host, other, engine.Set{Records: []wire.Record{types, pointer("Garden", 4500)}})

		time.Sleep(time.Minute)
		other.drain()

		said := func() map[string][]uint32 { return pointed(other) }

		other.ask(t, query(types.Name, wire.TypePTR))

		if got := said(); !reflect.DeepEqual(got, map[string][]uint32{"_http": {4500}}) {
			t.Errorf("asked for the types, told %v; want the one type, once", got)
		}

		// And to the asker alone, which is said without the link's own
		// look at what it is about to say.
		alone := query(types.Name, wire.TypePTR)
		alone.Unicast = true
		other.ask(t, alone)

		if got := said(); !reflect.DeepEqual(got, map[string][]uint32{"_http": {4500}}) {
			t.Errorf("asked for the types, for an answer of its own, told %v; want the one type, once", got)
		}

		time.Sleep(time.Minute)

		// Withdrawn while a question for the type has yet to be answered:
		// the set that still has the record answers it.
		other.ask(t, query(types.Name, wire.TypePTR))
		synctest.Wait()

		if err := kitchen.Close(); err != nil {
			t.Fatal(err)
		}

		if got := said(); !reflect.DeepEqual(got, map[string][]uint32{"Kitchen": {0}, "_http": {4500}}) {
			t.Errorf("one of the two withdrawn, told %v; want goodbye for its instance alone, and the type", got)
		}

		time.Sleep(time.Minute)
		other.ask(t, query(types.Name, wire.TypePTR))

		if got := said(); !reflect.DeepEqual(got, map[string][]uint32{"_http": {4500}}) {
			t.Errorf("asked for the types after one was withdrawn, told %v; want the type still", got)
		}

		time.Sleep(time.Minute)

		if err := garden.Close(); err != nil {
			t.Fatal(err)
		}

		if got := said(); !reflect.DeepEqual(got, map[string][]uint32{"Garden": {0}, "_http": {0}}) {
			t.Errorf("the last withdrawn, told %v; want goodbye for its instance and for the type", got)
		}
	})
}

// The set that drops such a record while another has it takes nothing
// back, and the other, withdrawn after, takes it back.
func TestARecordOneSetDropsIsStillTheOthers(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		kitchen := settled(t, host, other, engine.Set{Records: []wire.Record{types(), pointer("Kitchen", 4500)}})
		garden := settled(t, host, other, engine.Set{Records: []wire.Record{types(), pointer("Garden", 4500)}})

		time.Sleep(time.Minute)
		other.drain()

		if err := garden.Update([]wire.Record{pointer("Garden", 4500)}); err != nil {
			t.Fatal(err)
		}

		if got := pointed(other); len(got) != 0 {
			t.Errorf(
				"one of the two no longer says the type, told %v; want nothing: what it still says is as it was",
				got,
			)
		}

		time.Sleep(time.Minute)
		other.ask(t, query(types().Name, wire.TypePTR))

		if got := pointed(other); !reflect.DeepEqual(got, map[string][]uint32{"_http": {4500}}) {
			t.Errorf("asked for the types, told %v; want the type the other set still says", got)
		}

		time.Sleep(time.Minute)

		if err := kitchen.Close(); err != nil {
			t.Fatal(err)
		}

		if got := pointed(other); !reflect.DeepEqual(got, map[string][]uint32{"Kitchen": {0}, "_http": {0}}) {
			t.Errorf("the last to say the type withdrawn, told %v; want goodbye for its instance and the type", got)
		}
	})
}

// A set may be the last to have a record it never said: one that
// another set said, since gone, while this one was still asking for its
// name. The record is taken back when that set ends, however it ends,
// or drops it.
func TestARecordAnotherSetSaidIsTakenBackByTheLast(t *testing.T) {
	t.Parallel()

	// named is a service's records with one that is its own, which is
	// asked for before any of them is said.
	named := func(instance string) []wire.Record {
		return []wire.Record{
			types(), pointer(instance, 4500),
			{
				Name: []string{instance, "_http", "_tcp", "local"}, Class: wire.ClassIN, TTL: 4500, Flush: true,
				Data: wire.Text{Strings: []string{"path=/"}},
			},
		}
	}

	// asking is a host on which Kitchen is said and Garden published a
	// moment ago, its name still asked for.
	asking := func(t *testing.T) (*neighbour, *engine.Engine, *engine.Publication, context.CancelFunc, <-chan error) {
		t.Helper()

		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})
		kitchen := settled(t, host, other, engine.Set{Records: []wire.Record{types(), pointer("Kitchen", 4500)}})

		time.Sleep(time.Minute)
		other.drain()

		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)

		ended := make(chan error, 1)

		go func() {
			_, err := host.Publish(ctx, engine.Set{Records: named("Garden")})
			ended <- err
		}()

		time.Sleep(300 * time.Millisecond)
		synctest.Wait()

		select {
		case err := <-ended:
			t.Fatalf("Garden is no longer asking for its name: %v", err)
		default:
		}

		return other, host, kitchen, cancel, ended
	}

	t.Run("the Engine closed", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			other, host, _, _, ended := asking(t)

			if err := host.Close(); err != nil {
				t.Fatal(err)
			}

			if err := <-ended; !errors.Is(err, engine.ErrClosed) {
				t.Errorf("Publish on an Engine closed meanwhile: %v", err)
			}

			if got := pointed(other); !reflect.DeepEqual(got, map[string][]uint32{"Kitchen": {0}, "_http": {0}}) {
				t.Errorf("told %v; want goodbye for the instance that was said, and for the type", got)
			}
		})
	})

	t.Run("the set given up", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			other, _, kitchen, cancel, ended := asking(t)

			if err := kitchen.Close(); err != nil {
				t.Fatal(err)
			}

			cancel()

			if err := <-ended; !errors.Is(err, context.Canceled) {
				t.Errorf("Publish given up: %v", err)
			}

			if got := pointed(other); !reflect.DeepEqual(got, map[string][]uint32{"Kitchen": {0}, "_http": {0}}) {
				t.Errorf("told %v; want goodbye for what was said, the type once, and for nothing else", got)
			}
		})
	})

	t.Run("its name another host's", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			other, _, kitchen, _, ended := asking(t)

			if err := kitchen.Close(); err != nil {
				t.Fatal(err)
			}

			other.drain()

			theirs := named("Garden")[2]
			theirs.Data = wire.Text{Strings: []string{"path=/theirs"}}
			other.answer(t, "en0", theirs)

			if err := <-ended; !errors.Is(err, engine.ErrConflict) {
				t.Errorf("Publish of a name another host has: %v", err)
			}

			if got := pointed(other); !reflect.DeepEqual(got, map[string][]uint32{"_http": {0}}) {
				t.Errorf("told %v; want goodbye for the type, and for nothing that was never said", got)
			}
		})
	})

	t.Run("the record dropped", func(t *testing.T) {
		t.Parallel()

		synctest.Test(t, func(t *testing.T) {
			var network mdnstest.Network

			other := join(t, &network, port("en0", lan, 2))
			host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})
			garden := settled(t, host, other, engine.Set{Records: named("Garden")})

			time.Sleep(time.Minute)
			other.drain()

			// Its name is said by another host: it asks for it again, and
			// is not answered for meanwhile.
			theirs := named("Garden")[2]
			theirs.Data = wire.Text{Strings: []string{"path=/theirs"}}
			other.answer(t, "en0", theirs)
			synctest.Wait()

			if err := garden.Update(named("Garden")[1:]); err != nil {
				t.Fatal(err)
			}

			if got := pointed(other)["_http"]; !reflect.DeepEqual(got, []uint32{0}) {
				t.Errorf("the type dropped while the name is asked for again: the type said %v, want goodbye", got)
			}
		})
	})
}

// What is taken back when a set ends is what was said of it, to anyone
// and in any part of an answer: not a record that was changed and has
// yet to be said, and a record that was only said along with another.
func TestWhatIsTakenBackIsWhatWasSaid(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})
		kitchen := settled(t, host, other, engine.Set{Records: service()})

		time.Sleep(time.Minute)

		// Said at once, and what comes in the six seconds after waits.
		if err := kitchen.Update(service()); err != nil {
			t.Fatal(err)
		}

		time.Sleep(4 * time.Second)

		moved := service()
		moved[1].Data = wire.Service{Port: 9090, Target: hostName()}

		if err := kitchen.Update(append(moved, types())); err != nil {
			t.Fatal(err)
		}

		other.drain()

		// goodbyes is the records said with no life left in what the
		// neighbour has heard since, and said is the others.
		heard := func() (said, goodbyes []string) {
			synctest.Wait()

			for len(other.heard) > 0 {
				message := <-other.heard

				for _, record := range slices.Concat(message.Answers, message.Additionals) {
					var what string

					switch data := record.Data.(type) {
					case wire.Pointer:
						what = "the pointer to " + data.Target[0]
					case wire.Service:
						what = "the service at " + strconv.Itoa(int(data.Port))
					case wire.Text:
						what = "the text"
					default:
						continue
					}

					if record.TTL == 0 {
						goodbyes = append(goodbyes, what)
					} else {
						said = append(said, what)
					}
				}
			}

			slices.Sort(said)
			slices.Sort(goodbyes)

			return said, goodbyes
		}

		// The service as it now is goes with the pointer to it.
		other.ask(t, query(typeName(), wire.TypePTR))
		time.Sleep(time.Second)

		want := []string{"the pointer to Kitchen", "the service at 9090", "the text"}
		if said, goodbyes := heard(); !slices.Equal(said, want) || goodbyes != nil {
			t.Fatalf("asked for the type, told %v and goodbye for %v; want %v", said, goodbyes, want)
		}

		// The type's record was never said: dropped, nothing is taken
		// back.
		if err := kitchen.Update(moved); err != nil {
			t.Fatal(err)
		}

		if said, goodbyes := heard(); said != nil || goodbyes != nil {
			t.Errorf("a record dropped before it was said: told %v and goodbye for %v", said, goodbyes)
		}

		if err := kitchen.Update(append(moved, types())); err != nil {
			t.Fatal(err)
		}

		if err := kitchen.Close(); err != nil {
			t.Fatal(err)
		}

		if said, goodbyes := heard(); said != nil || !slices.Equal(goodbyes, want) {
			t.Errorf("withdrawn, told %v and goodbye for %v; want goodbye for %v", said, goodbyes, want)
		}
	})
}
