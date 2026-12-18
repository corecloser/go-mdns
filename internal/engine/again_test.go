package engine_test

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"go.farcloser.world/mdns/internal/engine"
	"go.farcloser.world/mdns/internal/wire"
	"go.farcloser.world/mdns/mdnstest"
)

// all is what a neighbour has heard said to all, that has not been
// taken yet.
func (n *neighbour) all() []heard {
	var said []heard

	for len(n.heard) > 0 {
		if got := <-n.heard; got.group && got.Header.Response {
			said = append(said, got)
		}
	}

	return said
}

// twice is the records said to all twice within a second on one link,
// asked for or along with another, which RFC 6762 section 6 forbids.
func twice(said []heard) []string {
	var (
		found []string
		last  = map[string]time.Time{}
	)

	for _, message := range said {
		for _, record := range slices.Concat(message.Answers, message.Additionals) {
			if record.TTL == 0 {
				continue
			}

			key := fmt.Sprintf("on %s: %v, type %d, %+v", message.on, record.Name, record.Type(), record.Data)

			if before, heard := last[key]; heard && message.at.Sub(before) < time.Second {
				found = append(found, fmt.Sprintf("%s, %s apart", key, message.at.Sub(before)))
			}

			last[key] = message.at
		}
	}

	return found
}

// A set that changes half a second after it was said: what changed is
// said at once (RFC 6762 section 8.4), and what did not was said half a
// second ago, and is not said again before a second has passed (6).
func TestASetChangedJustAfterItWasSaid(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		done := <-publish(t, host, engine.Set{Records: service()})
		if done.err != nil {
			t.Fatal(done.err)
		}

		time.Sleep(500 * time.Millisecond)

		changed := service()
		changed[2].Data = wire.Text{Strings: []string{"path=/new"}}

		if err := done.Update(changed); err != nil {
			t.Fatal(err)
		}

		// What did not change was not said when the set was said again,
		// and is not taken for said then: asked for, it is answered a
		// second after it was said, not a second after the set was.
		time.Sleep(100 * time.Millisecond)
		other.ask(t, query(instanceName(), wire.TypeSRV))

		time.Sleep(10 * time.Second)
		synctest.Wait()

		said := other.all()

		if found := twice(said); len(found) > 0 {
			t.Errorf("said to all twice within a second: %v", found)
		}

		// When each record was said, from when the set was published.
		var text, service []time.Duration

		for _, message := range said {
			for _, record := range message.Answers {
				switch {
				case reflect.DeepEqual(record, changed[2]):
					text = append(text, message.at.Sub(done.at))
				case reflect.DeepEqual(record, changed[1]):
					service = append(service, message.at.Sub(done.at))
				}
			}
		}

		const half = 500 * time.Millisecond

		if want := []time.Duration{half, half + time.Second, half + 3*time.Second}; !reflect.DeepEqual(text, want) {
			t.Errorf("what changed was said %v after the set was published, want %v", text, want)
		}

		if want := []time.Duration{0, time.Second, half + 3*time.Second}; !reflect.DeepEqual(service, want) {
			t.Errorf("what did not change was said %v after the set was published, want %v", service, want)
		}
	})
}

// A host that gains a second address half a second after it said the
// first: the two are one set, this host's alone, and the first said a
// moment ago is said again with the second. Left out, its hearers
// would forget it a second after they heard the second (RFC 6762
// section 10.2).
func TestASecondAddressJustAfterTheFirstWasSaid(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		machine := network.Host(port("en0", lan, 1))
		host := open(t, engine.Config{Network: machine})

		if done := <-publish(t, host, engine.Set{Host: hostName()}); done.err != nil {
			t.Fatal(done.err)
		}

		time.Sleep(500 * time.Millisecond)
		other.drain()

		changed := time.Now()

		machine.Plug(mdnstest.Port{Interface: "en0", Wire: lan, Addrs: []netip.Prefix{
			netip.MustParsePrefix("192.0.2.1/24"),
			netip.MustParsePrefix("192.0.2.5/24"),
		}})

		time.Sleep(10 * time.Second)
		synctest.Wait()

		var said []time.Duration

		for _, message := range other.all() {
			var addresses []string

			for _, record := range message.Answers {
				if data, ok := record.Data.(wire.Address); ok {
					addresses = append(addresses, data.Addr.String())
				}
			}

			if len(addresses) == 0 {
				continue
			}

			slices.Sort(addresses)

			if want := []string{"192.0.2.1", "192.0.2.5"}; !reflect.DeepEqual(addresses, want) {
				t.Errorf("%s after the second address came, said %v, want %v", message.at.Sub(changed), addresses, want)
			}

			said = append(said, message.at.Sub(changed))
		}

		if want := []time.Duration{0, time.Second, 3 * time.Second}; !reflect.DeepEqual(said, want) {
			t.Errorf("the addresses were said %v after the second came, want %v", said, want)
		}
	})
}

// A record that is to be answered while its name is asked for again is
// not answered then, and is not taken for said: when the name is kept,
// the set is said without it only if it was said within the second.
func TestToBeAnsweredWhileItsNameIsAskedForAgain(t *testing.T) {
	t.Parallel()

	theirs := service()[2]
	theirs.Data = wire.Text{Strings: []string{"path=/theirs"}}

	// How long the name is asked for again, after another said something
	// else of it, is drawn: the answer falls due before the name is kept
	// in some rounds and after in others.
	for range 40 {
		synctest.Test(t, func(t *testing.T) {
			var network mdnstest.Network

			other := join(t, &network, port("en0", lan, 2))
			host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

			done := <-publish(t, host, engine.Set{Records: service()[1:]})
			if done.err != nil {
				t.Fatal(done.err)
			}

			time.Sleep(3100 * time.Millisecond)
			other.ask(t, query(instanceName(), wire.TypeTXT))
			time.Sleep(100 * time.Millisecond)
			other.answer(t, "en0", theirs)

			time.Sleep(10 * time.Second)
			synctest.Wait()

			var text time.Time

			for _, message := range other.all() {
				kinds := map[uint16]bool{}
				for _, record := range message.Answers {
					kinds[record.Type()] = true
				}

				if kinds[wire.TypeTXT] {
					text = message.at
				}

				if kinds[wire.TypeSRV] && !kinds[wire.TypeTXT] && message.at.Sub(text) >= time.Second {
					t.Errorf(
						"the set was said %s after it was published without the record asked for, said %s before",
						message.at.Sub(done.at), message.at.Sub(text),
					)
				}
			}
		})
	}
}

// A record that is asked for and answered to all between the second
// time it is said and the third is not said the third time, when that
// is less than a second after the answer: the answer was the third. And
// asked for again before then, it is answered a second after it was.
func TestAnsweredJustBeforeItIsSaidAgain(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		done := <-publish(t, host, engine.Set{Records: service()[1:]})
		if done.err != nil {
			t.Fatal(done.err)
		}

		time.Sleep(2400 * time.Millisecond)
		other.ask(t, query(instanceName(), wire.TypeTXT))
		time.Sleep(200 * time.Millisecond)
		other.ask(t, query(instanceName(), wire.TypeTXT))

		time.Sleep(10 * time.Second)
		synctest.Wait()

		said := other.all()

		if found := twice(said); len(found) > 0 {
			t.Errorf("said to all twice within a second: %v", found)
		}

		var text []time.Duration

		for _, message := range said {
			for _, record := range message.Answers {
				if record.Type() == wire.TypeTXT {
					text = append(text, message.at.Sub(done.at))
				}
			}
		}

		if want := []time.Duration{
			0, time.Second, 2400 * time.Millisecond, 3400 * time.Millisecond,
		}; !reflect.DeepEqual(text, want) {
			t.Errorf("the record asked for was said %v after the set was published, want %v", text, want)
		}
	})
}

// A record that is asked for between the first time it is said and the
// second is answered a second after the first, which is when it is said
// again: it is said once then, not twice.
func TestAskedForBetweenTwoSayings(t *testing.T) {
	t.Parallel()

	record := wire.Record{
		Name: instanceName(), Class: wire.ClassIN, TTL: 120, Flush: true,
		Data: wire.Text{Strings: []string{"path=/"}},
	}

	// Which of the answer and the saying comes first at that instant is
	// not said, and the one order in which the record went twice is rare:
	// one round may miss what five hundred do not.
	for range 500 {
		synctest.Test(t, func(t *testing.T) {
			var network mdnstest.Network

			other := join(t, &network, port("eth0", lan, 2), port("eth1", wifi, 12))
			host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1), port("en1", wifi, 11))})

			if done := <-publish(t, host, engine.Set{Records: []wire.Record{record}}); done.err != nil {
				t.Fatal(done.err)
			}

			// Asked on the link it was said on last.
			first := other.all()
			later := first[len(first)-1].on

			time.Sleep(100 * time.Millisecond)

			for _, message := range messages(t, asks(), []wire.Question{query(instanceName(), wire.TypeTXT)}) {
				if err := other.link(t, later).Multicast(message); err != nil {
					t.Fatal(err)
				}
			}

			time.Sleep(10 * time.Second)
			synctest.Wait()

			said := slices.Concat(first, other.all())

			if found := twice(said); len(found) > 0 {
				t.Errorf("said to all twice within a second: %v", found)
			}

			times := map[string]int{}
			for _, message := range said {
				times[message.on] += len(message.Answers)
			}

			if want := map[string]int{"eth0": 3, "eth1": 3}; !reflect.DeepEqual(times, want) {
				t.Errorf("said %v times, want %v: three times on each link, the answer being one of them", times, want)
			}
		})
	}
}

// What goes along with an answer to all is said to all: asked for a
// moment later, it is answered a second after it went along (RFC 6762
// section 6).
func TestWhatWentAlongWasSaid(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		settled(t, host, other, engine.Set{Records: append(service(), address(1, true))})

		// The type: its instance's records and its host's address go along.
		other.ask(t, query(typeName(), wire.TypePTR))

		along := other.next()
		if len(along.Additionals) != 4 {
			t.Fatalf("with the type went %+v, want the four records that go with it", along.Additionals)
		}

		other.ask(t, query(instanceName(), wire.TypeSRV))

		time.Sleep(10 * time.Second)
		synctest.Wait()

		said := other.all()

		if found := twice(append([]heard{along}, said...)); len(found) > 0 {
			t.Errorf("said to all twice within a second: %v", found)
		}

		if len(said) != 1 || !reflect.DeepEqual(said[0].Answers, service()[1:2]) ||
			said[0].at.Sub(along.at) != time.Second {
			t.Errorf("after it went along, the record asked for was said: %+v", said)
		}
	})
}

// And what was said to all less than a second ago does not go along
// with another answer.
func TestWhatWasJustSaidDoesNotGoAlong(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		settled(t, host, other, engine.Set{Records: append(service(), address(1, true))})

		// The instance's record, and along with it its host's address and
		// the word that it has no other.
		other.ask(t, query(instanceName(), wire.TypeSRV))
		time.Sleep(500 * time.Millisecond)

		// The type: of what goes with it, only the text has not just been
		// said.
		other.ask(t, query(typeName(), wire.TypePTR))

		time.Sleep(10 * time.Second)
		synctest.Wait()

		said := other.all()

		if found := twice(said); len(found) > 0 {
			t.Errorf("said to all twice within a second: %v", found)
		}

		if len(said) != 2 || !reflect.DeepEqual(said[1].Answers, service()[:1]) ||
			!reflect.DeepEqual(said[1].Additionals, service()[2:]) {
			t.Errorf("heard %+v, want the instance's record, then the type with the text along", said)
		}
	})
}

// What goes along with an answer and is this host's alone goes with
// every other record of its name and type, or not at all: a host's two
// addresses both, when there is room for both, and neither when there
// is room for one (RFC 6762 section 10.2).
func TestWhatGoesAlongGoesWhole(t *testing.T) {
	t.Parallel()

	// How many answers to all went with no address, with one, with two.
	var went [3]int

	// The text goes along before the addresses, and leaves them what it
	// does not take of the message: room for both, then for one, then
	// for none, and, when it does not fit itself, for both again.
	for size := 1320; size < 1400; size++ {
		synctest.Test(t, func(t *testing.T) {
			var network mdnstest.Network

			other := join(t, &network, port("en0", lan, 9))
			host := open(t, engine.Config{Network: network.Host(mdnstest.Port{
				Interface: "en0", Wire: lan, Addrs: []netip.Prefix{
					netip.MustParsePrefix("192.0.2.1/24"),
					netip.MustParsePrefix("192.0.2.5/24"),
				},
			})})

			records := service()
			records[2].Data = sized(size)

			for _, set := range []engine.Set{{Host: hostName()}, {Records: records}} {
				if done := <-publish(t, host, set); done.err != nil {
					t.Fatal(done.err)
				}
			}

			time.Sleep(5 * time.Second)
			other.drain()
			other.ask(t, query(typeName(), wire.TypePTR))
			time.Sleep(time.Second)
			synctest.Wait()

			for _, message := range other.all() {
				addresses := 0

				for _, record := range message.Additionals {
					if _, is := record.Data.(wire.Address); is {
						addresses++
					}
				}

				if addresses == 1 {
					t.Errorf(
						"with a text of %d bytes, one of the host's two addresses went along: %+v",
						size,
						message.Additionals,
					)
				}

				went[min(addresses, 2)]++
			}
		})
	}

	if went[0] == 0 || went[2] == 0 {
		t.Errorf(
			"the addresses went along %d times and did not %d times: the sizes do not cross where one fits",
			went[2],
			went[0],
		)
	}
}

// A record that is to be answered in a moment and goes along with
// another answer first has been said: it is not answered as well.
func TestWhatWentAlongIsNotAnsweredToo(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		settled(t, host, other, engine.Set{Records: []wire.Record{service()[1], address(1, false)}})

		// An address others may say too is answered after a while; the
		// service that is at it at once, and the address along with it.
		other.ask(t, query(hostName(), wire.TypeA))
		other.ask(t, query(instanceName(), wire.TypeSRV))

		time.Sleep(10 * time.Second)
		synctest.Wait()

		said := other.all()

		if found := twice(said); len(found) > 0 {
			t.Errorf("said to all twice within a second: %v", found)
		}

		if len(said) != 1 || !reflect.DeepEqual(said[0].Answers, service()[1:2]) ||
			!reflect.DeepEqual(said[0].Additionals, []wire.Record{address(1, false)}) {
			t.Errorf("heard %+v, want the service with its address along, once", said)
		}
	})
}

// An answer to the asker alone is not said to all: what was just said
// to all goes along with it, and what goes along with it is not marked
// as said to all.
func TestAnAnswerToOneIsNotSaidToAll(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		settled(t, host, other, engine.Set{Records: append(service(), address(1, true))})

		along := []wire.Record{address(1, true), denial()}

		other.ask(t, query(instanceName(), wire.TypeSRV))

		if said := other.next(); !said.group || !reflect.DeepEqual(said.Additionals, along) {
			t.Fatalf("the instance's record, to all: %+v", said)
		}

		// Asked for an answer of its own a moment later: the record was
		// just said to all, and is answered to the asker alone.
		alone := query(instanceName(), wire.TypeSRV)
		alone.Unicast = true

		other.ask(t, alone)

		if said := other.next(); said.group || !reflect.DeepEqual(said.Additionals, along) {
			t.Errorf("the instance's record, to the asker alone: %+v", said)
		}

		// What went along to all half a second ago does not go along to
		// all again, whatever went to one host since.
		time.Sleep(500 * time.Millisecond)
		other.ask(t, query(typeName(), wire.TypePTR))

		if said := other.next(); !said.group || !reflect.DeepEqual(said.Additionals, service()[2:]) {
			t.Errorf("the type, to all: %+v", said)
		}
	})
}

// when is when records of a type were said to all, in answers or along
// with them, from a moment.
func when(said []heard, kind uint16, from time.Time) []time.Duration {
	var at []time.Duration

	for _, message := range said {
		for _, record := range slices.Concat(message.Answers, message.Additionals) {
			if record.Type() == kind && record.TTL != 0 {
				at = append(at, message.at.Sub(from))

				break
			}
		}
	}

	return at
}

// The word of what a name has not is made anew whenever what stands on
// its link changes, and is the same word while the name has the same
// types: it was said when the one before it was. A service published
// just after its host has it go along a second after the host said it,
// not at once.
func TestTheWordOfWhatANameHasNotIsMadeAnew(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		done := <-publish(t, host, engine.Set{Host: hostName()})
		if done.err != nil {
			t.Fatal(done.err)
		}

		if service := <-publish(t, host, engine.Set{Records: service()}); service.err != nil {
			t.Fatal(service.err)
		}

		time.Sleep(10 * time.Second)
		synctest.Wait()

		words := when(other.all(), wire.TypeNSEC, done.at)

		for index := 1; index < len(words); index++ {
			if words[index]-words[index-1] < time.Second {
				t.Errorf(
					"the word of what the host has not was said %v after the host was, twice within a second",
					words,
				)

				break
			}
		}

		if len(words) < 3 {
			t.Errorf(
				"the word of what the host has not was said %v after the host was, want it with each saying",
				words,
			)
		}
	})
}

// An address that goes and comes back within the second is a record
// made anew, and the same record: no one was told it had gone, and it
// is not said again before its second has passed.
func TestAnAddressThatCameBackWasSaid(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		machine := network.Host(port("en0", lan, 1))
		host := open(t, engine.Config{Network: machine})

		if done := <-publish(t, host, engine.Set{Host: hostName()}); done.err != nil {
			t.Fatal(done.err)
		}

		time.Sleep(5 * time.Second)
		other.drain()

		two := mdnstest.Port{Interface: "en0", Wire: lan, Addrs: []netip.Prefix{
			netip.MustParsePrefix("192.0.2.1/24"),
			netip.MustParsePrefix("192.0.2.5/24"),
		}}
		changed := time.Now()

		machine.Plug(two)
		time.Sleep(300 * time.Millisecond)
		machine.Plug(port("en0", lan, 1))
		time.Sleep(300 * time.Millisecond)
		machine.Plug(two)

		time.Sleep(10 * time.Second)
		synctest.Wait()

		if said, want := when(other.all(), wire.TypeA, changed), []time.Duration{
			0, 1600 * time.Millisecond, 3600 * time.Millisecond,
		}; !reflect.DeepEqual(said, want) {
			t.Errorf("the addresses were said %v after the second came, want %v", said, want)
		}
	})
}

// A record taken back from all and published again within the second
// is news: those who heard the goodbye have dropped it, and it is said
// at once.
func TestTakenBackAndPublishedAgain(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		done := <-publish(t, host, engine.Set{Records: service()[:1]})
		if done.err != nil {
			t.Fatal(done.err)
		}

		// Said for the third time at three seconds, taken back a moment
		// after, and published again a moment after that.
		time.Sleep(3200 * time.Millisecond)

		if err := done.Close(); err != nil {
			t.Fatal(err)
		}

		time.Sleep(200 * time.Millisecond)

		if again := <-publish(t, host, engine.Set{Records: service()[:1]}); again.err != nil {
			t.Fatal(again.err)
		}

		time.Sleep(10 * time.Second)
		synctest.Wait()

		if said, want := when(other.all(), wire.TypePTR, done.at), []time.Duration{
			0, time.Second, 3 * time.Second,
			3400 * time.Millisecond, 4400 * time.Millisecond, 6400 * time.Millisecond,
		}; !reflect.DeepEqual(said, want) {
			t.Errorf("taken back at 3.2 s and published again at 3.4 s, the record was said %v, want %v", said, want)
		}
	})
}

// An answer that waits for its second is given with every address the
// host has when it is given: one that went and came back while it
// waited was not asked for, being a record made anew, and is said with
// the others all the same.
func TestAnAnswerThatWaitedIsGivenWhole(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		three := mdnstest.Port{Interface: "en0", Wire: lan, Addrs: []netip.Prefix{
			netip.MustParsePrefix("192.0.2.1/24"),
			netip.MustParsePrefix("192.0.2.3/24"),
			netip.MustParsePrefix("192.0.2.5/24"),
		}}
		two := mdnstest.Port{Interface: "en0", Wire: lan, Addrs: []netip.Prefix{
			netip.MustParsePrefix("192.0.2.1/24"),
			netip.MustParsePrefix("192.0.2.5/24"),
		}}

		other := join(t, &network, port("en0", lan, 9))
		machine := network.Host(three)
		host := open(t, engine.Config{Network: machine})

		if done := <-publish(t, host, engine.Set{Host: hostName()}); done.err != nil {
			t.Fatal(done.err)
		}

		time.Sleep(5 * time.Second)

		// Answered at once; asked again a moment after, with one address
		// gone and back, the answer waits for the second.
		other.ask(t, query(hostName(), wire.TypeA))
		time.Sleep(200 * time.Millisecond)
		other.drain()

		machine.Plug(two)
		time.Sleep(50 * time.Millisecond)
		other.ask(t, query(hostName(), wire.TypeA))
		time.Sleep(50 * time.Millisecond)
		machine.Plug(three)

		time.Sleep(10 * time.Second)
		synctest.Wait()

		said := other.all()
		if len(said) == 0 {
			t.Fatal("the question that waited was not answered")
		}

		for _, message := range said {
			addresses := 0

			for _, record := range message.Answers {
				if _, is := record.Data.(wire.Address); is {
					addresses++
				}
			}

			if addresses != 0 && addresses != 3 {
				t.Errorf("an answer with %d of the host's three addresses: %+v", addresses, message.Answers)
			}
		}
	})
}
