package engine_test

import (
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"go.farcloser.world/mdns/internal/engine"
	"go.farcloser.world/mdns/internal/wire"
	"go.farcloser.world/mdns/mdnstest"
	"go.farcloser.world/mdns/transport"
)

// resolver is a resolver that is not a Multicast DNS one: it asks from
// a port of its own, and is answered there. answered is when each
// answer came.
type resolver struct {
	socket   *mdnstest.Socket
	answered chan time.Time
}

// resolving puts a resolver on the wire, at an address.
func resolving(t *testing.T, network *mdnstest.Network, at netip.Prefix) *resolver {
	t.Helper()

	host := network.Host(mdnstest.Port{Interface: "en0", Wire: lan, Addrs: []netip.Prefix{at}})

	socket, err := host.Socket(netip.AddrPortFrom(at.Addr(), 49152))
	if err != nil {
		t.Fatal(err)
	}

	placed := &resolver{socket: socket, answered: make(chan time.Time, 64)}

	go func() {
		buf := make([]byte, transport.MaxPacket)

		for {
			if _, _, err := socket.Read(buf); err != nil {
				return
			}

			placed.answered <- time.Now()
		}
	}()

	t.Cleanup(func() { _ = socket.Close() })

	return placed
}

// ask asks a question of everyone, and is how many answers came in the
// second after, and how long the first took.
func (r *resolver) ask(t *testing.T, times int, question wire.Question) (int, time.Duration) {
	t.Helper()

	asked := time.Now()

	for range times {
		for _, message := range messages(t, wire.Header{ID: 7}, []wire.Question{question}) {
			if err := r.socket.Multicast(message); err != nil {
				t.Fatal(err)
			}
		}

		time.Sleep(time.Millisecond)
	}

	time.Sleep(time.Second - time.Since(asked))
	synctest.Wait()

	answers, first := len(r.answered), time.Duration(0)

	for index := range answers {
		if at := <-r.answered; index == 0 {
			first = at.Sub(asked)
		}
	}

	return answers, first
}

// RFC 6762 section 6.7: a resolver that is not a Multicast DNS one is
// answered where it asks from. Its source address is all that says
// where that is, and anyone on the link may write any: an answer goes
// to an address on the link and no further, after the wait every answer
// has when others may answer too, and to one address so often. It went
// anywhere, at once, as often as it was asked for.
func TestAResolverThatIsNotAMulticastOne(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		near := resolving(t, &network, netip.MustParsePrefix("192.0.2.7/24"))
		far := resolving(t, &network, netip.MustParsePrefix("198.51.100.7/24"))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		settled(t, host, other, engine.Set{Records: service()})

		if answers, _ := far.ask(t, 1, query(instanceName(), wire.TypeSRV)); answers != 0 {
			t.Errorf("an address that is not on the link was answered %d times", answers)
		}

		// What is this host's alone, at once; what others may say too,
		// 20 to 120 ms later.
		if answers, after := near.ask(t, 1, query(instanceName(), wire.TypeSRV)); answers != 1 || after != 0 {
			t.Errorf("for what is this host's alone: %d answers, the first after %s", answers, after)
		}

		if answers, after := near.ask(t, 1, query(typeName(), wire.TypePTR)); answers != 1 ||
			after < 20*time.Millisecond || after > 120*time.Millisecond {
			t.Errorf("for what others may say too: %d answers, the first after %s", answers, after)
		}

		// Ten times a second, and again the second after.
		for range 2 {
			if answers, _ := near.ask(t, 12, query(instanceName(), wire.TypeSRV)); answers != 10 {
				t.Errorf("asked 12 times in a second: %d answers", answers)
			}
		}
	})
}

// And a Multicast DNS host that asks to be answered alone is, as often;
// past that it is answered as any other is, to all, which RFC 6762
// section 6 bounds.
func TestAHostAnsweredAloneTooOften(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		host := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		settled(t, host, other, engine.Set{Records: service()})

		question := query(instanceName(), wire.TypeSRV)
		question.Unicast = true

		for range 12 {
			other.ask(t, question)
			time.Sleep(time.Millisecond)
		}

		// Half a second: what is said to all is not said again within
		// one, and the twelfth question has it said when that is up.
		time.Sleep(time.Second / 2)
		synctest.Wait()

		alone, all := 0, 0

		for len(other.heard) > 0 {
			switch answer := <-other.heard; {
			case !answer.Header.Response:
			case answer.group:
				all++
			default:
				alone++
			}
		}

		if alone != 10 || all != 1 {
			t.Errorf("asked 12 times in a second: answered alone %d times, to all %d", alone, all)
		}
	})
}

// No more than 256 addresses are counted in a second, and none is put
// out for another, which whoever writes source addresses would have
// done at will: an address past them is answered as one answered too
// often, not at all, or to all when it is a Multicast DNS host's, until
// the second is over.
func TestMoreAddressesThanAreCounted(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		// A link wide enough for that many addresses.
		at := func(third, last byte) netip.Prefix {
			return netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, third, last}), 16)
		}
		wide := func(prefix netip.Prefix) mdnstest.Port {
			return mdnstest.Port{Interface: "en0", Wire: lan, Addrs: []netip.Prefix{prefix}}
		}

		other := join(t, &network, wide(at(0, 2)))
		host := open(t, engine.Config{Network: network.Host(wide(at(0, 1)))})

		crowd := make([]*resolver, 257)
		for index := range crowd {
			crowd[index] = resolving(t, &network, at(1+byte(index/250), 1+byte(index%250)))
		}

		settled(t, host, other, engine.Set{Records: service()})

		question := query(instanceName(), wire.TypeSRV)

		asks := func(asker *resolver) {
			for _, message := range messages(t, wire.Header{ID: 7}, []wire.Question{question}) {
				if err := asker.socket.Multicast(message); err != nil {
					t.Fatal(err)
				}
			}

			synctest.Wait()
		}

		for _, asker := range crowd {
			asks(asker)
		}

		for index, asker := range crowd[:256] {
			if len(asker.answered) != 1 {
				t.Fatalf("address %d of the first 256 was answered %d times", index+1, len(asker.answered))
			}
		}

		last := crowd[256]
		if len(last.answered) != 0 {
			t.Errorf("the address after the 256 was answered %d times", len(last.answered))
		}

		alone := question
		alone.Unicast = true

		other.drain()
		other.ask(t, alone)
		synctest.Wait()

		toAll, toOne := 0, 0

		for len(other.heard) > 0 {
			switch answer := <-other.heard; {
			case !answer.Header.Response:
			case answer.group:
				toAll++
			default:
				toOne++
			}
		}

		if toAll != 1 || toOne != 0 {
			t.Errorf("a host after the 256: answered to all %d times, alone %d", toAll, toOne)
		}

		// The second after.
		time.Sleep(time.Second)
		asks(last)

		if len(last.answered) != 1 {
			t.Errorf("the second after, the address was answered %d times", len(last.answered))
		}
	})
}
