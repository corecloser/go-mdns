package engine_test

// The contract, from RFC 6762 section 15.1: "incoming unicast UDP packets
// are typically delivered only to the first socket to bind to that port.
// This means that 'QU' responses and other packets sent via unicast will
// be received only by the first Multicast DNS responder and/or querier on
// a system. This limitation can be partially mitigated if Multicast DNS
// implementations detect when they are not the first to bind to port
// 5353, and in that case they do not request 'QU' responses"; and from
// transport.Link's Shared: "nothing is asked to be answered so on a link
// that is shared". That is of the questions (section 5.4) and of the
// questions a name is asked for with (section 8.1), whose answer is what
// keeps a host from a name another holds.

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"

	"go.farcloser.world/mdns/internal/engine"
	"go.farcloser.world/mdns/internal/wire"
	"go.farcloser.world/mdns/mdnstest"
	"go.farcloser.world/mdns/transport"
)

// before puts another program on a host, that watches it first, as a
// system's own responder does: what is sent to the host alone is handed
// to it, and to no program that comes after.
func before(t *testing.T, host *mdnstest.Host) {
	t.Helper()

	ctx, stop := context.WithCancel(context.WithoutCancel(t.Context()))

	var running sync.WaitGroup

	running.Go(func() { _ = host.Watch(ctx, func(transport.Event) {}) })

	synctest.Wait()

	t.Cleanup(func() {
		stop()
		running.Wait()
	})
}

func TestWhatIsAskedAloneIsNotOnASharedLink(t *testing.T) {
	t.Parallel()

	for name, shared := range map[string]bool{"the first program of its host": false, "a program that came second": true} {
		t.Run(name+", asking", func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				var network mdnstest.Network

				other := join(t, &network, port("en0", lan, 2))
				host := network.Host()

				if shared {
					before(t, host)
				}

				ask(t, open(t, engine.Config{Network: host}), browse())

				synctest.Wait()
				host.Plug(port("en0", lan, 1))

				// The first question on a link that came up, the one that
				// is asked alone.
				if first := other.next(); first.Questions[0].Unicast == shared {
					t.Errorf("the first question asks for an answer of its own: %t", first.Questions[0].Unicast)
				}

				if again := other.next(); again.Questions[0].Unicast {
					t.Error("the second question asks for an answer of its own")
				}
			})
		})

		t.Run(name+", asking for a name", func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				var network mdnstest.Network

				other := join(t, &network, port("en0", lan, 2))
				host := network.Host(port("en0", lan, 1))

				if shared {
					before(t, host)
				}

				publishing := publish(
					t,
					open(t, engine.Config{Network: host}),
					engine.Set{Records: []wire.Record{address(1, true)}},
				)

				for index := range 3 {
					probe := other.next()
					if len(probe.Questions) != 1 || probe.Questions[0].Type != wire.TypeANY || !probe.group {
						t.Fatalf("asked for the name with %+v", probe.Message)
					}

					if probe.Questions[0].Unicast == shared {
						t.Errorf(
							"time %d, the name is asked for with an answer of its own: %t",
							index+1,
							probe.Questions[0].Unicast,
						)
					}
				}

				if done := <-publishing; done.err != nil {
					t.Errorf("a name no one holds: %v", done.err)
				}
			})
		})
	}
}

// TestANameHeldIsNotTakenFromBehindAnotherProgram: a host that said its
// records to all not long ago answers one that asks for its name alone
// (section 5.4: "if the responder has not multicast that record recently
// [...] the responder SHOULD instead multicast the response"), and that
// answer is handed to the first program of the host that asked. A program
// that came second is still told the name is held.
func TestANameHeldIsNotTakenFromBehindAnotherProgram(t *testing.T) {
	t.Parallel()

	for name, shared := range map[string]bool{"the first program of its host": false, "a program that came second": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				var network mdnstest.Network

				other := join(t, &network, port("en0", lan, 3))
				holder := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

				// Said three times, the last a second ago.
				settled(t, holder, other, engine.Set{Records: []wire.Record{address(1, true)}})

				host := network.Host(port("en0", lan, 2))

				if shared {
					before(t, host)
				}

				late := open(t, engine.Config{Network: host})

				done := <-publish(t, late, engine.Set{Records: []wire.Record{address(2, true)}})
				if !errors.Is(done.err, engine.ErrConflict) || done.Publication != nil {
					t.Errorf("a name another host holds was published with %v, want ErrConflict", done.err)
				}
			})
		})
	}
}
