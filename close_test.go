package mdns_test

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"go.farcloser.world/mdns"
	"go.farcloser.world/mdns/mdnstest"
)

// A Peer closed as Announces come back: Close returns when what the Peer
// started has ended, so each service is either not announced, and
// Announce says the Peer closed, or announced and ended by the time
// both have returned.
func TestAPeerClosedAsAnnouncesReturn(t *testing.T) {
	t.Parallel()

	const services = 8

	// A host with no link asks for nothing, and Announce comes back at
	// once: a round takes no time, and Close meets the Announces at
	// another point in each.
	for range 1000 {
		var network mdnstest.Network

		kitchen, err := mdns.Open(t.Context(), mdns.Config{Network: network.Host(), Hostname: "kitchen"})
		if err != nil {
			t.Fatal(err)
		}

		type result struct {
			announced *mdns.Announcement
			err       error
		}

		began := time.Now()
		returned := make(chan result, services)

		for index := range services {
			go func() {
				service := mdns.Service{Name: fmt.Sprintf("Kitchen %d", index), Type: "_http._tcp", Port: 80}

				announced, failed := kitchen.Announce(t.Context(), service)
				returned <- result{announced, failed}
			}()
		}

		// The first of them takes the host's name, and the others wait
		// for it: Close comes before, during or after.
		time.Sleep(rand.N(200 * time.Microsecond))

		if err = kitchen.Close(); err != nil {
			t.Fatal(err)
		}

		for range services {
			switch got := <-returned; {
			case got.err != nil && !errors.Is(got.err, mdns.ErrClosed):
				t.Fatalf(
					"Announce on a Peer closed %s later: %v, want ErrClosed or a service",
					time.Since(began),
					got.err,
				)
			case got.err == nil:
				select {
				case <-got.announced.Done():
				default:
					t.Fatal("the Peer has closed and Announce has returned a service that has not ended")
				}
			}
		}
	}
}
