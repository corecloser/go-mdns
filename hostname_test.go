package mdns_test

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"go.farcloser.world/mdns"
	"go.farcloser.world/mdns/mdnstest"
)

// renamedTo is a Peer whose host name another already has, and whose
// Rename answers a name written some way: what it then answers to, and
// where a browser finds its service.
func renamedTo(t *testing.T, written string) (hostname, found string) {
	t.Helper()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		first := peer(t, &network, "kitchen", wired("en0", "lan", "1"))
		browser := peer(t, &network, "browser", wired("en0", "lan", "3"))
		browsing := browse(t, browser, mdns.Query{Type: "_http._tcp"})

		if _, err := first.Announce(
			t.Context(),
			mdns.Service{Name: "First", Type: "_http._tcp", Port: 80},
		); err != nil {
			t.Fatal(err)
		}

		second, err := mdns.Open(t.Context(), mdns.Config{
			Network: network.Host(wired("en0", "lan", "2")), Hostname: "kitchen",
			Rename: func(string, int) (string, bool) { return written, true },
		})
		if err != nil {
			t.Fatal(err)
		}

		t.Cleanup(func() { _ = second.Close() })

		if _, err = second.Announce(
			t.Context(),
			mdns.Service{Name: "Second", Type: "_http._tcp", Port: 81},
		); err != nil {
			t.Fatal(err)
		}

		time.Sleep(5 * time.Second)

		hostname, found = second.Hostname(), browsing.stands(t)["Second"].Host
	})

	return hostname, found
}

// What a Rename answers for a host is a name as Config.Hostname is one,
// with or without ".local", and is read as one: "pantry.LOCAL." is the
// host pantry. Its label was cut out of the answer as written, by a
// suffix that had to be ".local" in small letters, and a name written
// otherwise became one label with a dot in it.
func TestAHostRenamedToANameAsItIsRead(t *testing.T) {
	t.Parallel()

	for _, written := range []string{"pantry", "pantry.local", "pantry.local.", "pantry.LOCAL", "pantry.Local."} {
		if hostname, found := renamedTo(t, written); hostname != "pantry.local" || found != "pantry.local" {
			t.Errorf(
				"renamed to %q: the host answers to %q and its service is found on %q; want pantry.local",
				written,
				hostname,
				found,
			)
		}
	}
}

// RFC 6762 section 16: the names a host announces are text, UTF-8. A
// host's name is held to that as an instance's is, its own and that of
// a host it speaks for: one that is not UTF-8, or holds a control
// character, was taken and its addresses said under it. Text that is
// not ASCII is a name as good as any.
func TestAHostsNameIsHeldToText(t *testing.T) {
	t.Parallel()

	var network mdnstest.Network

	camera := mdns.Service{Type: "_http._tcp", Port: 80, Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.40")}}

	for what, written := range map[string]string{
		"not UTF-8":       "caf\xe9",
		"a NUL":           "a\\000b",
		"a bell":          "bell\\007",
		"a delete":        "del\\127",
		"a label not so":  "garden.caf\xe9.local",
		"a newline in it": "two\nlines",
	} {
		if _, err := mdns.Open(
			t.Context(),
			mdns.Config{Network: network.Host(), Hostname: written},
		); !errors.Is(
			err,
			mdns.ErrInvalid,
		) {
			t.Errorf("a host named with %s: %v", what, err)
		}

		camera.Host = written
		if err := camera.Validate(); !errors.Is(err, mdns.ErrInvalid) {
			t.Errorf("a service on a host named with %s: %v", what, err)
		}
	}

	for _, written := range []string{"café", "キッチン", "kitchen-2", "Kitchen display"} {
		opened, err := mdns.Open(t.Context(), mdns.Config{Network: network.Host(), Hostname: written})
		if err != nil {
			t.Errorf("a host named %q: %v", written, err)

			continue
		}

		_ = opened.Close()

		camera.Host = written
		if err = camera.Validate(); err != nil {
			t.Errorf("a service on a host named %q: %v", written, err)
		}
	}

	// A Rename that answers such a name has answered none.
	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		first := peer(t, &network, "kitchen", wired("en0", "lan", "1"))
		if _, err := first.Announce(
			t.Context(),
			mdns.Service{Name: "First", Type: "_http._tcp", Port: 80},
		); err != nil {
			t.Fatal(err)
		}

		second, err := mdns.Open(t.Context(), mdns.Config{
			Network: network.Host(wired("en0", "lan", "2")), Hostname: "kitchen",
			Rename: func(string, int) (string, bool) { return "caf\xe9", true },
		})
		if err != nil {
			t.Fatal(err)
		}

		defer func() { _ = second.Close() }()

		_, err = second.Announce(t.Context(), mdns.Service{Name: "Second", Type: "_http._tcp", Port: 81})
		if !errors.Is(err, mdns.ErrConflict) {
			t.Errorf("a host renamed to a name that is not UTF-8: %v, want ErrConflict", err)
		}
	})
}

// asking is a Peer whose host name another already has, with an
// Announce under way that asks for it and whose Rename does not answer
// until answer is closed: what that Announce ends with comes on asked.
func asking(t *testing.T, network *mdnstest.Network) (*mdns.Peer, chan error, chan struct{}) {
	t.Helper()

	return askingOn(t, network, network.Host(wired("en0", "lan", "2")))
}

// askingOn is asking, on a host a test keeps hold of.
func askingOn(t *testing.T, network *mdnstest.Network, host *mdnstest.Host) (*mdns.Peer, chan error, chan struct{}) {
	t.Helper()

	first := peer(t, network, "kitchen", wired("en0", "lan", "1"))

	if _, err := first.Announce(
		t.Context(),
		mdns.Service{Name: "First", Type: "_http._tcp", Port: 80},
	); err != nil {
		t.Fatal(err)
	}

	renaming := make(chan struct{}, 1)
	asked, answer := make(chan error, 1), make(chan struct{})

	second, err := mdns.Open(t.Context(), mdns.Config{
		Network: host, Hostname: "kitchen",
		Rename: func(string, int) (string, bool) {
			select {
			case renaming <- struct{}{}:
			default:
			}

			<-answer

			return "pantry", true
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		_, failed := second.Announce(t.Context(), mdns.Service{Name: "Second", Type: "_http._tcp", Port: 81})
		asked <- failed
	}()

	<-renaming

	return second, asked, answer
}

// The host's name is asked for by one Announce at a time. One that waits
// for another to be done asking ends with its ctx, as one that asks
// does, and the one it waited for goes on.
func TestAnAnnounceThatWaitsItsTurnEndsWithItsContext(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		second, asked, answer := asking(t, &network)

		t.Cleanup(func() { _ = second.Close() })

		waiting, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		began := time.Now()

		_, err := second.Announce(waiting, mdns.Service{Name: "Third", Type: "_http._tcp", Port: 82})
		if waited := time.Since(began); !errors.Is(err, context.DeadlineExceeded) || waited != 10*time.Second {
			t.Errorf("an Announce with ten seconds ended after %v with %v", waited, err)
		}

		close(answer)

		if err = <-asked; err != nil || second.Hostname() != "pantry.local" {
			t.Errorf("the Announce that was asking ended with %v, the host %q", err, second.Hostname())
		}
	})
}

// One that waits its turn on a Peer that is closed ends with ErrClosed,
// without waiting for the one ahead of it.
func TestAnAnnounceThatWaitsItsTurnEndsWithItsPeer(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		second, asked, answer := asking(t, &network)

		waited := make(chan error, 1)

		go func() {
			_, failed := second.Announce(t.Context(), mdns.Service{Name: "Third", Type: "_http._tcp", Port: 82})
			waited <- failed
		}()

		synctest.Wait()

		closed := make(chan error, 1)

		go func() { closed <- second.Close() }()

		if err := <-waited; !errors.Is(err, mdns.ErrClosed) {
			t.Errorf("an Announce that waited its turn on a Peer being closed ended with %v", err)
		}

		close(answer)

		if err := <-asked; !errors.Is(err, mdns.ErrClosed) {
			t.Errorf("the Announce that was asking on a Peer being closed ended with %v", err)
		}

		if err := <-closed; err != nil {
			t.Errorf("the Peer closed with %v", err)
		}
	})
}

// The numbering nil stands for is a Rename to wrap, for one that does
// something more than take the next name: the next number after the
// name, in place of the last one, within what a name holds.
func TestTheNumberingARenameMayWrap(t *testing.T) {
	t.Parallel()

	for _, row := range []struct {
		rename mdns.Rename
		taken  string
		tries  int
		want   string
	}{
		{mdns.NumberedService, "Kitchen", 1, "Kitchen (2)"},
		{mdns.NumberedService, "Kitchen (2)", 2, "Kitchen (3)"},
		{mdns.NumberedHost, "kitchen", 1, "kitchen-2"},
		{mdns.NumberedHost, "kitchen-2", 2, "kitchen-3"},
		{mdns.NumberedHost, strings.Repeat("é", 31) + "x", 1, strings.Repeat("é", 30) + "-2"},
	} {
		if next, ok := row.rename(row.taken, row.tries); !ok || next != row.want {
			t.Errorf("after %q, taken %d times: %q, %t", row.taken, row.tries, next, ok)
		}
	}
}
