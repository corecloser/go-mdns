package mdns_test

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"testing/synctest"

	"go.farcloser.world/mdns"
	"go.farcloser.world/mdns/mdnstest"
)

// What a program hands over it may change afterwards, and what it is
// handed it may write to: neither shows in what is announced or in what
// is told next.
func TestWhatIsHandedOverIsItsHoldersOwn(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		kitchen := peer(t, &network, "kitchen", wired("en0", "lan", "1"))
		browser := peer(t, &network, "browser", wired("eth0", "lan", "2"))

		// What Announce was given is written over once it has returned.
		text := mdns.TXT{{Key: "path", Value: []byte("/")}}
		subtypes := []string{"_printer"}

		announced, err := kitchen.Announce(t.Context(), mdns.Service{
			Name: "Kitchen", Type: "_http._tcp", Subtypes: subtypes, Port: 8080, Text: text,
		})
		if err != nil {
			t.Fatal(err)
		}

		text[0].Value[0], text[0].Key, subtypes[0] = 'X', "gone", "_scanner"

		want := mdns.Instance{
			Name: "Kitchen", Type: "_http._tcp", Interfaces: []mdns.Interface{en(1, "eth0")},
			Host: "kitchen.local", Port: 8080, Text: mdns.TXT{{Key: "path", Value: []byte("/")}},
			Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		}

		printers := browse(t, browser, mdns.Query{Type: "_http._tcp", Subtype: "_printer"})

		found := printers.next(t, mdns.Found).instance
		if !reflect.DeepEqual(found, want) {
			t.Errorf("found\n%+v\nwant\n%+v", found, want)
		}

		// What the handler was given is written over: the next change is
		// told whole all the same.
		found.Interfaces[0], found.Addrs[0] = mdns.Interface{}, netip.Addr{}
		found.Text[0].Value[0], found.Text[0].Key = 'X', "gone"

		changed := mdns.TXT{{Key: "path", Value: []byte("/new")}}
		if err = announced.Update(t.Context(), changed); err != nil {
			t.Fatal(err)
		}

		changed[0].Value[1] = 'X'
		want.Text = mdns.TXT{{Key: "path", Value: []byte("/new")}}

		if got := printers.next(t, mdns.Changed).instance; !reflect.DeepEqual(got, want) {
			t.Errorf("changed to\n%+v\nwant\n%+v", got, want)
		}

		// A record an Ask was told of is written over: the next Ask is
		// told of it as it is.
		question := mdns.Question{Name: mdns.Name{"_http", "_tcp", "local"}, Type: mdns.TypePTR}
		pointed := mdns.Answer{
			Record: mdns.Record{
				Name: mdns.Name{"_http", "_tcp", "local"},
				Data: mdns.PTR{Target: mdns.Name{"Kitchen", "_http", "_tcp", "local"}},
			},
			Interfaces: []mdns.Interface{en(1, "eth0")},
		}

		for range 2 {
			ctx, stop := context.WithCancel(t.Context())

			err = browser.Ask(ctx, question, func(_ mdns.Change, answer mdns.Answer) {
				pointed.Record.TTL = answer.Record.TTL
				if !reflect.DeepEqual(answer, pointed) {
					t.Errorf("told of\n%+v\nwant\n%+v", answer, pointed)
				}

				answer.Record.Name[0], answer.Interfaces[0] = "gone", mdns.Interface{}

				if target, is := answer.Record.Data.(mdns.PTR); is {
					target.Target[0] = "gone"
				}

				stop()
			})
			if !errors.Is(err, context.Canceled) {
				t.Errorf("the Ask ended with %v", err)
			}
		}
	})
}
