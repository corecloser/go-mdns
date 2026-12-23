package engine_test

import (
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
)

// asked is when a neighbour heard the question for the service type,
// and how many records each said to know, of all it has heard since it
// was last drained.
func (n *neighbour) asked(since time.Time) (when []time.Duration, known []int) {
	for len(n.heard) > 0 {
		if said := <-n.heard; !said.Header.Response && len(said.Questions) == 1 &&
			said.Questions[0].Type == wire.TypePTR {
			when, known = append(when, said.at.Sub(since)), append(known, len(said.Answers))
		}
	}

	return when, known
}

// Records of one name and type that are doubted one call after the
// other, at one moment, are each asked about at once: the question said
// for the one before said to know the next, and asked no one for it.
// The two later questions are one for all of them, and say to know none
// of them.
func TestRecordsOfOneNameDoubtedOneByOne(t *testing.T) {
	t.Parallel()

	for _, held := range []int{2, 3, 6} {
		t.Run(strconv.Itoa(held), func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				var network mdnstest.Network

				other := join(t, &network, port("en0", lan, 2))
				asked := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})
				asking := ask(t, asked, engine.Question{Name: typeName(), Type: wire.TypePTR})

				for one := range held {
					other.answer(t, "en0", pointer(fmt.Sprint("Room ", one), 4500))
					asking.next(t, engine.Found)
				}

				// Past the questions that double, for a while.
				time.Sleep(70 * time.Second)
				other.drain()

				doubted := time.Now()

				var (
					times []time.Duration
					knows []int
				)

				for one := range held {
					if err := asked.Reconfirm(pointer(fmt.Sprint("Room ", one), 4500)); err != nil {
						t.Fatal(err)
					}

					times, knows = append(times, 0), append(knows, held-one-1)
				}

				times, knows = append(times, time.Second, 3*time.Second), append(knows, 0, 0)

				for range held {
					if lost := asking.next(t, engine.Lost); lost.at.Sub(doubted) != 10*time.Second {
						t.Errorf("lost %s after it was doubted", lost.at.Sub(doubted))
					}
				}

				if when, known := other.asked(doubted); !slices.Equal(when, times) || !slices.Equal(known, knows) {
					t.Errorf("asked about after %s, knowing %d; want %s, knowing %d", when, known, times, knows)
				}
			})
		})
	}
}

// A record doubted before the second question of another of its name
// and type has that question and the last with it. One doubted after it
// has three times of its own.
func TestARecordDoubtedAfterAnotherOfItsName(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name  string
		after time.Duration
		want  []time.Duration
	}{
		{name: "before the second question", after: 400 * time.Millisecond, want: []time.Duration{
			0, 400 * time.Millisecond, time.Second, 3 * time.Second,
		}},
		{name: "after the second question", after: 1500 * time.Millisecond, want: []time.Duration{
			0, time.Second, 1500 * time.Millisecond, 2500 * time.Millisecond, 3 * time.Second, 4500 * time.Millisecond,
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			synctest.Test(t, func(t *testing.T) {
				var network mdnstest.Network

				other := join(t, &network, port("en0", lan, 2))
				asked := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})
				asking := ask(t, asked, engine.Question{Name: typeName(), Type: wire.TypePTR})

				for _, room := range []string{"Kitchen", "Garden"} {
					other.answer(t, "en0", pointer(room, 4500))
					asking.next(t, engine.Found)
				}

				// Past the questions that double, for a while.
				time.Sleep(70 * time.Second)
				other.drain()

				doubted := time.Now()

				if err := asked.Reconfirm(pointer("Kitchen", 4500)); err != nil {
					t.Fatal(err)
				}

				time.Sleep(test.after)

				if err := asked.Reconfirm(pointer("Garden", 4500)); err != nil {
					t.Fatal(err)
				}

				// Each is lost ten seconds after it was doubted itself.
				for _, after := range []time.Duration{10 * time.Second, 10*time.Second + test.after} {
					if lost := asking.next(t, engine.Lost); lost.at.Sub(doubted) != after {
						t.Errorf("lost %s after the first was doubted, want %s", lost.at.Sub(doubted), after)
					}
				}

				if when, _ := other.asked(doubted); !slices.Equal(when, test.want) {
					t.Errorf("asked about after %s, want %s", when, test.want)
				}
			})
		})
	}
}

// A record that has the later questions of another is asked about with
// them when that other is confirmed before they are said.
func TestARecordInDoubtIsAskedAboutWhenTheOneBeforeItIsConfirmed(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		other := join(t, &network, port("en0", lan, 2))
		asked := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})
		asking := ask(t, asked, engine.Question{Name: typeName(), Type: wire.TypePTR})

		for _, room := range []string{"Kitchen", "Garden"} {
			other.answer(t, "en0", pointer(room, 4500))
			asking.next(t, engine.Found)
		}

		// Past the questions that double, for a while.
		time.Sleep(70 * time.Second)
		other.drain()

		doubted := time.Now()

		if err := asked.Reconfirm(pointer("Kitchen", 4500)); err != nil {
			t.Fatal(err)
		}

		time.Sleep(400 * time.Millisecond)

		if err := asked.Reconfirm(pointer("Garden", 4500)); err != nil {
			t.Fatal(err)
		}

		time.Sleep(100 * time.Millisecond)
		other.answer(t, "en0", pointer("Kitchen", 4500))

		if lost := asking.next(t, engine.Lost); lost.at.Sub(doubted) != 10400*time.Millisecond ||
			!reflect.DeepEqual(lost.answer.Record, pointer("Garden", 4500)) {
			t.Errorf("lost %+v %s after the first was doubted", lost.answer.Record, lost.at.Sub(doubted))
		}

		want := []time.Duration{0, 400 * time.Millisecond, time.Second, 3 * time.Second}
		if when, _ := other.asked(doubted); !slices.Equal(when, want) {
			t.Errorf("asked about after %s, want %s", when, want)
		}
	})
}

// Records of one name and of two types have a question each: one
// doubted after the other has its own three, not the other's.
func TestRecordsOfOneNameAndTwoTypesInDoubt(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		var network mdnstest.Network

		wide := wire.Record{
			Name: hostName(), Class: wire.ClassIN, TTL: 120,
			Data: wire.Address{Addr: netip.MustParseAddr("2001:db8::7")},
		}

		other := join(t, &network, port("en0", lan, 2))
		asked := open(t, engine.Config{Network: network.Host(port("en0", lan, 1))})

		for _, record := range []wire.Record{address(7, false), wide} {
			asking := ask(t, asked, engine.Question{Name: hostName(), Type: record.Type()})

			other.answer(t, "en0", record)
			asking.next(t, engine.Found)
		}

		time.Sleep(10 * time.Second)
		other.drain()

		doubted := time.Now()

		for _, record := range []wire.Record{address(7, false), wide} {
			if err := asked.Reconfirm(record); err != nil {
				t.Fatal(err)
			}
		}

		time.Sleep(5 * time.Second)

		when := map[uint16][]time.Duration{}

		for len(other.heard) > 0 {
			said := <-other.heard

			for _, question := range said.Questions {
				when[question.Type] = append(when[question.Type], said.at.Sub(doubted))
			}
		}

		want := []time.Duration{0, time.Second, 3 * time.Second}
		if !slices.Equal(when[wire.TypeA], want) || !slices.Equal(when[wire.TypeAAAA], want) {
			t.Errorf("asked about after %v, want %s for each type", when, want)
		}
	})
}
