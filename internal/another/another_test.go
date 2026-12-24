package another_test

import (
	"net/netip"
	"testing"
	"time"

	"go.farcloser.world/mdns/internal/another"
)

func prefixes(t *testing.T, texts ...string) []netip.Prefix {
	t.Helper()

	parsed := make([]netip.Prefix, 0, len(texts))

	for _, text := range texts {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			t.Fatal(err)
		}

		parsed = append(parsed, prefix)
	}

	return parsed
}

func TestAnInterfaceWhoseAddressesAreAllOnOtherSubnetsHasMoved(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		before, now []string
		moved       bool
	}{
		"to another subnet":                    {[]string{"192.168.1.20/24"}, []string{"10.0.0.7/24"}, true},
		"to a wider subnet around the same":    {[]string{"192.168.1.20/24"}, []string{"192.168.1.20/16"}, true},
		"to the link-local addresses of IPv4":  {[]string{"192.168.1.20/24"}, []string{"169.254.3.4/16"}, true},
		"to another prefix of IPv6":            {[]string{"fe80::1/64", "2001:db8:1::5/64"}, []string{"fe80::1/64", "2001:db8:2::5/64"}, true},
		"with two addresses, both elsewhere":   {[]string{"192.168.1.20/24", "172.16.0.2/12"}, []string{"10.0.0.7/24", "10.1.0.7/24"}, true},
		"to another address of the subnet":     {[]string{"192.168.1.20/24"}, []string{"192.168.1.99/24"}, false},
		"with an address more, elsewhere":      {[]string{"192.168.1.20/24"}, []string{"192.168.1.20/24", "10.0.0.7/24"}, false},
		"with one of two addresses elsewhere":  {[]string{"192.168.1.20/24", "172.16.0.2/12"}, []string{"10.0.0.7/24", "172.16.9.9/12"}, false},
		"with the same addresses":              {[]string{"192.168.1.20/24"}, []string{"192.168.1.20/24"}, false},
		"with a link-local address alone":      {[]string{"fe80::1/64"}, []string{"fe80::2/64"}, false},
		"that gains a prefix of IPv6":          {[]string{"fe80::1/64"}, []string{"fe80::1/64", "2001:db8:1::5/64"}, false},
		"that loses its prefix of IPv6":        {[]string{"fe80::1/64", "2001:db8:1::5/64"}, []string{"fe80::1/64"}, false},
		"that had no address":                  {nil, []string{"10.0.0.7/24"}, false},
		"that has none":                        {[]string{"10.0.0.7/24"}, nil, false},
		"with another link-local, same prefix": {[]string{"fe80::1/64", "2001:db8:1::5/64"}, []string{"fe80::9/64", "2001:db8:1::6/64"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var seen another.Subnets

			if seen.Moved(prefixes(t, test.before...)) {
				t.Errorf("with %v, the first it has: moved", test.before)
			}

			if got := seen.Moved(prefixes(t, test.now...)); got != test.moved {
				t.Errorf("from %v to %v: moved %t, want %t", test.before, test.now, got, test.moved)
			}
		})
	}

	// A prefix that is none is no subnet.
	var seen another.Subnets

	if seen.Moved([]netip.Prefix{{}}) || seen.Moved(prefixes(t, "10.0.0.7/24")) {
		t.Error("an interface whose address was no prefix has moved")
	}
}

// A host that goes from one network to the next has no address of a
// family for a while: the ones it gets are held against those it had.
func TestWhatAnInterfaceWasOnIsKeptWhileItHasNoAddressThatTells(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		seen  [][]string
		moved []bool
	}{
		"addresses, none, others": {
			[][]string{{"192.168.1.20/24"}, nil, {"10.0.0.7/24"}},
			[]bool{false, false, true},
		},
		"addresses, none, the same": {
			[][]string{{"192.168.1.20/24"}, nil, {"192.168.1.20/24"}},
			[]bool{false, false, false},
		},
		"addresses, none twice, others, and those again": {
			[][]string{{"192.168.1.20/24"}, nil, nil, {"10.0.0.7/24"}, {"10.0.0.8/24"}},
			[]bool{false, false, false, true, false},
		},
		"a prefix, the link-local address alone, another prefix": {
			[][]string{{"fe80::1/64", "2001:db8:1::5/64"}, {"fe80::1/64"}, {"fe80::1/64", "2001:db8:2::5/64"}},
			[]bool{false, false, true},
		},
		"none, then the first there are": {
			[][]string{nil, {"fe80::1/64"}, {"10.0.0.7/24"}},
			[]bool{false, false, false},
		},
		"there and back": {
			[][]string{{"192.168.1.20/24"}, {"10.0.0.7/24"}, {"192.168.1.20/24"}},
			[]bool{false, true, true},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var seen another.Subnets

			for at, addrs := range test.seen {
				if got := seen.Moved(prefixes(t, addrs...)); got != test.moved[at] {
					t.Errorf("at %d, with %v: moved %t, want %t", at, addrs, got, test.moved[at])
				}
			}
		})
	}
}

// An interface taken as on another network already, by its other family
// or by a sleep, is seen anew: the addresses it is given there tell of
// no other move, and those after them do.
func TestAnInterfaceSeenAnewForgetsWhatItWasOn(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		before, anew, then []string
		moved              bool
	}{
		"with the link-local address alone, then another prefix": {
			[]string{"fe80::1/64", "2001:db8:1::5/64"},
			[]string{"fe80::1/64"},
			[]string{"fe80::1/64", "2001:db8:2::5/64"},
			false,
		},
		"with no address, then others": {
			[]string{"192.168.1.20/24"}, nil, []string{"10.0.0.7/24"}, false,
		},
		"with the addresses it had, then others": {
			[]string{"192.168.1.20/24"}, []string{"192.168.1.20/24"}, []string{"10.0.0.7/24"}, true,
		},
		"with other addresses, then more of the same subnet": {
			[]string{"192.168.1.20/24"}, []string{"10.0.0.7/24"}, []string{"10.0.0.8/24"}, false,
		},
		"with other addresses, then the first again": {
			[]string{"192.168.1.20/24"}, []string{"10.0.0.7/24"}, []string{"192.168.1.20/24"}, true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var seen another.Subnets

			seen.Moved(prefixes(t, test.before...))
			seen.Anew(prefixes(t, test.anew...))

			if got := seen.Moved(prefixes(t, test.then...)); got != test.moved {
				t.Errorf("from %v, anew with %v, to %v: moved %t, want %t",
					test.before, test.anew, test.then, got, test.moved)
			}
		})
	}
}

func TestAHostSleptWhenTheClockOnTheWallRanAhead(t *testing.T) {
	t.Parallel()

	const within = 6 * time.Second

	last := time.Now()
	wall := last.Round(0)

	for name, test := range map[string]struct {
		now   time.Time
		slept bool
	}{
		"a look in time":      {last.Add(2 * time.Second), false},
		"a look at the bound": {last.Add(within), false},
		"a look late, by the clock the program measures": {last.Add(within + time.Nanosecond), true},
		"a look after a sleep that clock did not count":  {wall.Add(time.Hour), true},
		"the clock on the wall set back":                 {wall.Add(-time.Hour), false},
	} {
		if got := another.Slept(last, test.now, within); got != test.slept {
			t.Errorf("%s: slept %t, want %t", name, got, test.slept)
		}
	}

	// A sleep the measuring clock did not count: it says two seconds went
	// by, and the wall an hour. time.Now holds both readings.
	if later := time.Now(); !another.Slept(later.Add(-time.Hour).Round(0), later, within) {
		t.Error("an hour on the wall is no sleep")
	}
}
