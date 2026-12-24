// Package another tells when a link of the host may have become another
// link: one on which what was heard is no longer true, and what was
// claimed is to be claimed again (RFC 6762, sections 8 and 10.3).
package another

import (
	"net/netip"
	"slices"
	"time"
)

// Subnets is the subnets that an interface's addresses of one family
// were on, when last it had any that tell. The zero value has seen none.
//
// It is kept for as long as the interface is there, the family's link or
// not: a host that goes from one network to the next has no address of
// a family for a while, and the ones it gets are to be held against
// those it had.
type Subnets struct {
	last []netip.Prefix
}

// Moved takes the addresses the interface has now, and reports whether
// they are all on other subnets than the last that told: it had some,
// has some, and no subnet it is on now is one it was on.
//
// An IPv6 link-local address is on the same subnet on every network, and
// tells nothing: with none but such, or none at all, what was seen is
// kept as it is.
//
// Two networks that hand out the same subnet are not told apart.
func (s *Subnets) Moved(now []netip.Prefix) bool {
	present := subnets(now)
	if len(present) == 0 {
		return false
	}

	moved := len(s.last) > 0 && !slices.ContainsFunc(present, func(subnet netip.Prefix) bool {
		return slices.Contains(s.last, subnet)
	})

	s.last = present

	return moved
}

// Anew takes the addresses the interface has now as the first it is
// seen with, and forgets what it was on. It is for an interface taken
// as on another network already, by its other family or by a sleep:
// the addresses it is given there tell of no other move.
func (s *Subnets) Anew(now []netip.Prefix) {
	s.last = subnets(now)
}

func subnets(addrs []netip.Prefix) []netip.Prefix {
	var found []netip.Prefix

	for _, addr := range addrs {
		if !addr.IsValid() || addr.Addr().Is6() && addr.Addr().IsLinkLocalUnicast() {
			continue
		}

		found = append(found, addr.Masked())
	}

	return found
}

// Slept reports whether more time went by between two looks at the host
// than within, by the clock on the wall: the host slept, or the program
// was held, and what was known at the first look may be of another
// network. The clock a program measures time with stops in a sleep on
// some systems, and tells nothing there.
//
// A clock on the wall that is set forward by more than within reads as a
// sleep, and one set back during a sleep hides it.
func Slept(last, now time.Time, within time.Duration) bool {
	// Round drops the reading of the measuring clock, which Sub compares
	// alone when both times have one.
	return now.Round(0).Sub(last.Round(0)) > within
}
