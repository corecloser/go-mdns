package engine

import (
	"bytes"
	"container/heap"
	"math/rand/v2"
	"slices"
	"time"

	"go.farcloser.world/mdns/internal/wire"
)

// What RFC 6762 has a cache do, and when.
const (
	// A record said goodbye to, or replaced, is kept this long: time for
	// another host that has it to say so (sections 10.1 and 10.2).
	grace = time.Second
	// A record that is still looked for is asked about again at 80% of
	// its life, and three more times 5% apart, each up to 2% late
	// (section 5.2).
	refreshFirst = 80
	refreshStep  = 5
	refreshes    = 4
	refreshLate  = 2
	percent      = 100
	// A record in doubt is forgotten when no one confirms it this long
	// (sections 10.4 and 10.5), after the second of two questions that
	// went unanswered, themselves no further apart.
	doubt        = 10 * time.Second
	unanswered   = 2
	reconfirmTwo = time.Second
	// maxLife is the longest a record is remembered, whatever it says:
	// more is no lifetime Multicast DNS has a use for.
	maxLife = 7 * 24 * time.Hour
	// maxCached is how many records a link holds before one that no one
	// asks about is no longer taken in: a neighbour cannot make a host
	// remember without end. What was taken in while asked about stays
	// when the asker goes.
	maxCached = 4096
	// maxHeld is how many are remembered on a link at all, asked about
	// or not: what is browsed for is a neighbour's to fill as well.
	maxHeld = 4 * maxCached
)

// set is the records a link has heard of a name, of one type.
type set struct {
	// by is them, by their data.
	by map[string]*entry
	// flushed is when one that is its holder's alone last took the
	// others with it.
	flushed time.Time
}

// records is the records a link has heard of a name, of one type.
func (l *link) records(key string, kind uint16) map[string]*entry {
	if known := l.cache[key][kind]; known != nil {
		return known.by
	}

	return nil
}

// entry is a record heard on a link.
type entry struct {
	record wire.Record
	// key is its name as names are compared, and raw its data with no
	// name compressed: what tells it from another record of its name
	// and type.
	key string
	raw []byte
	// heard is when it was last said, life for how long it was said to
	// last then, and expires when it is forgotten.
	heard   time.Time
	life    time.Duration
	expires time.Time
	// late is how late its refreshes are, and asked how many were sent.
	late  time.Duration
	asked int
	// missed is how many questions of other hosts should have brought
	// it and did not, and since when the last of them counted was.
	missed int
	since  time.Time
	// doubted is when it is forgotten for want of a confirmation, when
	// it was said not to be true.
	doubted time.Time
	// at is when it is next looked at, and index where it is among the
	// records of its link that wait to be: below zero when it is not.
	at    time.Time
	index int
}

// byTime is the records a link has heard, the one to look at soonest
// first.
type byTime []*entry

func (b *byTime) Len() int           { return len(*b) }
func (b *byTime) Less(i, j int) bool { return (*b)[i].at.Before((*b)[j].at) }

func (b *byTime) Swap(i, j int) {
	(*b)[i], (*b)[j] = (*b)[j], (*b)[i]
	(*b)[i].index, (*b)[j].index = i, j
}

func (b *byTime) Push(pushed any) {
	if one, ok := pushed.(*entry); ok {
		one.index = len(*b)
		*b = append(*b, one)
	}
}

func (b *byTime) Pop() any {
	old := *b
	last := old[len(old)-1]
	last.index = -1
	// Not a slice of the same: what is forgotten would be kept by the
	// room it leaves.
	*b = slices.Delete(old, len(old)-1, len(old))

	return last
}

// refresh is when the record is next asked about, if it is looked for.
func (n *entry) refresh() (time.Time, bool) {
	if n.asked >= refreshes {
		return time.Time{}, false
	}

	return n.heard.Add(n.life*time.Duration(refreshFirst+refreshStep*n.asked)/percent + n.late), true
}

// gone is when the record is forgotten whatever happens, and whether
// that time has come.
func (n *entry) gone(now time.Time) (time.Time, bool) {
	when := n.expires
	if !n.doubted.IsZero() && n.doubted.Before(when) {
		when = n.doubted
	}

	if lost := n.since.Add(doubt); n.missed >= unanswered && lost.Before(when) {
		when = lost
	}

	return when, !now.Before(when)
}

// alive says whether the record can still be told of.
func (n *entry) alive(now time.Time) bool {
	_, gone := n.gone(now)

	return !gone
}

// learn takes a record a link heard in an answer.
func (e *Engine) learn(heard *link, record wire.Record) {
	raw, err := wire.AppendData(nil, record.Data)
	if err != nil {
		return
	}

	key, kind := nameKey(record.Name), record.Type()
	known := heard.cache[key][kind]
	fresh := heard.records(key, kind)[string(raw)]

	// A goodbye: what is known goes in a second, and nothing is learned.
	if record.TTL == 0 {
		if fresh != nil {
			e.shorten(heard, fresh)
		}

		return
	}

	// The record is its holder's alone: what else was heard of its name
	// and type goes with it.
	if record.Flush && known != nil {
		e.alone(heard, known, fresh)
	}

	life := min(time.Duration(record.TTL)*time.Second, maxLife)

	switch {
	case fresh != nil:
	case len(heard.due) >= maxCached && !e.interested(heard, key, kind), len(heard.due) >= maxHeld:
		return
	default:
		fresh = &entry{key: key, raw: raw, index: -1}

		if heard.cache[key] == nil {
			heard.cache[key] = map[uint16]*set{}
		}

		if known == nil {
			known = &set{by: map[string]*entry{}}
			heard.cache[key][kind] = known
		}

		known.by[string(raw)] = fresh

		defer e.touched(heard, key)
	}

	fresh.record, fresh.heard, fresh.life, fresh.expires = record, e.now, life, e.now.Add(life)
	fresh.asked, fresh.missed, fresh.doubted = 0, 0, time.Time{}
	// Of the life it was said to have this time: one kept from a longer
	// life would put every refresh after the end of a shorter.
	fresh.late = rand.N(life*refreshLate/percent + 1) // #nosec G404 -- a delay, not a secret

	e.look(heard, fresh)
}

// alone leaves a second to live to what a link heard of a name and a
// type more than a second ago, but for one record: the one heard now,
// which is its holder's alone (section 10.2). Once for all that is
// heard at one time: what the first left has just been heard.
func (e *Engine) alone(heard *link, known *set, but *entry) {
	if known.flushed.Equal(e.now) {
		return
	}

	known.flushed = e.now

	for _, other := range known.by {
		if other != but && e.now.Sub(other.heard) > grace {
			e.shorten(heard, other)
		}
	}
}

// shorten leaves a record a second to live, if it had more.
func (e *Engine) shorten(heard *link, short *entry) {
	if last := e.now.Add(grace); last.Before(short.expires) {
		short.expires = last
		e.look(heard, short)
	}
}

// next is when the record next needs looking at: when it is forgotten,
// or sooner when it is looked for and to be asked about again. A record
// no one looks for wakes no one until it goes.
func (n *entry) next(now time.Time, wanted bool) time.Time {
	when, _ := n.gone(now)
	if at, more := n.refresh(); wanted && more && at.Before(when) {
		return at
	}

	return when
}

// look has a record looked at when it next needs to be. Whatever brings
// that time forward comes here: a time kept too long is a record
// forgotten late, or not asked about.
func (e *Engine) look(heard *link, one *entry) {
	one.at = one.next(e.now, e.interested(heard, one.key, one.record.Type()))

	if one.index < 0 {
		heap.Push(&heard.due, one)
	} else {
		heap.Fix(&heard.due, one.index)
	}

	e.soon(heard)
}

// soon makes sure a link's records are looked at by the time the first
// of them needs to be.
func (e *Engine) soon(heard *link) {
	if len(heard.due) == 0 {
		return
	}

	first := heard.due[0].at
	if heard.sweep != nil && heard.sweep.index >= 0 && !first.Before(heard.sweep.at) {
		return
	}

	e.cancel(heard.sweep)
	heard.sweep = e.at(first, func() { e.swept(heard) })
}

// swept looks at the records of a link whose time has come, and at no
// other: forgets those that are over, and asks again about those that
// are looked for and getting old.
func (e *Engine) swept(heard *link) {
	heard.sweep = nil

	var lost []string

	for len(heard.due) > 0 && !heard.due[0].at.After(e.now) {
		one := heard.due[0]

		if !one.alive(e.now) {
			heap.Pop(&heard.due)
			heard.drop(one)

			lost = append(lost, one.key)

			continue
		}

		wanted := e.interested(heard, one.key, one.record.Type())
		if wanted {
			e.refresh(heard, one)
		}

		one.at = one.next(e.now, wanted)

		heap.Fix(&heard.due, 0)
	}

	// Once for a name, however many of its records went.
	slices.Sort(lost)

	for _, key := range slices.Compact(lost) {
		e.touched(heard, key)
	}

	e.soon(heard)
}

// drop takes a record out of what a link has heard.
func (l *link) drop(one *entry) {
	kinds, kind := l.cache[one.key], one.record.Type()

	delete(kinds[kind].by, string(one.raw))

	if len(kinds[kind].by) == 0 {
		delete(kinds, kind)
	}

	if len(kinds) == 0 {
		delete(l.cache, one.key)
	}
}

// refresh asks again about a record that is looked for, when its time
// to be asked about has come: once, however many of its times have, and
// not when a question said on the link within the last second asked
// for it already. Every record a question is answered by has that one
// question and a time of its own: a neighbour that says many would
// have it said as often.
func (e *Engine) refresh(heard *link, old *entry) {
	due := false

	for at, more := old.refresh(); more && !e.now.Before(at); at, more = old.refresh() {
		old.asked++
		due = true
	}

	// A record looked at ahead of its time is not due.
	if !due {
		return
	}

	// The question is the one that is asked: for any type, when no one
	// asks for the record's own. A name's records of many types then
	// have one question between them too.
	key := askKey{name: nameKey(old.record.Name), kind: old.record.Type()}
	if !slices.ContainsFunc(e.named[key.name], func(asked *asking) bool {
		return asked.key.kind == key.kind && asked.paces[heard] != nil
	}) {
		key.kind = wire.TypeANY
	}

	// A question asks for what it does not say is known: the records
	// with half their lives left or less (known). One said within the
	// second that did not ask for this record leaves it to be asked
	// about now, or its holder would never be asked for it.
	if said, was := heard.put[key]; was && e.now.Sub(said) < askAgain && 2*old.expires.Sub(said) <= old.life {
		return
	}

	e.enqueue(heard, wire.Question{Name: old.record.Name, Type: key.kind, Class: wire.ClassIN})
}

// lookup is the records a link has heard that answer a question, and
// that can still be told of.
func (l *link) lookup(key string, kind uint16, now time.Time) []*entry {
	var found []*entry

	for held, known := range l.cache[key] {
		if kind != wire.TypeANY && kind != held {
			continue
		}

		for _, one := range known.by {
			if one.alive(now) {
				found = append(found, one)
			}
		}
	}

	// A map has no order, and what is told of has to have one.
	slices.SortFunc(found, func(one, other *entry) int {
		if one.record.Type() != other.record.Type() {
			return int(one.record.Type()) - int(other.record.Type())
		}

		return bytes.Compare(one.raw, other.raw)
	})

	return found
}

// Reconfirm says that a record was acted on and was wrong. It is asked
// about again on every link that heard it, and forgotten where no one
// confirms it within ten seconds.
func (e *Engine) Reconfirm(record wire.Record) error {
	raw, err := wire.AppendData(nil, record.Data)
	if err != nil {
		return ErrInvalid
	}

	question := wire.Question{Name: record.Name, Type: record.Type(), Class: wire.ClassIN}

	return e.do(func() {
		for _, heard := range e.links {
			var doubted []*entry

			for _, one := range heard.records(nameKey(record.Name), record.Type()) {
				// A text record is its name's one: whichever was heard is
				// the one doubted, as what a program read of it need not
				// be every byte it had.
				if (bytes.Equal(one.raw, raw) || record.Type() == wire.TypeTXT) && one.doubted.IsZero() {
					doubted = append(doubted, one)
				}
			}

			if len(doubted) > 0 {
				e.doubt(heard, question, doubted)
			}
		}
	})
}

// doubt gives records of one name and type ten seconds to be confirmed,
// and asks about them: twice, as RFC 6762 section 10.4 has it, and once
// more. They are asked about together, as their question is one: a time
// to ask for each would say it once for each, in as many messages, when
// the link sends between two of them.
func (e *Engine) doubt(heard *link, question wire.Question, doubted []*entry) {
	for _, one := range doubted {
		one.doubted = e.now.Add(doubt)
		e.look(heard, one)
	}

	// At once, whatever was asked a moment ago: a question said before
	// these were in doubt said to know them, and asked no one for them.
	e.enqueue(heard, question)

	key := askKey{name: nameKey(question.Name), kind: question.Type}

	// The later questions are those of the records of the name and type
	// that were doubted before these, while the first of them is yet to
	// be said: every record then has the three.
	if before := heard.confirming[key]; before != nil {
		before.doubted = append(before.doubted, doubted...)

		return
	}

	if heard.confirming == nil {
		heard.confirming = map[askKey]*confirming{}
	}

	together := &confirming{doubted: doubted}
	heard.confirming[key] = together

	for at, wait := range []time.Duration{reconfirmTwo, reconfirmTwo * (unanswered + 1)} {
		e.after(wait, func() {
			if at == 0 {
				delete(heard.confirming, key)
			}

			still := func(one *entry) bool { return !one.doubted.IsZero() }

			if e.links[heard.wire] == heard && slices.ContainsFunc(together.doubted, still) {
				e.enqueue(heard, question)
			}
		})
	}
}

// confirming is the records of one name and type that a link has in
// doubt and has two more questions to ask about.
type confirming struct {
	doubted []*entry
}
