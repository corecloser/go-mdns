package engine

import (
	"cmp"
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"

	"go.farcloser.world/mdns/internal/wire"
	"go.farcloser.world/mdns/transport"
)

// How RFC 6762 section 6 has a host answer.
const (
	// What others may answer too is answered after 20 to 120 ms, so that
	// not all answer at once; what is this host's alone, at once.
	sharedLeast = 20 * time.Millisecond
	sharedMost  = 120 * time.Millisecond
	// A question cut short is answered after 400 to 500 ms: time for the
	// rest of what its asker knows to come (7.2).
	cutLeast = 400 * time.Millisecond
	cutMost  = 500 * time.Millisecond
	// No record is said to all twice in a second on a link; but to a
	// host asking for the name, to which it may be said again after
	// 250 ms.
	sayEvery    = time.Second
	defendEvery = 250 * time.Millisecond
	// A record said to all within a quarter of its life need not be
	// again for one host that would take an answer of its own (5.4).
	quarter = 4
	// A resolver that is not a Multicast DNS one is told no record lasts
	// over ten seconds (6.7).
	legacyTTL = 10
	// An address is answered alone ten times a second on a link, and so
	// many addresses are counted at a time. The RFC sets no bound: what
	// is said to all has one, and what is said to one address had none,
	// which anyone on the link may write as the source of a question.
	aloneRate    = 10
	aloneSources = 256
)

// held is what a link means to answer to a question that was cut short,
// once the rest of what its asker knows has come.
type held struct {
	// records is what was to be said when the question came, the sets
	// that are this host's alone whole, and known those of them its
	// asker has said it knows, then or since: a set is weighed when all
	// has come, and said whole or not at all.
	records []*owned
	known   map[*owned]struct{}
	timer   *timer
}

// questioned takes a question another host asked, and answers it with
// what stands on the link.
func (e *Engine) questioned(heard *link, arrived arrival) {
	source := arrived.from.Addr().WithZone("")
	message := arrived.message
	legacy := arrived.from.Port() != transport.Port

	// A question sent to this host alone is taken from the link, and no
	// further (5.5); and so is one that can only be answered to its
	// asker alone, which goes wherever its source says.
	if (!arrived.group || legacy) && !heard.neighbour(source) {
		return
	}

	if !legacy {
		e.continued(heard, source, message)
	}

	planned := plan{all: true, whole: true, proposed: proposedIn(message.Authorities)}

	// A question a message repeats is one question, and a record one
	// answer whatever the number of questions it answers: what a message
	// has a host say, and what it costs it, goes by what is asked and
	// not by how often.
	asked := make(map[posed]struct{}, len(message.Questions))

	for _, question := range message.Questions {
		if question.Class != wire.ClassIN && question.Class != classANY {
			continue
		}

		one := posed{nameKey(question.Name), question.Type, question.Class, question.Unicast}
		if _, again := asked[one]; again {
			continue
		}

		asked[one] = struct{}{}

		// Another host asking for a name with what it means to say of
		// it: one of the two may have to yield.
		e.tiebreak(heard, question, message.Authorities)

		planned.take(heard, arrived, question, e.now, e.ours(source))
	}

	e.answer(heard, arrived, planned)
}

// answer says what was planned in answer to a message of questions, to
// its asker alone no more often than an address is.
func (e *Engine) answer(heard *link, arrived arrival, planned plan) {
	legacy := arrived.from.Port() != transport.Port

	// Past what an address is answered alone, what it asks is answered
	// to all, which has bounds of its own; or not at all, to a resolver
	// that would not hear that.
	if len(planned.alone) > 0 && !heard.spares(arrived.from.Addr().WithZone(""), e.now) {
		if legacy {
			return
		}

		planned.aloud()
	}

	if legacy {
		// Nothing to say, nothing to keep the message for.
		if len(planned.alone) == 0 {
			return
		}

		e.after(planned.wait(), func() {
			if e.links[heard.wire] == heard {
				heard.legacy(arrived, heard.still(planned.alone))
			}
		})

		return
	}

	e.carry(heard, arrived, planned)
}

// spares says whether an address may be answered alone once more this
// second, and counts the answer.
func (l *link) spares(source netip.Addr, now time.Time) bool {
	if now.Sub(l.sparedAt) >= time.Second {
		clear(l.spared)
		l.sparedAt = now
	}

	count, counted := l.spared[source]
	if count >= aloneRate || !counted && len(l.spared) >= aloneSources {
		return false
	}

	if l.spared == nil {
		l.spared = map[netip.Addr]int{}
	}

	l.spared[source] = count + 1

	return true
}

// carry does what was planned in answer to a message of questions.
func (e *Engine) carry(heard *link, arrived arrival, planned plan) {
	wait := planned.wait()

	// What defends a name waits for nothing, whatever else the message
	// asks (6.3): in a message of its own when the rest waits.
	defence, rest := planned.alone, []*owned(nil)
	if wait > 0 {
		defence = slices.DeleteFunc(
			slices.Clone(planned.alone),
			func(record *owned) bool { return !planned.defends(record) },
		)
		rest = slices.DeleteFunc(slices.Clone(planned.alone), planned.defends)
	}

	for _, part := range []struct {
		records []*owned
		wait    time.Duration
	}{{defence, 0}, {rest, wait}} {
		if len(part.records) > 0 {
			e.after(part.wait, func() {
				if e.links[heard.wire] == heard {
					heard.respondTo(heard.still(part.records), arrived.from)
				}
			})
		}
	}

	var held []*owned

	for _, record := range planned.answers {
		switch {
		case planned.defends(record):
			e.reply(heard, record, e.now, true)
		case arrived.message.Header.Truncated:
			held = append(held, record)
		default:
			e.reply(heard, record, e.now.Add(wait), false)
		}
	}

	if len(held) > 0 {
		e.hold(heard, arrived.from.Addr().WithZone(""), held, arrived.message.Answers)
	}
}

// continued takes more of what a host knows, after a question of its
// that was cut short: what it knows is not said.
func (e *Engine) continued(heard *link, source netip.Addr, message wire.Message) {
	waiting := heard.held[source]
	if waiting == nil {
		return
	}

	waiting.learn(message.Answers)

	if message.Header.Truncated {
		e.cancel(waiting.timer)
		waiting.timer = e.after(between(cutLeast, cutMost), func() { e.release(heard, source) })
	}
}

// posed is a question as a message may repeat it.
type posed struct {
	name    string
	kind    uint16
	class   uint16
	unicast bool
}

// plan is what is to be answered to a message of questions.
type plan struct {
	// answers is what is to be said to all, and alone what is to be
	// said to the asker; taken is what is in each already.
	answers []*owned
	alone   []*owned
	taken   map[taking]struct{}
	// proposed is what the message proposes records of, and defended
	// the records that answer a host asking for their name with what it
	// means to say of it.
	proposed map[offer]struct{}
	defended map[*owned]struct{}
	// all says every record is this host's alone, and whole that every
	// question has an answer.
	all   bool
	whole bool
}

func (p *plan) defends(record *owned) bool {
	_, defended := p.defended[record]

	return defended
}

func (p *plan) defend(record *owned) {
	if p.defended == nil {
		p.defended = map[*owned]struct{}{}
	}

	p.defended[record] = struct{}{}
}

// aloud has what was to be said to the asker alone said to all.
func (p *plan) aloud() {
	for _, record := range p.alone {
		p.give(record, false, true)
	}

	p.alone = nil
}

// wait is how long an answer waits: nothing when every question is
// answered with what is this host's alone, no one else being about to
// answer.
func (p *plan) wait() time.Duration {
	if p.all && p.whole {
		return 0
	}

	return between(sharedLeast, sharedMost)
}

// offer is a name and a type a message proposes a record of; and the
// name with any type, which a question for any is answered by.
type offer struct {
	name string
	kind uint16
}

// proposedIn is what the records a message proposes are of. Made once
// for a message: a neighbour may ask hundreds of questions in one, and
// propose as many records.
func proposedIn(records []wire.Record) map[offer]struct{} {
	if len(records) == 0 {
		return nil
	}

	offers := make(map[offer]struct{}, 2*len(records))

	for _, record := range records {
		key := nameKey(record.Name)
		offers[offer{key, record.Type()}] = struct{}{}
		offers[offer{key, wire.TypeANY}] = struct{}{}
	}

	return offers
}

// claims says whether the message asks a question as a host that means
// to take the name does: with a record that answers it among what it
// proposes (RFC 6762 section 6).
func (p *plan) claims(question wire.Question) bool {
	if p.proposed == nil {
		return false
	}

	_, claimed := p.proposed[offer{nameKey(question.Name), question.Type}]

	return claimed
}

// take adds what answers one question.
//
// local says the asker is another program on this host. What is said
// to this host alone reaches one of the programs on the port, the first
// to have bound it on most systems (RFC 6762 section 15.1), and not
// surely the one that asked: it is answered to all.
func (p *plan) take(heard *link, arrived arrival, question wire.Question, now time.Time, local bool) {
	source := arrived.from.Addr().WithZone("")
	legacy := arrived.from.Port() != transport.Port
	claimed := p.claims(question)
	matched := heard.matching(question)
	p.whole = p.whole && len(matched) > 0

	said := unknown(matched, func(record *owned) bool { return knows(arrived.message.Answers, record) })

	for index, record := range matched {
		if !said[index] {
			continue
		}

		p.all = p.all && record.unique()

		// To the asker alone, when it would take that and the record
		// was said to all not long ago.
		quiet := !local && (question.Unicast || !arrived.group) && heard.neighbour(source) &&
			!record.told.IsZero() && now.Sub(record.told) < time.Duration(record.record.TTL)*time.Second/quarter

		// And to a host asking for the name, always: it has 750 ms to
		// learn that the name is taken.
		defending := claimed && record.unique()
		if defending {
			p.defend(record)
		}

		defended := defending && question.Unicast && heard.neighbour(source)

		p.give(record, legacy || quiet || defended, !legacy && !quiet)
	}
}

// give adds a record to what is to be said, to the asker alone, to all
// or both.
func (p *plan) give(record *owned, alone, all bool) {
	if alone && p.once(record, true) {
		p.alone = append(p.alone, record)
	}

	if all && p.once(record, false) {
		p.answers = append(p.answers, record)
	}
}

// taking is a record in what is to be said, to the asker alone or to
// all.
type taking struct {
	record *owned
	alone  bool
}

// once says whether a record is not yet in what is to be said, and
// counts it in: a record is said once however often a message asks for
// it, and a name's records answer the question for any type as well.
func (p *plan) once(record *owned, alone bool) bool {
	if _, there := p.taken[taking{record, alone}]; there {
		return false
	}

	if p.taken == nil {
		p.taken = map[taking]struct{}{}
	}

	p.taken[taking{record, alone}] = struct{}{}

	return true
}

// between is a wait chosen at random between two.
func between(least, most time.Duration) time.Duration {
	return least + rand.N(most-least) // #nosec G404 -- a delay, not a secret
}

// unknown says which of the records that answer an asker are to be said
// to one that knows some of them. What others may say too is left out
// record by record (7.1). What is this host's alone is said whole or
// not at all (10.2), a set being the records of a name and a type: one
// said in part, with the bit that has its hearers forget the rest,
// takes from every other neighbour the members the asker knew.
func unknown(matched []*owned, known func(*owned) bool) []bool {
	type set struct {
		key  string
		kind uint16
	}

	setOf := func(record *owned) set { return set{record.key, record.record.Type()} }
	said := make([]bool, len(matched))
	partly := map[set]struct{}{}

	for index, record := range matched {
		said[index] = !known(record)

		if said[index] && record.unique() {
			partly[setOf(record)] = struct{}{}
		}
	}

	for index, record := range matched {
		if _, whole := partly[setOf(record)]; record.unique() && whole {
			said[index] = true
		}
	}

	return said
}

// knows says whether what an asker says it knows holds a record, with
// at least half its life left: such a record is not said again (7.1).
func knows(known []wire.Record, record *owned) bool {
	return slices.ContainsFunc(known, func(one wire.Record) bool {
		if 2*uint64(one.TTL) < uint64(record.record.TTL) || one.Type() != record.record.Type() ||
			nameKey(one.Name) != record.key {
			return false
		}

		raw, err := wire.AppendData(nil, one.Data)

		return err == nil && record.is(record.key, one.Type(), raw)
	})
}

// elsewhere says whether a record is one this Engine says itself on
// another of its links than the one it was heard on: heard round a
// bridge, it is this host, and no one to lose a name to (RFC 6762
// section 14). A record another program on the host says is not: it is
// told from this Engine's by what it says, not by where it comes from.
func (e *Engine) elsewhere(heard *link, record wire.Record) bool {
	raw, err := wire.AppendData(nil, record.Data)
	if err != nil {
		return false
	}

	key, kind := nameKey(record.Name), record.Type()
	same := func(one *owned) bool { return one.is(key, kind, raw) }

	for _, via := range e.links {
		if via == heard {
			continue
		}

		// What it says there of the types a name has is its own too.
		if denial := via.denials[key]; denial != nil && same(denial) {
			return true
		}

		for _, stood := range via.standing {
			if slices.ContainsFunc(stood.records, same) {
				return true
			}
		}
	}

	return false
}

// ours says whether an address is one of this host's: what comes from
// it is another program on the host.
func (e *Engine) ours(addr netip.Addr) bool {
	for _, via := range e.links {
		if slices.ContainsFunc(via.addrs, func(own netip.Prefix) bool { return own.Addr() == addr }) {
			return true
		}
	}

	return false
}

// matching is the records standing on a link that answer a question;
// or, for a name that is this host's alone and has no record of the
// type asked for, the record that says so (6.1).
func (l *link) matching(question wire.Question) []*owned {
	key := nameKey(question.Name)

	var (
		matched []*owned
		held    bool
	)

	l.asked++

	for _, stood := range l.standing {
		if !stood.live {
			continue
		}

		for _, record := range stood.records {
			if record.key != key {
				continue
			}

			held = held || record.unique()

			if record.answers(question.Type) && record.first(l.asked) {
				matched = append(matched, record)
			}
		}
	}

	if len(matched) == 0 && held && question.Type != wire.TypeANY {
		return l.denied(key)
	}

	return matched
}

// denied is the denial of a name, when there is one to say. A name with
// an address has none on an Engine that speaks one family alone: the
// record would say the name has no address of the other family, which
// such an Engine does not know, and which another responder on this
// host may be saying it has (RFC 6762 section 6.2).
func (l *link) denied(key string) []*owned {
	said := l.denial(key)

	types, is := said.record.Data.(wire.NSEC)
	if is && l.single && (slices.Contains(types.Types, wire.TypeA) || slices.Contains(types.Types, wire.TypeAAAA)) {
		return nil
	}

	return []*owned{said}
}

// denial is the record that says which types a name of this host's has
// on a link, and so which it has not.
func (l *link) denial(key string) *owned {
	if known := l.denials[key]; known != nil {
		return known
	}

	var (
		types []uint16
		first wire.Record
	)

	for _, stood := range l.standing {
		for _, record := range stood.records {
			if !stood.live || record.key != key || !record.unique() {
				continue
			}

			if len(types) == 0 {
				first = record.record
			}

			if !slices.Contains(types, record.record.Type()) {
				types = append(types, record.record.Type())
			}
		}
	}

	slices.Sort(types)

	said := &owned{
		record: wire.Record{
			Name: first.Name, Class: wire.ClassIN, Flush: true, TTL: first.TTL,
			Data: wire.NSEC{Next: first.Name, Types: types},
		},
		key: key,
	}
	said.raw, _ = wire.AppendData(nil, said.record.Data)
	said.told = l.lately[said.what()]

	if l.denials == nil {
		l.denials = map[string]*owned{}
	}

	l.denials[key] = said

	return said
}

// hold keeps what is to be answered to a question that was cut short,
// until the rest of what its asker knows has come.
func (e *Engine) hold(heard *link, source netip.Addr, answers []*owned, known []wire.Record) {
	if heard.held == nil {
		heard.held = map[netip.Addr]*held{}
	}

	waiting := heard.held[source]
	if waiting == nil {
		waiting = &held{known: map[*owned]struct{}{}}
		heard.held[source] = waiting
	}

	for _, record := range answers {
		if !slices.Contains(waiting.records, record) {
			waiting.records = append(waiting.records, record)
		}
	}

	waiting.learn(known)
	e.cancel(waiting.timer)
	waiting.timer = e.after(between(cutLeast, cutMost), func() { e.release(heard, source) })
}

// learn takes more of what the asker of a question cut short knows.
func (h *held) learn(known []wire.Record) {
	for _, record := range h.records {
		if knows(known, record) {
			h.known[record] = struct{}{}
		}
	}
}

// release says what was held for a question cut short, less what its
// asker turned out to know.
func (e *Engine) release(heard *link, source netip.Addr) {
	waiting := heard.held[source]
	if waiting == nil {
		return
	}

	delete(heard.held, source)

	said := unknown(waiting.records, func(record *owned) bool {
		_, known := waiting.known[record]

		return known
	})

	for index, record := range waiting.records {
		if said[index] {
			e.reply(heard, record, e.now, false)
		}
	}
}

// reply puts a record among what a link is to say to all, at a time:
// not sooner than a second after it was last said there, or 250 ms to a
// host that is asking for the name.
func (e *Engine) reply(heard *link, record *owned, when time.Time, defending bool) {
	every := sayEvery
	if defending {
		every = defendEvery
	}

	if earliest := record.told.Add(every); !record.told.IsZero() && earliest.After(when) {
		when = earliest
	}

	if heard.out == nil {
		heard.out = map[*owned]time.Time{}
	}

	if planned, already := heard.out[record]; already && !planned.After(when) {
		return
	}

	heard.out[record] = when

	if heard.replying == nil || heard.replying.index < 0 || when.Before(heard.replying.at) {
		e.cancel(heard.replying)
		heard.replying = e.at(when, func() { e.replies(heard) })
	}
}

// sooner is the sooner of two times, no time being later than any.
func sooner(one, other time.Time) time.Time {
	if one.IsZero() || !other.IsZero() && other.Before(one) {
		return other
	}

	return one
}

// replies says to all what a link has to say and whose time has come,
// in one message where it fits (6.4).
func (e *Engine) replies(heard *link) {
	heard.replying = nil

	var (
		due  []*owned
		next time.Time
	)

	for record, when := range heard.out {
		if when.After(e.now) {
			next = sooner(next, when)

			continue
		}

		due = append(due, record)
		delete(heard.out, record)
	}

	slices.SortFunc(due, func(one, other *owned) int { return cmp.Compare(one.seq, other.seq) })

	heard.respond(heard.whole(heard.still(due)), e.now)

	if !next.IsZero() {
		heard.replying = e.at(next, func() { e.replies(heard) })
	}
}

// whole is records, and with each that is this host's alone every other
// of its name and type that stands on the link: one that came after the
// question is answered with those it was asked with, since an answer
// without it has its hearers forget it (RFC 6762 section 10.2).
func (l *link) whole(records []*owned) []*owned {
	said := slices.Clone(records)

	for _, record := range records {
		if !record.unique() {
			continue
		}

		for _, member := range l.with(record.key, record.record.Type()) {
			if member.unique() && !slices.Contains(said, member) {
				said = append(said, member)
			}
		}
	}

	slices.SortFunc(said, func(one, other *owned) int { return cmp.Compare(one.seq, other.seq) })

	return said
}

// repeated takes a record another host said to all: what this host was
// about to say of the same, for as long or less, need not be (7.4).
func (l *link) repeated(record wire.Record) {
	raw, err := wire.AppendData(nil, record.Data)
	if err != nil {
		return
	}

	key := nameKey(record.Name)

	for planned := range l.out {
		if planned.is(key, record.Type(), raw) && record.TTL >= planned.record.TTL {
			delete(l.out, planned)
		}
	}
}

// still is the records that are still answered for on the link, of
// those given: one withdrawn since it was to be said is not said.
func (l *link) still(records []*owned) []*owned {
	return slices.DeleteFunc(slices.Clone(records), func(record *owned) bool {
		if l.denials[record.key] == record {
			return false
		}

		return !slices.ContainsFunc(l.standing, func(stood *standing) bool {
			return stood.live && slices.Contains(stood.records, record)
		})
	})
}

// with is the records standing on the link of a name and of one of
// some types.
func (l *link) with(key string, kinds ...uint16) []*owned {
	var found []*owned

	for _, stood := range l.standing {
		for _, record := range stood.records {
			if stood.live && record.key == key && slices.Contains(kinds, record.record.Type()) {
				found = append(found, record)
			}
		}
	}

	return found
}

// additional is the records that go with those answered, because who
// asked for these will ask for those next (RFC 6763 section 12, RFC
// 6762 section 6.2): a service's SRV and TXT records with its PTR, a
// host's addresses with an SRV, its addresses of the other family with
// those of one, or that it has none.
func (l *link) additional(answers []*owned) []*owned {
	said := slices.Clone(answers)

	// What is added is looked at in turn: an SRV that came with a PTR
	// brings its host's addresses.
	for index := 0; index < len(said); index++ {
		for _, record := range l.goes(said[index]) {
			if !slices.Contains(said, record) {
				said = append(said, record)
			}
		}
	}

	return said[len(answers):]
}

// goes is the records that go with one.
func (l *link) goes(record *owned) []*owned {
	switch data := record.record.Data.(type) {
	case wire.Pointer:
		return l.with(nameKey(data.Target), wire.TypeSRV, wire.TypeTXT)
	case wire.Service:
		return l.with(nameKey(data.Target), wire.TypeA, wire.TypeAAAA)
	case wire.Address:
		other := wire.TypeA
		if data.Addr.Is4() {
			other = wire.TypeAAAA
		}

		// A host with no address of the other family says so.
		if others := l.with(record.key, other); len(others) > 0 || !record.unique() {
			return others
		}

		return l.denied(record.key)
	default:
		return nil
	}
}

// respond says records to all on the link, at a time, with what goes
// with them.
func (l *link) respond(records []*owned, now time.Time) {
	l.write(records, false, l.say, now)
}

// goodbye takes records back from all on the link.
func (l *link) goodbye(records []*owned) {
	l.write(records, true, l.say, time.Time{})
}

// respondTo says records to one host alone.
func (l *link) respondTo(records []*owned, dest netip.AddrPort) {
	l.write(records, false, func(message []byte) { _ = l.wire.Unicast(message, dest) }, time.Time{})
}

// write writes records as an answer, in as many messages as it takes,
// and hands each to be sent. all is when they are said to all, and zero
// when they are not: what all have heard is not to be said to them
// again within a second (RFC 6762 section 6), whether it was asked for
// or went along, and need not be answered again.
func (l *link) write(records []*owned, goodbye bool, send func([]byte), all time.Time) {
	if len(records) == 0 {
		return
	}

	header := wire.Header{Response: true, Authoritative: true}
	fresh := func() *wire.Builder { return wire.NewBuilder(nil, header, wire.Options{Limit: l.room()}) }
	message := fresh()

	for _, record := range records {
		record.given = !goodbye

		if !all.IsZero() {
			l.told(record, all)
		}

		// What is taken back was not said: said again, it is news.
		said := record.record
		if goodbye {
			said.TTL, said.Flush = 0, false

			delete(l.lately, record.what())
		}

		if !errors.Is(message.Answer(said), wire.ErrFull) {
			continue
		}

		// The message is full: it goes, and the record starts the next.
		if !message.Empty() {
			send(message.Bytes())

			message = fresh()
		}

		if message.Answer(said) != nil {
			l.alone(said, send)
		}
	}

	if message.Empty() {
		return
	}

	if !goodbye {
		l.accompany(message, records, all)
	}

	send(message.Bytes())
}

// accompany adds to a message what goes with its answers, as far as
// there is room: it is asked for when it is not there. What all heard
// less than a second before does not go along to all. Records that are
// this host's alone go along with every other of their name and type or
// not at all, in room and in time: one without the others has its
// hearers forget them (RFC 6762 section 10.2).
func (l *link) accompany(message *wire.Builder, answers []*owned, all time.Time) {
	var set []*owned

	for left := l.additional(answers); len(left) > 0; {
		set, left = whole(left)

		heard := !all.IsZero() && !slices.ContainsFunc(set, func(record *owned) bool {
			return all.Sub(record.told) >= sayEvery
		})
		if heard {
			continue
		}

		records := make([]wire.Record, len(set))
		for index, record := range set {
			records[index] = record.record
		}

		if message.AdditionalSet(records) != nil {
			continue
		}

		for _, record := range set {
			record.given = true

			if !all.IsZero() {
				l.told(record, all)
			}
		}
	}
}

// told takes a record as said to all on the link at a time: it is not
// to be said to them again within a second (RFC 6762 section 6), and
// need not be answered again. The link remembers it for that second by
// what it is, for a record made anew.
func (l *link) told(record *owned, now time.Time) {
	record.told = now
	delete(l.out, record)

	if !now.Equal(l.swept) {
		for what, when := range l.lately {
			if now.Sub(when) >= sayEvery {
				delete(l.lately, what)
			}
		}

		l.swept = now
	}

	if l.lately == nil {
		l.lately = map[string]time.Time{}
	}

	l.lately[record.what()] = now
}

// whole takes from records the first and what is said with it, every
// other record of its name and type when it is this host's alone, and
// leaves the rest.
func whole(records []*owned) (set, rest []*owned) {
	first := records[0]

	for _, record := range records {
		if record == first || first.unique() && record.unique() &&
			record.key == first.key && record.record.Type() == first.record.Type() {
			set = append(set, record)
		} else {
			rest = append(rest, record)
		}
	}

	return set, rest
}

// alone sends a record that fits no message of the link's in one of its
// own, as large as a message can be at all: more than one record in
// what has to be sent in pieces is what RFC 6762 section 17 forbids.
func (l *link) alone(said wire.Record, send func([]byte)) {
	header := wire.Header{Response: true, Authoritative: true}
	message := wire.NewBuilder(nil, header, wire.Options{Limit: transport.MaxPacket - l.headers()})

	if message.Answer(said) == nil {
		send(message.Bytes())
	}
}

// legacy answers a resolver that is not a Multicast DNS one: to it
// alone, as a DNS server would, the question said again, nothing marked
// as this host's alone or to be remembered over ten seconds (6.7).
func (l *link) legacy(arrived arrival, records []*owned) {
	if len(records) == 0 {
		return
	}

	header := wire.Header{
		ID: arrived.message.Header.ID, Response: true, Authoritative: true,
		RecursionDesired: arrived.message.Header.RecursionDesired,
	}
	message := wire.NewBuilder(nil, header, wire.Options{Limit: l.room(), Legacy: true})

	for _, question := range arrived.message.Questions {
		_ = message.Question(question)
	}

	plain := func(record *owned) wire.Record {
		said := record.record
		said.Flush, said.TTL = false, min(said.TTL, legacyTTL)

		return said
	}

	for _, record := range records {
		if errors.Is(message.Answer(plain(record)), wire.ErrFull) {
			message.Truncated()

			break
		}
	}

	for _, record := range l.additional(records) {
		_ = message.Additional(plain(record))
	}

	_ = l.wire.Unicast(message.Bytes(), arrived.from)
}
