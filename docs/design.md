# The design

This is the design of go-mdns's API, agreed before it was built. The API itself is in the
packages, as Go; this document holds what the code cannot say: what the API holds itself
to, the decisions in it and why, what it promises of the protocol, and what is left out.
[What exists](landscape.md) says what it was designed against.

## What it is for

A host on a network has things to offer its neighbours and things to find among them,
with no server to ask. Multicast DNS ([RFC 6762][6762]) is how names are asked for and
answered on a link; DNS-Based Service Discovery ([RFC 6763][6763]) is what those names
say of services. go-mdns is both, whole, for a Go program: to announce and to find, over
IPv4 and IPv6, on every interface a host has.

## Where it is

| Package | What it is |
| --- | --- |
| [`mdns`](../mdns.go) | a host's part in the protocol, a `Peer`: [services announced](../service.go), [services found](../browse.go), [records](../record.go), [names](../name.go) |
| [`transport`](../transport/transport.go) | where packets go and come from: a host's links, the system's or another's |
| [`mdnstest`](../mdnstest/mdnstest.go) | hosts and wires in a test's process |

Examples, compiled with the code: [announcing, announcing for a service that is somewhere
else, browsing, resolving, asking, and two peers on a wire](../example_test.go).

Built: the library, whole. Names and the rules a service is held to; the reading and
writing of messages ([`internal/wire`](../internal/wire/wire.go)); records asked for and
answered for ([`internal/engine`](../internal/engine/engine.go)); services announced and
found on them ([`announce.go`](../announce.go), [`browser.go`](../browser.go),
[`host.go`](../host.go)); the host's own network
([`transport/system.go`](../transport/system.go)); the network of tests; and the command
([`cmd/mdns`](../cmd/mdns/main.go)).

## What the API holds itself to

1. **One Peer, for asking and for answering.** The protocol means a host's questions and
   its answers to share port 5353 and one memory of what was heard: a question from any
   other port is answered as to a stranger, and what one browser learns another should
   not ask again. So there is one thing to open, and everything else is asked of it.
2. **Kept apart by link, told together.** Nothing that reaches a device on one link
   reaches it on another, so a Peer asks, answers and remembers for each interface on its
   own, as RFC 6762 §14 has it. What it tells a program is merged: one instance, with
   the interfaces it is seen on. What is announced goes to every interface with that
   interface's own addresses, or to the interfaces chosen for it.
3. **The spec, whole, and by default.** Probing, defending a name, known answers, the
   rate limits, goodbyes, a cache that runs out and is refreshed: none is an option. What
   RFC 6762 says a host must or should do, a Peer does without being asked.
4. **Three levels, each made of the next.** Services, hosts, records. The first two are
   what most programs want and are written in terms of the third, which is exported so
   that nothing is out of reach and nothing is magic.
5. **State is a value, change is a call.** What is found is handed over whole, as it
   stands; a change says what it is and carries the whole again. A watcher is first told
   everything already known, so there is no reading first and watching after.
6. **Open, or not at all; the zero value works.** `Open` returns a Peer that works, or an
   error: it has been told of every link there is, so that what is announced or asked
   first is announced and asked on them, and not on none. The zero `Config` is every interface, both families, the host's own name. A
   host with no network is not an error: links are taken up as they come.
7. **Names are not strings.** A domain name is its labels. An instance called
   "Living Room 2.4GHz" is one label with a dot in it, and no escaping stands between a
   program and its own names.
8. **The network is a parameter.** A Peer speaks over a `transport.Network`: the
   system's, a network stack in user space, or a test's wires. The protocol is tested on
   the last, in no time, and the system's is tested for what only it can get wrong.

## The decisions, and why

- **A `Peer`, not a responder and a browser.** Every Go library but one splits them, and
  pays for it: queries from an ephemeral port, two caches, two sets of sockets on one
  port. A Peer that only looks announces nothing, its host name included.
- **A handler called in order; not a channel, and not an iterator.** `Browse`, `Ask` and
  `ServiceTypes` take a function, call it on the caller's own goroutine, and return when
  their context ends. A channel has to be given a size, and then either drops a `Lost`
  when a reader is slow or holds the protocol back for it; it cannot say why it closed.
  An iterator (`for change, instance := range`) reads well and has nowhere to put the
  error it ends with, nor a way to say that the loop blocks for as long as the program
  runs. A function has neither problem, and either of the other two is five lines on top
  of it. A handler that is slow holds back its own `Browse` and nothing else: what it
  missed meanwhile is told as where things stand, not as every step.
- **An instance is found when it can be used.** `Browse` tells of an instance once its
  SRV and TXT records are known, and again when its addresses are. `Query.Unresolved`
  is for a list of names, and asks nothing more.
- **Found once, with its interfaces.** A printer on the wire and over the air is one
  `Instance`, whose `Interfaces` says both and whose `Addrs` holds every address it has
  by either. It is changed when an interface is added or goes, and lost when none is
  left. What makes two sightings one instance is the name, the type, and the host and
  port they give: RFC 6762 §14 lets two links each have a host of the same name, and
  those stay two. The same holds for a record (`Answer`) and a type (`ServiceType`).
- **Where to ask and where to announce is a rule, at three levels.** `Config.Interfaces`
  is where the Peer is at all; `Service.Interfaces` and `Records.Interfaces` choose among
  those for one announcement; `Query.Interfaces` and `Question.Interfaces` for one
  question. Each is a function, `On("en0")` being the common one, and nil is all: an
  interface that comes up later is asked the same question as those that were there.
- **A name taken is renamed, and the program is asked.** `Rename` is given the name that
  was refused and answers the next. Nil is the numbering RFC 6762 suggests. `Never`
  gives up, for a name that has to be exactly what it is. It is asked at any time, since
  a conflict can come later, which also makes it the notice of a renaming.
- **`Announce` returns when it is announced.** That is after probing, about a second:
  the caller then knows the name it has. On a link that comes up later the same is done
  again, without it.
- **A text record keeps its order, its bytes, and the difference between no value and
  an empty one.** RFC 6763 gives all three a meaning; a map of strings has none of them.
- **Only the text of a service changes.** RFC 6762 has a way to tell of a changed
  record, and a service's text is what changes in practice. A new port or host is a new
  announcement.
- **A service somewhere else is `Host` and `Addrs`, together.** A program that runs
  beside a service and announces it, for a device or a container that cannot speak for
  itself, gives the name of the host the service is on and the addresses it is at.
  They need be none of this host's: RFC 6762 §14 holds a host's own addresses to the
  interface they are on, "except in the case of proxying". An address needs a name to
  be the address of, which is why there is no giving one without the other.
- **What cannot be reached can be doubted.** Only the program knows that a connection
  to what was found failed. `Reconfirm` says so, and the Peer asks again and forgets
  what no one confirms, as RFC 6762 §10.4 has a cache do.
- **Which addresses are announced is a function.** All of an interface's own, by
  default; a host that would keep a temporary IPv6 address to itself says so.
- **No clock in the API.** `testing/synctest` makes the protocol's seconds and hours
  pass at once in a test, with the real clock in the code.
- **Logging is `log/slog`'s default.** The host says where it goes, once.
- **A codec of its own, and not exported.** Neither existing codec carries a dotted
  label, NSEC and a compressed SRV target without allocating for every record. It stays
  inside: what a program needs of it is `Name`, `Record` and the data types.

## The command

The library has two kinds of user. A program that looks for services links it and calls
`Browse`. A service that wants to be found often cannot: it is written in something else,
or is a device, or should not carry the protocol. For those there is a command, run
beside the service, which is `Announce` and nothing more:

```
mdns announce services.json
mdns announce -              # the same document, on standard input
```

What to announce is a JSON document, since what runs a program beside a service is
itself a program, and since one process then announces everything a host or a pod
offers through one Peer:

```json
{
  "hostname": "kitchen",
  "services": [
    {
      "name": "Kitchen display",
      "type": "_http._tcp",
      "port": 8080,
      "subtypes": ["_printer"],
      "text": ["path=/", "secure"],
      "interfaces": ["en0"],
      "ttl": "2m",
      "rename": false
    },
    {
      "name": "Garden camera",
      "type": "_rtsp._tcp",
      "port": 554,
      "host": "garden-camera",
      "addresses": ["192.0.2.40"]
    }
  ]
}
```

- **A service is a `Service`, field for field**: `name`, `type`, `port`, `subtypes`,
  `text`, `priority`, `weight`, `host` and `addresses`, `interfaces`, `ttl`. Only `type`
  and `port` are required. `rename` is `true` when left out, the numbering; `false` is
  `Never`. `hostname`, beside `services`, is `Config.Hostname`.
- **`text` is a list, in the order it is sent.** Each entry is a string as it goes on
  the wire, `"key=value"`, or `"key"` for a key with no value, which a JSON object could
  neither order nor tell from an empty one. A value that is not text is
  `{"key": "id", "base64": "3q2+7w=="}`.
- **A field it does not know is an error**, with where it is: a misspelt `"prot"` that
  announces port zero is worse than a refusal.
- **What it says is JSON too**, one object on a line on standard output for each thing
  that happens, with its `event`: a service `announced`, with the `name` it has and the
  name `asked` for; `renamed`, when its name was taken and it tries another; `lost` to
  another host for good; and `host`, when the host's own name was taken. What goes wrong goes to standard error, and the command
  ends with 1; asked wrongly, with 2. The line that says why it ended starts with `mdns`; the
  others there are the library's log.
- **It is run by a supervisor as it is by hand.** A standard output no one reads any more
  ends it as failed, its goodbyes said. Told to stop it says them; told again it ends at
  once. A document on standard input is at most one mebibyte.
- **It announces until it is told to stop**, and says goodbye for everything on the way
  out. When a name is taken and `rename` is `false`, it withdraws everything and leaves
  with an error: a host half announced is not what was asked for.
- **A service written twice is two services**: the second takes another name, as it
  would were its name another host's, and is said to be `renamed`; with `rename` set to
  `false` the command leaves, as for any name that is taken. To change what is
  announced, the command is stopped and started again.

For one service typed by hand, the same fields but `priority` and `weight` are flags, and
no document is needed:
`mdns announce --type _http._tcp --port 8080 --name "Kitchen display" --txt path=/`.

`mdns browse`, `mdns resolve` and `mdns lookup` are the same three calls of the library,
for looking at a network by hand; they print JSON as well. The command is
[`cmd/mdns`](../cmd/mdns/main.go), on [`internal/command`](../internal/command/command.go).
It adds nothing to the library's API, which is what holds the API to being enough for
it.

## What it promises of the protocol

What a Peer does, by the section that asks for it. Each line is what the implementation
is held to, and what its tests are for. Every line was checked
against the text of the two RFCs, and four things the text asks for were missing from the
API and were added for it: `Reconfirm` (§10.4), a choice of where to ask (§14), a link's
MTU (§17), and the IP TTL of what a link sends (§11).

| RFC 6762 | A Peer |
| --- | --- |
| §5.1 one-shot queries | never sends one: it asks from port 5353 |
| §5.2 continuous querying | waits 20 to 120 ms before a first question, a second before the next, and doubles from there up to an hour, for as long as something is asked; once a name's one holder has answered, asks only to keep the answer |
| §5.2 cache maintenance | asks again at 80, 85, 90 and 95% of a record's life, each up to 2% late, only for what is still looked for, with the question that is asked, and not when a question of the last second asked for the record already; forgets the record at the end |
| §5.4 unicast responses | asks for one only for what it has to ask as it comes to a link, and for none where the port is shared (§15); answers by one when asked, unless the record was not said to all for a quarter of its life, or the address was answered alone ten times in the second: it is then answered to all |
| §5.5 direct unicast | answers a question sent to it alone as one asking for unicast, when it comes from the link |
| §6 responding | says only records that are its own; answers within 10 ms for what is its alone, after 20 to 120 ms for what others may also answer, after 400 to 500 ms a question cut short; says no record to all twice in a second, a probe's answer aside |
| §6 what is heard | takes no response from another port than 5353, and none sent to it alone but for a question it asked that way in the last two seconds |
| §6.1 negative responses | says with NSEC which types its names have not, in the restricted form, without the NSEC bit |
| §6.2 addresses | says all of an interface's own addresses on it and none of another's; the other family's with them, or that there is none; speaking one family alone, says nothing of the other, and denies nothing of a name that has an address |
| §6.3 to §6.5 | answers every question of a message, in one message where it can, and with all it has for ANY; says what defends a name at once, whatever else the message asks |
| §6.6 cooperating | takes the same record from another host as no conflict, and says its own again when the other's is to be forgotten in under half the time |
| §6.7 legacy unicast | answers a question from another port to that port, when it comes from the link, after the wait any answer has, ten times a second for one address at most; the ID and the question repeated, no TTL over ten seconds, no record marked as its alone, no SRV target compressed |
| §7.1 known answers | says what it knows when it asks, if it has over half its life left; does not say what the asker knows with half of it left; learns nothing from what an asker says it knows |
| §7.2 many known answers | marks a question cut short and sends the rest after it; waits for the rest of one |
| §7.3, §7.4 duplicates | does not ask what was just asked, nor answer what was just answered |
| §8.1 probing | waits up to 250 ms, then asks three times, 250 ms apart, for any record of a name that is to be its alone, asking for unicast unless the port is shared (§15); after fifteen conflicts with no ten seconds between two, waits five before each try, until ten seconds pass without one |
| §8.2 simultaneous probes | compares its records with a rival's as the RFC orders them; holds, or yields and asks again a second later |
| §8.3 announcing | says its records three times, a second and then two apart, and not again without cause |
| §8.4 updating | says what is new or changed three times, each a second or more after the last, with the rest of its set when it is this host's alone, and nothing else; without asking for its name again; says goodbye first to what is no more and has nothing said in its place |
| §9 conflicts | goes back to asking when another host says a record of a name and a type that are its alone, at any time; takes another name by `Rename` when it loses; logs each name lost from the fifteenth on |
| §10 lifetimes | 120 seconds for what names a host, 75 minutes for the rest |
| §10.1 goodbyes | says so, with a TTL of zero, for everything withdrawn, but what it said of a name another host took, on the links where it did; keeps a second what it is told goodbye for |
| §10.2 cache flush | marks what is its alone, and says the whole set; forgets, a second later, what it heard of a set more than a second before another said it whole |
| §10.3 links | forgets what it heard on a link that goes down |
| §10.4 failures | `Reconfirm`: asks three times, and forgets what no one confirms in ten seconds |
| §10.5 failures seen | forgets what two questions of others, ten seconds apart at most, should have brought and did not in the ten seconds after the second, without asking itself |
| §11 source address | sends with an IP TTL of 255; takes nothing sent to it alone from off the link, and answers alone no source address that is not of the link's prefixes |
| §14 interfaces | defends its name on every interface, and takes another on all of them when it loses on one; keeps apart two hosts of one name on two links |
| §15 sharing the port | shares port 5353 with the system's responder; tells that another program had the port first by trying to have it unshared, and then asks for no unicast answer, which that program may be handed: what is sent to the host alone, a question as an answer, may not be read |
| §16 names | UTF-8, compared as DNS does: ASCII letters without their case, every other byte as it is |
| §17 messages | to the link's MTU, headers counted; one record alone up to 9000 bytes, headers counted; refuses to publish a record over that, and a name whose records do not fit the one message it is asked for in |
| §18 format | an ID of zero, and none looked at; answers marked authoritative; names compressed, in the data of an SRV record too, and read so |

| RFC 6763 | A Peer |
| --- | --- |
| §4.1.1 instance names | any text of up to 63 bytes, a dot included, an ASCII control character aside |
| §4.3 names written | dots and backslashes of a label escaped, where a name is written as one string |
| §5 resolving | an instance's SRV and TXT records, and one `Instance` for each host a name has |
| §6.1 to §6.5 text records | order, bytes, and no value apart from an empty one; keys of printable ASCII, without their case, the first of two the same when read and refused when written; always a record, with one empty string if nothing else |
| §7 service names | held to RFC 6335 and to `_tcp` or `_udp` when announced; taken as they come when found |
| §7.1 subtypes | announced and browsed, as any label of up to 63 bytes |
| §9 service types | every type announced is said under `_services._dns-sd._udp`; enumerated by `ServiceTypes` |
| §12 additional records | sends an instance's SRV, TXT and addresses with its PTR, and a host's addresses with an SRV, but for what it said to all less than a second before, and a set that is its own alone whole or not at all; asks for them when another does not |

## How the network is known

`transport.System` has to answer, on each system, which interface a packet came in on.
[What exists](landscape.md) found that this is where every Go library is weakest: those
that ask the system do it through `golang.org/x/net`, which has no answer on Windows.

It is one way on Linux, macOS and Windows, with the standard library alone: one socket
for each family on port 5353, shared with whatever else is on it, joined to the group on
every interface, with the system asked to say of each packet where it came in and what
address it was sent to. Go's own `net` hands that over on all three; only its layout
differs, and that is a few lines for each system
([`system_unix.go`](../transport/system_unix.go),
[`system_windows.go`](../transport/system_windows.go)). The address a packet was sent to
is what tells one said to all from one said to this host alone.

- **Which interfaces.** Those that are up and carry multicast, the loopback and
  point-to-point links aside, for each family they have an address of. On macOS, Apple's
  wireless direct links (`awdl`, `llw`) are left out: a packet sent to one wakes a radio,
  and the system's responder has its own way with them.
- **How they are watched.** The interfaces are looked at every two seconds, which is the
  longest a link that comes, goes or changes its addresses goes untold. Each system has
  a way to be told instead (netlink, a routing socket, `NotifyIpInterfaceChange`); looking
  is one code path for the three, and stays until two seconds is shown to be too long.
- **What a link sent comes back to it**, since the system hands it to every socket on
  the port so that other programs on the host hear it. A link knows its own by the
  address and the bytes, for two seconds, and does not read it.

On any other system `System` is there and its `Watch` is `errors.ErrUnsupported`: a Peer
is then opened on a `Network` of the program's own.

## Left out, on purpose

- **Unicast DNS-SD.** Browsing a domain other than `local` through a DNS server is
  another protocol with the same records.
- **Domain enumeration** (RFC 6763 §11). There is one domain here.
- **Relaying between links.** A reflector is a program written with this library, not
  part of it.
- **Sleep proxies, and long-lived queries.**
- **The system's own responder**, as a way in. This is an implementation, not a binding.
- **Several text records for one instance** (RFC 6763 §6.8). One service type uses
  them. `Publish` can say them and `Ask` can read them; `Service` and `Instance` have
  one.

## Still to settle

What is known not to be done is in the tracker, each with what done looks like:

- [A program joined on the port after it began](https://github.com/corecloser/go-mdns/issues/142)
  still asks for unicast answers (RFC 6762 §15.1).
- [No conformance run](https://github.com/corecloser/go-mdns/issues/13) against a
  reference responder or a test suite.
- [Which IPv6 addresses are announced](https://github.com/corecloser/go-mdns/issues/16).

[6762]: https://www.rfc-editor.org/rfc/rfc6762
[6763]: https://www.rfc-editor.org/rfc/rfc6763
