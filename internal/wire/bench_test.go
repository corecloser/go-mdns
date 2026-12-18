package wire_test

import (
	"strings"
	"testing"

	"go.farcloser.world/mdns/internal/wire"
)

// pointed is a PTR record whose name and whose target are both a
// pointer to one place.
func pointed(to int) string {
	at := string([]byte{0xc0 | byte(to>>8), byte(to)})

	return at + "\x00\x0c\x00\x01\x00\x00\x00\x78\x00\x02" + at
}

// carried is a message of one record of no known type, whose data is
// what is given, at byte 23, followed by so many PTR records pointing
// at a place.
func carried(data string, records, to int) []byte {
	count := records + 1

	return []byte("\x00\x00\x84\x00\x00\x00" + string([]byte{byte(count >> 8), byte(count)}) + "\x00\x00\x00\x00" +
		"\x00\xff\x00\x00\x01\x00\x00\x00\x78" + string([]byte{byte(len(data) >> 8), byte(len(data))}) + data +
		strings.Repeat(pointed(to), records))
}

const dataAt = 23

// chained is so many pointers, the first to a place and each of the
// others to the one before it, when they follow a name of three bytes
// at that place.
func chained(to, pointers int) string {
	var chain strings.Builder

	for at := to; pointers > 0; at, pointers = to+3+chain.Len()-2, pointers-1 {
		chain.Write([]byte{0xc0 | byte(at>>8), byte(at)})
	}

	return chain.String()
}

// What reading a packet costs, for an ordinary answer and for the two
// a neighbour would send to make it cost the most: the longest chain of
// pointers a name may go through, and a name of many labels, each
// pointed at by every record.
func BenchmarkParse(b *testing.B) {
	// As long a chain as a name may go through, its own pointer counted.
	chain := "\x01a\x00" + chained(dataAt, 126)

	for name, packet := range map[string][]byte{
		"ordinary": []byte(header(3) +
			record("\x05_http\x04_tcp\x05local\x00", 12, "\x07Kitchen\xc0\x0c") +
			record("\xc0\x28", 33, "\x00\x00\x00\x00\x1f\x90\x07kitchen\xc0\x17") +
			record("\xc0\x44", 1, "\xc0\x00\x02\x07")),
		"chain":  carried(chain, 620, dataAt+len(chain)-2),
		"labels": carried(strings.Repeat("\x02ab", 84)+"\x00", 620, dataAt),
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(packet)))

			for b.Loop() {
				if _, err := wire.Parse(packet); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
