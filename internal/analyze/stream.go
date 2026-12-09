package analyze

import (
	"cmp"
	"net"
	"slices"
	"strconv"
	"time"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Chunk is a run of bytes one side of a TCP connection sent, in the order
// the stream shows them: who sent it, Missing bytes before it that weren't
// captured, its bytes (empty for a gap at the end), and when the packet
// carrying its first byte was seen.
type Chunk struct {
	FromA   bool
	Missing int
	Data    []byte
	Time    time.Time
}

// Stream is what a TCP connection carried, reassembled: its two ends as
// "ip:port" (A started it: the sender of the SYN, or else of the first
// packet), the chunks each sent in the order they were seen, and the bytes
// each side sent that were captured (Bytes) and that weren't (Missing),
// A's first.
type Stream struct {
	A, B    string
	Chunks  []Chunk
	Bytes   [2]int
	Missing [2]int
}

// tcpSeg is one TCP segment of a stream: its sequence number, its
// captured payload, how many payload bytes it had on the wire, when it was
// seen, and its place among the packets, to keep ties in capture order.
type tcpSeg struct {
	seq  uint32
	data []byte
	full int
	at   time.Time
	no   int
}

// half is one direction of a stream while it is reassembled: its
// segments, and the sequence number of its first data byte if its SYN was
// seen.
type half struct {
	segs   []tcpSeg
	base   uint32
	synned bool
}

// Reassemble rebuilds the data of the TCP connection whose packets are
// packets, in capture order; packets of other connections, and packets
// that aren't TCP, are skipped (the connection is the first TCP packet's).
// Each side's segments are put in sequence order and bytes sent again
// are dropped, so retransmitted and reordered data shows once and in
// place. Bytes that were never captured, between segments or cut off by
// the snapshot length, are counted as missing. It returns a zero Stream
// if packets hold no TCP packet.
func Reassemble(packets []packet.Packet) Stream {
	var s Stream
	var halves [2]half
	for i, p := range packets {
		pkt := gopacket.NewPacket(p.Data, p.LinkType, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
		tcp, ok := pkt.TransportLayer().(*layers.TCP)
		if !ok {
			continue
		}
		srcIP, dstIP := packet.Addrs(pkt)
		if srcIP == nil {
			continue
		}
		src := endpoint(srcIP, uint16(tcp.SrcPort))
		dst := endpoint(dstIP, uint16(tcp.DstPort))
		if s.A == "" {
			s.A, s.B = src, dst
			if tcp.SYN && tcp.ACK { // the answer: the other side started it
				s.A, s.B = dst, src
			}
		}
		var side int
		switch {
		case src == s.A && dst == s.B:
			side = 0
		case src == s.B && dst == s.A:
			side = 1
		default:
			continue
		}
		h := &halves[side]
		if tcp.SYN {
			h.base, h.synned = tcp.Seq+1, true
			continue
		}
		full := tcpPayloadLen(pkt, tcp)
		if full <= 0 {
			continue
		}
		data := tcp.Payload
		if len(data) > full {
			data = data[:full] // Ethernet padding
		}
		h.segs = append(h.segs, tcpSeg{seq: tcp.Seq, data: data, full: full, at: p.Time, no: i})
	}
	var chunks []chunkAt
	for side := range halves {
		cs, n, missing := halves[side].chunks(side == 0)
		chunks = append(chunks, cs...)
		s.Bytes[side], s.Missing[side] = n, missing
	}
	// Each side's chunks are in sequence order with ready never falling,
	// so a stable sort by it interleaves the sides without reordering either.
	slices.SortStableFunc(chunks, func(x, y chunkAt) int { return cmp.Compare(x.ready, y.ready) })
	for _, c := range chunks {
		if n := len(s.Chunks); n > 0 && c.Missing == 0 && s.Chunks[n-1].FromA == c.FromA {
			s.Chunks[n-1].Data = append(s.Chunks[n-1].Data, c.Data...)
			continue
		}
		s.Chunks = append(s.Chunks, Chunk{FromA: c.FromA, Missing: c.Missing, Data: slices.Clone(c.Data), Time: c.Time})
	}
	return s
}

// chunkAt is a Chunk with ready, the place among the packets by which all
// of its side's bytes up to its end had been seen, for interleaving both
// sides' chunks.
type chunkAt struct {
	Chunk
	ready int
}

// chunks puts h's segments in sequence order and returns the runs of new
// bytes they carry, in that order, each marked as from side A if fromA is true, with the
// captured bytes and the missing bytes counted. Sequence numbers are taken
// relative to the first data byte when the SYN was seen, and otherwise to
// the first segment seen, so they work across wrapping.
func (h *half) chunks(fromA bool) (out []chunkAt, captured, missing int) {
	if len(h.segs) == 0 {
		return nil, 0, 0
	}
	base := h.base
	if !h.synned {
		base = h.segs[0].seq
	}
	offset := func(sg tcpSeg) int64 { return int64(int32(sg.seq - base)) }
	slices.SortStableFunc(h.segs, func(x, y tcpSeg) int {
		return cmp.Or(cmp.Compare(offset(x), offset(y)), cmp.Compare(x.no, y.no))
	})
	next := offset(h.segs[0])
	if h.synned {
		next = min(next, 0)
	}
	gap, ready := 0, 0
	for _, sg := range h.segs {
		ready = max(ready, sg.no)
		off := offset(sg)
		end := off + int64(sg.full)
		if end <= next {
			continue // sent again: already shown
		}
		if off > next {
			gap += int(off - next)
			next = off
		}
		skip := next - off
		if have := int64(len(sg.data)); skip < have {
			out = append(out, chunkAt{Chunk{FromA: fromA, Missing: gap, Data: sg.data[skip:], Time: sg.at}, ready})
			captured += int(have - skip)
			missing += gap
			gap = 0
			next = off + have
		}
		if next < end { // cut off by the snapshot length
			gap += int(end - next)
			next = end
		}
	}
	if gap > 0 {
		last := h.segs[len(h.segs)-1]
		out = append(out, chunkAt{Chunk{FromA: fromA, Missing: gap, Time: last.at}, ready})
		missing += gap
	}
	return out, captured, missing
}

// endpoint returns ip and port as "ip:port", with brackets around an IPv6
// address.
func endpoint(ip net.IP, port uint16) string {
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
}
