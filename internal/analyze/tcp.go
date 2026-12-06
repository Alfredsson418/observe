package analyze

import (
	"fmt"
	"time"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// TCP problems TCPTracker notices, as Packet.Problem names them. They are
// the usual signs of a slow or broken connection: lost or reordered
// segments, a receiver asking again for data it is missing, and a receiver
// with no room left.
const (
	ProblemRetransmission = "Retransmission"                // data sent again
	ProblemOutOfOrder     = "Out of order"                  // data that arrived after later data
	ProblemNotCaptured    = "Previous segment not captured" // a gap before this data
	ProblemZeroWindow     = "Zero window"                   // the sender has no room to receive
	ProblemDupAck         = "Dup ACK"                       // the same ACK again: data is missing
)

// tcpDir is what TCPTracker knows about one direction of a connection.
type tcpDir struct {
	known     bool      // a segment has been seen this way
	nextSeq   uint32    // the sequence number after the highest byte sent
	advanced  time.Time // when nextSeq last moved forward
	ack       uint32    // the last acknowledgement number sent
	win       uint16    // the last window sent
	acked     bool      // ack and win are set
	dupAcks   int       // duplicate ACKs in a row
	keepAlive bool      // the last segment was a keep-alive

	// Segments sent this way and not yet acknowledged, oldest first, to
	// time the ACKs that come back: where each ends and when it was sent.
	// At most maxUnacked are kept.
	unacked []sentSegment
}

// sentSegment is one segment waiting for its ACK: the sequence number
// after it, and when it was seen.
type sentSegment struct {
	end uint32
	at  time.Time
}

// flowKey names one direction of a TCP connection: source and destination
// address (as 16-byte strings) and port.
type flowKey struct {
	src, dst     string
	sport, dport uint16
}

// TCPTracker follows TCP connections segment by segment to find problems
// (see the Problem constants), much like Wireshark's TCP analysis but
// simpler. It remembers at most maxFlows directions, forgetting the oldest
// first. A capture's Run owns it; it is not safe for concurrent use.
type TCPTracker struct {
	flows map[flowKey]*tcpDir
	order []flowKey // oldest first, for forgetting
}

// NewTCPTracker returns a tracker that knows no connections yet.
func NewTCPTracker() *TCPTracker { return &TCPTracker{flows: map[flowKey]*tcpDir{}} }

// dir returns the state for direction k, creating it (and forgetting the
// oldest direction if there are maxFlows) if it is new.
func (t *TCPTracker) dir(k flowKey) *tcpDir {
	if d, ok := t.flows[k]; ok {
		return d
	}
	if len(t.order) >= maxFlows {
		delete(t.flows, t.order[0])
		t.order = t.order[1:]
	}
	d := &tcpDir{}
	t.flows[k] = d
	t.order = append(t.order, k)
	return d
}

// Check looks at p, whose decoded form is pkt, for TCP problems. If it
// finds one it sets p.Problem, puts the problem in front of p.Info (as
// "[Retransmission] ..."), and makes p's class packet.ClassTCPProblem unless it is
// malformed or a reset, which matter more. If p acknowledges data seen
// going the other way, it sets p.RTT to the time since that data was seen.
// Packets that aren't TCP over IP are left alone. It returns nothing.
func (t *TCPTracker) Check(p *packet.Packet, pkt gopacket.Packet) {
	tcp, ok := pkt.TransportLayer().(*layers.TCP)
	if !ok {
		return
	}
	src, dst := packet.Addrs(pkt)
	if src == nil {
		return
	}
	k := flowKey{string(src.To16()), string(dst.To16()), uint16(tcp.SrcPort), uint16(tcp.DstPort)}
	d := t.dir(k)
	rev := t.flows[flowKey{k.dst, k.src, k.dport, k.sport}]

	segLen := uint32(tcpPayloadLen(pkt, tcp))
	if tcp.SYN || tcp.FIN {
		segLen++ // each takes up one sequence number
	}
	problem := ""
	if tcp.RST {
		// A reset ends the connection; it is the problem, shown by its class.
	} else {
		problem = d.sequence(tcp, segLen, p.Time)
		if problem == "" && tcp.Window == 0 && !tcp.SYN && !tcp.FIN {
			problem = ProblemZeroWindow
		}
		if tcp.ACK && rev != nil {
			p.RTT = rev.ackedBy(tcp.Ack, p.Time)
		}
		dup := d.acknowledge(tcp, segLen, rev)
		if problem == "" && dup > 0 {
			problem = fmt.Sprintf("%s #%d", ProblemDupAck, dup)
		}
	}
	if problem == "" {
		return
	}
	p.Problem = problem
	p.Info = "[" + problem + "] " + p.Info
	if p.Class != packet.ClassMalformed && p.Class != packet.ClassTCPReset {
		p.Class = packet.ClassTCPProblem
	}
}

// sequence updates d for a segment tcp that takes up segLen sequence
// numbers and was seen at time now. It returns the problem with the
// segment's place in the stream: a gap before it, or data already seen
// (out of order when it comes within outOfOrderTime of newer data, a
// retransmission otherwise). Keep-alives (one byte or none, just before
// the next sequence number) are not problems. It returns "" when there is
// none, and for the first segment seen in this direction.
func (d *tcpDir) sequence(tcp *layers.TCP, segLen uint32, now time.Time) string {
	seq := tcp.Seq
	d.keepAlive = false
	end := seq + segLen
	if !d.known || tcp.SYN {
		d.known, d.nextSeq, d.advanced, d.unacked = true, end, now, nil
		if segLen > 0 {
			d.wait(end, now)
		}
		return ""
	}
	if segLen == 0 {
		return ""
	}
	problem := ""
	switch diff := int32(seq - d.nextSeq); {
	case diff > 0:
		problem = ProblemNotCaptured
	case diff < 0 && segLen == 1 && seq == d.nextSeq-1 && !tcp.FIN:
		d.keepAlive = true
	case diff < 0 && now.Sub(d.advanced) < outOfOrderTime:
		problem = ProblemOutOfOrder
	case diff < 0:
		problem = ProblemRetransmission
	}
	if problem == ProblemRetransmission || problem == ProblemOutOfOrder {
		// An ACK for resent data can't say which copy it answers (Karn's
		// rule), so don't time anything sent so far.
		d.unacked = nil
	}
	if int32(end-d.nextSeq) > 0 { // serial number arithmetic: wraps at 2^32
		d.nextSeq, d.advanced = end, now
		if problem == "" {
			d.wait(end, now)
		}
	}
	return problem
}

// wait records that data up to end was sent at time now and waits for its
// ACK, forgetting the oldest segment if maxUnacked are already waiting. It
// returns nothing.
func (d *tcpDir) wait(end uint32, now time.Time) {
	if len(d.unacked) >= maxUnacked {
		d.unacked = d.unacked[1:]
	}
	d.unacked = append(d.unacked, sentSegment{end, now})
}

// ackedBy takes an acknowledgement ack, seen at time now, for data sent in
// direction d. It forgets every segment ack covers and returns the time
// since the newest of them was sent, or 0 if it covers none.
func (d *tcpDir) ackedBy(ack uint32, now time.Time) time.Duration {
	n := 0
	for n < len(d.unacked) && int32(ack-d.unacked[n].end) >= 0 {
		n++
	}
	if n == 0 {
		return 0
	}
	rtt := now.Sub(d.unacked[n-1].at)
	d.unacked = d.unacked[n:]
	return max(rtt, 0)
}

// acknowledge updates d with the acknowledgement in tcp, which takes up
// segLen sequence numbers; rev is the other direction (nil if unseen). It
// returns which duplicate ACK in a row tcp is, or 0 if it isn't one: a
// duplicate ACK carries no data, flags or window change and repeats the
// last plain ACK sent this way (SYN and FIN segments don't count). The answer to a keep-alive repeats it too, but is
// not a duplicate.
func (d *tcpDir) acknowledge(tcp *layers.TCP, segLen uint32, rev *tcpDir) int {
	if !tcp.ACK || tcp.SYN || tcp.FIN {
		d.acked, d.dupAcks = false, 0 // a handshake or close starts afresh
		return 0
	}
	same := d.acked && tcp.Ack == d.ack && tcp.Window == d.win
	d.ack, d.win, d.acked = tcp.Ack, tcp.Window, true
	switch {
	case !same || segLen != 0:
		d.dupAcks = 0
	case rev != nil && rev.keepAlive:
		rev.keepAlive = false
	default:
		d.dupAcks++
		return d.dupAcks
	}
	return 0
}

// tcpPayloadLen returns how many data bytes segment tcp carries, from the
// IP header's length so that a packet cut short by the snapshot length
// still counts its whole payload. It falls back to the captured payload
// when the IP length is missing (0, as with segmentation offload) or
// doesn't add up.
func tcpPayloadLen(pkt gopacket.Packet, tcp *layers.TCP) int {
	n := -1
	switch ip := pkt.NetworkLayer().(type) {
	case *layers.IPv4:
		if ip.Length != 0 {
			n = int(ip.Length) - int(ip.IHL)*4 - int(tcp.DataOffset)*4
		}
	case *layers.IPv6:
		if ip.Length != 0 && ip.NextHeader == layers.IPProtocolTCP {
			n = int(ip.Length) - int(tcp.DataOffset)*4
		}
	}
	if n < len(tcp.Payload) {
		return len(tcp.Payload)
	}
	return n
}
