package analyze

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/packet/packettest"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// segment describes one TCP segment for tcpStream: its direction (true
// from packettest.IPA:51000 to packettest.IPB:443), flags, numbers, payload size and time offset.
type segment struct {
	out      bool
	flags    string // any of S (SYN), A (ACK), F (FIN), R (RST)
	seq, ack uint32
	win      uint16
	data     int
	at       time.Duration
}

// tcpStream runs segs through one TCPTracker, in order, and returns each
// resulting packet's Problem.
func tcpStream(t *testing.T, segs []segment) []string {
	t.Helper()
	var got []string
	for _, p := range tcpPackets(t, segs) {
		got = append(got, p.Problem)
	}
	return got
}

// tcpPackets runs segs through one TCPTracker, in order, and returns the
// resulting packets.
func tcpPackets(t *testing.T, segs []segment) []packet.Packet {
	t.Helper()
	tr := NewTCPTracker()
	start := time.Unix(1_700_000_000, 0)
	var got []packet.Packet
	for _, s := range segs {
		src, dst, sport, dport := packettest.IPB, packettest.IPA, layers.TCPPort(443), layers.TCPPort(51000)
		if s.out {
			src, dst, sport, dport = packettest.IPA, packettest.IPB, 51000, 443
		}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: src, DstIP: dst}
		tcp := &layers.TCP{SrcPort: sport, DstPort: dport, Seq: s.seq, Ack: s.ack, Window: s.win,
			SYN: strings.Contains(s.flags, "S"), ACK: strings.Contains(s.flags, "A"),
			FIN: strings.Contains(s.flags, "F"), RST: strings.Contains(s.flags, "R")}
		_ = tcp.SetNetworkLayerForChecksum(ip)
		data := packettest.Build(t, &layers.Ethernet{SrcMAC: packettest.MACA, DstMAC: packettest.MACB, EthernetType: layers.EthernetTypeIPv4},
			ip, tcp, gopacket.Payload(make([]byte, s.data)))
		p := packettest.Decode(data)
		p.Time = start.Add(s.at)
		tr.Check(&p, gopacket.NewPacket(data, layers.LinkTypeEthernet, gopacket.Default))
		if p.Problem != "" && (p.Class != packet.ClassTCPProblem || !strings.HasPrefix(p.Info, "["+p.Problem+"] ")) {
			t.Errorf("packet with %q: class %v, info %q", p.Problem, p.Class, p.Info)
		}
		got = append(got, p)
	}
	return got
}

// TestTCPProblems checks each kind of problem, and that a healthy
// connection (handshake, data both ways, keep-alive and its answer, close)
// has none.
func TestTCPProblems(t *testing.T) {
	ms := time.Millisecond
	handshake := []segment{
		{out: true, flags: "S", seq: 100, win: 1000},
		{flags: "SA", seq: 500, ack: 101, win: 1000, at: ms},
		{out: true, flags: "A", seq: 101, ack: 501, win: 1000, at: 2 * ms},
	}
	for name, tc := range map[string]struct {
		segs []segment
		want []string // problems of the segments after the handshake
	}{
		"healthy": {[]segment{
			{out: true, flags: "A", seq: 101, ack: 501, win: 1000, data: 10, at: 10 * ms},
			{flags: "A", seq: 501, ack: 111, win: 1000, data: 20, at: 20 * ms},
			{out: true, flags: "A", seq: 111, ack: 521, win: 1000, at: 30 * ms},
			{out: true, flags: "A", seq: 110, ack: 521, win: 1000, data: 1, at: 5 * time.Second}, // keep-alive
			{flags: "A", seq: 521, ack: 111, win: 1000, at: 5*time.Second + ms},                  // its answer
			{out: true, flags: "FA", seq: 111, ack: 521, win: 1000, at: 6 * time.Second},
			{flags: "FA", seq: 521, ack: 112, win: 1000, at: 6*time.Second + ms},
		}, []string{"", "", "", "", "", "", ""}},
		"retransmission": {[]segment{
			{out: true, flags: "A", seq: 101, ack: 501, win: 1000, data: 10, at: 10 * ms},
			{out: true, flags: "A", seq: 101, ack: 501, win: 1000, data: 10, at: 300 * ms},
		}, []string{"", ProblemRetransmission}},
		"gap then out of order": {[]segment{
			{out: true, flags: "A", seq: 111, ack: 501, win: 1000, data: 10, at: 10 * ms},
			{out: true, flags: "A", seq: 101, ack: 501, win: 1000, data: 10, at: 11 * ms},
		}, []string{ProblemNotCaptured, ProblemOutOfOrder}},
		"duplicate acks": {[]segment{
			{flags: "A", seq: 501, ack: 101, win: 1000, at: 10 * ms},
			{flags: "A", seq: 501, ack: 101, win: 1000, at: 11 * ms},
			{flags: "A", seq: 501, ack: 101, win: 1000, at: 12 * ms},
			{flags: "A", seq: 501, ack: 201, win: 1000, at: 13 * ms},
		}, []string{"", ProblemDupAck + " #1", ProblemDupAck + " #2", ""}},
		"zero window": {[]segment{
			{flags: "A", seq: 501, ack: 101, win: 0, at: 10 * ms},
		}, []string{ProblemZeroWindow}},
		"reset is its own class": {[]segment{
			{flags: "R", seq: 501, at: 10 * ms},
		}, []string{""}},
	} {
		got := tcpStream(t, append(append([]segment(nil), handshake...), tc.segs...))
		if !slices.Equal(got[:3], []string{"", "", ""}) || !slices.Equal(got[3:], tc.want) {
			t.Errorf("%s: problems %q, want %q after the handshake", name, got, tc.want)
		}
	}
}

// TestTCPSequenceWraps checks that sequence numbers wrapping past 2^32 are
// not mistaken for old data.
func TestTCPSequenceWraps(t *testing.T) {
	got := tcpStream(t, []segment{
		{out: true, flags: "A", seq: 1<<32 - 5, ack: 1, win: 1000, data: 10},
		{out: true, flags: "A", seq: 5, ack: 1, win: 1000, data: 10, at: time.Millisecond},
	})
	if got[1] != "" {
		t.Fatalf("wrapped sequence number reported as %q", got[1])
	}
}

// TestTCPRoundTrip checks that ACKs are timed against the data they
// acknowledge (the newest segment they cover), handshake included, and that
// ACKs for resent data are not timed.
func TestTCPRoundTrip(t *testing.T) {
	ms := time.Millisecond
	got := tcpPackets(t, []segment{
		{out: true, flags: "S", seq: 100, win: 1000},
		{flags: "SA", seq: 500, ack: 101, win: 1000, at: 30 * ms},           // acks the SYN: 30 ms
		{out: true, flags: "A", seq: 101, ack: 501, win: 1000, at: 31 * ms}, // acks the SYN,ACK: 1 ms
		{out: true, flags: "A", seq: 101, ack: 501, win: 1000, data: 10, at: 40 * ms},
		{out: true, flags: "A", seq: 111, ack: 501, win: 1000, data: 10, at: 45 * ms},
		{flags: "A", seq: 501, ack: 121, win: 1000, at: 70 * ms}, // both: 25 ms from the newer
		{out: true, flags: "A", seq: 121, ack: 501, win: 1000, data: 10, at: 80 * ms},
		{out: true, flags: "A", seq: 121, ack: 501, win: 1000, data: 10, at: 400 * ms}, // resent
		{flags: "A", seq: 501, ack: 131, win: 1000, at: 420 * ms},                      // not timed
	})
	want := []time.Duration{0, 30 * ms, ms, 0, 0, 25 * ms, 0, 0, 0}
	for i, p := range got {
		if p.RTT != want[i] {
			t.Errorf("segment %d: RTT %v, want %v", i, p.RTT, want[i])
		}
	}
	if !strings.Contains(got[1].Details(), "Round trip: 30.0 ms") {
		t.Errorf("details should show the round trip:\n%s", got[1].Details())
	}
}
