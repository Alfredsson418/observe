package analyze

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/packet/packettest"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// streamSeg describes one segment for streamPackets: its direction (true
// from packettest.IPA:51000 to packettest.IPB:443), flags (S for SYN, A
// for ACK), sequence number and payload.
type streamSeg struct {
	out   bool
	flags string
	seq   uint32
	data  string
}

// streamPackets returns segs as decoded packets, in order, one millisecond
// apart, with nos counting from 1.
func streamPackets(t *testing.T, segs []streamSeg) []packet.Packet {
	t.Helper()
	start := time.Unix(1_700_000_000, 0)
	var ps []packet.Packet
	for i, s := range segs {
		src, dst, sport, dport := packettest.IPB, packettest.IPA, layers.TCPPort(443), layers.TCPPort(51000)
		if s.out {
			src, dst, sport, dport = packettest.IPA, packettest.IPB, 51000, 443
		}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: src, DstIP: dst}
		tcp := &layers.TCP{SrcPort: sport, DstPort: dport, Seq: s.seq, Window: 1000,
			SYN: strings.Contains(s.flags, "S"), ACK: strings.Contains(s.flags, "A")}
		_ = tcp.SetNetworkLayerForChecksum(ip)
		data := packettest.Build(t, &layers.Ethernet{SrcMAC: packettest.MACA, DstMAC: packettest.MACB, EthernetType: layers.EthernetTypeIPv4},
			ip, tcp, gopacket.Payload(s.data))
		p := packettest.Decode(data)
		p.No, p.Time = i+1, start.Add(time.Duration(i)*time.Millisecond)
		ps = append(ps, p)
	}
	return ps
}

// chunkText returns the chunks of s as "A:text" or "B:text" lines, with
// "[N missing]" in front of a chunk that has bytes missing before it.
func chunkText(s Stream) string {
	var b strings.Builder
	for _, c := range s.Chunks {
		side := "B:"
		if c.FromA {
			side = "A:"
		}
		b.WriteString(side)
		if c.Missing > 0 {
			b.WriteString("[" + strconv.Itoa(c.Missing) + " missing]")
		}
		b.WriteString(string(c.Data) + "\n")
	}
	return b.String()
}

// TestReassemble checks a whole conversation: the handshake sets who
// started it, the sides alternate in time order, consecutive segments from
// one side join, a retransmission shows once, a reordered segment goes in
// place, and a lost segment shows as missing bytes.
func TestReassemble(t *testing.T) {
	s := Reassemble(streamPackets(t, []streamSeg{
		{out: false, flags: "SA", seq: 5000},                          // the server's answer comes first
		{out: true, flags: "A", seq: 101, data: "GET / HTTP/1.1\r\n"}, // client data
		{out: true, flags: "A", seq: 117, data: "Host: x\r\n\r\n"},
		{out: true, flags: "A", seq: 101, data: "GET / HTTP/1.1\r\n"}, // sent again
		{out: false, flags: "A", seq: 5001, data: "HTTP/1.1 200 OK\r\n"},
		{out: false, flags: "A", seq: 5028, data: "body"}, // before the segment it follows
		{out: false, flags: "A", seq: 5018, data: "\r\n12345678"},
		{out: false, flags: "A", seq: 5042, data: "end"}, // 10 bytes at 5032 were lost
	}))
	if s.A != "192.168.1.10:51000" || s.B != "93.184.216.34:443" {
		t.Errorf("ends = %q, %q; want the client first (the SYN,ACK says the other side started it)", s.A, s.B)
	}
	want := "A:GET / HTTP/1.1\r\nHost: x\r\n\r\n\n" +
		"B:HTTP/1.1 200 OK\r\n\r\n12345678body\n" +
		"B:[10 missing]end\n"
	if got := chunkText(s); got != want {
		t.Errorf("chunks:\n%q\nwant\n%q", got, want)
	}
	if s.Bytes != [2]int{27, 34} || s.Missing != [2]int{0, 10} {
		t.Errorf("bytes %v missing %v", s.Bytes, s.Missing)
	}
}

// TestReassembleWithoutHandshake checks a capture that starts in the middle
// of a connection, with sequence numbers that wrap: the first packet's
// sender is A, and its data comes out whole.
func TestReassembleWithoutHandshake(t *testing.T) {
	s := Reassemble(streamPackets(t, []streamSeg{
		{out: false, flags: "A", seq: 0xfffffffe, data: "ab"},
		{out: false, flags: "A", seq: 0, data: "cd"},
		{out: true, flags: "A", seq: 7, data: "ok"},
	}))
	if s.A != "93.184.216.34:443" {
		t.Errorf("A = %q, want the first sender", s.A)
	}
	if got, want := chunkText(s), "A:abcd\nB:ok\n"; got != want {
		t.Errorf("chunks %q, want %q", got, want)
	}
}

// TestReassembleSkipsOthers checks that packets that aren't TCP, and
// segments without data, add nothing, and that no TCP gives a zero Stream.
func TestReassembleSkipsOthers(t *testing.T) {
	ps := streamPackets(t, []streamSeg{{out: true, flags: "A", seq: 1, data: "mine"}})
	tcp, dns := packettest.Sample(t)
	s := Reassemble(append(ps, dns, tcp))
	if got := chunkText(s); got != "A:mine\n" {
		t.Errorf("chunks %q", got)
	}
	if s := Reassemble([]packet.Packet{dns}); s.A != "" || len(s.Chunks) != 0 {
		t.Errorf("no TCP gave %+v", s)
	}
}
