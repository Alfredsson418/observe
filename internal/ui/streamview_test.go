package ui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/packet/packettest"
)

// streamPacket returns packet number no of a TCP connection between
// packettest.IPA:51000 and packettest.IPB:80 as a real frame: from A when
// fromA is true, with sequence number seq and payload data.
func streamPacket(t *testing.T, no int, fromA bool, seq uint32, data string) packet.Packet {
	t.Helper()
	src, dst, sport, dport := packettest.IPB, packettest.IPA, layers.TCPPort(80), layers.TCPPort(51000)
	if fromA {
		src, dst, sport, dport = packettest.IPA, packettest.IPB, 51000, 80
	}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: src, DstIP: dst}
	tcp := &layers.TCP{SrcPort: sport, DstPort: dport, Seq: seq, ACK: true, Window: 1000}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	frame := packettest.Build(t, &layers.Ethernet{SrcMAC: packettest.MACA, DstMAC: packettest.MACB, EthernetType: layers.EthernetTypeIPv4},
		ip, tcp, gopacket.Payload(data))
	p := packettest.Decode(frame)
	p.No, p.Time = no, time.Unix(1_700_000_000, int64(no)*int64(time.Millisecond))
	return p
}

// streamModel returns a packet view, width wide, holding an HTTP exchange
// (a request, a response with 5 bytes lost in the middle) and one UDP
// packet last.
func streamModel(t *testing.T, width int) Model {
	t.Helper()
	m, ch := stoppable(t, 0, func() tea.Model { return NewSetup(testDevices, nil, nil) })
	m = send(m, tea.WindowSizeMsg{Width: width, Height: 30})
	ch <- streamPacket(t, 1, true, 100, "GET /secret HTTP/1.1\r\nHost: example\r\n\r\n")
	ch <- streamPacket(t, 2, false, 500, "HTTP/1.1 200 OK\r\n\r\n")
	ch <- streamPacket(t, 3, false, 524, "\x00\x01tail")
	ch <- makePacket(t, 4, true)
	return send(m, tickMsg{})
}

// TestFollowStream checks r on a TCP packet: the stream shows each side's
// data as text, unprintable bytes as dots and the lost bytes; x switches
// to hex; esc goes back to the list where it was.
func TestFollowStream(t *testing.T) {
	m := streamModel(t, 120)
	m = send(m, key("up"), key("up"), key("r")) // packet 2
	if m.mode != modeStream {
		t.Fatalf("r didn't open the stream; notice %q", m.notice)
	}
	v := stripANSI(m.View())
	if !containsAll(v, "A 192.168.1.10:51000", "B 93.184.216.34:80", "GET /secret HTTP/1.1", "Host: example",
		"HTTP/1.1 200 OK", "··· 5 bytes not captured ···", "..tail", "esc back") {
		t.Fatalf("stream view:\n%s", v)
	}
	if strings.Index(v, "GET /secret") > strings.Index(v, "200 OK") {
		t.Error("the request should come before the response")
	}
	m = send(m, key("x"))
	if v := stripANSI(m.View()); !containsAll(v, "47 45 54 20", "|GET /secret HTTP|", "x text") {
		t.Fatalf("hex view:\n%s", v)
	}
	m = send(m, key("esc"))
	if p, _ := m.selected(); m.mode != modeNormal || p.No != 2 {
		t.Fatalf("esc should go back to packet 2 in the list; mode %d, packet %d", m.mode, p.No)
	}
}

// TestFollowStreamNotTCP checks r on a UDP packet: the list stays and the
// notice says why.
func TestFollowStreamNotTCP(t *testing.T) {
	m := send(streamModel(t, 120), key("r")) // the UDP packet is last
	if m.mode != modeNormal || !strings.Contains(lastLine(m), "only TCP connections can be followed") {
		t.Fatalf("mode %d, line %q", m.mode, lastLine(m))
	}
}

// TestFollowStreamFromConversations checks r on the Conversations tab:
// it follows the highlighted connection, and esc goes back to the tab.
func TestFollowStreamFromConversations(t *testing.T) {
	m := toTab(t, streamModel(t, 120), modeConversations)
	if !strings.Contains(m.conversationsHelp(), "r stream") {
		t.Errorf("help doesn't offer r: %q", m.conversationsHelp())
	}
	m = send(m, key("r")) // the busiest, TCP, comes first
	if m.mode != modeStream || !strings.Contains(stripANSI(m.View()), "GET /secret") {
		t.Fatalf("r didn't follow the connection; mode %d, notice %q", m.mode, m.notice)
	}
	if m = send(m, key("esc")); m.mode != modeConversations {
		t.Errorf("esc went to mode %d, want the Conversations tab", m.mode)
	}
}

// TestStreamWayOut checks that the stream view's help shows the ways out
// at every common width, and that q leaves through the unsaved question.
func TestStreamWayOut(t *testing.T) {
	for _, width := range []int{50, 80, 120} {
		m := send(streamModel(t, width), key("up"), key("r"))
		if line := lastLine(m); !containsAll(line, "q quit", "b setup", "esc back") || len([]rune(line)) > width {
			t.Errorf("width %d: %q", width, line)
		}
	}
	m := send(streamModel(t, 80), key("up"), key("r"), key("q"))
	if m.mode != modeConfirm {
		t.Errorf("q should ask about unsaved packets; mode %d", m.mode)
	}
}

// TestTextLines checks how stream bytes become lines: CR LF ends a line,
// tabs become spaces, other control bytes are dots, and long lines wrap.
func TestTextLines(t *testing.T) {
	got := textLines([]byte("ab\tc\r\n\x00é\nabcdefgh"), 5)
	want := []string{"ab c", "...", "abcde", "fgh"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %q, want %q", got, want)
	}
}
