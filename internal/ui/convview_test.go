package ui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/capture"
)

// conversationView returns a packet view sized width×30 holding one TCP
// connection from 10.0.0.1:50000 to 10.0.0.2:443 (first seen by the
// server's SYN,ACK, then 1000 bytes each way, one retransmission, and a
// FIN from each side), one UDP packet to port 53, and an ARP packet, which
// has no connection.
func conversationView(t *testing.T, width int) Model {
	t.Helper()
	m, ch := stoppable(t, 0, func() tea.Model { return NewSetup(testDevices, nil, nil) })
	m = send(m, tea.WindowSizeMsg{Width: width, Height: 30})
	base := time.Unix(1_700_000_000, 0)
	tcp := func(fromA bool, flags string, length int, problem string, at time.Duration) {
		p := makePacket(t, len(ch)+1, false)
		p.Src, p.Dst, p.SrcPort, p.DstPort = "10.0.0.1:50000", "10.0.0.2:443", 50000, 443
		if !fromA {
			p.Src, p.Dst, p.SrcPort, p.DstPort = p.Dst, p.Src, 443, 50000
		}
		p.Proto, p.Flags, p.Length, p.Problem, p.Time = "TLS", flags, length, problem, base.Add(at)
		ch <- p
	}
	tcp(false, "SYN,ACK", 60, "", 0)
	tcp(true, "PSH,ACK", 1000, "", time.Second)
	tcp(false, "PSH,ACK", 1000, capture.ProblemRetransmission, 2*time.Second)
	tcp(true, "FIN,ACK", 60, "", 3*time.Second)
	tcp(false, "FIN,ACK", 60, "", 3500*time.Millisecond)
	udp := makePacket(t, 6, true)
	udp.Src, udp.Dst, udp.Proto, udp.Time = "10.0.0.1:50000", "10.0.0.2:53", "DNS", base
	ch <- udp
	ch <- capture.Packet{No: 7, Proto: "ARP", Time: base, Length: 42}
	return send(m, tickMsg{})
}

// TestConversationView checks the totals per connection (which side
// started it, bytes each way, duration, state and problems), busiest
// first; enter filtering the list to a connection; switching to the
// process view and back; and c clearing the totals.
func TestConversationView(t *testing.T) {
	m := send(conversationView(t, 140), key("t"))
	if m.mode != modeConversations {
		t.Fatal("t should open the conversations view")
	}
	if len(m.convKeys) != 2 {
		t.Fatalf("want 2 connections (ARP has none), got %v", m.convKeys)
	}
	s := m.convs[m.convKeys[0]]
	if s.a != "10.0.0.1:50000" || s.b != "10.0.0.2:443" || s.aBytes != 1060 || s.bBytes != 1120 ||
		s.packets != 5 || s.problems != 1 || s.state() != "closed" || s.rowClass() != capture.ClassTCPProblem {
		t.Fatalf("TCP connection totals: %+v, state %s", *s, s.state())
	}
	if u := m.convs[m.convKeys[1]]; u.transport != "UDP" || u.state() != "–" {
		t.Fatalf("second row should be the UDP one: %+v", *u)
	}
	view := stripANSI(m.View())
	for _, want := range []string{"conversations", "A (started it)", "10.0.0.1:50000", "1.0 KiB", "3.50s", "closed"} {
		if !strings.Contains(view, want) {
			t.Errorf("view should show %q:\n%s", want, view)
		}
	}

	m = send(m, key("enter"))
	want := "tcp and host 10.0.0.1 and host 10.0.0.2 and port 50000 and port 443"
	if m.mode != modeNormal || m.filter.String() != want || len(m.shown) != 5 {
		t.Fatalf("enter should show the connection's 5 packets, got filter %q and %d shown", m.filter.String(), len(m.shown))
	}

	if m = send(m, key("t"), key("esc")); m.mode != modeNormal {
		t.Fatal("esc should go back to the packets")
	}
	if m = send(m, key("c"), key("t")); len(m.convKeys) != 0 {
		t.Fatalf("c should clear the totals too, still %v", m.convKeys)
	}
}

// TestConversationStates checks each state a TCP connection can be in.
func TestConversationStates(t *testing.T) {
	for want, s := range map[string]convStat{
		"open":      {transport: "TCP", syn: true, bPackets: 1},
		"no answer": {transport: "TCP", syn: true},
		"closing":   {transport: "TCP", aFin: true},
		"reset":     {transport: "TCP", aFin: true, reset: true},
	} {
		if got := s.state(); got != want {
			t.Errorf("%+v: state %q, want %q", s, got, want)
		}
	}
	if durationText(75*time.Second) != "1m15s" || durationText(12340*time.Millisecond) != "12.3s" {
		t.Error("durations should read naturally")
	}
}

// TestConversationViewWayOut checks the bottom line names the ways out at
// every width, and that the process view and the conversations view switch
// to each other.
func TestConversationViewWayOut(t *testing.T) {
	for _, width := range []int{50, 80, 120} {
		m := send(conversationView(t, width), key("t"))
		line := lastLine(m)
		if !containsAll(line, "q quit", "b setup", "esc packets") {
			t.Errorf("width %d: ways out missing: %q", width, line)
		}
		if n := len([]rune(line)); n > width {
			t.Errorf("width %d: line is %d wide", width, n)
		}
	}
	m := send(processView(t, 120), key("p"), key("t"))
	if m.mode != modeConversations {
		t.Fatal("t in the process view should open conversations")
	}
	if m = send(m, key("p")); m.mode != modeProcesses {
		t.Fatal("p in the conversations view should open processes")
	}
}
