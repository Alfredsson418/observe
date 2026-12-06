package ui

import (
	"testing"

	"github.com/Alfredsson418/observe/internal/packet"
)

// toTab presses → until tab is on screen, and returns the model.
func toTab(t *testing.T, m Model, tab mode) Model {
	t.Helper()
	for i := 0; m.mode != tab; i++ {
		if i > 4 {
			t.Fatalf("never reached tab %v", tab)
		}
		m = send(m, key("right"))
	}
	return m
}

// TestTotalsFollowFilter checks that the tabs count only packets that pass
// the display filter, held ones and new ones alike, and that clearing the
// filter brings back the totals of every packet, new ones included.
func TestTotalsFollowFilter(t *testing.T) {
	m := conversationView(t, 120) // a TCP connection (5 packets) and a UDP one
	f, err := m.compileFilter("udp")
	if err != nil {
		t.Fatal(err)
	}
	m.applyFilter(f)
	if len(m.convs) != 1 || m.everything.convs == nil || len(m.everything.convs) != 2 {
		t.Fatalf("with udp, 1 connection should be counted (2 in all), got %d and %d", len(m.convs), len(m.everything.convs))
	}

	ch := make(chan packet.Packet, 1)
	m.in = ch
	p := makePacket(t, 8, false)
	p.Src, p.Dst, p.Transport = "10.0.0.1:50000", "10.0.0.2:443", "TCP"
	ch <- p
	m = send(m, tickMsg{})
	if len(m.convs) != 1 {
		t.Fatalf("a new TCP packet should not be counted under udp: %d connections", len(m.convs))
	}

	m.applyFilter(nil)
	var tcp *convStat
	for _, s := range m.convs {
		if s.transport == "TCP" {
			tcp = s
		}
	}
	if len(m.convs) != 2 || tcp == nil || tcp.packets != 6 {
		t.Fatalf("clearing the filter should count everything again, new packet included: %+v", tcp)
	}
}
