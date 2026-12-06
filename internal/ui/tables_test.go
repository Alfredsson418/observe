package ui

import (
	"strings"
	"testing"

	"github.com/Alfredsson418/observe/internal/packet"
)

// toTab presses → until tab is on screen, and returns the model.
func toTab(t *testing.T, m Model, tab mode) Model {
	t.Helper()
	for i := 0; m.mode != tab; i++ {
		if i > 8 {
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

// TestSettingsOnEveryTab checks that o and / work on the tabs as on the
// packet list: the popup opens over the tab, which stays highlighted and
// on screen, and closing it goes back to that tab; a display filter typed
// there applies and leaves the tab on screen too.
func TestSettingsOnEveryTab(t *testing.T) {
	m := send(conversationView(t, 140), key("right"), key("v"), key("o"))
	if m.mode != modeOptions || m.tab() != modeConversations {
		t.Fatalf("o should open the popup over the tab, mode %v tab %v", m.mode, m.tab())
	}
	view := stripANSI(m.View())
	if !containsAll(view, "[Conversations]", "10.0.0.2", "Display filter") {
		t.Fatalf("the popup should be drawn over the graph:\n%s", view)
	}
	if m = send(m, key("esc")); m.mode != modeConversations || !m.graphOn {
		t.Fatalf("esc should go back to the graph, mode %v", m.mode)
	}

	m = send(m, key("right"), key("right"), key("/"))
	if m.mode != modeFilter || m.tab() != modeNames || !strings.Contains(stripANSI(m.View()), "[DNS]") {
		t.Fatalf("/ should open the filter field on the DNS tab, mode %v", m.mode)
	}
	for _, r := range "udp" {
		m = send(m, key(string(r)))
	}
	m = send(m, key("enter"))
	if m.mode != modeNames || m.filter.String() != "udp" || len(m.convs) != 1 {
		t.Fatalf("enter should apply the filter and stay on the tab: mode %v filter %q, %d connections", m.mode, m.filter.String(), len(m.convs))
	}
	if m = send(m, key("/"), key("esc")); m.mode != modeNames || m.filter.String() != "udp" {
		t.Errorf("esc should keep the filter and the tab: mode %v filter %q", m.mode, m.filter.String())
	}
	if m = send(m, key("esc"), key("o"), key("esc")); m.mode != modeNormal {
		t.Errorf("the popup over the packet list should close back to it, mode %v", m.mode)
	}
	if !strings.Contains(stripANSI(send(m, key("right")).View()), "o options") {
		t.Error("the tabs' help should offer o")
	}
}
