package ui

import (
	"slices"
	"strings"
	"testing"

	"github.com/Alfredsson418/observe/internal/packet"
)

// TestConversationGraph checks that v swaps the Conversations table for a
// graph of hosts and back; that hosts are counted (peers, connections,
// bytes each way, problems) and drawn; that ↑/↓ pick a host; that enter
// shows the picked host's traffic; and that redrawing keeps hosts where
// they were.
func TestConversationGraph(t *testing.T) {
	m := send(conversationView(t, 140), key("right"), key("v"))
	if m.mode != modeConversations || !m.graphOn {
		t.Fatalf("v should show the graph, mode %v graph %v", m.mode, m.graphOn)
	}
	view := stripANSI(m.View())
	if strings.Contains(view, "A (started it)") || !containsAll(view, "10.0.0.1", "10.0.0.2", "v table", "enter show its traffic") {
		t.Fatalf("the graph should replace the table:\n%s", view)
	}
	if len(m.graph.nodes) != 2 || len(m.graph.edges) != 1 {
		t.Fatalf("want 2 hosts joined once, got %d hosts and %d lines", len(m.graph.nodes), len(m.graph.edges))
	}
	a, b := m.graph.nodes[0], m.graph.nodes[1]
	if a.peers != 1 || a.conns != 2 || a.problems != 1 || a.sent != b.recv || a.recv != b.sent || a.sent+a.recv < 2180 {
		t.Errorf("hosts %+v and %+v", a, b)
	}
	if e := m.graph.edges[0]; e.conns != 2 || e.row.Class != packet.ClassTCPProblem {
		t.Errorf("line %+v should hold both connections, coloured by the one with a problem", e)
	}
	first := m.graphPlot.Pick
	if !strings.Contains(view, "1/2 · "+first) {
		t.Errorf("the line under the graph should describe the picked host %s:\n%s", first, view)
	}

	before := slices.Clone(m.graph.pos)
	m = send(m, key("down"))
	if m.graphPlot.Pick == first || !strings.Contains(stripANSI(m.View()), "2/2 · "+m.graphPlot.Pick) {
		t.Fatalf("down should pick the next host, still %s", m.graphPlot.Pick)
	}
	if m = send(m, key("down")); !strings.Contains(stripANSI(m.View()), "2/2") {
		t.Error("down should stop at the quietest host")
	}
	m.refreshTables()
	if !slices.Equal(before, m.graph.pos) {
		t.Errorf("hosts moved from %v to %v when nothing changed", before, m.graph.pos)
	}

	picked := m.graphPlot.Pick
	m = send(m, key("enter"))
	if m.mode != modeNormal || m.filter.String() != "host "+picked {
		t.Fatalf("enter should filter to the picked host, got mode %v filter %q", m.mode, m.filter.String())
	}
	m = send(m, key("right"))
	if !m.graphOn || !strings.Contains(stripANSI(m.View()), "v table") {
		t.Error("the tab should come back as a graph")
	}
	if m = send(m, key("v")); m.graphOn || !strings.Contains(stripANSI(m.View()), "A (started it)") {
		t.Error("v should bring the table back")
	}
}

// TestConversationGraphEmpty checks that the graph says when there is
// nothing to draw, and that keys do nothing there.
func TestConversationGraphEmpty(t *testing.T) {
	m, _ := stoppable(t, 0, nil)
	m = send(m, key("right"), key("v"), key("down"), key("enter"))
	if m.mode != modeConversations || m.graphPlot.Pick != "" {
		t.Fatalf("mode %v, picked %q", m.mode, m.graphPlot.Pick)
	}
	if !strings.Contains(stripANSI(m.View()), "no TCP or UDP conversations yet") {
		t.Errorf("the empty graph should say so:\n%s", stripANSI(m.View()))
	}
}
