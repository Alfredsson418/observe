package ui

import (
	"slices"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/scan"
	"github.com/Alfredsson418/observe/internal/ui/widget"
)

// TestHostPopup checks the popup lists the ports a host listens on (seen
// in the traffic and found by a scan, not the ones it sent to), and that
// its rows filter to a port, open the scan popup and the conversations
// graph.
func TestHostPopup(t *testing.T) {
	m := mapModel(t, 140)
	m = send(m, key("down"), key("down"), key("enter")) // the printer
	if m.mode != modeHost || m.tab() != modeMap {
		t.Fatalf("enter should open the host popup over the map, got %v", m.mode)
	}
	view := stripANSI(m.View())
	if !containsAll(view, "192.168.1.20", "Open ports", "631/tcp", "seen", "IPP", "not scanned yet", "Scan its ports", "! address also claimed") {
		t.Errorf("popup missing parts:\n%s", view)
	}
	if strings.Contains(view, "443/tcp") {
		t.Errorf("ports the printer never served shouldn't be listed:\n%s", view)
	}

	m.scans["192.168.1.20"] = &scanRun{host: "192.168.1.20", total: 3, done: 3, closed: 1,
		open: []scan.Result{{Port: 22, Transport: "TCP", State: scan.Open, Banner: "SSH-2.0-OpenSSH_9.6"}, {Port: 161, Transport: "UDP", State: scan.OpenFiltered}}}
	m.scans["192.168.1.20"].ended = m.scans["192.168.1.20"].started.Add(1)
	view = stripANSI(m.View())
	if !containsAll(view, "22/tcp", "open", "SSH-2.0-OpenSSH_9.6", "631/tcp", "1 UDP open|filtered") || strings.Contains(view, "161/udp") {
		t.Errorf("the scan's open ports should be listed, open|filtered only counted:\n%s", view)
	}

	if m = send(m, key("down"), key("enter")); m.mode != modeNormal || !strings.Contains(m.filter.String(), "tcp port 631") {
		t.Fatalf("the second port row should filter to 631/tcp, got mode %v filter %v", m.mode, m.filter)
	}

	m.applyFilter(nil) // the test packets have no bytes for BPF to match
	m = toTab(t, m, modeMap)
	m = send(m, key("enter"))
	rows := m.hostRows()
	at := func(do int) int {
		for i, r := range rows {
			if r.do == do {
				return i
			}
		}
		t.Fatalf("no row %d in %+v", do, rows)
		return 0
	}
	m.hostCursor = at(hostScan)
	if m = send(m, key("enter")); m.mode != modeScan || m.scanForm.host != m.mapPlot.Pick {
		t.Fatalf("the scan row should open the scan popup, got %v", m.mode)
	}
	m = send(m, tea.KeyMsg{Type: tea.KeyEsc}, key("enter"))
	m.hostCursor = at(hostInGraph)
	host := m.mapPlot.Pick
	if m = send(m, key("enter")); m.mode != modeConversations || !m.graphOn || m.graphPlot.Pick != host {
		t.Errorf("the graph row should show %s in the conversations graph, got mode %v pick %q", host, m.mode, m.graphPlot.Pick)
	}
}

// TestHostPopupInternet checks the internet's popup lists its busiest
// hosts, that one opens that host's own popup, that esc goes back to the
// list, and that the host's actions work though it has no node of its own.
func TestHostPopupInternet(t *testing.T) {
	m := send(mapModelWith(t, 140, 6), key("G"), key("enter"))
	if view := stripANSI(m.View()); !containsAll(view, "Busiest remote hosts", "203.0.113.", "through the gateway") {
		t.Fatalf("internet popup missing parts:\n%s", view)
	}
	m = send(m, key("j"))
	ip := m.hostRows()[1].ip
	if m = send(m, key("enter")); m.mode != modeHost || m.hostKey != ip || m.hostBack != internetKey {
		t.Fatalf("a remote host row should open its popup, got mode %v key %q", m.mode, m.hostKey)
	}
	if view := stripANSI(m.View()); !containsAll(view, ip, "Scan its ports", "esc back") {
		t.Fatalf("remote host popup missing parts:\n%s", view)
	}
	if m = send(m, tea.KeyMsg{Type: tea.KeyEsc}); m.mode != modeHost || m.hostKey != internetKey || m.hostCursor != 1 {
		t.Fatalf("esc should go back to the list on the same row, got mode %v key %q row %d", m.mode, m.hostKey, m.hostCursor)
	}
	m = send(m, key("enter"))
	at := func(do int) int { return slices.IndexFunc(m.hostRows(), func(r hostRow) bool { return r.do == do }) }
	m.hostCursor = at(hostScan)
	if m = send(m, key("enter")); m.mode != modeScan || m.scanForm.host != ip {
		t.Fatalf("the scan row should scan %s, got mode %v host %q", ip, m.mode, m.scanForm.host)
	}
	m = send(m, tea.KeyMsg{Type: tea.KeyEsc}, key("G"), key("enter"), key("j"), key("enter"))
	m.hostCursor = at(hostShowAll)
	if m = send(m, key("enter")); m.mode != modeNormal || m.filter.String() != "host "+ip {
		t.Errorf("the show row should filter to %s, got mode %v filter %q", ip, m.mode, m.filter.String())
	}
}

// TestHostPopupClicks checks a second click on a host opens the popup, a
// click picks a row and a second click runs it, and a click outside
// closes the popup.
func TestHostPopupClicks(t *testing.T) {
	m := mapModel(t, 140)
	_, boxes := m.mapDrawing()
	b := boxes[m.mapPicked()]
	if m = send(m, clickOn(b.X+1, b.Y+1)); m.mode != modeHost {
		t.Fatalf("a click on the picked host should open the popup, got %v", m.mode)
	}
	box, rowAt := m.hostView()
	top, left := widget.BoxOrigin(box, m.height, m.width)
	last := -1
	for i, r := range rowAt {
		if r >= 0 {
			last = i
		}
	}
	m = send(m, clickOn(left+3, top+1+last))
	if m.hostCursor != rowAt[last] || m.mode != modeHost {
		t.Fatalf("a click on the last row should pick it, cursor %d", m.hostCursor)
	}
	if m = send(m, clickOn(left+3, top+1+last)); m.mode != modeMap {
		t.Errorf("a second click on Close should close the popup, got %v", m.mode)
	}
	m = send(m, key("enter"), clickOn(0, m.height-1))
	if m.mode != modeMap {
		t.Errorf("a click outside should close the popup, got %v", m.mode)
	}
}
