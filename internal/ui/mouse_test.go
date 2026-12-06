package ui

import (
	"strings"
	"testing"

	"github.com/mattn/go-runewidth"

	"github.com/Alfredsson418/observe/internal/capture"

	tea "github.com/charmbracelet/bubbletea"
)

// wheel returns a mouse wheel tick, up if up is true, else down.
func wheel(up bool) tea.MouseMsg {
	b := tea.MouseButtonWheelDown
	if up {
		b = tea.MouseButtonWheelUp
	}
	return tea.MouseMsg{Action: tea.MouseActionPress, Button: b}
}

// TestMouseWheel checks that a wheel tick moves wheelLines rows in the
// packet list, the setup screen's list and the options popup, and that
// motion and clicks on nothing are ignored.
func TestMouseWheel(t *testing.T) {
	m, _ := stoppable(t, 20, nil) // follows, so the last packet is selected
	m = send(m, wheel(true))
	if got := m.list.Cursor(); got != 19-wheelLines || m.follow {
		t.Fatalf("wheel up: cursor %d follow %v, want %d and not following", got, m.follow, 19-wheelLines)
	}
	m = send(m, wheel(false))
	if got := m.list.Cursor(); got != 19 {
		t.Fatalf("wheel down: cursor %d, want 19", got)
	}
	click := tea.MouseMsg{Action: tea.MouseActionPress, Button: tea.MouseButtonLeft}
	if next := send(m, click, tea.MouseMsg{Action: tea.MouseActionMotion}); next.list.Cursor() != 19 {
		t.Fatal("motion and a click on the title should do nothing")
	}

	m = send(m, key("o"), key("tab"), wheel(false)) // the Display tab
	if m.options.cursor != optHostnames+wheelLines {
		t.Fatalf("wheel in the popup: row %d, want %d", m.options.cursor, optHostnames+wheelLines)
	}

	var s tea.Model = NewSetup(testDevices, nil, nil)
	start := s.(Setup).cursor
	s, _ = s.Update(wheel(false))
	if got := s.(Setup).cursor; got != min(start+wheelLines, len(testDevices)-1) {
		t.Fatalf("wheel on the setup screen: cursor %d", got)
	}
}

// clickOn returns a left click on column x of line y.
func clickOn(x, y int) tea.MouseMsg {
	return tea.MouseMsg{X: x, Y: y, Action: tea.MouseActionPress, Button: tea.MouseButtonLeft}
}

// findText returns where text first shows in view (colours ignored): its
// column and line, failing test t if it doesn't show.
func findText(t *testing.T, view, text string) (x, y int) {
	t.Helper()
	for y, line := range strings.Split(stripANSI(view), "\n") {
		if i := strings.Index(line, text); i >= 0 {
			return runewidth.StringWidth(line[:i]), y
		}
	}
	t.Fatalf("%q not on screen:\n%s", text, stripANSI(view))
	return 0, 0
}

// TestClickTabs checks a click on a tab's name in the title line opens it.
func TestClickTabs(t *testing.T) {
	m, _ := stoppable(t, 3, nil)
	for _, tab := range []mode{modeConversations, modeTraffic, modeMap, modeNormal} {
		name := tabNames[tab][0]
		if m.shortTabs() {
			name = tabNames[tab][1]
		}
		x, y := findText(t, m.View(), name)
		if m = send(m, clickOn(x+1, y)); m.mode != tab {
			t.Fatalf("clicking %s opened %s", name, tabNames[m.mode][0])
		}
	}
}

// TestClickPacketList checks a click selects a packet and stops following,
// a second click opens the detail pane as enter does, and clicks move focus
// between the pane and the list.
func TestClickPacketList(t *testing.T) {
	m, _ := stoppable(t, 5, nil) // the title line, then two header lines
	m = send(m, clickOn(10, 1+2+1))
	if m.list.Cursor() != 1 || m.follow {
		t.Fatalf("click on the second row: cursor %d follow %v", m.list.Cursor(), m.follow)
	}
	if m = send(m, clickOn(10, 1+2+1)); !m.showDetail {
		t.Fatal("a second click on the selected row should open the detail pane")
	}
	if m = send(m, clickOn(10, 1+m.list.Height()+1)); !m.focusDetail || m.list.Focused {
		t.Fatal("a click on the detail pane should give it focus")
	}
	if m = send(m, clickOn(10, 1+2)); m.focusDetail || m.list.Cursor() != 0 || !m.showDetail {
		t.Fatalf("a click on the list should take focus back and select, cursor %d", m.list.Cursor())
	}
	if m = send(m, clickOn(10, 1+m.list.Height()-1)); m.list.Cursor() != 0 {
		t.Error("a click under the last row should do nothing")
	}
}

// TestClickTable checks a click selects a row on a tab of totals, and a
// second click filters to it as enter does.
func TestClickTable(t *testing.T) {
	m := toTab(t, conversationView(t, 120), modeConversations)
	m = send(m, clickOn(10, 1+2+1))
	if m.convList.Cursor() != 1 {
		t.Fatalf("click on the second connection: cursor %d", m.convList.Cursor())
	}
	if m = send(m, clickOn(10, 1+2+1)); m.mode != modeNormal || m.filter == nil {
		t.Fatalf("a second click should filter to it, got mode %v", m.mode)
	}
}

// TestClickGraphs checks a click on a host's label picks it in the
// conversations graph and on the map, and a second click filters to it.
func TestClickGraphs(t *testing.T) {
	m := send(toTab(t, conversationView(t, 120), modeConversations), key("v"))
	other := m.graph.nodes[1].ip
	x, y := findText(t, m.View(), other)
	if m = send(m, clickOn(x, y)); m.graphPlot.Pick != other {
		t.Fatalf("click on %s picked %q", other, m.graphPlot.Pick)
	}
	if m = send(m, clickOn(x, y)); m.mode != modeNormal || m.filter.String() != "host "+other {
		t.Fatalf("a second click should filter to %s, got mode %v", other, m.mode)
	}

	m = mapModel(t, 140)
	x, y = findText(t, m.View(), " 1.1.1.1 ")
	if m = send(m, clickOn(x+2, y)); m.mapPlot.Pick != "1.1.1.1" {
		t.Fatalf("click on 1.1.1.1 picked %q", m.mapPlot.Pick)
	}
	if m = send(m, clickOn(1, y)); m.mapPlot.Pick != "1.1.1.1" {
		t.Error("a click beside the labels should change nothing")
	}
}

// TestClickSetup checks a click selects an interface, a second click starts
// the capture, and a click on the filter line edits the filter.
func TestClickSetup(t *testing.T) {
	var opened []*fakeSource
	var s tea.Model = NewSetup(testDevices, fakeOpener(&opened), nil)
	s, _ = s.Update(tea.WindowSizeMsg{Width: 100, Height: 24})
	other := (capture.DefaultIndex(testDevices) + 1) % len(testDevices)
	s, _ = s.Update(clickOn(5, setupListTop+other))
	if s.(Setup).cursor != other {
		t.Fatalf("click on interface %d selected %d", other, s.(Setup).cursor)
	}
	if s, _ = s.Update(clickOn(5, setupListTop+len(testDevices)+1)); !s.(Setup).editing {
		t.Fatal("a click on the filter line should edit the filter")
	}
	if s, _ = s.Update(clickOn(5, setupListTop+other)); s.(Setup).editing {
		t.Fatal("a click on the list should leave the filter")
	}
	s, _ = s.Update(clickOn(5, setupListTop+other))
	pv, ok := s.(Model)
	if !ok || opened[0].name != testDevices[other].Name {
		t.Fatalf("a second click should start capturing on %s, got %T", testDevices[other].Name, s)
	}
	pv.src.Stop()
}
