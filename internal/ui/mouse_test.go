package ui

import (
	"testing"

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
// clicks and motion are ignored.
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
		t.Fatal("clicks and motion should do nothing")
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
