package ui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/capture"
)

// key returns the key press message for s: "enter", "up", "tab" or " " for
// those special keys, and a plain character key for anything else.
func key(s string) tea.KeyMsg {
	switch s {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "up":
		return tea.KeyMsg{Type: tea.KeyUp}
	case "tab":
		return tea.KeyMsg{Type: tea.KeyTab}
	case " ":
		return tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

// send passes each message in msgs to m.Update in order, ignoring the
// returned commands, and returns the resulting model.
func send(m Model, msgs ...tea.Msg) Model {
	for _, msg := range msgs {
		next, _ := m.Update(msg)
		m = next.(Model)
	}
	return m
}

// feed sends n fake TCP packets on ch, numbered from from upwards, with Info
// set to "pkt-<number>". It returns nothing; ch must have room for them.
func feed(ch chan capture.Packet, from, n int) {
	for i := from; i < from+n; i++ {
		ch <- capture.Packet{No: i, Time: time.Unix(0, 0), Length: 60, Src: "a", Dst: "b",
			Proto: "TCP", Transport: "TCP", Info: fmt.Sprintf("pkt-%d", i), Data: []byte{1, 2, 3}}
	}
}

// TestModelFlow walks the model through a session: following new packets,
// selecting one, the detail and hex views, pause and resume, clearing, and
// the capture stopping.
func TestModelFlow(t *testing.T) {
	ch := make(chan capture.Packet, 100)
	m := New(&capture.Source{Interface: "test0"}, ch)
	m = send(m, tea.WindowSizeMsg{Width: 120, Height: 30})

	feed(ch, 1, 10)
	m = send(m, tickMsg{})
	if m.total != 10 || m.table.Cursor() != 9 {
		t.Fatalf("total=%d cursor=%d, want 10 / 9 (following)", m.total, m.table.Cursor())
	}

	// Moving up stops following; new packets must not move the cursor.
	m = send(m, key("up"))
	feed(ch, 11, 5)
	m = send(m, tickMsg{})
	if m.follow || m.table.Cursor() != 8 {
		t.Fatalf("follow=%v cursor=%d, want false / 8", m.follow, m.table.Cursor())
	}

	// Detail pane shows the selected packet.
	m = send(m, key("enter"))
	if v := m.View(); !strings.Contains(v, "Frame 9:") {
		t.Fatalf("detail pane missing frame 9:\n%s", v)
	}
	m = send(m, key("x"))
	if v := m.View(); !strings.Contains(v, "00000000  01 02 03") {
		t.Fatalf("hex view missing:\n%s", v)
	}

	// Pausing buffers packets until resumed.
	m = send(m, key(" "))
	feed(ch, 16, 3)
	m = send(m, tickMsg{})
	if m.total != 15 || len(m.pending) != 3 {
		t.Fatalf("paused: total=%d pending=%d", m.total, len(m.pending))
	}
	m = send(m, key(" "))
	if m.total != 18 || len(m.pending) != 0 {
		t.Fatalf("resumed: total=%d pending=%d", m.total, len(m.pending))
	}

	m = send(m, key("c"))
	if m.total != 0 || len(m.rows) != 0 {
		t.Fatalf("clear left total=%d rows=%d", m.total, len(m.rows))
	}

	close(ch)
	m = send(m, tickMsg{})
	if !m.stopped || !strings.Contains(m.View(), "STOPPED") {
		t.Fatal("closed channel should show STOPPED")
	}
}
