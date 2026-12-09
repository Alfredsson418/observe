package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/capture"
	"github.com/Alfredsson418/observe/internal/packet"
)

// stoppable returns a packet view fed by the returned channel, holding n
// packets, sized 120x30, with a fake source behind it. If back is not nil,
// b returns to the screen it builds.
func stoppable(t *testing.T, n int, back func() tea.Model) (Model, chan packet.Packet) {
	t.Helper()
	ch := make(chan packet.Packet, 100)
	m := New(newFakeSource("test0", ""), ch, nil)
	m.back = back
	m = send(m, tea.WindowSizeMsg{Width: 120, Height: 30})
	feed(ch, 1, n)
	return send(m, tickMsg{}), ch
}

// isQuit reports whether cmd, when run, asks the program to exit. Only call
// it with commands that return at once (not blink or tick commands).
func isQuit(cmd tea.Cmd) bool {
	if cmd == nil {
		return false
	}
	_, ok := cmd().(tea.QuitMsg)
	return ok
}

// saveAs drives the open save prompt of m: it replaces the file name with
// path, presses enter, runs the save, and returns the model and command
// after the save's result has been handled.
func saveAs(t *testing.T, m tea.Model, path string) (tea.Model, tea.Cmd) {
	t.Helper()
	pv := m.(Model)
	if pv.mode != modeSave {
		t.Fatalf("save prompt not open (mode %d)", pv.mode)
	}
	pv.input.SetValue(path)
	m, cmd := pv.Update(key("enter"))
	if cmd == nil {
		t.Fatal("enter in the save prompt returned no command")
	}
	return m.Update(cmd())
}

// lastLine returns the bottom line of m's screen with colour codes removed.
func lastLine(m Model) string {
	lines := strings.Split(m.View(), "\n")
	return stripANSI(lines[len(lines)-1])
}

// stripANSI removes terminal colour codes from s.
func stripANSI(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\x1b' {
			for i < len(s) && s[i] != 'm' {
				i++
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// TestWayOutAlwaysShown is the regression test for getting stuck after
// pressing s then esc: at any common width, the help line must still show
// q (and b when there is a setup screen), and esc with nothing to close must
// say how to leave.
func TestWayOutAlwaysShown(t *testing.T) {
	back := func() tea.Model { return NewSetup(testDevices, nil, nil) }
	for _, width := range []int{50, 80, 100, 120, 200} {
		for _, keys := range [][]string{nil, {"s"}, {"s", "esc"}, {"enter"}, {"enter", "tab"}, {"o"}, {"right"}, {"left"}, {"right", "v"}, {"right", "o"}, {"right", "/"}, {"left", "p"}, {"left", "enter"}, {"F"}, {"t"}} {
			m, _ := stoppable(t, 3, back)
			m = send(m, tea.WindowSizeMsg{Width: width, Height: 24})
			for _, k := range keys {
				if k == "esc" {
					m = send(m, tea.KeyMsg{Type: tea.KeyEsc})
				} else {
					m = send(m, key(k))
				}
			}
			line := lastLine(m)
			if m.mode == modeOptions {
				// Letters type into the filter field here, so the way out is esc.
				if !strings.Contains(line, "esc close options") {
					t.Errorf("width %d: options popup doesn't say how to close it: %q", width, line)
				}
				continue
			}
			if m.mode == modeHost {
				if !containsAll(line, "esc close", "q quit") {
					t.Errorf("width %d: host popup doesn't say how to close it: %q", width, line)
				}
				continue
			}
			if m.mode == modeScan {
				// The ports field takes letters, so the way out is esc.
				if !strings.Contains(line, "esc close") {
					t.Errorf("width %d: scan popup doesn't say how to close it: %q", width, line)
				}
				continue
			}
			if m.mode == modeFilter || m.mode == modeSearch || m.mode == modeTime {
				// Likewise in the filter, search and time fields, which esc closes.
				if !strings.Contains(line, "esc cancel") {
					t.Errorf("width %d: filter field doesn't say how to close it: %q", width, line)
				}
				continue
			}
			if !strings.Contains(line, "q quit") {
				t.Errorf("width %d after %v: no way to quit shown: %q", width, keys, line)
			}
			if !m.focusDetail && !strings.Contains(line, "b ") {
				t.Errorf("width %d after %v: no way back shown: %q", width, keys, line)
			}
			if w := len([]rune(line)); w > width {
				t.Errorf("width %d after %v: line is %d wide: %q", width, keys, w, line)
			}
		}
	}

	m, _ := stoppable(t, 3, back)
	m = send(m, key("s"), tea.KeyMsg{Type: tea.KeyEsc})
	if line := lastLine(m); !strings.Contains(line, "nothing to close · b back to setup · q quit") {
		t.Errorf("esc with nothing open should explain the way out: %q", line)
	}
	if strings.Contains(lastLine(send(m, key("down"))), "s stop") {
		t.Error("help should not offer s stop once stopped")
	}
}

// TestStopKeepsPackets checks that s stops the capture, keeps the list, and
// still shows packets that were already queued.
func TestStopKeepsPackets(t *testing.T) {
	m, ch := stoppable(t, 5, nil)
	m = send(m, key("s"))
	if !strings.Contains(m.View(), "capture stopped") {
		t.Fatalf("no stop notice:\n%s", m.View())
	}
	feed(ch, 6, 2)
	close(ch)
	m = send(m, tickMsg{})
	if m.total != 7 || !m.stopped || !strings.Contains(m.View(), "STOPPED") {
		t.Fatalf("total=%d stopped=%v", m.total, m.stopped)
	}
}

// TestSaveFile checks that w saves every packet to a readable file, after
// which quitting no longer asks.
func TestSaveFile(t *testing.T) {
	m, _ := stoppable(t, 3, nil)
	next, _ := m.Update(key("w"))
	if v := next.View(); !strings.Contains(v, "Save as") || !strings.Contains(v, "observe-") {
		t.Fatalf("save prompt missing default name:\n%s", v)
	}
	path := filepath.Join(t.TempDir(), "out.pcap")
	next, cmd := saveAs(t, next, path)
	if isQuit(cmd) || !strings.Contains(next.View(), "saved 3 packets") {
		t.Fatalf("unexpected result:\n%s", next.View())
	}
	src, err := capture.OpenFile(path, "", capture.Options{})
	if err != nil {
		t.Fatalf("saved file can't be read: %v", err)
	}
	src.Stop()

	if _, cmd = next.Update(key("q")); !isQuit(cmd) {
		t.Fatal("q after saving everything should quit without asking")
	}
}

// TestQuitAsksAboutUnsaved checks the quit question: esc cancels, d quits
// without saving, and s saves then quits.
func TestQuitAsksAboutUnsaved(t *testing.T) {
	m, _ := stoppable(t, 3, nil)

	next, cmd := m.Update(key("q"))
	if isQuit(cmd) || !strings.Contains(next.View(), "3 unsaved packets. Save before quitting?") {
		t.Fatalf("q should ask first:\n%s", next.View())
	}
	next, _ = next.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if next.(Model).mode != modeNormal {
		t.Fatal("esc should cancel the question")
	}

	if _, cmd = press(next, "q", "d"); !isQuit(cmd) {
		t.Fatal("d should quit without saving")
	}

	next, _ = press(next, "q", "s")
	path := filepath.Join(t.TempDir(), "quit.pcap")
	if _, cmd = saveAs(t, next, path); !isQuit(cmd) {
		t.Fatal("s should save and then quit")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("file not written: %v", err)
	}
}

// TestSaveFailureKeepsRunning checks that a failed save shows the error and
// does not quit, even when the save was part of quitting.
func TestSaveFailureKeepsRunning(t *testing.T) {
	m, _ := stoppable(t, 2, nil)
	path := filepath.Join(t.TempDir(), "taken.pcap")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	next, _ := press(m, "q", "s")
	next, cmd := saveAs(t, next, path)
	if isQuit(cmd) || !strings.Contains(next.View(), "already exists") {
		t.Fatalf("failed save should stay and explain:\n%s", next.View())
	}
	if next.(Model).unsaved() != 2 {
		t.Fatal("packets should still count as unsaved")
	}
}

// TestBackToSetup checks that b asks about unsaved packets, then returns the
// setup screen sized to the terminal, and that b does nothing without one.
func TestBackToSetup(t *testing.T) {
	back := func() tea.Model { return NewSetup(testDevices, nil, nil) }

	m, _ := stoppable(t, 0, back)
	next, _ := m.Update(key("b"))
	s, ok := next.(Setup)
	if !ok || s.width != 120 {
		t.Fatalf("b should go straight back to a sized setup screen, got %T", next)
	}

	m, _ = stoppable(t, 2, back)
	next, _ = m.Update(key("b"))
	if !strings.Contains(next.View(), "Save before going back?") {
		t.Fatalf("b should ask first:\n%s", next.View())
	}
	if next, _ = press(next, "d"); fmt.Sprintf("%T", next) != "ui.Setup" {
		t.Fatalf("d should go back, got %T", next)
	}

	m, _ = stoppable(t, 0, nil)
	if next, cmd := m.Update(key("b")); cmd != nil || next.(Model).mode != modeNormal {
		t.Fatal("b without a setup screen should do nothing")
	}
}

// TestSetupBackKeepsChoices checks that going back from a capture started on
// the setup screen shows that screen again with the same choices.
func TestSetupBackKeepsChoices(t *testing.T) {
	var opened []*fakeSource
	var m tea.Model = NewSetup(testDevices, fakeOpener(&opened), nil)
	m, _ = m.Update(tea.WindowSizeMsg{Width: 100, Height: 24})
	m, _ = press(m, "j", "/")
	m, _ = press(m, typeText("udp")...)
	m, _ = press(m, "enter")
	if _, ok := m.(Model); !ok || len(opened) != 1 || opened[0].filter != "udp" {
		t.Fatalf("capture didn't start with the typed filter: %T", m)
	}

	m, _ = press(m, "b")
	s, ok := m.(Setup)
	if !ok {
		t.Fatalf("b should return to setup, got %T", m)
	}
	if s.cursor != 2 || s.filter.Value() != "udp" || s.editing {
		t.Fatalf("choices not kept: cursor=%d filter=%q editing=%v", s.cursor, s.filter.Value(), s.editing)
	}
}

// key returns the key press message for s: "enter", "up", "down", "left",
// "right", "esc", "ctrl+u", "tab" or " " for those special keys, and a plain
// character key for anything else.
func key(s string) tea.KeyMsg {
	switch s {
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case "left":
		return tea.KeyMsg{Type: tea.KeyLeft}
	case "right":
		return tea.KeyMsg{Type: tea.KeyRight}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	case "ctrl+u":
		return tea.KeyMsg{Type: tea.KeyCtrlU}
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
func feed(ch chan packet.Packet, from, n int) {
	for i := from; i < from+n; i++ {
		ch <- packet.Packet{No: i, Time: time.Unix(0, 0), Length: 60, Src: "a", Dst: "b",
			Proto: "TCP", Transport: "TCP", Info: fmt.Sprintf("pkt-%d", i), Data: []byte{1, 2, 3}}
	}
}

// TestModelFlow walks the model through a session: following new packets,
// selecting one, the detail and hex views, pause and resume, clearing, and
// the capture stopping.
func TestModelFlow(t *testing.T) {
	ch := make(chan packet.Packet, 100)
	m := New(newFakeSource("test0", ""), ch, nil)
	m = send(m, tea.WindowSizeMsg{Width: 120, Height: 30})

	feed(ch, 1, 10)
	m = send(m, tickMsg{})
	if m.total != 10 || m.list.Cursor() != 9 {
		t.Fatalf("total=%d cursor=%d, want 10 / 9 (following)", m.total, m.list.Cursor())
	}

	// Moving up stops following; new packets must not move the cursor.
	m = send(m, key("up"))
	feed(ch, 11, 5)
	m = send(m, tickMsg{})
	if m.follow || m.list.Cursor() != 8 {
		t.Fatalf("follow=%v cursor=%d, want false / 8", m.follow, m.list.Cursor())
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
