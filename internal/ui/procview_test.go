package ui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/capture"
)

// processView returns a packet view of a capture that knows processes,
// sized width×30, holding: 3 packets of curl (2 sent, 1 received, 100
// bytes each), 1 big one of "Google Chrome Helper" from two pids, and 1
// without a process.
func processView(t *testing.T, width int) Model {
	t.Helper()
	src := newFakeSource("en0", "")
	src.procs = true
	ch := make(chan capture.Packet, 20)
	m := New(src, ch, nil)
	m.back = func() tea.Model { return NewSetup(testDevices, nil, nil) }
	m = send(m, tea.WindowSizeMsg{Width: width, Height: 30})
	base := time.Unix(1_700_000_000, 0)
	add := func(name string, pid, length int, sent bool) {
		p := makePacket(t, len(ch)+1, false)
		p.Process, p.PID, p.Sent, p.Length, p.Time = name, pid, sent, length, base
		ch <- p
	}
	add("curl", 7, 100, true)
	add("curl", 7, 100, true)
	add("curl", 7, 100, false)
	add("Google Chrome Helper", 11, 5000, false)
	add("Google Chrome Helper", 12, 10, true)
	add("", 0, 60, false)
	return send(m, tickMsg{})
}

// TestProcessView checks the totals per program, busiest first, the way
// back, enter filtering the list to a program, and c clearing the totals.
func TestProcessView(t *testing.T) {
	m := send(processView(t, 120), key("p"))
	if m.mode != modeProcesses {
		t.Fatal("p should open the process view")
	}
	if got := strings.Join(m.procNames, ","); got != "Google Chrome Helper,curl,(no process)" {
		t.Fatalf("rows %q, want busiest first", got)
	}
	view := stripANSI(m.View())
	for _, want := range []string{"processes", "Google Chrome Helper", "2 processes", "200 B", "100 B", "4.9 KiB"} {
		if !strings.Contains(view, want) {
			t.Errorf("process view should show %q:\n%s", want, view)
		}
	}
	if s := m.procs["curl"]; s.sent != 200 || s.received != 100 || s.packets != 3 || s.rate(m.procsNow) != 300/rateWindow {
		t.Errorf("curl totals: %+v rate %d", *s, s.rate(m.procsNow))
	}

	m = send(m, key("down"), key("enter"))
	if m.mode != modeNormal || m.filter.String() != `process "curl"` || len(m.shown) != 3 {
		t.Fatalf("enter should show curl's 3 packets, got filter %q and %d shown", m.filter.String(), len(m.shown))
	}

	m = send(m, key("p"), key("G"), key("enter"))
	if m.mode != modeProcesses || !strings.Contains(lastLine(m), "can't be filtered") {
		t.Fatalf("enter on (no process) should explain, got %q", lastLine(m))
	}
	if m = send(m, key("esc")); m.mode != modeNormal {
		t.Fatal("esc should go back to the packets")
	}
	if m = send(m, key("c"), key("p")); len(m.procNames) != 0 {
		t.Fatalf("c should clear the totals too, still %v", m.procNames)
	}
}

// TestProcessViewWayOut checks the process view's bottom line names the
// ways out at every width, and that captures without processes say why p
// does nothing.
func TestProcessViewWayOut(t *testing.T) {
	for _, width := range []int{50, 80, 120} {
		m := send(processView(t, width), key("p"))
		line := lastLine(m)
		if !containsAll(line, "q quit", "b setup", "esc packets") {
			t.Errorf("width %d: ways out missing: %q", width, line)
		}
		if n := len([]rune(line)); n > width {
			t.Errorf("width %d: line is %d wide", width, n)
		}
	}
	m, _ := stoppable(t, 2, nil)
	if m = send(m, key("p")); m.mode != modeNormal || !strings.Contains(lastLine(m), "no processes") {
		t.Fatalf("p without processes should explain: %q", lastLine(m))
	}
	if strings.Contains(m.helpLine(), "p processes") {
		t.Error("help should not offer p without processes")
	}
}
