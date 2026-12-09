package ui

import (
	"strings"
	"testing"
	"time"
)

// timedStart is when timedModel's first packet was captured.
var timedStart = time.Date(2024, 5, 1, 14, 0, 0, 0, time.Local)

// timedModel returns a packet view, sized 120x30, holding 10 TCP packets,
// numbered from 1, one a second from timedStart.
func timedModel(t *testing.T) Model {
	t.Helper()
	m, ch := stoppable(t, 0, nil)
	for i := range 10 {
		p := makePacket(t, i+1, false)
		p.Time = timedStart.Add(time.Duration(i) * time.Second)
		ch <- p
	}
	return send(m, tickMsg{})
}

// goToTime opens the time field on m, types text and presses enter. It
// returns the resulting model.
func goToTime(t *testing.T, m Model, text string) Model {
	t.Helper()
	m = send(m, key("t"))
	if m.mode != modeTime {
		t.Fatalf("t didn't open the time field; mode %d", m.mode)
	}
	m.input.SetValue(text)
	return send(m, key("enter"))
}

// TestGoToTime checks t with each way of writing a time, a time after the
// last packet, and a time that doesn't parse.
func TestGoToTime(t *testing.T) {
	for text, want := range map[string]int{
		"+3s": 4, "14:00:05": 6, "14:00:05.5": 7, "2024-05-01 14:00:02": 3, "13:00": 1,
	} {
		m := goToTime(t, timedModel(t), text)
		if p, _ := m.selected(); m.mode != modeNormal || p.No != want || m.follow {
			t.Errorf("%q: mode %d, packet %d (following %v), want %d", text, m.mode, p.No, m.follow, want)
		}
	}
	m := goToTime(t, timedModel(t), "+3s")
	if line := lastLine(m); !strings.Contains(line, "packet 4 at 14:00:03.000") {
		t.Errorf("notice %q", line)
	}
	m = goToTime(t, timedModel(t), "15:00")
	if p, _ := m.selected(); p.No != 10 || !strings.Contains(lastLine(m), "no packets after 15:00:00.000") {
		t.Errorf("after the end: packet %d, line %q", p.No, lastLine(m))
	}
	m = goToTime(t, timedModel(t), "noon")
	if m.mode != modeTime || !strings.Contains(lastLine(m), "✗") {
		t.Errorf("bad time: mode %d, line %q", m.mode, lastLine(m))
	}
	if m = send(m, key("esc")); m.mode != modeNormal {
		t.Errorf("esc should close the field; mode %d", m.mode)
	}
}

// TestTimeDisplayFilter checks after and before as a display filter, with
// times since the start measured from the first packet.
func TestTimeDisplayFilter(t *testing.T) {
	m := setFilter(t, timedModel(t), "after +2s and before 14:00:05")
	if len(m.shown) != 3 || m.packets[m.shown[0]].No != 3 {
		t.Fatalf("shown %v", m.shown)
	}
	m = goToTime(t, m, "+0s") // the first shown is at +2s
	if p, _ := m.selected(); p.No != 3 {
		t.Errorf("went to packet %d, want 3", p.No)
	}
}

// TestTrafficTime checks the Traffic tab: t asks for a time and goes to
// the packet list, esc goes back to the tab, and a click on the chart goes
// to the packets of the second clicked.
func TestTrafficTime(t *testing.T) {
	m := toTab(t, timedModel(t), modeTraffic)
	if m = send(m, key("t")); m.mode != modeTime || m.tab() != modeTraffic {
		t.Fatalf("t: mode %d, tab %d", m.mode, m.tab())
	}
	if m = send(m, key("esc")); m.mode != modeTraffic {
		t.Errorf("esc went to mode %d", m.mode)
	}
	if m = goToTime(t, m, "+1s"); m.mode != modeNormal {
		t.Errorf("enter should show the packet list; mode %d", m.mode)
	}

	m = toTab(t, timedModel(t), modeTraffic)
	// The last cell of the chart holds the last two seconds; the first is +8s.
	m = send(m, clickOn(m.width-1, 1))
	if p, _ := m.selected(); m.mode != modeNormal || p.No != 9 {
		t.Errorf("click on the chart: mode %d, packet %d, want 9", m.mode, p.No)
	}
}
