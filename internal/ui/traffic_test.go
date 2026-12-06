package ui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

// trafficModel returns a packet view sized 100×24 on the Traffic tab,
// holding ten seconds of traffic: second s has s+1 packets of 100 bytes,
// and second 5 has a retransmission.
func trafficModel(t *testing.T) Model {
	t.Helper()
	m, ch := stoppable(t, 0, nil)
	m = send(m, tea.WindowSizeMsg{Width: 100, Height: 24})
	base := time.Unix(1_700_000_000, 0)
	n := 0
	for s := range 10 {
		for j := 0; j <= s; j++ {
			n++
			p := makePacket(t, n, false)
			p.Time, p.Length = base.Add(time.Duration(s)*time.Second), 100
			if s == 5 && j == 0 {
				p.Problem = "Retransmission"
			}
			ch <- p
		}
	}
	return toTab(t, send(m, tickMsg{}), modeTraffic)
}

// TestTrafficTimeline checks the per-second counts, problems, and the dot
// columns built from them at two zooms.
func TestTrafficTimeline(t *testing.T) {
	m := trafficModel(t)
	end := int64(1_700_000_009)
	if b, p, prob := m.timeline.at(end - 4); b != 600 || p != 6 || prob != 1 {
		t.Fatalf("second 5: %d bytes, %d packets, %d problems", b, p, prob)
	}
	if b, _, _ := m.timeline.at(end + 1); b != 0 {
		t.Error("a second without traffic should be empty")
	}
	pts := m.timeline.trafficPoints(3, 1, end, false)
	if pts[2].rate != 1000 || pts[0].rate != 800 || pts[1].problem {
		t.Errorf("1s per dot: %+v", pts)
	}
	pts = m.timeline.trafficPoints(2, 5, end, true)
	if pts[1].rate != 8 || pts[0].rate != 3 || !pts[1].problem || pts[0].problem {
		t.Errorf("5s per dot, packets: %+v", pts)
	}
}

// TestTrafficView checks the chart's scale, problem marks, time axis and
// summary line, the keys that change what it shows, and that it follows
// the display filter.
func TestTrafficView(t *testing.T) {
	m := trafficModel(t)
	view := stripANSI(m.View())
	if !containsAll(view, "[Traffic]", "1000 B/s┤", "0 B/s┤", "▲", "└", "peak 1000 B/s", "1s per dot") {
		t.Fatalf("the chart should show its scale, a problem mark and the rates:\n%s", view)
	}
	if !strings.Contains(lastLine(m), "u bytes/packets") || !strings.Contains(lastLine(m), "q quit") {
		t.Errorf("help: %q", lastLine(m))
	}

	m = send(m, key("u"), key("-"))
	if view = stripANSI(m.View()); !containsAll(view, "packets per second", "pkt/s┤", "2s per dot") {
		t.Errorf("u and - should show packets at 2s per dot:\n%s", view)
	}
	m = send(m, key("+"), key("+"), key("["))
	if m.trafficZoom != 0 || m.trafficBack == 0 || !strings.Contains(stripANSI(m.View()), "ago") {
		t.Errorf("+ should stop at 1s per dot and [ go back in time: zoom %d back %d", m.trafficZoom, m.trafficBack)
	}
	if m = send(m, key("]"), key("["), key("G")); m.trafficBack != 0 {
		t.Errorf("G should go back to the latest second, %d", m.trafficBack)
	}

	f, err := m.compileFilter("protocol nothing")
	if err != nil {
		t.Fatal(err)
	}
	m.applyFilter(f)
	if b, _, _ := m.timeline.at(1_700_000_009); b != 0 {
		t.Errorf("with a filter nothing passes, the chart should be empty, got %d bytes", b)
	}
	m.applyFilter(nil)
	if b, _, _ := m.timeline.at(1_700_000_009); b != 1000 {
		t.Errorf("clearing the filter should bring the traffic back, got %d bytes", b)
	}
}

// TestChartTop checks the scale's top: a round number of the unit shown.
func TestChartTop(t *testing.T) {
	for _, tc := range []struct {
		peak    float64
		packets bool
		want    float64
	}{
		{0, false, 1}, {0.4, true, 1}, {3, true, 5}, {7, true, 10}, {48000, false, 50 * 1024},
		{1000, false, 1000}, {1023 * 1024, false, 1024 * 1024}, {340, true, 500},
	} {
		if got := chartTop(tc.peak, tc.packets); got != tc.want {
			t.Errorf("chartTop(%v, %v) = %v, want %v", tc.peak, tc.packets, got, tc.want)
		}
	}
}
