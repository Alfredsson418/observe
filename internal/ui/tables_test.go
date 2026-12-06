package ui

import (
	"slices"
	"testing"

	"github.com/Alfredsson418/observe/internal/capture"
)

// TestFitTable checks that columns make way in priority order (the
// rightmost first among equals) until the flexible ones get their minimum,
// that priority-0 columns stay, and that everything fits when it can.
func TestFitTable(t *testing.T) {
	cols := []tableColumn{{"Name", 0, 0}, {"A", 10, 1}, {"B", 10, 2}, {"C", 10, 2}, {"D", 10, 0}}
	for _, tc := range []struct {
		width int
		want  []int
	}{
		{100, []int{0, 1, 2, 3, 4}},
		{66, []int{0, 1, 2, 3, 4}}, // 10 cells of padding + 40 + 16
		{65, []int{0, 1, 2, 4}},
		{53, []int{0, 1, 4}},
		{41, []int{0, 4}},
		{10, []int{0, 4}},
	} {
		keep, sized := fitTable(cols, tc.width)
		if !slices.Equal(keep, tc.want) {
			t.Errorf("width %d: kept %v, want %v", tc.width, keep, tc.want)
			continue
		}
		total := 0
		for _, c := range sized {
			total += c.width + 2
		}
		if sized[0].width < minFlexWidth || (tc.width >= 41 && total > tc.width) {
			t.Errorf("width %d: columns %v take %d", tc.width, sized, total)
		}
	}
	if got := pick([]string{"a", "b", "c"}, []int{2, 0}); !slices.Equal(got, []string{"c", "a"}) {
		t.Errorf("pick = %v", got)
	}
}

// toTab presses → until tab is on screen, and returns the model.
func toTab(t *testing.T, m Model, tab mode) Model {
	t.Helper()
	for i := 0; m.mode != tab; i++ {
		if i > 4 {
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

	ch := make(chan capture.Packet, 1)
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
