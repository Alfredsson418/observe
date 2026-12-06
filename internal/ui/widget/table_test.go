package widget

import (
	"slices"
	"testing"
)

// TestFitTable checks that columns make way in priority order (the
// rightmost first among equals) until the flexible ones get their minimum,
// that priority-0 columns stay, and that everything fits when it can.
func TestFitTable(t *testing.T) {
	cols := []TableColumn{{"Name", 0, 0}, {"A", 10, 1}, {"B", 10, 2}, {"C", 10, 2}, {"D", 10, 0}}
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
		keep, sized := FitTable(cols, tc.width)
		if !slices.Equal(keep, tc.want) {
			t.Errorf("width %d: kept %v, want %v", tc.width, keep, tc.want)
			continue
		}
		total := 0
		for _, c := range sized {
			total += c.Width + 2
		}
		if sized[0].Width < minFlexWidth || (tc.width >= 41 && total > tc.width) {
			t.Errorf("width %d: columns %v take %d", tc.width, sized, total)
		}
	}
	if got := Pick([]string{"a", "b", "c"}, []int{2, 0}); !slices.Equal(got, []string{"c", "a"}) {
		t.Errorf("pick = %v", got)
	}
}
