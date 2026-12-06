package widget

import (
	"math"
	"slices"
	"testing"
)

// TestLayout checks that a layout stays in its area, gives the same result
// every time, puts joined nodes nearer each other than unjoined ones, and
// keeps placed nodes near where they were.
func TestLayout(t *testing.T) {
	// Two stars: node 0 with leaves 1–6, node 7 with leaves 8–10, joined
	// through 0–7.
	edges := [][2]int{{0, 7}}
	for i := 1; i <= 6; i++ {
		edges = append(edges, [2]int{0, i})
	}
	for i := 8; i <= 10; i++ {
		edges = append(edges, [2]int{7, i})
	}
	edges = append(edges, [2]int{3, 99}, [2]int{4, 4}) // ignored
	pos := Layout(11, edges, 2, nil)
	if len(pos) != 11 || !slices.Equal(pos, Layout(11, edges, 2, nil)) {
		t.Fatal("the same input should give the same layout")
	}
	for i, p := range pos {
		if p.X < 0 || p.X > 1 || p.Y < 0 || p.Y > 1 || math.IsNaN(p.X+p.Y) {
			t.Errorf("node %d is outside the area: %v", i, p)
		}
	}
	dist := func(i, j int) float64 { return math.Hypot(2*(pos[i].X-pos[j].X), pos[i].Y-pos[j].Y) }
	var near, far float64
	for i := 1; i <= 6; i++ {
		near += dist(0, i) / 6
		for j := 8; j <= 10; j++ {
			far += dist(i, j) / 18
		}
	}
	if near >= far {
		t.Errorf("leaves should sit nearer their hub (%.2f) than the other star's leaves (%.2f)", near, far)
	}

	prev := map[int]Point{}
	for i, p := range pos {
		prev[i] = p
	}
	again := Layout(12, append(edges, [2]int{11, 0}), 2, prev) // one new leaf
	for i, p := range pos {
		if d := math.Hypot(again[i].X-p.X, again[i].Y-p.Y); d > 0.2 {
			t.Errorf("node %d moved %.2f when a leaf was added", i, d)
		}
	}
	if Layout(0, nil, 1, nil) != nil || len(Layout(1, nil, 1, nil)) != 1 {
		t.Error("empty and single layouts")
	}
}
