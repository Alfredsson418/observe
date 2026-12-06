package widget

import (
	"slices"
	"strings"
	"testing"
)

// TestGraphPlaceAndPick checks Place keeps nodes still when nothing
// changed, picks the first node and keeps a pick that is still shown, and
// that Move steps through the nodes and stops at the ends.
func TestGraphPlaceAndPick(t *testing.T) {
	var g Graph
	keys, links := []string{"a", "b", "c"}, [][2]int{{0, 1}, {1, 2}}
	first := g.Place(keys, links, 60, 20)
	if g.Pick != "a" || g.Picked() != 0 {
		t.Fatalf("the first node should be picked, got %q", g.Pick)
	}
	if again := g.Place(keys, links, 60, 20); !slices.Equal(first, again) {
		t.Errorf("nothing changed, yet nodes moved from %v to %v", first, again)
	}
	for _, k := range []string{"down", "j", "j"} {
		if !g.Move(k) {
			t.Fatalf("%s should move the pick", k)
		}
	}
	if g.Pick != "c" {
		t.Errorf("down past the end should stop at the last node, got %q", g.Pick)
	}
	if g.Move("x") || g.Pick != "c" {
		t.Error("other keys should change nothing")
	}
	if g.Move("g"); g.Pick != "a" {
		t.Errorf("g should pick the first node, got %q", g.Pick)
	}
	g.Pick = "b"
	g.Place([]string{"b", "d"}, [][2]int{{0, 1}}, 60, 20)
	if g.Pick != "b" || g.Picked() != 0 {
		t.Errorf("b is still shown and should stay picked, got %q at %d", g.Pick, g.Picked())
	}
	g.Place([]string{"d"}, nil, 60, 20)
	if g.Pick != "d" {
		t.Errorf("with b gone, the first node should be picked, got %q", g.Pick)
	}
}

// TestDrawGraph checks every label is drawn, apart, with a line between
// joined nodes.
func TestDrawGraph(t *testing.T) {
	var g Graph
	keys, links := []string{"alpha", "beta"}, [][2]int{{0, 1}}
	pos := g.Place(keys, links, 40, 10)
	c := NewCanvas(40, 10)
	DrawGraph(c, pos, links, keys, 1, 15, GraphLook{Label: []int{-1, -1}, Picked: -1, Line: []int{-1}, Dim: -1})
	view := c.View()
	if !strings.Contains(view, " alpha ") || !strings.Contains(view, " beta ") {
		t.Errorf("both labels should be drawn:\n%s", view)
	}
	if !strings.ContainsFunc(view, func(r rune) bool { return r > 0x2800 && r <= 0x28ff }) {
		t.Errorf("a line should join them:\n%s", view)
	}
}
