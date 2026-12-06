package widget

import (
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"
)

// TestCanvasLine checks that lines are drawn in braille dots, that text
// covers them and keeps them from being drawn over it, that Free sees
// text, and that every line of the view is exactly as wide as the canvas.
func TestCanvasLine(t *testing.T) {
	c := NewCanvas(6, 2)
	c.Line(0, 0, 11, 0, -1) // the top dot row of the whole first line
	if got := strings.Split(c.View(), "\n")[0]; got != "⠉⠉⠉⠉⠉⠉" {
		t.Fatalf("horizontal line: %q", got)
	}
	c.Text(2, 0, "ab", c.AddStyle(lipgloss.NewStyle()))
	c.Line(0, 0, 0, 7, -1) // a vertical line down the first column
	c.Line(4, 0, 4, 3, -1) // under the text: hidden
	lines := strings.Split(c.View(), "\n")
	if lines[0] != "⡏⠉ab⠉⠉" || lines[1] != "⡇     " {
		t.Fatalf("view:\n%s", c.View())
	}
	if c.Free(1, 0, 2) || !c.Free(4, 0, 2) || c.Free(5, 0, 2) || c.Free(0, 2, 1) {
		t.Error("Free should see the text and the canvas edges")
	}
	c.Text(4, 1, "界界", -1) // wide characters, the second cut at the edge
	for i, l := range strings.Split(c.View(), "\n") {
		if w := runewidth.StringWidth(l); w != 6 {
			t.Errorf("line %d is %d wide: %q", i, w, l)
		}
	}
}

// TestCanvasDiagonal checks that a diagonal line steps along both axes,
// so it has a dot in every cell it crosses, and that dots off the canvas
// are skipped.
func TestCanvasDiagonal(t *testing.T) {
	c := NewCanvas(4, 2)
	c.Line(-4, -4, 7, 7, -1)
	for i, l := range strings.Split(c.View(), "\n") {
		if strings.Count(l, " ") != 2 {
			t.Errorf("line %d should cross two cells: %q", i, l)
		}
	}
}
