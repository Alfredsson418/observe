package widget

import (
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/muesli/termenv"
)

// TestOverlay checks that overlay centres the box, keeps every line the
// screen's width, pads short lines, and stops colours bleeding into or out
// of the box.
func TestOverlay(t *testing.T) {
	profile := lipgloss.ColorProfile()
	t.Cleanup(func() { lipgloss.SetColorProfile(profile) })
	lipgloss.SetColorProfile(termenv.ANSI256)

	red := lipgloss.NewStyle().Background(lipgloss.Color("124"))
	screen := strings.Join([]string{
		strings.Repeat(".", 20),
		red.Render(strings.Repeat("r", 20)),
		"short",
		strings.Repeat(".", 20),
	}, "\n")
	got := strings.Split(Overlay(screen, "AB\nCD", 20), "\n")

	if plain := ansi.Strip(got[1]); plain != "rrrrrrrrrABrrrrrrrrr" {
		t.Errorf("line 1: %q", plain)
	}
	if plain := ansi.Strip(got[2]); plain != "short    CD         " {
		t.Errorf("line 2 (padded): %q", plain)
	}
	if ansi.Strip(got[0]) != strings.Repeat(".", 20) || ansi.Strip(got[3]) != strings.Repeat(".", 20) {
		t.Error("lines the box doesn't cover must not change")
	}
	for i, line := range got {
		if w := ansi.StringWidth(line); w != 20 {
			t.Errorf("line %d is %d wide", i, w)
		}
	}
	if !strings.Contains(got[1], "\x1b[0mAB\x1b[0m") {
		t.Errorf("box not separated from the coloured background by resets: %q", got[1])
	}
}
