package ui

import (
	"runtime/debug"
	"strings"
	"testing"

	"github.com/Alfredsson418/observe/internal/ui/style"
	"github.com/charmbracelet/x/ansi"
)

// TestShortCommit checks the commit is cut to a short hash, marked dirty
// when the tree had changes, and empty when the build doesn't say.
func TestShortCommit(t *testing.T) {
	rev := debug.BuildSetting{Key: "vcs.revision", Value: "100dbb4ca5efe69147cb2e40d2c90652fcba6199"}
	for want, settings := range map[string][]debug.BuildSetting{
		"100dbb4":       {rev, {Key: "vcs.modified", Value: "false"}},
		"100dbb4-dirty": {rev, {Key: "vcs.modified", Value: "true"}},
		"":              {{Key: "vcs.modified", Value: "true"}},
	} {
		if got := shortCommit(settings); got != want {
			t.Errorf("shortCommit(%v) = %q, want %q", settings, got, want)
		}
	}
}

// TestTitleLine checks the commit sits at the right edge, that a long
// title is cut to make room, and that the commit gives way on narrow
// screens and when unknown.
func TestTitleLine(t *testing.T) {
	title := style.Title.Render("observe") + " " + strings.Repeat("x", 100)
	for _, width := range []int{60, 80, 200} {
		got := titleLine(title, "100dbb4", width)
		if w := ansi.StringWidth(got); w != width || !strings.HasSuffix(stripANSI(got), " 100dbb4") {
			t.Errorf("width %d: %d wide, %q", width, w, stripANSI(got))
		}
	}
	short := titleLine("observe", "100dbb4", 80)
	if !strings.HasPrefix(stripANSI(short), "observe ") || ansi.StringWidth(short) != 80 {
		t.Errorf("a short title should be padded so the commit is at the right: %q", stripANSI(short))
	}
	if got := stripANSI(titleLine(title, "100dbb4", 40)); strings.Contains(got, "100dbb4") || len(got) != 40 {
		t.Errorf("a narrow screen should drop the commit: %q", got)
	}
	if got := stripANSI(titleLine("observe", "", 80)); got != "observe" {
		t.Errorf("no commit should leave the title alone: %q", got)
	}
}
