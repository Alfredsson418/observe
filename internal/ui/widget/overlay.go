package widget

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Alfredsson418/observe/internal/ui/style"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

// ScrollLines returns at most room of lines, a window chosen to keep line
// cursor in view (roughly centred). When lines are cut off above or below,
// the first or last line of the window becomes a dim "more" marker. All of
// lines is returned when it fits.
func ScrollLines(lines []string, cursor, room int) []string {
	if len(lines) <= room {
		return lines
	}
	start := ScrollStart(len(lines), cursor, room)
	window := slices.Clone(lines[start : start+room])
	if start > 0 {
		window[0] = style.Dim.Render(fmt.Sprintf("  ↑ %d more", start+1))
	}
	if end := start + room; end < len(lines) {
		window[room-1] = style.Dim.Render(fmt.Sprintf("  ↓ %d more", len(lines)-end+1))
	}
	return window
}

// ScrollStart returns the first of n lines that ScrollLines shows in room
// lines with line cursor in view: 0 when all n fit.
func ScrollStart(n, cursor, room int) int {
	if n <= room {
		return 0
	}
	return max(min(cursor-room/2, n-room), 0)
}

// BoxOrigin returns where Overlay puts box on a screen height lines tall
// and width cells wide: the line of its top and the column of its left
// edge.
func BoxOrigin(box string, height, width int) (top, left int) {
	return max((height-lipgloss.Height(box))/2, 0), max((width-min(lipgloss.Width(box), width))/2, 0)
}

// Overlay draws box, a block of lines, centred on top of screen, a block of
// lines width cells wide, and returns the result. Screen lines the box
// doesn't cover are unchanged; where it does, the line is cut around it
// without breaking colour codes. A box taller or wider than the screen is
// cut to fit.
func Overlay(screen, box string, width int) string {
	lines := strings.Split(screen, "\n")
	boxLines := strings.Split(box, "\n")
	boxWidth := min(lipgloss.Width(box), width)
	top, left := BoxOrigin(box, len(lines), width)
	const reset = "\x1b[0m" // stop colours on one side bleeding into the other
	for i, bl := range boxLines {
		y := top + i
		if y >= len(lines) {
			break
		}
		bg := lines[y]
		if w := ansi.StringWidth(bg); w < width {
			bg += strings.Repeat(" ", width-w) // so the box lands at the same column on every line
		}
		lines[y] = ansi.Truncate(bg, left, "") + reset +
			ansi.Truncate(bl, boxWidth, "") + reset +
			ansi.TruncateLeft(bg, left+boxWidth, "")
	}
	return strings.Join(lines, "\n")
}
