package ui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"
	"github.com/muesli/termenv"

	"github.com/Alfredsson418/observe/internal/capture"
	"github.com/Alfredsson418/observe/internal/config"
)

// numberedList returns a focused list with one 6-wide column, n rows
// labelled "row 0" upwards (all ClassTCP), and a total height of height.
func numberedList(n, height int) packetList {
	l := packetList{cols: []column{{"Name", 6}}, focused: true}
	rows := make([]row, n)
	for i := range rows {
		rows[i] = row{cells: []string{fmt.Sprintf("row %d", i)}, class: capture.ClassTCP}
	}
	l.SetRows(rows)
	l.SetHeight(height)
	return l
}

// TestPacketListScrolls checks that moving the cursor scrolls just enough to
// keep it on screen, and that the view is always exactly height lines.
func TestPacketListScrolls(t *testing.T) {
	l := numberedList(10, 5) // 2 header lines + 3 rows
	l.SetCursor(9)
	if l.offset != 7 {
		t.Fatalf("offset %d after selecting the last row, want 7", l.offset)
	}
	l.Update(key("g"))
	if l.cursor != 0 || l.offset != 0 {
		t.Fatalf("g: cursor=%d offset=%d", l.cursor, l.offset)
	}
	l.Update(key("ctrl+f"))
	if l.cursor != 3 {
		t.Fatalf("page down: cursor=%d, want 3", l.cursor)
	}
	l.SetCursor(-5)
	if l.cursor != 0 {
		t.Fatalf("cursor not clamped: %d", l.cursor)
	}
	if lines := strings.Count(l.View(), "\n") + 1; lines != 5 {
		t.Fatalf("view has %d lines, want 5", lines)
	}

	short := numberedList(1, 6)
	if lines := strings.Count(short.View(), "\n") + 1; lines != 6 {
		t.Fatalf("short list should be padded to 6 lines, got %d", lines)
	}
}

// TestPacketListCutsLongCells checks that text longer than its column is cut
// with … and that every line has the same width.
func TestPacketListCutsLongCells(t *testing.T) {
	l := packetList{cols: []column{{"A", 4}, {"B", 3}}}
	l.SetRows([]row{{cells: []string{"abcdefgh", "x"}}, {cells: []string{"ab"}}})
	l.SetHeight(4)
	lines := strings.Split(l.View(), "\n")
	if !strings.Contains(lines[2], "abc…") {
		t.Fatalf("long cell not cut: %q", lines[2])
	}
	for i, line := range lines {
		if w := runewidth.StringWidth(line); w != 4+3+4 && line != "" {
			t.Fatalf("line %d is %d wide, want 11: %q", i, w, line)
		}
	}
}

// TestPacketListColours checks that rows are coloured by class, that the
// selected row uses the highlight instead, and that nothing is coloured
// when the terminal has no colour (as with NO_COLOR).
func TestPacketListColours(t *testing.T) {
	profile, dark := lipgloss.ColorProfile(), lipgloss.HasDarkBackground()
	t.Cleanup(func() {
		lipgloss.SetColorProfile(profile)
		lipgloss.SetHasDarkBackground(dark)
	})
	lipgloss.SetColorProfile(termenv.ANSI256)
	lipgloss.SetHasDarkBackground(true)

	l := defaultList([]column{{"Info", 8}})
	l.SetRows([]row{
		{cells: []string{"reset"}, class: capture.ClassTCPReset},
		{cells: []string{"plain"}, class: capture.ClassOther},
		{cells: []string{"dns"}, class: capture.ClassDNS},
	})
	l.SetHeight(5)
	l.SetCursor(2)
	lines := strings.Split(l.View(), "\n")

	if !strings.Contains(lines[2], "38;5;203") {
		t.Errorf("reset row not red: %q", lines[2])
	}
	if strings.Contains(lines[3], "\x1b[3") {
		t.Errorf("ClassOther row should use the normal colour: %q", lines[3])
	}
	if !strings.Contains(lines[4], "48;5;62") || strings.Contains(lines[4], "38;5;222") {
		t.Errorf("selected row should be highlighted, not class-coloured: %q", lines[4])
	}
	l.focused = false
	if s := strings.Split(l.View(), "\n")[4]; !strings.Contains(s, "48;5;238") {
		t.Errorf("selected row without focus should be dimmed: %q", s)
	}

	lipgloss.SetColorProfile(termenv.Ascii)
	if v := l.View(); strings.Contains(v, "\x1b[") {
		t.Errorf("no colours expected without colour support: %q", v)
	}
}

// TestEveryClassHasAStyle makes sure a new Class can't be added without
// listing it, once, in classInfo for the options popup and choosing its
// colour in config/default.json (ClassOther deliberately has neither).
func TestEveryClassHasAStyle(t *testing.T) {
	listed := map[capture.Class]int{}
	for _, c := range classInfo {
		listed[c.class]++
	}
	l := defaultList(nil)
	for c := capture.ClassTCP; c <= capture.ClassMalformed; c++ {
		if _, ok := l.styles[c]; !ok {
			t.Errorf("class %d has no colour in config/default.json", c)
		}
		if listed[c] != 1 {
			t.Errorf("class %d is listed %d times in classInfo, want 1", c, listed[c])
		}
	}
}

// defaultList returns a focused packet list with columns cols, set up with
// the default settings from config/default.json.
func defaultList(cols []column) packetList {
	l := packetList{cols: cols, focused: true}
	l.applyConfig(config.Default())
	return l
}
