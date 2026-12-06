package ui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/muesli/termenv"

	"github.com/Alfredsson418/observe/internal/capture"
)

// esc is the esc key press.
var esc = tea.KeyMsg{Type: tea.KeyEsc}

// down is the down-arrow key press.
var down = tea.KeyMsg{Type: tea.KeyDown}

// TestOptionsOpenAndClose checks that o opens the popup over the list, that
// the bottom line says how to close it, and that esc closes it.
func TestOptionsOpenAndClose(t *testing.T) {
	m, _ := filterable(t, 4)
	m = send(m, key("o"))
	if m.mode != modeOptions {
		t.Fatal("o should open the options popup")
	}
	v := m.View()
	if !strings.Contains(v, "Analysis options") || !strings.Contains(lastLine(m), "esc close options") {
		t.Fatalf("popup or its way out not shown:\n%s", v)
	}
	if got := strings.Count(v, "\n"); got != strings.Count(send(m, esc).View(), "\n") {
		t.Fatal("the popup must not change the screen's height")
	}
	if m = send(m, esc); m.mode != modeNormal || strings.Contains(m.View(), "Analysis options") {
		t.Fatal("esc should close the popup")
	}
}

// TestOptionsFilter checks the popup's filter field: typing doesn't trigger
// popup or list keys, enter applies a valid filter and keeps the popup open,
// an invalid one is flagged and not applied, and closing drops unapplied
// text.
func TestOptionsFilter(t *testing.T) {
	m, _ := filterable(t, 6)
	m = send(m, key("o"))
	for _, k := range typeText("udp and not port 9 or j o q") {
		m = send(m, key(k))
	}
	if m.mode != modeOptions || m.options.cursor != optFilter {
		t.Fatalf("letters should go into the field: mode=%d cursor=%d", m.mode, m.options.cursor)
	}

	m.options.field.SetValue("udp")
	m = send(m, key("enter"))
	if m.filter.String() != "udp" || len(m.shownRows) != 3 || m.mode != modeOptions {
		t.Fatalf("filter not applied or popup closed: %q shown=%d", m.filter.String(), len(m.shownRows))
	}
	if !strings.Contains(m.View(), "showing 3 of 6") {
		t.Fatal("popup should report the result")
	}

	m.options.field.SetValue("")
	m = send(m, key("t"), key("c"), key("p"), key(" "), key("p"))
	if !strings.Contains(m.View(), "✗") {
		t.Fatal("invalid filter not flagged")
	}
	m = send(m, key("enter"))
	if m.filter.String() != "udp" {
		t.Fatal("an invalid filter must not replace the current one")
	}

	m = send(m, esc, key("o"))
	if m.options.field.Value() != "udp" {
		t.Fatalf("reopening should start from the applied filter, got %q", m.options.field.Value())
	}
}

// TestOptionsColours checks the colour switches: the master switch, one
// class, and switching every class on or off.
func TestOptionsColours(t *testing.T) {
	m, _ := filterable(t, 2)
	m = send(m, key("o"), down) // to "Colour rows"
	m = send(m, key(" "))
	if !m.list.plain {
		t.Fatal("space on the colours row should turn colours off")
	}
	m = send(m, key("x"))
	if m.list.plain {
		t.Fatal("x should turn them back on")
	}

	m = send(m, key("j"), key("enter")) // first class: TCP
	if !m.list.off[capture.ClassTCP] || m.list.off[capture.ClassUDP] {
		t.Fatalf("only TCP should be off: %v", m.list.off)
	}
	m = send(m, key("n"))
	for _, c := range classInfo {
		if !m.list.off[c.class] {
			t.Fatalf("n should switch %s off", c.name)
		}
	}
	m = send(m, key("a"))
	for _, c := range classInfo {
		if m.list.off[c.class] {
			t.Fatalf("a should switch %s on", c.name)
		}
	}

	for range optionRows() + 3 {
		m = send(m, down)
	}
	if m.options.cursor != optionRows()-1 {
		t.Fatalf("cursor should stop at the last row, got %d", m.options.cursor)
	}
	if m = send(m, key("o")); m.mode != modeNormal {
		t.Fatal("o on a toggle row should close the popup")
	}
}

// TestRowStyleRespectsSwitches checks that rows lose their colour when
// colours are off or their class is switched off.
func TestRowStyleRespectsSwitches(t *testing.T) {
	l := packetList{off: map[capture.Class]bool{}}
	if _, ok := l.rowStyle(capture.ClassDNS); !ok {
		t.Fatal("DNS should be coloured by default")
	}
	l.off[capture.ClassDNS] = true
	if _, ok := l.rowStyle(capture.ClassDNS); ok {
		t.Fatal("DNS switched off should not be coloured")
	}
	if _, ok := l.rowStyle(capture.ClassTCP); !ok {
		t.Fatal("other classes should keep their colour")
	}
	l.plain = true
	if _, ok := l.rowStyle(capture.ClassTCP); ok {
		t.Fatal("no class should be coloured with colours off")
	}
}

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
	got := strings.Split(overlay(screen, "AB\nCD", 20), "\n")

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
