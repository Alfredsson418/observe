package ui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

// searchFor opens the search field on m, types query, presses enter and
// runs the search the enter started, if it did. It returns the model after
// the result was taken in.
func searchFor(t *testing.T, m Model, query string) Model {
	t.Helper()
	m = send(m, key("F"))
	if m.mode != modeSearch {
		t.Fatalf("F didn't open the search field; mode %d", m.mode)
	}
	m.input.SetValue(query)
	next, cmd := m.Update(key("enter"))
	m = next.(Model)
	if cmd != nil && m.mode == modeNormal {
		m = send(m, cmd())
	}
	return m
}

// TestSearchText checks a text search: it finds packets by their bytes
// whatever the case, selects the first match after the selection, and n
// and N move between matches, wrapping around.
func TestSearchText(t *testing.T) {
	m := send(streamModel(t, 120), key("g")) // packet 1
	m = searchFor(t, m, "http/1.1")
	if got := m.search.matches; len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("matches %v, want packets 1 and 2", got)
	}
	if p, _ := m.selected(); p.No != 1 || !strings.Contains(lastLine(m), "match 1 of 2") {
		t.Fatalf("on packet %d, line %q", p.No, lastLine(m))
	}
	m = send(m, key("n"))
	if p, _ := m.selected(); p.No != 2 || !strings.Contains(lastLine(m), "match 2 of 2") {
		t.Fatalf("n: on packet %d, line %q", p.No, lastLine(m))
	}
	m = send(m, key("n")) // wraps to the first
	if p, _ := m.selected(); p.No != 1 {
		t.Errorf("n at the last match went to packet %d", p.No)
	}
	m = send(m, key("N")) // wraps to the last
	if p, _ := m.selected(); p.No != 2 || m.follow {
		t.Errorf("N at the first match went to packet %d (following %v)", p.No, m.follow)
	}
}

// TestSearchHexAndRegexp checks the other kinds of query: hex bytes and a
// regular expression, and that a bad one keeps the field open with the
// error.
func TestSearchHexAndRegexp(t *testing.T) {
	m := searchFor(t, streamModel(t, 120), "0x00 01 74")
	if got := m.search.matches; len(got) != 1 || got[0] != 3 {
		t.Errorf("hex: matches %v, want packet 3", got)
	}
	m = searchFor(t, m, `/GET /\w+ /`)
	if got := m.search.matches; len(got) != 1 || got[0] != 1 {
		t.Errorf("regexp: matches %v, want packet 1", got)
	}
	for _, bad := range []string{"0x1", "/(/", " "} {
		m = searchFor(t, m, bad)
		if m.mode != modeSearch || !strings.Contains(lastLine(m), "✗") {
			t.Errorf("%q: mode %d, line %q", bad, m.mode, lastLine(m))
		}
		m = send(m, key("esc"))
	}
}

// TestSearchFollowsFilter checks that n only visits matches the display
// filter shows, and that nothing matching says so.
func TestSearchFollowsFilter(t *testing.T) {
	m := searchFor(t, streamModel(t, 120), "HTTP")
	m = setFilter(t, m, "src port 80")
	m = send(m, key("n"))
	if p, _ := m.selected(); p.No != 2 || !strings.Contains(lastLine(m), "match 1 of 1") {
		t.Errorf("on packet %d, line %q", p.No, lastLine(m))
	}
	m = searchFor(t, m, "no such text")
	if !strings.Contains(lastLine(m), `no packets contain "no such text"`) {
		t.Errorf("line %q", lastLine(m))
	}
}

// TestSearchDroppedOnClear checks that c forgets the matches, and that a
// result arriving after the clear is ignored.
func TestSearchDroppedOnClear(t *testing.T) {
	m := send(streamModel(t, 120), key("F"))
	m.input.SetValue("HTTP")
	next, cmd := m.Update(key("enter"))
	m = send(next.(Model), key("c"))
	m = send(m, cmd())
	if len(m.search.matches) != 0 || m.search.query != "" {
		t.Errorf("search kept after clear: %+v", m.search)
	}
	if !strings.Contains(lastLine(send(m, key("n"))), "F to search") {
		t.Errorf("n without a search: %q", lastLine(m))
	}
}

// TestSearchWayOut checks that the search field names its way out at
// every common width.
func TestSearchWayOut(t *testing.T) {
	for _, width := range []int{50, 80, 120} {
		m := send(streamModel(t, width), tea.WindowSizeMsg{Width: width, Height: 24}, key("F"))
		if line := lastLine(m); !strings.Contains(line, "esc cancel") {
			t.Errorf("width %d: %q", width, line)
		}
	}
}
