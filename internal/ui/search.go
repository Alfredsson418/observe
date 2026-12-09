// Packet search (F): finds held packets by what they contain, which
// filters can't do. The search runs as a command over a snapshot of the
// packets, so a big capture never blocks Update; n and N then move between
// the matches the display filter shows.

package ui

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/packet"
)

// searchState is the last search: what was typed, the numbers (No) of
// the packets that matched, in order, whether it is still running, and
// its generation, so a result that arrives after a newer search started
// (or the list was cleared) is ignored.
type searchState struct {
	query   string
	matches []int
	running bool
	gen     int
}

// searchDoneMsg reports the packets (by No, in order) that matched search
// generation gen.
type searchDoneMsg struct {
	gen     int
	matches []int
}

// searchItem is what a search looks at in one packet: its number, its
// captured bytes and its Info column.
type searchItem struct {
	no   int
	data []byte
	info string
}

// matcher reports whether bytes b contain what the search looks for.
type matcher func(b []byte) bool

// parseSearch turns query into a matcher: "0x" followed by hex digits
// (spaces allowed, "0x16 03 01") looks for those bytes; text between
// slashes ("/user=\w+/") is a regular expression; anything else is text,
// found whatever its case. It returns an error for an empty query, bad
// hex or a bad regular expression.
func parseSearch(query string) (matcher, error) {
	q := strings.TrimSpace(query)
	switch {
	case q == "":
		return nil, errors.New("type something to search for")
	case strings.HasPrefix(q, "0x"):
		digits := strings.Join(strings.Fields(strings.ReplaceAll(q[2:], "0x", " ")), "")
		want, err := hex.DecodeString(digits)
		if err != nil || len(want) == 0 {
			return nil, errors.New("hex needs pairs of digits, like 0x16 03 01")
		}
		return func(b []byte) bool { return bytes.Contains(b, want) }, nil
	case len(q) >= 2 && strings.HasPrefix(q, "/") && strings.HasSuffix(q, "/"):
		re, err := regexp.Compile(q[1 : len(q)-1])
		if err != nil {
			return nil, fmt.Errorf("bad regular expression: %v", err)
		}
		return re.Match, nil
	}
	re := regexp.MustCompile("(?i)" + regexp.QuoteMeta(q))
	return re.Match, nil
}

// searchCmd returns a command that looks for match in each of items'
// bytes and Info, and reports the numbers of those that match as a
// searchDoneMsg for generation gen.
func searchCmd(items []searchItem, match matcher, gen int) tea.Cmd {
	return func() tea.Msg {
		var found []int
		for _, it := range items {
			if match(it.data) || match([]byte(it.info)) {
				found = append(found, it.no)
			}
		}
		return searchDoneMsg{gen: gen, matches: found}
	}
}

// openSearch opens the search field on the bottom line, filled in with the
// last search. It returns the updated model and the command that starts
// the field's cursor blinking.
func (m Model) openSearch() (tea.Model, tea.Cmd) {
	m.mode, m.filterErr = modeSearch, ""
	m.input.SetValue(m.search.query)
	m.input.CursorEnd()
	return m, m.input.Focus()
}

// handleSearchKey edits the search field with key press msg. Enter starts
// the search over every held packet, unless the query is bad, which keeps
// the field open with the error; esc closes the field. It returns the next
// model and command.
func (m Model) handleSearchKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "enter":
		match, err := parseSearch(m.input.Value())
		if err != nil {
			m.filterErr = err.Error()
			return m, nil
		}
		m.input.Blur()
		m.mode, m.filterErr = modeNormal, ""
		items := make([]searchItem, len(m.packets))
		for i, p := range m.packets {
			items[i] = searchItem{no: p.No, data: p.Data, info: p.Info}
		}
		m.search = searchState{query: m.input.Value(), running: true, gen: m.search.gen + 1}
		m.notice, m.noticeErr = "searching…", false
		return m, searchCmd(items, match, m.search.gen)
	case "esc":
		m.input.Blur()
		m.mode, m.filterErr = modeNormal, ""
		return m, nil
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	m.filterErr = ""
	return m, cmd
}

// searchDone takes in the result msg of a search: unless a newer search
// started since, it keeps the matches and goes to the first shown match at
// or after the selected packet (or the first one), saying where it is. It
// returns the updated model.
func (m Model) searchDone(msg searchDoneMsg) Model {
	if msg.gen != m.search.gen {
		return m
	}
	m.search.matches, m.search.running = msg.matches, false
	if len(msg.matches) == 0 {
		m.notice, m.noticeErr = fmt.Sprintf("no packets contain %q", m.search.query), true
		return m
	}
	from := 0
	if p, ok := m.selected(); ok {
		from = p.No
	}
	if !m.jumpToMatch(from, true, true) && !m.jumpToMatch(0, true, true) {
		m.notice, m.noticeErr = fmt.Sprintf("%d packets match, none shown by the display filter", len(msg.matches)), true
	}
	return m
}

// nextMatch moves the selection to the next match (forward true) or the
// previous one, wrapping around at the ends, and says which it is. Without
// a search it says how to start one. It returns the updated model.
func (m Model) nextMatch(forward bool) Model {
	switch {
	case m.search.running:
		m.notice, m.noticeErr = "still searching…", false
		return m
	case m.search.query == "":
		m.notice, m.noticeErr = "no search yet · F to search", false
		return m
	}
	from := 0
	if p, ok := m.selected(); ok {
		from = p.No
	}
	wrapFrom := 0
	if !forward {
		wrapFrom = math.MaxInt
	}
	if !m.jumpToMatch(from, forward, false) && !m.jumpToMatch(wrapFrom, forward, true) {
		m.notice, m.noticeErr = fmt.Sprintf("no shown packets contain %q", m.search.query), true
	}
	return m
}

// jumpToMatch selects the first match that the display filter shows after
// packet number from (before it if forward is false; at from too if
// inclusive is true), turns following off, and puts "match 3 of 41" in the
// notice. It returns false, changing nothing, if there is no such match.
func (m *Model) jumpToMatch(from int, forward, inclusive bool) bool {
	ms := m.search.matches
	i, found := slices.BinarySearch(ms, from) // the first match at or after from
	step := 1
	switch {
	case forward && found && !inclusive:
		i++
	case !forward:
		step = -1
		if !found || !inclusive {
			i-- // the last match before from
		}
	}
	for ; i >= 0 && i < len(ms); i += step {
		if pos, ok := m.shownPos(ms[i]); ok {
			m.follow = false
			m.list.SetCursor(pos)
			m.refreshDetail(false)
			n, at := m.shownMatches(ms[i])
			m.notice, m.noticeErr = fmt.Sprintf("match %d of %d · n next · N previous", at, n), false
			return true
		}
	}
	return false
}

// shownPos returns where packet number no is in the list (an index into
// shownRows), and false if it isn't held or the display filter hides it.
func (m *Model) shownPos(no int) (int, bool) {
	idx, ok := slices.BinarySearchFunc(m.packets, no, func(p packet.Packet, no int) int { return cmp.Compare(p.No, no) })
	if !ok {
		return 0, false
	}
	return slices.BinarySearch(m.shown, idx)
}

// shownMatches returns how many matches the list shows, and which of them
// (counting from 1) packet number no is.
func (m *Model) shownMatches(no int) (n, at int) {
	for _, mn := range m.search.matches {
		if _, ok := m.shownPos(mn); ok {
			n++
			if mn == no {
				at = n
			}
		}
	}
	return n, at
}
