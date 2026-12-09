// The display filter typed with /: it hides rows without discarding
// packets.

package ui

import (
	"errors"
	"fmt"

	"github.com/Alfredsson418/observe/internal/filter"
	tea "github.com/charmbracelet/bubbletea"
)

// openFilter opens the display filter field under the tab on screen,
// filled in with the current filter. It returns the updated model and the command that starts the
// field's cursor blinking.
func (m Model) openFilter() (tea.Model, tea.Cmd) {
	m.under, m.mode, m.filterErr = m.tab(), modeFilter, ""
	m.input.SetValue(m.filter.String())
	m.input.CursorEnd()
	return m, m.input.Focus()
}

// handleFilterKey edits the display filter with key press msg, checking the
// expression after every change so mistakes show while typing. Enter applies
// a valid expression (empty shows everything) and closes the field; an
// invalid one keeps the field open with the error. Esc closes the field and
// keeps the old filter. Either way the tab it was opened over is shown
// again. It returns the next model and command.
func (m Model) handleFilterKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "enter":
		f, err := m.compileFilter(m.input.Value())
		if err != nil {
			m.filterErr = err.Error()
			return m, nil
		}
		m.filterErr = ""
		m.input.Blur()
		m.applyFilter(f)
		m.leaveOverlay()
		if f == nil {
			m.notice = "display filter cleared"
		} else {
			m.notice = fmt.Sprintf("showing %d of %d packets", len(m.shown), len(m.packets))
		}
		m.noticeErr = false
		return m, nil
	case "esc":
		m.filterErr = ""
		m.input.Blur()
		m.leaveOverlay()
		return m, nil
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	m.filterErr = ""
	if _, err := m.compileFilter(m.input.Value()); err != nil {
		m.filterErr = err.Error()
	}
	return m, cmd
}

// compileFilter compiles the display filter text for this capture, with
// its times measured from the capture's first packet. It returns nil for
// an empty filter, and an error if text doesn't compile or filters by
// process when the source doesn't know processes.
func (m Model) compileFilter(text string) (*filter.Filter, error) {
	f, err := filter.New(text, m.src.LinkType())
	f.SetStart(m.start)
	if err == nil && f.NeedsProcesses() && !m.src.HasProcesses() {
		return nil, errors.New("this capture doesn't know processes (only live captures do)")
	}
	return f, err
}

// applyFilter makes f the display filter (nil shows everything) and rebuilds
// the table from all held packets; nothing is discarded. When following, the
// cursor goes to the newest shown packet. Otherwise it stays on the packet
// it was on if that is still shown, or else moves to the next shown packet
// after it (or the last one). The tabs other than Packets
// then count only packets that pass f (see retally). It returns nothing.
func (m *Model) applyFilter(f *filter.Filter) {
	prev, hadSelection := m.selected()
	had := m.filter
	m.filter = f
	m.retally(had)
	m.refreshTables()
	m.shown, m.shownRows = nil, nil
	for i, p := range m.packets {
		if f.Match(p) {
			m.shown = append(m.shown, i)
			m.shownRows = append(m.shownRows, m.rows[i])
		}
	}
	m.list.SetRows(m.shownRows)
	switch {
	case m.follow:
		m.list.GotoBottom()
	case hadSelection:
		at := len(m.shown) - 1
		for j, i := range m.shown {
			if m.packets[i].No >= prev.No {
				at = j
				break
			}
		}
		m.list.SetCursor(max(at, 0))
	default:
		m.list.SetCursor(0)
	}
	m.refreshDetail(false)
}
