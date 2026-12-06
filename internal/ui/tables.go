// What the views of totals (processes, conversations, DNS) share: their
// list, columns that make way on narrow screens, refreshing, and the tabs
// that, with the packet list, ←/→ move between.

package ui

import (
	"slices"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/capture"
)

// tableColumn is a column of a view of totals: its title, its width in
// cells (0 for a column that shares the room the others leave, at least
// minFlexWidth), and how readily it is dropped when the screen is too
// narrow (higher numbers go first; 0 never goes).
type tableColumn struct {
	title    string
	width    int
	priority int
}

// totals are what the Processes, Conversations and DNS tabs count: per
// program, per connection (by convKey) and per DNS name and type.
type totals struct {
	procs map[string]*procStat
	convs map[string]*convStat
	names map[string]*nameStat
}

// newTotals returns totals that have counted nothing.
func newTotals() totals {
	return totals{procs: map[string]*procStat{}, convs: map[string]*convStat{}, names: map[string]*nameStat{}}
}

// count adds packet p to every total. It returns nothing.
func (t *totals) count(p capture.Packet) {
	t.countProcess(p)
	t.countConversation(p)
	t.countName(p)
}

// retally makes the tabs' totals follow the display filter, which has just
// changed from had (nil for none) to m.filter: with no filter they become
// the totals of all packets again; with one they are counted afresh from
// the packets still held (and those held back while paused) that pass it,
// and from then on as matching packets arrive. It returns nothing.
func (m *Model) retally(had *capture.DisplayFilter) {
	switch {
	case m.filter == nil && had != nil:
		m.totals, m.everything = m.everything, totals{}
		return
	case m.filter == nil:
		return
	case had == nil:
		m.everything = m.totals
	}
	m.totals = newTotals()
	for _, held := range [][]capture.Packet{m.packets, m.pending} {
		for _, p := range held {
			if m.filter.Match(p) {
				m.totals.count(p)
			}
		}
	}
}

// fitTable chooses which of cols fit a screen width cells wide, dropping
// the highest-priority-number columns (the rightmost first among equals)
// until the flexible ones get at least minFlexWidth each, and sizes them.
// It returns the indexes in cols of the columns kept, in order, and those
// columns sized for the list.
func fitTable(cols []tableColumn, width int) ([]int, []column) {
	keep := make([]int, len(cols))
	for i := range keep {
		keep[i] = i
	}
	room := func() (rest, flex int) {
		rest = width
		for _, i := range keep {
			rest -= 2 // one cell of padding either side
			if cols[i].width == 0 {
				flex++
			} else {
				rest -= cols[i].width
			}
		}
		return rest, flex
	}
	for {
		rest, flex := room()
		if rest >= flex*minFlexWidth {
			break
		}
		drop := -1
		for n, i := range keep {
			if cols[i].priority > 0 && (drop < 0 || cols[i].priority >= cols[keep[drop]].priority) {
				drop = n
			}
		}
		if drop < 0 {
			break
		}
		keep = slices.Delete(keep, drop, drop+1)
	}
	rest, flex := room()
	out := make([]column, len(keep))
	for n, i := range keep {
		w := cols[i].width
		if w == 0 {
			w = max(rest/max(flex, 1), minFlexWidth)
		}
		out[n] = column{cols[i].title, w}
	}
	return keep, out
}

// pick returns the cells at the indexes keep, in that order.
func pick(cells []string, keep []int) []string {
	out := make([]string, len(keep))
	for n, i := range keep {
		out[n] = cells[i]
	}
	return out
}

// tableList returns the list for a view of totals that replaces the
// packet list: the packet list's colours and rules, columns cols, rows rows
// with row cursor selected, and prev's scroll position, sized to fill the
// screen between the title and the status line.
func (m *Model) tableList(prev packetList, cols []column, rows []row, cursor int) packetList {
	l := m.list
	l.cols, l.rows, l.focused = cols, nil, true
	l.cursor, l.offset = prev.cursor, prev.offset
	l.SetHeight(max(m.height-3, 3))
	l.SetRows(rows)
	l.SetCursor(cursor)
	return l
}

// refreshTables rebuilds the view of totals on screen, if one is (see
// refreshProcesses, refreshConversations and refreshNames). It returns
// nothing.
func (m *Model) refreshTables() {
	switch m.mode {
	case modeProcesses:
		m.refreshProcesses()
	case modeConversations:
		m.refreshConversations()
	case modeNames:
		m.refreshNames()
	}
}

// tabs returns the screen's tabs in order: the packet list, the process
// view when the capture knows processes, the conversations view and the
// DNS view.
func (m Model) tabs() []mode {
	if m.src.HasProcesses() {
		return []mode{modeNormal, modeProcesses, modeConversations, modeNames}
	}
	return []mode{modeNormal, modeConversations, modeNames}
}

// tabNames are each tab's name on the tab bar, in full and short for
// narrow screens.
var tabNames = map[mode][2]string{
	modeNormal:        {"Packets", "Pkts"},
	modeProcesses:     {"Processes", "Procs"},
	modeConversations: {"Conversations", "Conns"},
	modeNames:         {"DNS", "DNS"},
}

// switchTab moves delta tabs along (−1 left, 1 right), wrapping around at
// the ends, and shows that tab with fresh totals. It returns the next model
// and command.
func (m Model) switchTab(delta int) (tea.Model, tea.Cmd) {
	tabs := m.tabs()
	i := max(slices.Index(tabs, m.mode), 0)
	switch next := tabs[(i+delta+len(tabs))%len(tabs)]; next {
	case modeProcesses:
		return m.openProcesses()
	case modeConversations:
		return m.openConversations()
	case modeNames:
		return m.openNames()
	}
	m.mode = modeNormal
	return m, nil
}

// tabBar returns the tab bar for the title line: every tab's name, the one
// on screen highlighted and in brackets (so it shows without colours too),
// with short names if short is true. The options
// popup and the prompts belong to the packet list's tab.
func (m Model) tabBar(short bool) string {
	current := m.mode
	if !slices.Contains(m.tabs(), current) {
		current = modeNormal
	}
	var b strings.Builder
	for _, t := range m.tabs() {
		name := tabNames[t][0]
		if short {
			name = tabNames[t][1]
		}
		if t == current {
			b.WriteString(tabActive.Render("[" + name + "]"))
		} else {
			b.WriteString(tabIdle.Render(name))
		}
	}
	return b.String() + dim.Render("│")
}

// tableKey handles key, a key press in a view of totals, if it is one they
// all share: ←/→ switch tabs; esc goes back to the packets; q and b leave
// as in the packet view; s stops the capture. It returns the next model and
// command, and false if key is not one of these.
func (m Model) tableKey(key string) (tea.Model, tea.Cmd, bool) {
	var next tea.Model = m
	var cmd tea.Cmd
	switch key {
	case "left":
		next, cmd = m.switchTab(-1)
	case "right":
		next, cmd = m.switchTab(1)
	case "esc":
		m.mode = modeNormal
		next = m
	case "q":
		next, cmd = m.leave(quit)
	case "b":
		if m.back != nil {
			next, cmd = m.leave(goBack)
		}
	case "s":
		m.stopCapture()
		next = m
	default:
		return m, nil, false
	}
	return next, cmd, true
}

// tableHelp returns the key help of a view of totals, fitted to the width:
// the ways out, enter's action what, moving, and switching tabs.
func (m Model) tableHelp(what string) string {
	items := []helpItem{{"q quit", 0}}
	if m.back != nil {
		items = append(items, helpItem{"b setup", 0})
	}
	items = append(items, helpItem{"esc packets", 0}, helpItem{"←/→ tabs", 1},
		helpItem{"enter " + what, 1}, helpItem{"↑/↓ select", 2})
	return fitHelp(items, m.width)
}
