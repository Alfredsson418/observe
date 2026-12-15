// What the views of totals (processes, conversations, DNS) share: their
// list, columns that make way on narrow screens, refreshing, and the tabs
// that, with the packet list, ←/→ move between.

package ui

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Alfredsson418/observe/internal/filter"
	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/ui/style"
	"github.com/Alfredsson418/observe/internal/ui/widget"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// totals are what the tabs other than Packets count: per program, per
// connection (by convKey), per protocol name, per DNS name and type, per
// second, and per host.
type totals struct {
	procs    map[string]*procStat
	convs    map[string]*convStat
	protos   map[string]*protoStat
	names    map[string]*nameStat
	timeline *timeline            // per second, for the Traffic tab
	hosts    map[string]*hostStat // by IP address, for the Map and Alerts tabs
	macs     macIPs
	arp      map[string]*arpAsk     // ARP requests by the address asked for
	listed   map[string]*listedStat // packets to or from listed hosts, by list and host (listedKey)

	// allActivity is all traffic's last minute, for the Traffic tab's All
	// row; protoTimelines counts the protocols given a timeline.
	allActivity    activity
	protoTimelines int
	// start is the time of the earliest packet counted, so the Alerts tab
	// can tell a device that appeared later from one there all along.
	start time.Time
}

// newTotals returns totals that have counted nothing.
func newTotals() totals {
	return totals{procs: map[string]*procStat{}, convs: map[string]*convStat{},
		protos: map[string]*protoStat{}, names: map[string]*nameStat{}, timeline: &timeline{},
		hosts: map[string]*hostStat{}, macs: macIPs{}, arp: map[string]*arpAsk{}, listed: map[string]*listedStat{}}
}

// count adds packet p to every total. It returns nothing.
func (t *totals) count(p packet.Packet) {
	t.countProcess(p)
	t.countConversation(p)
	t.countProtocol(p)
	t.countName(p)
	t.countTraffic(p)
	t.countHosts(p)
	t.countListed(p)
	if t.start.IsZero() || p.Time.Before(t.start) {
		t.start = p.Time
	}
}

// retally makes the tabs' totals follow the display filter, which has just
// changed from had (nil for none) to m.filter: with no filter they become
// the totals of all packets again; with one they are counted afresh from
// the packets still held (and those held back while paused) that pass it,
// and from then on as matching packets arrive. It returns nothing.
func (m *Model) retally(had *filter.Filter) {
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
	for _, held := range [][]packet.Packet{m.packets, m.pending} {
		for _, p := range held {
			if m.filter.Match(p) {
				m.totals.count(p)
			}
		}
	}
}

// tableList returns the list for a view of totals that replaces the
// packet list: the packet list's colours and rules, columns cols, rows rows
// with row cursor selected, and prev's scroll position, sized to fill the
// screen between the title and the status line.
func (m *Model) tableList(prev widget.List, cols []widget.Column, rows []widget.Row, cursor int) widget.List {
	return m.list.Reshow(prev, cols, rows, cursor, max(m.height-3, 3))
}

// refreshTables rebuilds the view of totals on screen, if one is, also
// under the options popup or the filter field (see refreshProcesses,
// refreshConversations and refreshNames). It returns nothing.
func (m *Model) refreshTables() {
	switch m.tab() {
	case modeProcesses:
		m.refreshProcesses()
	case modeConversations:
		m.refreshConversations()
	case modeTraffic:
		m.refreshProtocols()
	case modeNames:
		m.refreshNames()
	case modeMap:
		m.refreshMap()
	case modeAlerts:
		m.refreshAlerts()
	}
}

// tab returns the tab on screen: the mode itself on a tab or in the stream
// view (which belongs to no tab), the tab the
// options popup or the display filter field was opened over while one is
// open, and otherwise (the save prompt, the unsaved-packets question) the
// packet list, which they belong to.
func (m Model) tab() mode {
	switch {
	case slices.Contains(m.tabs(), m.mode), m.mode == modeStream:
		return m.mode
	case m.mode == modeOptions || m.mode == modeFilter || m.mode == modeTime || m.mode == modeScan || m.mode == modeHost:
		return m.under
	}
	return modeNormal
}

// leaveOverlay closes the options popup or the display filter field: it
// goes back to the tab they were opened over, with its totals rebuilt, since
// settings or the filter may have changed what it shows. It returns
// nothing.
func (m *Model) leaveOverlay() {
	m.mode, m.under = m.under, modeNormal
	m.refreshTables()
}

// tabs returns the screen's tabs in order: the packet list, the process
// view when the capture knows processes, then the conversations, DNS,
// traffic, map and alerts views.
func (m Model) tabs() []mode {
	tabs := []mode{modeNormal}
	if m.src.HasProcesses() {
		tabs = append(tabs, modeProcesses)
	}
	return append(tabs, modeConversations, modeNames, modeTraffic, modeMap, modeAlerts)
}

// tabNames are each tab's name on the tab bar, in full and short for
// narrow screens.
var tabNames = map[mode][2]string{
	modeNormal:        {"Packets", "Pkts"},
	modeProcesses:     {"Processes", "Procs"},
	modeConversations: {"Conversations", "Conns"},
	modeNames:         {"DNS", "DNS"},
	modeTraffic:       {"Traffic", "Traffic"},
	modeMap:           {"Map", "Map"},
	modeAlerts:        {"Alerts", "Alerts"},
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
	case modeTraffic:
		return m.openTraffic()
	case modeNames:
		return m.openNames()
	case modeMap:
		return m.openMap()
	case modeAlerts:
		return m.openAlerts()
	}
	m.mode = modeNormal
	return m, nil
}

// tabBar returns the tab bar for the title line: every tab's name, the one
// on screen highlighted and in brackets (so it shows without colours too),
// with short names if short is true. The options popup and the filter
// field belong to the tab they were opened over (see tab), the other
// prompts to the packet list's.
func (m Model) tabBar(short bool) string {
	var b strings.Builder
	for _, t := range m.tabs() {
		b.WriteString(m.tabLabel(t, short))
	}
	return b.String() + style.Dim.Render("│")
}

// tabLabel returns tab t's name as the tab bar draws it: short if short is
// true, highlighted and in brackets when it is the tab on screen. The
// Alerts tab's name says how many there are.
func (m Model) tabLabel(t mode, short bool) string {
	name := tabNames[t][0]
	if short {
		name = tabNames[t][1]
	}
	if t == modeAlerts && m.alertCount > 0 {
		name += " " + strconv.Itoa(m.alertCount)
	}
	if t == m.tab() {
		return style.TabActive.Render("[" + name + "]")
	}
	return style.TabIdle.Render(name)
}

// shortTabs reports whether the title line uses the short tab names: when
// the full ones would take more than half the width.
func (m Model) shortTabs() bool {
	return lipgloss.Width(style.Title.Render("observe")+" "+m.tabBar(false)+" ") > m.width/2
}

// tabAt returns the tab drawn at column x of the title line, and false if
// x is on no tab.
func (m Model) tabAt(x int) (mode, bool) {
	short := m.shortTabs()
	at := lipgloss.Width(style.Title.Render("observe")) + 1
	for _, t := range m.tabs() {
		w := lipgloss.Width(m.tabLabel(t, short))
		if x >= at && x < at+w {
			return t, true
		}
		at += w
	}
	return 0, false
}

// tableKey handles key, a key press in a view of totals, if it is one they
// all share: ←/→ switch tabs; esc goes back to the packets; q and b leave
// as in the packet view; s stops the capture; o opens the options popup and
// / the display filter field over the tab. It returns the next model and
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
	case "o":
		next, cmd = m.openOptions()
	case "/":
		next, cmd = m.openFilter()
	default:
		return m, nil, false
	}
	return next, cmd, true
}

// tableHelp returns the key help of a view of totals, fitted to the width:
// the ways out, enter's action what, switching tabs, the view's own extra
// keys, moving, and the options popup and display filter.
func (m Model) tableHelp(what string, extra ...widget.HelpItem) string {
	items := []widget.HelpItem{{Text: "q quit", Priority: 0}}
	if m.back != nil {
		items = append(items, widget.HelpItem{Text: "b setup", Priority: 0})
	}
	items = append(items, widget.HelpItem{Text: "esc packets", Priority: 0}, widget.HelpItem{Text: "←/→ tabs", Priority: 1},
		widget.HelpItem{Text: "enter " + what, Priority: 1})
	items = append(items, extra...)
	items = append(items, widget.HelpItem{Text: "↑/↓ select", Priority: 2},
		widget.HelpItem{Text: "o options", Priority: 3}, widget.HelpItem{Text: "/ filter", Priority: 3})
	return widget.FitHelp(items, m.width)
}
