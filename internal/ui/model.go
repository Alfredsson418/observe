// Package ui is the Bubble Tea terminal interface for observe.
package ui

import (
	"fmt"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/config"
	"github.com/Alfredsson418/observe/internal/filter"
	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/pcapfile"
	"github.com/Alfredsson418/observe/internal/scan"
	"github.com/Alfredsson418/observe/internal/ui/widget"
)

// tickMsg tells Update to pull newly captured packets off the channel.
type tickMsg struct{}

// mode says what the bottom line of the packet view is doing, and so where
// key presses go.
type mode int

const (
	modeNormal        mode = iota // keys control the list; bottom line shows help
	modeSave                      // typing a file name to save to
	modeConfirm                   // asking what to do with unsaved packets
	modeFilter                    // typing a display filter
	modeOptions                   // the analysis options popup is open
	modeProcesses                 // the Processes tab replaces the list
	modeConversations             // the Conversations tab replaces the list
	modeTraffic                   // the Traffic tab replaces the list
	modeNames                     // the DNS tab replaces the list
	modeMap                       // the Map tab replaces the list
	modeAlerts                    // the Alerts tab replaces the list
	modeScan                      // the scan popup is open over the Map tab
	modeHost                      // the host popup is open over the Map tab
	modeStream                    // a TCP connection's stream replaces the screen
	modeSearch                    // typing what to search the packets for
	modeTime                      // typing a time to go to
)

// Model is the whole UI state: the packet list, the detail pane, the view
// toggles and the counters. It implements tea.Model.
type Model struct {
	src Source
	in  <-chan packet.Packet

	packets []packet.Packet
	rows    []widget.Row    // one per packet, in the same order
	pending []packet.Packet // held back while paused
	start   time.Time

	// The display filter hides rows without discarding packets. shown holds
	// the indexes into packets that pass it, and shownRows their rows, which
	// is what the list displays. The list cursor indexes shownRows.
	filter    *filter.Filter
	filterErr string // why the expression being typed doesn't compile
	options   optionsState
	shown     []int
	shownRows []widget.Row

	list   widget.List
	detail viewport.Model

	// The packet list's columns: every column, in the user's order, with
	// whether it is shown; and the ones the list shows (indexes into
	// columnInfo), which leave out Process when the capture has none.
	columns []columnChoice
	visible []int

	showDetail  bool
	hostnames   bool // show learned host names instead of addresses
	showHex     bool
	focusDetail bool
	detailFor   int // packet No. currently shown in the detail pane
	paused      bool
	follow      bool
	stopped     bool // the capture goroutine has finished
	userStopped bool // the user pressed s

	total  int
	bytes  int
	counts map[string]int

	// Where packets are kept: at most maxPackets in memory, and, when
	// diskCache is on, every packet in cache too (cacheAdded of them so
	// far, counting those still being written). cache is nil when off.
	maxPackets int
	diskCache  bool
	cache      *pcapfile.Cache
	cacheAdded int

	// The totals the tabs other than Packets show: of the
	// packets that pass the display filter, or of all when there is none.
	// While a filter is set, everything keeps the totals of all packets,
	// so clearing the filter brings them back.
	totals
	everything totals

	// The Processes tab: the time its rates are measured to (Unix seconds
	// of the newest packet), its list, and the program on each of the
	// list's rows.
	procsNow  int64
	procList  widget.List
	procNames []string

	// The clock of the views of totals in a live capture: the wall-clock
	// time the newest packet arrived, and its packet time, so rates and
	// graphs keep moving (and fall to zero) when no packets come.
	clockWall, clockPacket time.Time

	// The Conversations tab: its list, and the connection (by convKey) on
	// each of the list's rows.
	convList widget.List
	convKeys []string

	// The Conversations tab as a graph (v): whether it shows instead of the
	// table, the graph as last built, and its places and picked host (by
	// address, see widget.Graph).
	graphOn   bool
	graph     convGraph
	graphPlot widget.Graph

	// The Alerts tab: its list, the alert on each of its rows, how many
	// alerts there are (for the tab bar, counted every alertCountInterval)
	// and when they were last counted.
	alertList    widget.List
	alertRows    []alert
	alertCount   int
	alertCounted time.Time

	// The Traffic tab's table: its list, and the protocol on each of its
	// rows ("" for the All row).
	protoList  widget.List
	protoNames []string

	// The Traffic tab: seconds per dot (an index into trafficZooms), how
	// many seconds before the latest the chart ends, and whether it shows
	// packets rather than bytes.
	trafficZoom    int
	trafficBack    int64
	trafficPackets bool

	// The Map tab: the map as last built, its places and picked node (by
	// key, see widget.Graph), and which of the picked host's services tab
	// picked (1 for the first; 0 for none).
	netmap     netMap
	mapPlot    widget.Graph
	mapService int

	// The host popup: the map node it is about (by key, or by address for
	// a host folded into the internet node), and its picked row; and, when
	// opened from the internet node's list, that node's key and row, to go
	// back to with esc.
	hostKey        string
	hostCursor     int
	hostBack       string
	hostBackCursor int

	// Port scans from the Map tab: the scan popup, the last scan of each
	// host by address, and the one running (nil if none).
	scanForm scanForm
	scans    map[string]*scanRun
	scanning *scanRun

	// Finding quiet hosts: the last sweep (nil if none), and whether f was
	// just pressed once, so the next f starts one.
	sweep      *scan.Sweep
	sweepArmed bool

	// Trace routes from the host popup: the last of each host by address,
	// the one running (nil if none), the host traced last (whose route
	// the map draws), and the host whose trace row was picked once, so
	// picking it again starts one ("" if none).
	traces     map[string]*traceRun
	tracing    *traceRun
	lastTrace  string
	traceArmed string

	// The stream view (r): the connection's stream and how it shows.
	stream streamState

	// The last packet search (F) and its matches.
	search searchState

	// The DNS tab: its list, and the name (with its type) on each of the
	// list's rows.
	nameList widget.List
	nameKeys []string

	back          func() tea.Model // builds the setup screen; nil if unavailable
	prefs         *Prefs           // settings, shared with the setup screen
	mode          mode
	under         mode        // the tab on screen under the options popup or the filter field (see tab)
	after         leaveAction // what to do after the save prompt or confirm
	input         textinput.Model
	notice        string // one-off message shown instead of the help line
	noticeErr     bool
	received      int // packets received so far, including paused ones
	savedReceived int // received when the last save started, or after a clear

	width, height int
}

// Start runs the capture src in a new goroutine and returns the UI showing
// its packets. back builds the screen that the b key returns to, normally
// the setup screen; pass nil to disable b. The UI calls src.Stop when the
// user quits or goes back. prefs holds the settings the view starts with,
// and the options popup saves its changes there; nil means the defaults,
// not saved.
func Start(src Source, prefs *Prefs, back func() tea.Model) Model {
	ch := make(chan packet.Packet, packetBuffer)
	go src.Run(ch)
	m := New(src, ch, prefs)
	m.back = back
	return m
}

// New returns the UI for capture source src, which shows the packets that
// arrive on in. It does not start the capture; use Start for that, or call
// go src.Run(in) yourself. The UI calls src.Stop when the user quits. The b
// key is disabled; Start enables it. prefs is as for Start.
func New(src Source, in <-chan packet.Packet, prefs *Prefs) Model {
	ti := textinput.New()
	ti.Prompt = ""
	ti.CharLimit = 1024
	m := Model{
		input:   ti,
		options: newOptionsState(),
		src:     src,
		in:      in,
		list:    widget.List{Focused: true},
		detail:  viewport.New(0, 0),
		follow:  true,
		counts:  map[string]int{},
		totals:  newTotals(),
		prefs:   orDefault(prefs),
	}
	m.list.ApplyConfig(m.prefs.Config)
	m.hostnames = m.prefs.Config.Hostnames
	m.columns = newColumnChoices(m.prefs.Config.Columns)
	m.setColumns()
	m.maxPackets = max(m.prefs.Config.MaxPackets, config.MinPackets)
	m.diskCache = m.prefs.Config.DiskCache
	m.scanForm, m.scans, m.traces = newScanForm(m.prefs.Config.Scan), map[string]*scanRun{}, map[string]*traceRun{}
	m.startCache()
	if m.prefs.Warning != "" {
		m.notice, m.noticeErr = m.prefs.Warning+" · q quit", true
		m.prefs.Warning = "" // shown once
	}
	return m
}

// tick returns a command that sends a tickMsg after tickInterval.
func tick() tea.Cmd {
	return tea.Tick(tickInterval, func(time.Time) tea.Msg { return tickMsg{} })
}

// Init implements tea.Model. It returns the first tick command, which starts
// the regular polling for new packets.
func (m Model) Init() tea.Cmd { return tick() }

// Update implements tea.Model. It handles msg, which is a window resize, a
// tick, the result of a save or a key press; anything else goes to the text
// field (file name or display filter) while one is open. It returns the next model, which is the setup
// screen after going back, and the next command to run, if any.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.list.SetColumns(listColumns(m.visible, m.width))
		m.layout()
		m.refreshTables()
		if m.mode == modeStream {
			m.layoutStream()
		}
		return m, nil

	case tickMsg:
		m.drain()
		m.drainScan()
		m.drainTrace()
		if m.advanceClock() {
			m.refreshTables()
		}
		if time.Since(m.alertCounted) >= alertCountInterval {
			m.alertCount, m.alertCounted = len(m.alerts()), time.Now()
		}
		return m, tick()

	case savedMsg:
		return m.saved(msg)

	case searchDoneMsg:
		return m.searchDone(msg), nil

	case configSavedMsg:
		if msg.err != nil {
			m.notice, m.noticeErr = "settings not saved, they last until you quit: "+msg.err.Error(), true
		} else {
			m.notice, m.noticeErr = "settings saved to "+msg.path, false
		}
		return m, nil

	case tea.KeyMsg:
		return m.handleKey(msg)

	case tea.MouseMsg:
		if x, y, ok := clickAt(msg); ok {
			return m.click(x, y)
		}
		return scrollWheel(m, msg)
	}
	if m.mode == modeSave || m.mode == modeFilter || m.mode == modeSearch || m.mode == modeTime {
		var cmd tea.Cmd
		m.input, cmd = m.input.Update(msg) // cursor blink
		return m, cmd
	}
	if m.mode == modeOptions {
		var cmd tea.Cmd
		m.options.field, cmd = m.options.field.Update(msg) // cursor blink
		return m, cmd
	}
	return m, nil
}

// handleKey applies key press msg. ctrl+c always quits at once. While the
// save prompt, the display filter field or the unsaved-packets question is
// showing, keys go there. Otherwise global keys (quit, back, stop, save,
// filter, pause, toggles, clear) are
// handled here; other keys go to the detail pane when it has focus, and
// otherwise to the table, where moving up turns following off and reaching
// the last row turns it back on. Any key clears the last notice. It returns
// the next model and the command to run: tea.Quit to exit, or whatever the
// table, viewport or next screen asked for.
func (m Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if msg.String() == "ctrl+c" {
		m.src.Stop()
		m.stopCache()
		m.stopScan()
		m.stopSweep()
		m.stopTrace()
		return m, tea.Quit
	}
	switch m.mode {
	case modeSave:
		return m.handleSaveKey(msg)
	case modeConfirm:
		return m.handleConfirmKey(msg)
	case modeFilter:
		return m.handleFilterKey(msg)
	case modeOptions:
		return m.handleOptionsKey(msg)
	case modeProcesses:
		return m.handleProcessesKey(msg)
	case modeConversations:
		return m.handleConversationsKey(msg)
	case modeTraffic:
		return m.handleTrafficKey(msg)
	case modeNames:
		return m.handleNamesKey(msg)
	case modeMap:
		return m.handleMapKey(msg)
	case modeAlerts:
		return m.handleAlertsKey(msg)
	case modeScan:
		return m.handleScanKey(msg)
	case modeHost:
		return m.handleHostKey(msg)
	case modeStream:
		return m.handleStreamKey(msg)
	case modeSearch:
		return m.handleSearchKey(msg)
	case modeTime:
		return m.handleTimeKey(msg)
	}
	m.notice = ""

	switch msg.String() {
	case "/":
		return m.openFilter()
	case "o":
		return m.openOptions()
	case "left":
		return m.switchTab(-1)
	case "right":
		return m.switchTab(1)
	case "q":
		return m.leave(quit)
	case "b":
		if m.back == nil {
			return m, nil
		}
		return m.leave(goBack)
	case "s":
		m.stopCapture()
		return m, nil
	case "w":
		return m.promptSave(stay)
	case "r":
		return m.followSelected()
	case "F":
		return m.openSearch()
	case "t":
		return m.openTime()
	case "n":
		return m.nextMatch(true), nil
	case "N":
		return m.nextMatch(false), nil
	case " ":
		m.paused = !m.paused
		if !m.paused {
			m.appendPackets(m.pending)
			m.pending = nil
		}
		return m, nil
	case "enter":
		m.showDetail = !m.showDetail
		if !m.showDetail {
			m.focusDetail, m.list.Focused = false, true
		}
		m.layout()
		m.refreshDetail(true)
		return m, nil
	case "tab":
		if m.showDetail {
			m.focusDetail = !m.focusDetail
			m.list.Focused = !m.focusDetail
		}
		return m, nil
	case "x":
		m.showHex = !m.showHex
		m.refreshDetail(true)
		return m, nil
	case "f":
		m.follow = !m.follow
		if m.follow {
			m.list.GotoBottom()
			m.refreshDetail(false)
		}
		return m, nil
	case "c":
		m.packets, m.rows, m.pending = nil, nil, nil
		m.shown, m.shownRows = nil, nil
		m.total, m.bytes = 0, 0
		m.savedReceived = m.received // nothing left unsaved
		m.counts = map[string]int{}
		m.totals, m.procsNow = newTotals(), 0
		m.stopCache() // its packets are cleared too
		m.startCache()
		m.search = searchState{gen: m.search.gen + 1} // its matches are gone
		if m.filter != nil {
			m.everything = newTotals()
		}
		m.list.SetRows(nil)
		m.detail.SetContent("")
		m.detailFor = 0
		return m, nil
	case "esc":
		if m.showDetail {
			m.showDetail, m.focusDetail = false, false
			m.list.Focused = true
			m.layout()
			return m, nil
		}
		// Nothing to close: people press esc when looking for a way out, so
		// say what the ways out are.
		m.notice, m.noticeErr = "nothing to close · q quit", false
		if m.back != nil {
			m.notice = "nothing to close · b back to setup · q quit"
		}
		return m, nil
	}

	var cmd tea.Cmd
	if m.focusDetail {
		m.detail, cmd = m.detail.Update(msg)
		return m, cmd
	}

	switch msg.String() {
	case "G", "end":
		m.follow = true
	case "up", "k", "pgup", "ctrl+b", "u", "ctrl+u", "g", "home":
		m.follow = false
	}
	m.list.Update(msg)
	if m.list.Cursor() >= len(m.shownRows)-1 && len(m.shownRows) > 0 {
		m.follow = true
	}
	m.refreshDetail(false)
	return m, nil
}

// stopCapture ends the capture but keeps the packets on screen. Packets
// buffered while paused are added to the list. Packets already queued still
// arrive on the next ticks; the status line says STOPPED once the capture
// goroutine has finished. It returns nothing.
func (m *Model) stopCapture() {
	if m.stopped {
		return
	}
	m.src.Stop()
	m.userStopped = true
	if m.paused {
		m.paused = false
		m.appendPackets(m.pending)
		m.pending = nil
	}
	m.notice, m.noticeErr = "capture stopped · w save · q quit", false
	if m.back != nil {
		m.notice = "capture stopped · w save · b setup · q quit"
	}
}

// drain takes up to maxPerTick packets from the capture channel without
// blocking. They go to the list, or to the pending buffer while paused (which
// keeps only the newest m.maxPackets). If the channel has closed, it marks the
// capture as stopped. It takes no arguments and returns nothing.
func (m *Model) drain() {
	var batch []packet.Packet
loop:
	for len(batch) < maxPerTick {
		select {
		case p, ok := <-m.in:
			if !ok {
				m.stopped = true
				break loop
			}
			batch = append(batch, p)
		default:
			break loop
		}
	}
	if len(batch) == 0 {
		return
	}
	m.received += len(batch)
	if m.cache != nil {
		m.cache.Add(batch)
		m.cacheAdded += len(batch)
	}
	for _, p := range batch { // counted even while paused
		m.feedTrace(p)
		m.procsNow = max(m.procsNow, p.Time.Unix())
		if m.filter == nil {
			m.totals.count(p)
			continue
		}
		m.everything.count(p)
		if m.filter.Match(p) {
			m.totals.count(p)
		}
	}
	m.clockWall, m.clockPacket = time.Now(), batch[len(batch)-1].Time
	m.refreshTables()
	if m.paused {
		m.pending = append(m.pending, batch...)
		m.trimPending()
		return
	}
	m.appendPackets(batch)
}

// appendPackets adds the packets in batch to the list and the counters, and
// to the table when they pass the display filter, then drops the oldest
// packets beyond m.maxPackets. The cursor jumps to the newest shown packet when
// following, and otherwise stays on the same packet. An empty batch does
// nothing. It returns nothing.
func (m *Model) appendPackets(batch []packet.Packet) {
	if len(batch) == 0 {
		return
	}
	if m.start.IsZero() {
		m.start = batch[0].Time
	}
	cursor := m.list.Cursor()
	for _, p := range batch {
		m.total++
		m.bytes += p.Length
		m.counts[category(p)]++
		r := m.makeRow(p)
		m.packets = append(m.packets, p)
		m.rows = append(m.rows, r)
		if m.filter.Match(p) {
			m.shown = append(m.shown, len(m.packets)-1)
			m.shownRows = append(m.shownRows, r)
		}
	}
	cursor = m.trim(cursor)
	m.list.SetRows(m.shownRows)
	if m.follow {
		m.list.GotoBottom()
	} else {
		m.list.SetCursor(cursor)
	}
	m.refreshDetail(false)
}

// makeRow returns the list row for packet p: a cell for each visible
// column, with names instead of addresses when host names are on and
// known, and what colours it.
func (m *Model) makeRow(p packet.Packet) widget.Row {
	src, dst := p.Src, p.Dst
	if m.hostnames {
		src, dst = named(p.Src, p.SrcHost, p.SrcPort), named(p.Dst, p.DstHost, p.DstPort)
	}
	cells := make([]string, len(m.visible))
	for i, col := range m.visible {
		cells[i] = cell(col, p, src, dst, m.start)
	}
	return widget.Row{Class: p.Class, Ports: [2]uint16{p.SrcPort, p.DstPort}, Proto: p.Proto, Process: p.Process, Cells: cells}
}

// named returns addr, an address column value, with its address replaced
// by host if host is known: "host:port" when port isn't 0, else host.
func named(addr, host string, port uint16) string {
	switch {
	case host == "":
		return addr
	case port == 0:
		return host
	}
	return fmt.Sprintf("%s:%d", host, port)
}

// rebuildRows makes every row again from its packet, after a setting that
// changes what rows show, keeping the cursor where it is. It returns
// nothing.
func (m *Model) rebuildRows() {
	for i, p := range m.packets {
		m.rows[i] = m.makeRow(p)
	}
	for i, pi := range m.shown {
		m.shownRows[i] = m.rows[pi]
	}
	cursor := m.list.Cursor()
	m.list.SetRows(m.shownRows)
	m.list.SetCursor(cursor)
}

// category returns the status-bar counter packet p belongs to: "TCP" or "UDP"
// from its transport, otherwise "ICMP", "ARP" or "Other".
func category(p packet.Packet) string {
	if p.Transport != "" {
		return p.Transport
	}
	switch p.Proto {
	case "ICMP", "ICMPv6":
		return "ICMP"
	case "ARP":
		return "ARP"
	}
	return "Other"
}

// selected returns the packet under the list cursor and true, or a zero
// Packet and false if no packet is shown.
func (m *Model) selected() (packet.Packet, bool) {
	i := m.list.Cursor()
	if i < 0 || i >= len(m.shown) {
		return packet.Packet{}, false
	}
	return m.packets[m.shown[i]], true
}

// clamp returns v limited to the range lo to hi, inclusive.
func clamp(v, lo, hi int) int { return max(lo, min(v, hi)) }
