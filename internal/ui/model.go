// Package ui is the Bubble Tea terminal interface for observe.
package ui

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"

	"github.com/Alfredsson418/observe/internal/capture"
)

const (
	maxPackets   = 20000 // oldest packets are dropped beyond this
	tickInterval = 100 * time.Millisecond
	maxPerTick   = 5000
)

// tickMsg tells Update to pull newly captured packets off the channel.
type tickMsg struct{}

// savedMsg reports the result of saving n packets to path; err is nil on
// success. received is the Model's received count when the save started.
type savedMsg struct {
	path     string
	n        int
	received int
	err      error
}

// mode says what the bottom line of the packet view is doing, and so where
// key presses go.
type mode int

const (
	modeNormal  mode = iota // keys control the list; bottom line shows help
	modeSave                // typing a file name to save to
	modeConfirm             // asking what to do with unsaved packets
	modeFilter              // typing a display filter
	modeOptions             // the analysis options popup is open
)

// leaveAction is what to do once the user has dealt with unsaved packets.
type leaveAction int

const (
	stay   leaveAction = iota // nothing: keep showing the packet view
	quit                      // exit observe
	goBack                    // return to the setup screen
)

// Model is the whole UI state: the packet list, the detail pane, the view
// toggles and the counters. It implements tea.Model.
type Model struct {
	src *capture.Source
	in  <-chan capture.Packet

	packets []capture.Packet
	rows    []row            // one per packet, in the same order
	pending []capture.Packet // held back while paused
	start   time.Time

	// The display filter hides rows without discarding packets. shown holds
	// the indexes into packets that pass it, and shownRows their rows, which
	// is what the list displays. The list cursor indexes shownRows.
	filter    *capture.DisplayFilter
	filterErr string // why the expression being typed doesn't compile
	options   optionsState
	shown     []int
	shownRows []row

	list   packetList
	detail viewport.Model

	showDetail  bool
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

	back          func() tea.Model // builds the setup screen; nil if unavailable
	prefs         *Prefs           // settings, shared with the setup screen
	mode          mode
	after         leaveAction // what to do after the save prompt or confirm
	input         textinput.Model
	notice        string // one-off message shown instead of the help line
	noticeErr     bool
	received      int // packets received so far, including paused ones
	savedReceived int // received when the last save started, or after a clear

	width, height int
}

// packetBuffer is how many packets the capture goroutine can queue between
// UI ticks before it waits.
const packetBuffer = 4096

// Start runs the capture src in a new goroutine and returns the UI showing
// its packets. back builds the screen that the b key returns to, normally
// the setup screen; pass nil to disable b. The UI calls src.Stop when the
// user quits or goes back. prefs holds the settings the view starts with,
// and the options popup saves its changes there; nil means the defaults,
// not saved.
func Start(src *capture.Source, prefs *Prefs, back func() tea.Model) Model {
	ch := make(chan capture.Packet, packetBuffer)
	go src.Run(ch)
	m := New(src, ch, prefs)
	m.back = back
	return m
}

// New returns the UI for capture source src, which shows the packets that
// arrive on in. It does not start the capture; use Start for that, or call
// go src.Run(in) yourself. The UI calls src.Stop when the user quits. The b
// key is disabled; Start enables it. prefs is as for Start.
func New(src *capture.Source, in <-chan capture.Packet, prefs *Prefs) Model {
	ti := textinput.New()
	ti.Prompt = ""
	ti.CharLimit = 1024
	m := Model{
		input:   ti,
		options: newOptionsState(),
		src:     src,
		in:      in,
		list:    packetList{cols: columns(100), focused: true},
		detail:  viewport.New(0, 0),
		follow:  true,
		counts:  map[string]int{},
		prefs:   orDefault(prefs),
	}
	m.list.applyConfig(m.prefs.Config)
	return m
}

// tick returns a command that sends a tickMsg after tickInterval.
func tick() tea.Cmd {
	return tea.Tick(tickInterval, func(time.Time) tea.Msg { return tickMsg{} })
}

// Init implements tea.Model. It returns the first tick command, which starts
// the regular polling for new packets.
func (m Model) Init() tea.Cmd { return tick() }

// columns returns the packet list's columns sized for a terminal that is
// width cells wide. No., Time, Proto and Len have fixed widths; Source and
// Destination share a quarter each of what's left, between 12 and 40; Info
// takes the rest, but never less than 10.
func columns(width int) []column {
	const (
		no, ts, proto, length = 7, 11, 10, 6
		ncols                 = 7
	)
	// Each cell has one column of padding on either side.
	rest := width - (no + ts + proto + length) - 2*ncols
	addr := clamp(rest/4, 12, 40)
	info := max(rest-2*addr, 10)
	return []column{
		{"No.", no},
		{"Time", ts},
		{"Source", addr},
		{"Destination", addr},
		{"Proto", proto},
		{"Len", length},
		{"Info", info},
	}
}

// Update implements tea.Model. It handles msg, which is a window resize, a
// tick, the result of a save or a key press; anything else goes to the text
// field (file name or display filter) while one is open. It returns the next model, which is the setup
// screen after going back, and the next command to run, if any.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.list.SetColumns(columns(m.width))
		m.layout()
		return m, nil

	case tickMsg:
		m.drain()
		return m, tick()

	case savedMsg:
		return m.saved(msg)

	case configSavedMsg:
		if msg.err != nil {
			m.notice, m.noticeErr = "settings not saved, they last until you quit: "+msg.err.Error(), true
		} else {
			m.notice, m.noticeErr = "settings saved to "+msg.path, false
		}
		return m, nil

	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	if m.mode == modeSave || m.mode == modeFilter {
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
	}
	m.notice = ""

	switch msg.String() {
	case "/":
		return m.openFilter()
	case "o":
		return m.openOptions()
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
			m.focusDetail, m.list.focused = false, true
		}
		m.layout()
		m.refreshDetail(true)
		return m, nil
	case "tab":
		if m.showDetail {
			m.focusDetail = !m.focusDetail
			m.list.focused = !m.focusDetail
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
		m.list.SetRows(nil)
		m.detail.SetContent("")
		m.detailFor = 0
		return m, nil
	case "esc":
		if m.showDetail {
			m.showDetail, m.focusDetail = false, false
			m.list.focused = true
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

// unsaved returns how many packets have arrived since the last save or
// clear. Packets dropped from the list for being over maxPackets count too.
func (m Model) unsaved() int {
	return m.received - m.savedReceived
}

// leave does action (quit or goBack) once unsaved packets are dealt with. If
// there are any, it asks first and returns the model in confirm mode;
// otherwise it acts at once, as finish does.
func (m Model) leave(action leaveAction) (tea.Model, tea.Cmd) {
	if m.unsaved() > 0 && len(m.packets)+len(m.pending) > 0 {
		m.mode, m.after = modeConfirm, action
		return m, nil
	}
	return m.finish(action)
}

// finish carries out action without asking. For quit it stops the capture
// and returns tea.Quit. For goBack it stops the capture and returns the
// screen built by m.back, sized to the terminal, with its first command. For
// stay it returns m unchanged and no command.
func (m Model) finish(action leaveAction) (tea.Model, tea.Cmd) {
	switch action {
	case quit:
		m.src.Stop()
		return m, tea.Quit
	case goBack:
		m.src.Stop()
		next := m.back()
		if m.width > 0 {
			next, _ = next.Update(tea.WindowSizeMsg{Width: m.width, Height: m.height})
		}
		return next, next.Init()
	}
	return m, nil
}

// handleConfirmKey answers the unsaved-packets question with key press msg:
// s saves first (then carries out the pending action), d discards and
// carries it out now, and esc or n cancels. Other keys are ignored. It
// returns the next model and command.
func (m Model) handleConfirmKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "s", "w", "y":
		return m.promptSave(m.after)
	case "d":
		m.mode = modeNormal
		return m.finish(m.after)
	case "esc", "n":
		m.mode, m.after = modeNormal, stay
	}
	return m, nil
}

// promptSave opens the file name field, filled in with a timestamped default
// name, and remembers action to carry out once the save succeeds. If there
// is nothing to save it shows a notice instead. It returns the updated model
// and the command that starts the field's cursor blinking.
func (m Model) promptSave(action leaveAction) (tea.Model, tea.Cmd) {
	if len(m.packets)+len(m.pending) == 0 {
		m.mode, m.after = modeNormal, stay
		m.notice, m.noticeErr = "nothing to save", true
		return m, nil
	}
	m.mode, m.after = modeSave, action
	m.input.SetValue(time.Now().Format("observe-20060102-150405.pcap"))
	m.input.CursorEnd()
	return m, m.input.Focus()
}

// handleSaveKey edits the file name with key press msg. Enter starts saving
// in the background and returns the command that does it; esc cancels the
// save and any pending action. It returns the next model and command.
func (m Model) handleSaveKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "enter":
		path := strings.TrimSpace(m.input.Value())
		if path == "" {
			return m, nil
		}
		m.mode = modeNormal
		m.input.Blur()
		m.notice, m.noticeErr = "saving to "+path+"…", false
		return m, saveCmd(path, slices.Concat(m.packets, m.pending), m.received)
	case "esc":
		m.mode, m.after = modeNormal, stay
		m.input.Blur()
		return m, nil
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	return m, cmd
}

// saveCmd returns a command that writes packets to a new pcap file at path
// and reports the outcome as a savedMsg carrying received, the Model's
// received count when the save started.
func saveCmd(path string, packets []capture.Packet, received int) tea.Cmd {
	return func() tea.Msg {
		err := capture.WritePcap(path, packets)
		return savedMsg{path: path, n: len(packets), received: received, err: err}
	}
}

// saved handles the outcome of a save, msg. On failure it shows the error and
// drops any pending action. On success it marks the saved packets as saved,
// says where they went, and carries out the pending action. It returns the
// next model and command.
func (m Model) saved(msg savedMsg) (tea.Model, tea.Cmd) {
	action := m.after
	m.after = stay
	if msg.err != nil {
		m.notice, m.noticeErr = "save failed: "+msg.err.Error(), true
		return m, nil
	}
	m.savedReceived = max(m.savedReceived, msg.received)
	m.notice, m.noticeErr = fmt.Sprintf("saved %d packets to %s", msg.n, msg.path), false
	return m.finish(action)
}

// drain takes up to maxPerTick packets from the capture channel without
// blocking. They go to the list, or to the pending buffer while paused (which
// keeps only the newest maxPackets). If the channel has closed, it marks the
// capture as stopped. It takes no arguments and returns nothing.
func (m *Model) drain() {
	var batch []capture.Packet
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
	if m.paused {
		m.pending = append(m.pending, batch...)
		if over := len(m.pending) - maxPackets; over > 0 {
			m.pending = m.pending[over:]
		}
		return
	}
	m.appendPackets(batch)
}

// appendPackets adds the packets in batch to the list and the counters, and
// to the table when they pass the display filter, then drops the oldest
// packets beyond maxPackets. The cursor jumps to the newest shown packet when
// following, and otherwise stays on the same packet. An empty batch does
// nothing. It returns nothing.
func (m *Model) appendPackets(batch []capture.Packet) {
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
		r := row{class: p.Class, ports: [2]uint16{p.SrcPort, p.DstPort}, proto: p.Proto, cells: []string{
			fmt.Sprint(p.No),
			fmt.Sprintf("%.6f", p.Time.Sub(m.start).Seconds()),
			p.Src, p.Dst, p.Proto,
			fmt.Sprint(p.Length),
			p.Info,
		}}
		m.packets = append(m.packets, p)
		m.rows = append(m.rows, r)
		if m.filter.Match(p) {
			m.shown = append(m.shown, len(m.packets)-1)
			m.shownRows = append(m.shownRows, r)
		}
	}
	if over := len(m.packets) - maxPackets; over > 0 {
		// Copy so the dropped prefix can be garbage collected.
		m.packets = append([]capture.Packet(nil), m.packets[over:]...)
		m.rows = append([]row(nil), m.rows[over:]...)
		// Forget shown entries for dropped packets and shift the rest down.
		gone, _ := slices.BinarySearch(m.shown, over)
		shown := make([]int, 0, len(m.shown)-gone)
		for _, i := range m.shown[gone:] {
			shown = append(shown, i-over)
		}
		m.shown = shown
		m.shownRows = append([]row(nil), m.shownRows[gone:]...)
		cursor = max(cursor-gone, 0)
	}
	m.list.SetRows(m.shownRows)
	if m.follow {
		m.list.GotoBottom()
	} else {
		m.list.SetCursor(cursor)
	}
	m.refreshDetail(false)
}

// category returns the status-bar counter packet p belongs to: "TCP" or "UDP"
// from its transport, otherwise "ICMP", "ARP" or "Other".
func category(p capture.Packet) string {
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
func (m *Model) selected() (capture.Packet, bool) {
	i := m.list.Cursor()
	if i < 0 || i >= len(m.shown) {
		return capture.Packet{}, false
	}
	return m.packets[m.shown[i]], true
}

// openFilter opens the display filter field, filled in with the current
// filter. It returns the updated model and the command that starts the
// field's cursor blinking.
func (m Model) openFilter() (tea.Model, tea.Cmd) {
	m.mode, m.filterErr = modeFilter, ""
	m.input.SetValue(m.filter.String())
	m.input.CursorEnd()
	return m, m.input.Focus()
}

// handleFilterKey edits the display filter with key press msg, checking the
// expression after every change so mistakes show while typing. Enter applies
// a valid expression (empty shows everything) and closes the field; an
// invalid one keeps the field open with the error. Esc closes the field and
// keeps the old filter. It returns the next model and command.
func (m Model) handleFilterKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "enter":
		f, err := capture.NewDisplayFilter(m.input.Value(), m.src.LinkType())
		if err != nil {
			m.filterErr = err.Error()
			return m, nil
		}
		m.mode, m.filterErr = modeNormal, ""
		m.input.Blur()
		m.applyFilter(f)
		if f == nil {
			m.notice = "display filter cleared"
		} else {
			m.notice = fmt.Sprintf("showing %d of %d packets", len(m.shown), len(m.packets))
		}
		m.noticeErr = false
		return m, nil
	case "esc":
		m.mode, m.filterErr = modeNormal, ""
		m.input.Blur()
		return m, nil
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	m.filterErr = ""
	if _, err := capture.NewDisplayFilter(m.input.Value(), m.src.LinkType()); err != nil {
		m.filterErr = err.Error()
	}
	return m, cmd
}

// applyFilter makes f the display filter (nil shows everything) and rebuilds
// the table from all held packets; nothing is discarded. When following, the
// cursor goes to the newest shown packet. Otherwise it stays on the packet
// it was on if that is still shown, or else moves to the next shown packet
// after it (or the last one). It returns nothing.
func (m *Model) applyFilter(f *capture.DisplayFilter) {
	prev, hadSelection := m.selected()
	m.filter = f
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

// refreshDetail shows the selected packet in the detail pane, as layers or
// hex depending on showHex, and scrolls to the top. It does nothing while
// the pane is hidden. It skips the work when the selected packet is already
// shown, unless force is true, as it must be after the view mode changes.
// It returns nothing.
func (m *Model) refreshDetail(force bool) {
	if !m.showDetail {
		return
	}
	p, ok := m.selected()
	if !ok {
		m.detail.SetContent(dim.Render("No packet selected"))
		m.detailFor = 0
		return
	}
	if p.No == m.detailFor && !force {
		return
	}
	m.detailFor = p.No
	if m.showHex {
		m.detail.SetContent(p.Hex())
	} else {
		m.detail.SetContent(p.Details())
	}
	m.detail.GotoTop()
}

// layout sizes the table and detail pane to the terminal. Three lines are
// kept for the title, status and help lines; when the detail pane is open it
// takes two fifths of the rest, including its border. It returns nothing.
func (m *Model) layout() {
	// title (1) + status (1) + help (1)
	avail := max(m.height-3, 4)
	if m.showDetail {
		dh := avail * 2 / 5
		m.detail.Width = m.width - 2
		m.detail.Height = max(dh-2, 1) // minus border
		avail -= dh
	}
	m.list.SetHeight(max(avail, 3))
}

var (
	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("230")).Background(lipgloss.Color("62")).Padding(0, 1)
	dim        = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	live       = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("42"))
	warn       = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("214"))
	bad        = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("196"))
	boxStyle   = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("240"))
	boxFocus   = boxStyle.BorderForeground(lipgloss.Color("62"))
)

// View implements tea.Model. It returns the whole screen: title line (with
// the source, capture filter and any display filter), packet table, detail
// pane when open, status line and bottom line. Before the first
// window size arrives it returns a placeholder.
func (m Model) View() string {
	if m.width == 0 {
		return "starting…"
	}
	var b strings.Builder

	filter := m.src.Filter
	if filter == "" {
		filter = "none"
	}
	source := "interface " + m.src.Interface
	if m.src.File {
		source = "file " + filepath.Base(m.src.Interface)
	}
	// The display filter goes first: it hides rows, so it must never be the
	// part that gets cut off on a narrow screen.
	title := titleStyle.Render("observe") + " "
	if m.filter != nil {
		title += warn.Render("display filter "+m.filter.String()) + dim.Render(" · ")
	}
	title += dim.Render(fmt.Sprintf("%s · capture filter %s", source, filter))
	b.WriteString(lipgloss.NewStyle().MaxWidth(m.width).Render(title) + "\n")

	b.WriteString(m.list.View() + "\n")

	if m.showDetail {
		style := boxStyle
		if m.focusDetail {
			style = boxFocus
		}
		b.WriteString(style.Width(m.width-2).Render(m.detail.View()) + "\n")
	}

	b.WriteString(m.statusLine() + "\n")
	b.WriteString(m.bottomLine())
	if m.mode == modeOptions {
		return overlay(b.String(), m.optionsView(), m.width)
	}
	return b.String()
}

// bottomLine returns the last line of the screen, cut to the terminal width:
// the file name field while saving (saying that hidden packets are saved too
// when a display filter is set), the display filter field (with the
// error if the expression doesn't compile) while filtering, the
// unsaved-packets question while confirming, otherwise the latest notice if
// there is one, or the key help.
func (m Model) bottomLine() string {
	var line string
	switch {
	case m.mode == modeSave:
		label := "Save as "
		if m.filter != nil {
			label = fmt.Sprintf("Save all %d packets, hidden ones too, as ", len(m.packets)+len(m.pending))
		}
		line = live.Render(label) + m.input.View() + dim.Render("  enter save · esc cancel")
	case m.mode == modeOptions:
		line = dim.Render(fitHelp([]helpItem{{"esc close options", 0}, {"ctrl+c quit", 0}}, m.width))
	case m.mode == modeFilter && m.filterErr != "":
		line = live.Render("Display filter ") + m.input.View() + bad.Render("  ✗ "+m.filterErr)
	case m.mode == modeFilter:
		line = live.Render("Display filter ") + m.input.View() +
			dim.Render("  enter apply · esc cancel · empty shows all")
	case m.mode == modeConfirm:
		what := "quitting"
		if m.after == goBack {
			what = "going back"
		}
		line = warn.Render(fmt.Sprintf("%d unsaved packets. Save before %s?", m.unsaved(), what)) +
			dim.Render("  s save · d discard · esc cancel")
	case m.notice != "" && m.noticeErr:
		line = bad.Render(m.notice)
	case m.notice != "":
		line = live.Render(m.notice)
	default:
		line = dim.Render(m.helpLine())
	}
	if m.width > 0 {
		line = lipgloss.NewStyle().MaxWidth(m.width).Render(line)
	}
	return line
}

// statusLine returns the styled status line: the capture state (live,
// paused, stopped by an error, stopped by the user, or end of file; STOPPED
// shows as soon as the user presses s), whether the list is following, how
// many held packets the display filter lets through (only while one is set),
// and the packet, byte and per-protocol counts of everything captured. It is
// cut to the terminal width.
func (m Model) statusLine() string {
	var state string
	switch {
	case m.stopped && m.src.Err() != nil:
		state = bad.Render("■ STOPPED " + m.src.Err().Error())
	case m.userStopped:
		state = warn.Render("■ STOPPED")
	case m.stopped && m.src.File:
		state = live.Render("■ END OF FILE")
	case m.stopped:
		state = bad.Render("■ STOPPED")
	case m.paused:
		state = warn.Render(fmt.Sprintf("❚❚ PAUSED (%d buffered)", len(m.pending)))
	default:
		state = live.Render("● LIVE")
	}
	if m.follow {
		state += dim.Render(" · following")
	}
	shown := ""
	if m.filter != nil {
		shown = warn.Render(fmt.Sprintf("showing %d of %d", len(m.shown), len(m.packets))) + "  "
	}
	stats := fmt.Sprintf("packets %d · %s · TCP %d · UDP %d · ICMP %d · ARP %d · other %d",
		m.total, humanBytes(m.bytes),
		m.counts["TCP"], m.counts["UDP"], m.counts["ICMP"], m.counts["ARP"], m.counts["Other"])
	return lipgloss.NewStyle().MaxWidth(m.width).Render(state + "  " + shown + stats)
}

// helpItem is one hint on the help line, such as "q quit". Lower priority
// numbers are more important: they are the last to be dropped when the line
// doesn't fit.
type helpItem struct {
	text     string
	priority int
}

// helpLine returns the key help for whichever part of the screen has focus,
// unstyled, fitted to the terminal width by fitHelp. The ways out (q, and b
// when there is a screen to go back to) come first and are never dropped.
// Hints that don't apply, like s and space once the capture has stopped,
// are left out.
func (m Model) helpLine() string {
	if m.focusDetail {
		return fitHelp([]helpItem{
			{"q quit", 0}, {"esc close", 0}, {"tab back to list", 1},
			{"↑/↓ scroll", 2}, {"x hex/layers", 3},
		}, m.width)
	}
	items := []helpItem{{"q quit", 0}}
	if m.back != nil {
		items = append(items, helpItem{"b setup", 0})
	}
	running := !m.stopped && !m.userStopped
	if running {
		items = append(items, helpItem{"s stop", 1})
	}
	items = append(items, helpItem{"w save", 1}, helpItem{"o options", 2}, helpItem{"/ filter", 2},
		helpItem{"enter details", 2}, helpItem{"↑/↓ select", 3})
	if running {
		items = append(items, helpItem{"space pause", 3})
	}
	items = append(items, helpItem{"f follow", 4}, helpItem{"c clear", 4},
		helpItem{"x hex", 5}, helpItem{"tab focus details", 5})
	return fitHelp(items, m.width)
}

// fitHelp joins the texts of items with " · ", in order, dropping the least
// important items (highest priority number, latest first among equals) until
// the line is at most width cells wide. Priority-0 items are never dropped,
// so the line can still be wider than width if they alone don't fit; the
// caller cuts it. A width of 0 or less means no limit.
func fitHelp(items []helpItem, width int) string {
	const sep = " · "
	items = slices.Clone(items) // slices.Delete below must not touch the caller's slice
	join := func() string {
		texts := make([]string, len(items))
		for i, it := range items {
			texts[i] = it.text
		}
		return strings.Join(texts, sep)
	}
	for width > 0 && runewidth.StringWidth(join()) > width {
		drop := -1
		for i, it := range items {
			if it.priority > 0 && (drop < 0 || it.priority >= items[drop].priority) {
				drop = i
			}
		}
		if drop < 0 {
			break
		}
		items = slices.Delete(items, drop, drop+1)
	}
	return join()
}

// humanBytes formats a count of n bytes in binary units, such as "512 B" or
// "4.0 KiB", with one decimal from 1 KiB up.
func humanBytes(n int) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := unit, 0
	for x := n / unit; x >= unit; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// clamp returns v limited to the range lo to hi, inclusive.
func clamp(v, lo, hi int) int { return max(lo, min(v, hi)) }
