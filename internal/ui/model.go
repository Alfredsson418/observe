// Package ui is the Bubble Tea terminal interface for observe.
package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/table"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/Alfredsson418/observe/internal/capture"
)

const (
	maxPackets   = 20000 // oldest packets are dropped beyond this
	tickInterval = 100 * time.Millisecond
	maxPerTick   = 5000
)

// tickMsg tells Update to pull newly captured packets off the channel.
type tickMsg struct{}

// Model is the whole UI state: the packet list, the detail pane, the view
// toggles and the counters. It implements tea.Model.
type Model struct {
	src *capture.Source
	in  <-chan capture.Packet

	packets []capture.Packet
	rows    []table.Row
	pending []capture.Packet // held back while paused
	start   time.Time

	table  table.Model
	detail viewport.Model

	showDetail  bool
	showHex     bool
	focusDetail bool
	detailFor   int // packet No. currently shown in the detail pane
	paused      bool
	follow      bool
	stopped     bool

	total  int
	bytes  int
	counts map[string]int

	width, height int
}

// New returns the UI for capture source src, which shows the packets that
// arrive on in. It does not start the capture: call go src.Run(in) yourself.
// The UI calls src.Stop when the user quits.
func New(src *capture.Source, in <-chan capture.Packet) Model {
	m := Model{
		src:    src,
		in:     in,
		table:  table.New(table.WithColumns(columns(100)), table.WithFocused(true)),
		detail: viewport.New(0, 0),
		follow: true,
		counts: map[string]int{},
	}
	m.table.SetStyles(m.tableStyles())
	return m
}

// tick returns a command that sends a tickMsg after tickInterval.
func tick() tea.Cmd {
	return tea.Tick(tickInterval, func(time.Time) tea.Msg { return tickMsg{} })
}

// Init implements tea.Model. It returns the first tick command, which starts
// the regular polling for new packets.
func (m Model) Init() tea.Cmd { return tick() }

// columns returns the packet table's columns sized for a terminal that is
// width cells wide. No., Time, Proto and Len have fixed widths; Source and
// Destination share a quarter each of what's left, between 12 and 40; Info
// takes the rest, but never less than 10.
func columns(width int) []table.Column {
	const (
		no, ts, proto, length = 7, 11, 10, 6
		ncols                 = 7
	)
	// Each cell has one column of padding on either side.
	rest := width - (no + ts + proto + length) - 2*ncols
	addr := clamp(rest/4, 12, 40)
	info := max(rest-2*addr, 10)
	return []table.Column{
		{Title: "No.", Width: no},
		{Title: "Time", Width: ts},
		{Title: "Source", Width: addr},
		{Title: "Destination", Width: addr},
		{Title: "Proto", Width: proto},
		{Title: "Len", Width: length},
		{Title: "Info", Width: info},
	}
}

// Update implements tea.Model. It handles msg, which is a window resize, a
// tick or a key press; other messages are ignored. It returns the updated
// model and the next command to run, if any.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.table.SetColumns(columns(m.width))
		m.layout()
		return m, nil

	case tickMsg:
		m.drain()
		return m, tick()

	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

// handleKey applies key press msg. Global keys (quit, pause, toggles, clear)
// are handled here; other keys go to the detail pane when it has focus, and
// otherwise to the table, where moving up turns following off and reaching
// the last row turns it back on. It returns the updated model and the command
// to run: tea.Quit for q, or whatever the table or viewport asked for.
func (m Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "q", "ctrl+c":
		m.src.Stop()
		return m, tea.Quit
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
			m.focusDetail = false
			m.table.SetStyles(m.tableStyles())
		}
		m.layout()
		m.refreshDetail(true)
		return m, nil
	case "tab":
		if m.showDetail {
			m.focusDetail = !m.focusDetail
			m.table.SetStyles(m.tableStyles())
		}
		return m, nil
	case "x":
		m.showHex = !m.showHex
		m.refreshDetail(true)
		return m, nil
	case "f":
		m.follow = !m.follow
		if m.follow {
			m.table.GotoBottom()
			m.refreshDetail(false)
		}
		return m, nil
	case "c":
		m.packets, m.rows, m.pending = nil, nil, nil
		m.total, m.bytes = 0, 0
		m.counts = map[string]int{}
		m.table.SetRows(nil)
		m.detail.SetContent("")
		m.detailFor = 0
		return m, nil
	case "esc":
		if m.showDetail {
			m.showDetail, m.focusDetail = false, false
			m.table.SetStyles(m.tableStyles())
			m.layout()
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
	case "up", "k", "pgup", "ctrl+u", "ctrl+b", "g", "home":
		m.follow = false
	}
	m.table, cmd = m.table.Update(msg)
	if m.table.Cursor() >= len(m.rows)-1 && len(m.rows) > 0 {
		m.follow = true
	}
	m.refreshDetail(false)
	return m, cmd
}

// tableStyles returns the packet table's styles. The selected row is bright
// when the table has focus and greyed out while the detail pane has it.
func (m *Model) tableStyles() table.Styles {
	s := table.DefaultStyles()
	s.Header = s.Header.BorderStyle(lipgloss.NormalBorder()).BorderBottom(true).
		BorderForeground(lipgloss.Color("240")).Bold(true)
	if m.focusDetail {
		s.Selected = s.Selected.Foreground(lipgloss.Color("230")).Background(lipgloss.Color("238")).Bold(false)
	} else {
		s.Selected = s.Selected.Foreground(lipgloss.Color("230")).Background(lipgloss.Color("62")).Bold(false)
	}
	return s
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
	if m.paused {
		m.pending = append(m.pending, batch...)
		if over := len(m.pending) - maxPackets; over > 0 {
			m.pending = m.pending[over:]
		}
		return
	}
	m.appendPackets(batch)
}

// appendPackets adds the packets in batch to the list and the counters, then
// drops the oldest packets beyond maxPackets. The cursor jumps to the newest
// packet when following, and otherwise stays on the same packet. An empty
// batch does nothing. It returns nothing.
func (m *Model) appendPackets(batch []capture.Packet) {
	if len(batch) == 0 {
		return
	}
	if m.start.IsZero() {
		m.start = batch[0].Time
	}
	cursor := m.table.Cursor()
	for _, p := range batch {
		m.total++
		m.bytes += p.Length
		m.counts[category(p)]++
		m.packets = append(m.packets, p)
		m.rows = append(m.rows, table.Row{
			fmt.Sprint(p.No),
			fmt.Sprintf("%.6f", p.Time.Sub(m.start).Seconds()),
			p.Src, p.Dst, p.Proto,
			fmt.Sprint(p.Length),
			p.Info,
		})
	}
	if over := len(m.packets) - maxPackets; over > 0 {
		// Copy so the dropped prefix can be garbage collected.
		m.packets = append([]capture.Packet(nil), m.packets[over:]...)
		m.rows = append([]table.Row(nil), m.rows[over:]...)
		cursor = max(cursor-over, 0)
	}
	m.table.SetRows(m.rows)
	if m.follow {
		m.table.GotoBottom()
	} else {
		m.table.SetCursor(cursor)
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

// selected returns the packet under the table cursor and true, or a zero
// Packet and false if the list is empty.
func (m *Model) selected() (capture.Packet, bool) {
	i := m.table.Cursor()
	if i < 0 || i >= len(m.packets) {
		return capture.Packet{}, false
	}
	return m.packets[i], true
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
	m.table.SetHeight(max(avail, 3))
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

// View implements tea.Model. It returns the whole screen: title line, packet
// table, detail pane when open, status line and help line. Before the first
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
	what := "interface"
	if m.src.File {
		what = "file"
	}
	b.WriteString(titleStyle.Render("observe") + " " +
		dim.Render(fmt.Sprintf("%s %s · filter %s", what, m.src.Interface, filter)) + "\n")

	b.WriteString(m.table.View() + "\n")

	if m.showDetail {
		style := boxStyle
		if m.focusDetail {
			style = boxFocus
		}
		b.WriteString(style.Width(m.width-2).Render(m.detail.View()) + "\n")
	}

	b.WriteString(m.statusLine() + "\n")
	b.WriteString(dim.Render(m.helpLine()))
	return b.String()
}

// statusLine returns the styled status line: the capture state (live,
// paused, stopped with the error if any, or end of file), whether the list
// is following, and the packet, byte and per-protocol counts.
func (m Model) statusLine() string {
	var state string
	switch {
	case m.stopped && m.src.Err() != nil:
		state = bad.Render("■ STOPPED " + m.src.Err().Error())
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
	stats := fmt.Sprintf("packets %d · %s · TCP %d · UDP %d · ICMP %d · ARP %d · other %d",
		m.total, humanBytes(m.bytes),
		m.counts["TCP"], m.counts["UDP"], m.counts["ICMP"], m.counts["ARP"], m.counts["Other"])
	return state + "  " + stats
}

// helpLine returns the key help for whichever part of the screen has focus,
// unstyled.
func (m Model) helpLine() string {
	if m.focusDetail {
		return "↑/↓ scroll · tab back to list · x hex/layers · esc close · q quit"
	}
	return "↑/↓ select · enter details · space pause · f follow · c clear · x hex · tab focus details · q quit"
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
