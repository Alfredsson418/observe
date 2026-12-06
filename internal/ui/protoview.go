// The Protocols tab: traffic per protocol (the packet list's Proto column),
// busiest first, with its share of all bytes, its rate and its last minute.
// Enter shows the highlighted protocol's packets in the list.

package ui

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/ui/widget"
)

// protoStat is the traffic of one protocol name.
type protoStat struct {
	name       string
	transports map[string]bool // "TCP", "UDP"; empty for neither
	packets    int
	bytes      int
	class      packet.Class // the kind of traffic, for colouring
	activity                // bytes per second lately
}

// countProtocol adds packet p to the per-protocol totals. Packets without
// a Proto are not counted. It returns nothing.
func (t *totals) countProtocol(p packet.Packet) {
	if p.Proto == "" {
		return
	}
	s := t.protos[p.Proto]
	if s == nil {
		s = &protoStat{name: p.Proto, transports: map[string]bool{}, class: packet.ClassOther}
		t.protos[p.Proto] = s
	}
	s.packets++
	s.bytes += p.Length
	if p.Transport != "" {
		s.transports[p.Transport] = true
	}
	switch p.Class {
	case packet.ClassTCPControl, packet.ClassTCPReset, packet.ClassTCPProblem, packet.ClassMalformed:
		// say what kind of traffic it is, not what went on
	default:
		s.class = p.Class
	}
	s.activity.add(p.Time, p.Length)
}

// transportText lists s's transports for the Transport column, e.g.
// "TCP/UDP", or "–" for neither.
func (s *protoStat) transportText() string {
	names := slices.Sorted(maps.Keys(s.transports))
	if len(names) == 0 {
		return "–"
	}
	return strings.Join(names, "/")
}

// shareBarLevels are the eighths of a cell the share bar is drawn with.
var shareBarLevels = []rune(" ▏▎▍▌▋▊▉█")

// shareText returns part's share of all for the Share column: a bar
// shareBarCells wide and the percentage, e.g. "███▌       35.2%".
func shareText(part, all int) string {
	if all <= 0 {
		return ""
	}
	frac := float64(part) / float64(all)
	eighths := int(frac*float64(shareBarCells*8) + 0.5)
	bar := []rune(strings.Repeat("█", eighths/8))
	if eighths%8 > 0 {
		bar = append(bar, shareBarLevels[eighths%8])
	}
	return fmt.Sprintf("%-*s %5.1f%%", shareBarCells, string(bar), frac*100)
}

// protoColumns lists the Protocols tab's columns: the name takes what the
// others leave; the counts make way first on narrow screens.
var protoColumns = []widget.TableColumn{
	{Title: "Protocol", Width: 0}, {Title: "Transport", Width: 9, Priority: 3}, {Title: "Packets", Width: 9, Priority: 2},
	{Title: "Bytes", Width: 10, Priority: 1}, {Title: "Share", Width: shareBarCells + 7, Priority: 0},
	{Title: "Rate", Width: 10, Priority: 1}, {Title: "Last minute", Width: sparkCells, Priority: 2},
}

// refreshProtocols rebuilds the Protocols tab's rows from the totals,
// busiest first (by bytes, then by name), keeping the highlight on the same
// protocol. Rows are coloured like the packets of that protocol, so colour
// rules by protocol apply. It returns nothing.
func (m *Model) refreshProtocols() {
	stats := make([]*protoStat, 0, len(m.protos))
	all := 0
	for _, s := range m.protos {
		stats = append(stats, s)
		all += s.bytes
	}
	slices.SortFunc(stats, func(a, b *protoStat) int {
		return cmp.Or(cmp.Compare(b.bytes, a.bytes), cmp.Compare(a.name, b.name))
	})

	selected := ""
	if i := m.protoList.Cursor(); i >= 0 && i < len(m.protoNames) {
		selected = m.protoNames[i]
	}
	keep, cols := widget.FitTable(protoColumns, m.width)
	rows := make([]widget.Row, len(stats))
	m.protoNames = make([]string, len(stats))
	cursor := 0
	for i, s := range stats {
		rows[i] = widget.Row{Cells: widget.Pick([]string{
			s.name, s.transportText(), strconv.Itoa(s.packets), humanBytes(s.bytes), shareText(s.bytes, all),
			humanBytes(s.rate(m.procsNow)) + "/s", s.spark(m.procsNow),
		}, keep), Class: s.class, Proto: s.name}
		m.protoNames[i] = s.name
		if s.name == selected {
			cursor = i
		}
	}
	m.protoList = m.tableList(m.protoList, cols, rows, cursor)
}

// openProtocols shows the Protocols tab. It returns the updated model.
func (m Model) openProtocols() (tea.Model, tea.Cmd) {
	m.mode = modeProtocols
	m.refreshProtocols()
	return m, nil
}

// handleProtocolsKey applies key press msg to the Protocols tab: enter
// shows the highlighted protocol's packets (as a display filter), the keys
// every view of totals shares do what tableKey says, and movement keys
// move the highlight. It returns the next model and command.
func (m Model) handleProtocolsKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m.notice = ""
	if next, cmd, ok := m.tableKey(msg.String()); ok {
		return next, cmd
	}
	if msg.String() == "enter" {
		return m.showProtocol()
	}
	m.protoList.Update(msg)
	return m, nil
}

// showProtocol sets the display filter to the highlighted protocol's
// packets ("protocol NAME") and goes back to the packet list. It returns
// the updated model.
func (m Model) showProtocol() (tea.Model, tea.Cmd) {
	i := m.protoList.Cursor()
	if i < 0 || i >= len(m.protoNames) {
		return m, nil
	}
	name := m.protoNames[i]
	f, err := m.compileFilter(fmt.Sprintf("protocol %q", name))
	if err != nil || f == nil {
		m.notice, m.noticeErr = "can't filter for "+name+" · esc packets", true
		return m, nil
	}
	m.mode = modeNormal
	m.applyFilter(f)
	m.notice, m.noticeErr = fmt.Sprintf("showing %d %s packets · / to change", len(m.shown), name), false
	return m, nil
}

// protocolsHelp returns the Protocols tab's key help, fitted to the width.
func (m Model) protocolsHelp() string { return m.tableHelp("show its packets") }
