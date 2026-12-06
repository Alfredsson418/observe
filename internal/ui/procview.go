// The process view (p): traffic per program on this machine, busiest first,
// counted over every packet received since the capture started or was
// cleared. Enter shows the highlighted program's packets in the list.

package ui

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/capture"
)

// noProcess is the name the process view gives packets without a process.
const noProcess = "(no process)"

// procStat is the traffic of one program, by name: all its processes
// together, since programs such as browsers run many.
type procStat struct {
	name           string
	pids           map[int]bool
	packets        int
	bytes          int // all bytes, sent or received
	sent, received int // bytes; both 0 for packets without a process

	// Bytes per second of packet time over the last rateWindow seconds, as
	// a ring indexed by second; secs says which second each slot holds.
	recent [rateWindow]int
	secs   [rateWindow]int64
}

// add counts packet p, which belongs to s.
func (s *procStat) add(p capture.Packet) {
	s.packets++
	s.bytes += p.Length
	if p.Process != "" {
		s.pids[p.PID] = true
		if p.Sent {
			s.sent += p.Length
		} else {
			s.received += p.Length
		}
	}
	sec := p.Time.Unix()
	i := int(sec % rateWindow)
	if s.secs[i] != sec {
		s.secs[i], s.recent[i] = sec, 0
	}
	s.recent[i] += p.Length
}

// rate returns s's average bytes per second over the rateWindow seconds up
// to now, a Unix time in seconds.
func (s *procStat) rate(now int64) int {
	total := 0
	for i, sec := range s.secs {
		if now-sec < rateWindow && sec <= now {
			total += s.recent[i]
		}
	}
	return total / rateWindow
}

// countProcess adds packet p to the per-program totals, and moves the
// rate's clock to p's time. It returns nothing.
func (m *Model) countProcess(p capture.Packet) {
	name := p.Process
	if name == "" {
		name = noProcess
	}
	s, ok := m.procs[name]
	if !ok {
		s = &procStat{name: name, pids: map[int]bool{}}
		m.procs[name] = s
	}
	s.add(p)
	m.procsNow = max(m.procsNow, p.Time.Unix())
}

// procColumns returns the process view's columns for a terminal width
// cells wide: the name takes what the fixed-width numbers leave, but at
// least 16 cells.
func procColumns(width int) []column {
	const pids, packets, size, ncols = 12, 9, 10, 6
	name := max(width-(pids+packets+4*size)-2*ncols-2, 16)
	return []column{
		{"Process", name}, {"PID", pids}, {"Packets", packets},
		{"Sent", size}, {"Received", size}, {"Rate", size},
	}
}

// refreshProcesses rebuilds the process view's rows from the totals,
// busiest first (by all bytes, then by name), keeping the highlight on the
// same program. Rows are coloured by the same switches and rules as the
// packet list, so process colour rules apply here too. It returns nothing.
func (m *Model) refreshProcesses() {
	stats := make([]*procStat, 0, len(m.procs))
	for _, s := range m.procs {
		stats = append(stats, s)
	}
	slices.SortFunc(stats, func(a, b *procStat) int {
		return cmp.Or(cmp.Compare(b.bytes, a.bytes), cmp.Compare(a.name, b.name))
	})

	selected := ""
	if i := m.procList.Cursor(); i >= 0 && i < len(m.procNames) {
		selected = m.procNames[i]
	}
	rows := make([]row, len(stats))
	m.procNames = make([]string, len(stats))
	cursor := 0
	for i, s := range stats {
		pid, sent, received := "", "–", "–"
		if s.name != noProcess {
			pid = pidText(s.pids)
			sent, received = humanBytes(s.sent), humanBytes(s.received)
		}
		rows[i] = row{cells: []string{
			s.name, pid, strconv.Itoa(s.packets), sent, received, humanBytes(s.rate(m.procsNow)) + "/s",
		}}
		if s.name != noProcess {
			rows[i].process = s.name // for process colour rules
		}
		m.procNames[i] = s.name
		if s.name == selected {
			cursor = i
		}
	}

	// Same colours as the packet list, its own columns, rows and cursor.
	l := m.list
	l.cols, l.rows, l.focused = procColumns(m.width), nil, true
	l.cursor, l.offset = m.procList.cursor, m.procList.offset
	l.SetHeight(max(m.height-3, 3))
	l.SetRows(rows)
	l.SetCursor(cursor)
	m.procList = l
}

// pidText describes the process ids in pids for the PID column: the id if
// there is one, otherwise how many.
func pidText(pids map[int]bool) string {
	if len(pids) == 1 {
		for pid := range pids {
			return strconv.Itoa(pid)
		}
	}
	return fmt.Sprintf("%d processes", len(pids))
}

// openProcesses shows the process view, or explains why it can't when the
// capture doesn't know processes. It returns the updated model.
func (m Model) openProcesses() (tea.Model, tea.Cmd) {
	if !m.src.HasProcesses() {
		m.notice, m.noticeErr = "no processes: only live captures (or files saved with them) know them", true
		return m, nil
	}
	m.mode = modeProcesses
	m.refreshProcesses()
	return m, nil
}

// handleProcessesKey applies key press msg to the process view: p or esc
// goes back to the packets, enter shows the highlighted program's packets
// (as a display filter), q and b leave as in the packet view, s stops the
// capture, and movement keys move the highlight. It returns the next model
// and command.
func (m Model) handleProcessesKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m.notice = ""
	switch msg.String() {
	case "p", "esc":
		m.mode = modeNormal
		return m, nil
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
	case "enter":
		return m.showProcess()
	}
	m.procList.Update(msg)
	return m, nil
}

// showProcess sets the display filter to the highlighted program's packets
// and goes back to the packet list. Packets without a process can't be
// filtered for, so for that row it only says so. It returns the updated
// model.
func (m Model) showProcess() (tea.Model, tea.Cmd) {
	i := m.procList.Cursor()
	if i < 0 || i >= len(m.procNames) {
		return m, nil
	}
	name := m.procNames[i]
	if name == noProcess {
		m.notice, m.noticeErr = "packets without a process can't be filtered by process · esc packets", true
		return m, nil
	}
	f, err := m.compileFilter(fmt.Sprintf("process %q", name))
	if err != nil {
		m.notice, m.noticeErr = err.Error(), true
		return m, nil
	}
	m.mode = modeNormal
	m.applyFilter(f)
	m.notice, m.noticeErr = fmt.Sprintf("showing %d packets of %s · / to change", len(m.shown), name), false
	return m, nil
}

// processesHelp returns the process view's key help, fitted to the width.
func (m Model) processesHelp() string {
	items := []helpItem{{"q quit", 0}}
	if m.back != nil {
		items = append(items, helpItem{"b setup", 0})
	}
	items = append(items, helpItem{"esc packets", 0}, helpItem{"enter show its packets", 1}, helpItem{"↑/↓ select", 2})
	return fitHelp(items, m.width)
}
