// The process view (p): traffic per program on this machine, busiest first,
// counted over every packet received since the capture started or was
// cleared. Enter shows the highlighted program's packets in the list.

package ui

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/ui/widget"
	tea "github.com/charmbracelet/bubbletea"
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

	// Bytes per second of packet time over the last sparkSeconds seconds,
	// for the rate and the activity graph, as a ring indexed by second;
	// secs says which second each slot holds.
	recent [sparkSeconds]int
	secs   [sparkSeconds]int64
}

// add counts packet p, which belongs to s.
func (s *procStat) add(p packet.Packet) {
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
	i := int(sec % sparkSeconds)
	if s.secs[i] != sec {
		s.secs[i], s.recent[i] = sec, 0
	}
	s.recent[i] += p.Length
}

// bytesAt returns the bytes s had in second sec (Unix time), 0 if none or
// if that second is no longer held.
func (s *procStat) bytesAt(sec int64) int {
	i := int(sec % sparkSeconds)
	if sec < 0 || s.secs[i] != sec {
		return 0
	}
	return s.recent[i]
}

// rate returns s's average bytes per second over the rateWindow seconds up
// to now, a Unix time in seconds.
func (s *procStat) rate(now int64) int {
	total := 0
	for sec := now - rateWindow + 1; sec <= now; sec++ {
		total += s.bytesAt(sec)
	}
	return total / rateWindow
}

// sparkLevels are the bars of the activity graph, lowest first.
var sparkLevels = []rune("▁▂▃▄▅▆▇█")

// spark returns s's activity graph: sparkCells bars for the sparkSeconds
// seconds up to now (a Unix time in seconds), oldest on the left, each the
// bytes of its few seconds scaled to the busiest bar of the graph. Bars with
// no traffic are blank.
func (s *procStat) spark(now int64) string {
	per := int64(sparkSeconds / sparkCells)
	sums := make([]int, sparkCells)
	top := 0
	for c := range sums {
		start := now - sparkSeconds + 1 + int64(c)*per
		for sec := start; sec < start+per; sec++ {
			sums[c] += s.bytesAt(sec)
		}
		top = max(top, sums[c])
	}
	out := make([]rune, sparkCells)
	for c, n := range sums {
		out[c] = ' '
		if n > 0 {
			out[c] = sparkLevels[min(n*len(sparkLevels)/(top+1), len(sparkLevels)-1)]
		}
	}
	return string(out)
}

// countProcess adds packet p to the per-program totals. It returns
// nothing.
func (t *totals) countProcess(p packet.Packet) {
	name := p.Process
	if name == "" {
		name = noProcess
	}
	s, ok := t.procs[name]
	if !ok {
		s = &procStat{name: name, pids: map[int]bool{}}
		t.procs[name] = s
	}
	s.add(p)
}

// advanceClock moves the views' clock (procsNow) on by the wall-clock time
// since the newest packet arrived, while a live capture runs, so the rates
// and graphs of a quiet program fall to zero instead of freezing. Files and
// stopped captures keep the time of their newest packet. It reports
// whether the clock moved to a new second.
func (m *Model) advanceClock() bool {
	if m.src.IsFile() || m.stopped || m.userStopped || m.clockWall.IsZero() {
		return false
	}
	now := m.clockPacket.Add(time.Since(m.clockWall)).Unix()
	if now <= m.procsNow {
		return false
	}
	m.procsNow = now
	return true
}

// procColumns lists the process view's columns: the name takes what the
// others leave; the counts, then the activity graph, make way on narrow
// screens.
var procColumns = []widget.TableColumn{
	{Title: "Process", Width: 0, Priority: 0}, {Title: "PID", Width: 12, Priority: 3}, {Title: "Packets", Width: 9, Priority: 3}, {Title: "Sent", Width: 10, Priority: 2},
	{Title: "Received", Width: 10, Priority: 2}, {Title: "Rate", Width: 10, Priority: 0}, {Title: "Last minute", Width: sparkCells, Priority: 1},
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
	keep, cols := widget.FitTable(procColumns, m.width)
	rows := make([]widget.Row, len(stats))
	m.procNames = make([]string, len(stats))
	cursor := 0
	for i, s := range stats {
		pid, sent, received := "", "–", "–"
		if s.name != noProcess {
			pid = pidText(s.pids)
			sent, received = humanBytes(s.sent), humanBytes(s.received)
		}
		rows[i] = widget.Row{Cells: widget.Pick([]string{
			s.name, pid, strconv.Itoa(s.packets), sent, received, humanBytes(s.rate(m.procsNow)) + "/s",
			s.spark(m.procsNow),
		}, keep)}
		if s.name != noProcess {
			rows[i].Process = s.name // for process colour rules
		}
		m.procNames[i] = s.name
		if s.name == selected {
			cursor = i
		}
	}

	m.procList = m.tableList(m.procList, cols, rows, cursor)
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

// handleProcessesKey applies key press msg to the process view: enter
// shows the highlighted program's packets (as a display filter), the keys
// every view of totals shares do what tableKey says, and movement keys move
// the highlight. It returns the next model and command.
func (m Model) handleProcessesKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m.notice = ""
	if next, cmd, ok := m.tableKey(msg.String()); ok {
		return next, cmd
	}
	if msg.String() == "enter" {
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
func (m Model) processesHelp() string { return m.tableHelp("show its packets") }
