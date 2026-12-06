// The conversations view (t): one row per TCP or UDP connection, busiest
// first, counted over every packet received since the capture started or
// was cleared. Enter shows the highlighted connection's packets in the list.

package ui

import (
	"cmp"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/capture"
)

// convStat is the traffic of one TCP or UDP connection. Side a is the one
// that started it: the sender of the SYN, or else of the first packet seen.
type convStat struct {
	key              string
	transport, proto string
	a, b             string // addresses as the packets give them, "ip:port"
	aHost, bHost     string // names learned for them; "" if none
	aPort, bPort     uint16
	process          string // the local program, if known
	packets          int
	aPackets         int // packets a sent
	bPackets         int // packets b sent
	aBytes, bBytes   int // bytes a sent, bytes b sent
	first, last      time.Time
	problems         int           // packets with a TCP problem
	class            capture.Class // the kind of traffic, for colouring
	syn, aFin, bFin  bool          // a SYN was seen; each side's FIN
	reset            bool
}

// convKey returns the key of p's connection, the same both ways, and false
// if p isn't TCP or UDP.
func convKey(p capture.Packet) (string, bool) {
	if p.Transport == "" {
		return "", false
	}
	lo, hi := p.Src, p.Dst
	if hi < lo {
		lo, hi = hi, lo
	}
	return p.Transport + " " + lo + " " + hi, true
}

// countConversation adds packet p to its connection's totals, starting a
// new connection (and forgetting the least recently active one beyond
// maxConversations) when needed. Packets that aren't TCP or UDP are not
// counted. It returns nothing.
func (m *Model) countConversation(p capture.Packet) {
	k, ok := convKey(p)
	if !ok {
		return
	}
	s := m.convs[k]
	if s == nil {
		if len(m.convs) >= maxConversations {
			m.forgetOldestConversation()
		}
		s = &convStat{key: k, transport: p.Transport, a: p.Src, b: p.Dst, aPort: p.SrcPort, bPort: p.DstPort, first: p.Time}
		if p.Flags == "SYN,ACK" { // the answer: the other side started it
			s.a, s.b, s.aPort, s.bPort = p.Dst, p.Src, p.DstPort, p.SrcPort
		}
		m.convs[k] = s
	}
	fromA := p.Src == s.a
	s.packets++
	s.last = p.Time
	s.proto = p.Proto
	if fromA {
		s.aPackets++
		s.aBytes += p.Length
		s.aHost, s.bHost = cmp.Or(p.SrcHost, s.aHost), cmp.Or(p.DstHost, s.bHost)
	} else {
		s.bPackets++
		s.bBytes += p.Length
		s.aHost, s.bHost = cmp.Or(p.DstHost, s.aHost), cmp.Or(p.SrcHost, s.bHost)
	}
	s.process = cmp.Or(p.Process, s.process)
	flags := strings.Split(p.Flags, ",")
	s.syn = s.syn || slices.Contains(flags, "SYN")
	s.reset = s.reset || slices.Contains(flags, "RST")
	if slices.Contains(flags, "FIN") {
		if fromA {
			s.aFin = true
		} else {
			s.bFin = true
		}
	}
	if p.Problem != "" {
		s.problems++
	}
	switch p.Class {
	case capture.ClassTCPControl, capture.ClassTCPReset, capture.ClassTCPProblem, capture.ClassMalformed:
		// say what went on, not what kind of traffic it is
	default:
		s.class = p.Class
	}
}

// forgetOldestConversation drops the connection whose last packet is
// oldest. It returns nothing.
func (m *Model) forgetOldestConversation() {
	oldest := ""
	for k, s := range m.convs {
		if oldest == "" || s.last.Before(m.convs[oldest].last) {
			oldest = k
		}
	}
	delete(m.convs, oldest)
}

// state describes where connection s is: for TCP "reset", "closed" (both
// sides sent FIN), "closing" (one did), "no answer" (a SYN that b never
// answered) or "open"; for UDP "–".
func (s *convStat) state() string {
	switch {
	case s.transport != "TCP":
		return "–"
	case s.reset:
		return "reset"
	case s.aFin && s.bFin:
		return "closed"
	case s.aFin || s.bFin:
		return "closing"
	case s.syn && s.bPackets == 0:
		return "no answer"
	}
	return "open"
}

// rowClass returns the class connection s's row is coloured as: a reset,
// then TCP problems, win over the kind of traffic.
func (s *convStat) rowClass() capture.Class {
	switch {
	case s.reset:
		return capture.ClassTCPReset
	case s.problems > 0:
		return capture.ClassTCPProblem
	}
	return s.class
}

// convColumns returns the conversations view's columns for a terminal
// width cells wide, with a Process column if processes is true: the two
// ends share what the fixed-width columns leave, at least 16 cells each.
func convColumns(width int, processes bool) []column {
	const proto, packets, size, dur, state, problems = 10, 8, 10, 9, 9, 8
	fixed, ncols, process := proto+packets+2*size+dur+state+problems, 9, 0
	if processes {
		process = clamp(width/8, 10, 20)
		fixed, ncols = fixed+process, ncols+1
	}
	end := max((width-fixed-2*ncols)/2, 16)
	cols := []column{{"A (started it)", end}, {"B", end}, {"Proto", proto}}
	if processes {
		cols = append(cols, column{"Process", process})
	}
	return append(cols, column{"Packets", packets}, column{"A → B", size}, column{"B → A", size},
		column{"Duration", dur}, column{"State", state}, column{"Problems", problems})
}

// refreshConversations rebuilds the conversations view's rows from the
// totals, busiest first (by all bytes, then oldest first), keeping the
// highlight on the same connection. Rows are coloured like the packet
// list's, so colour rules apply. It returns nothing.
func (m *Model) refreshConversations() {
	stats := make([]*convStat, 0, len(m.convs))
	for _, s := range m.convs {
		stats = append(stats, s)
	}
	slices.SortFunc(stats, func(x, y *convStat) int {
		return cmp.Or(cmp.Compare(y.aBytes+y.bBytes, x.aBytes+x.bBytes), x.first.Compare(y.first), cmp.Compare(x.key, y.key))
	})

	selected := ""
	if i := m.convList.Cursor(); i >= 0 && i < len(m.convKeys) {
		selected = m.convKeys[i]
	}
	processes := m.src.HasProcesses()
	rows := make([]row, len(stats))
	m.convKeys = make([]string, len(stats))
	cursor := 0
	for i, s := range stats {
		a, b := s.a, s.b
		if m.hostnames {
			a, b = named(s.a, s.aHost, s.aPort), named(s.b, s.bHost, s.bPort)
		}
		cells := []string{a, b, s.proto}
		if processes {
			cells = append(cells, s.process)
		}
		problems := ""
		if s.problems > 0 {
			problems = strconv.Itoa(s.problems)
		}
		cells = append(cells, strconv.Itoa(s.packets), humanBytes(s.aBytes), humanBytes(s.bBytes),
			durationText(s.last.Sub(s.first)), s.state(), problems)
		rows[i] = row{cells: cells, class: s.rowClass(), ports: [2]uint16{s.aPort, s.bPort}, proto: s.proto, process: s.process}
		m.convKeys[i] = s.key
		if s.key == selected {
			cursor = i
		}
	}
	m.convList = m.tableList(m.convList, convColumns(m.width, processes), rows, cursor)
}

// durationText formats d for the Duration column: "0.25s", "12.3s" or
// "4m10s".
func durationText(d time.Duration) string {
	switch {
	case d < 10*time.Second:
		return fmt.Sprintf("%.2fs", d.Seconds())
	case d < time.Minute:
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	return d.Round(time.Second).String()
}

// openConversations shows the conversations view. It returns the updated
// model.
func (m Model) openConversations() (tea.Model, tea.Cmd) {
	m.mode = modeConversations
	m.refreshConversations()
	return m, nil
}

// handleConversationsKey applies key press msg to the conversations view:
// t or esc goes back to the packets, p switches to the process view, enter
// shows the highlighted connection's packets (as a display filter), q and
// b leave as in the packet view, s stops the capture, and movement keys
// move the highlight. It returns the next model and command.
func (m Model) handleConversationsKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m.notice = ""
	switch msg.String() {
	case "t", "esc":
		m.mode = modeNormal
		return m, nil
	case "p":
		return m.openProcesses()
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
		return m.showConversation()
	}
	m.convList.Update(msg)
	return m, nil
}

// conversationFilter returns a display filter expression for connection s:
// its transport, both addresses and both ports. It returns "" if the
// addresses aren't "ip:port".
func conversationFilter(s *convStat) string {
	ha, _, errA := net.SplitHostPort(s.a)
	hb, _, errB := net.SplitHostPort(s.b)
	if errA != nil || errB != nil {
		return ""
	}
	return fmt.Sprintf("%s and host %s and host %s and port %d and port %d",
		strings.ToLower(s.transport), ha, hb, s.aPort, s.bPort)
}

// showConversation sets the display filter to the highlighted connection's
// packets and goes back to the packet list. It returns the updated model.
func (m Model) showConversation() (tea.Model, tea.Cmd) {
	i := m.convList.Cursor()
	if i < 0 || i >= len(m.convKeys) {
		return m, nil
	}
	s := m.convs[m.convKeys[i]]
	if s == nil {
		return m, nil
	}
	f, err := m.compileFilter(conversationFilter(s))
	if err != nil || f == nil {
		m.notice, m.noticeErr = "can't filter for this connection · esc packets", true
		return m, nil
	}
	m.mode = modeNormal
	m.applyFilter(f)
	m.notice, m.noticeErr = fmt.Sprintf("showing %d packets of this connection · / to change", len(m.shown)), false
	return m, nil
}

// conversationsHelp returns the conversations view's key help, fitted to
// the width.
func (m Model) conversationsHelp() string {
	items := []helpItem{{"q quit", 0}}
	if m.back != nil {
		items = append(items, helpItem{"b setup", 0})
	}
	items = append(items, helpItem{"esc packets", 0}, helpItem{"enter show its packets", 1}, helpItem{"↑/↓ select", 2})
	if m.src.HasProcesses() {
		items = append(items, helpItem{"p processes", 3})
	}
	return fitHelp(items, m.width)
}
