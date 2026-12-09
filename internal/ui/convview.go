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

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/ui/widget"
	tea "github.com/charmbracelet/bubbletea"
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
	problems         int          // packets with a TCP problem
	class            packet.Class // the kind of traffic, for colouring
	syn, aFin, bFin  bool         // a SYN was seen; each side's FIN
	reset            bool

	// Timing: when a sent its SYN and whether b answered it, the time from
	// that SYN to a's ACK of the answer (0 until seen), and the round-trip
	// times measured from ACKs (see packet.Packet.RTT), summed and counted.
	synAt     time.Time
	synAcked  bool
	handshake time.Duration
	rttSum    time.Duration
	rtts      int
}

// convKey returns the key of p's connection, the same both ways, and false
// if p isn't TCP or UDP.
func convKey(p packet.Packet) (string, bool) {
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
func (t *totals) countConversation(p packet.Packet) {
	k, ok := convKey(p)
	if !ok {
		return
	}
	s := t.convs[k]
	if s == nil {
		if len(t.convs) >= maxConversations {
			t.forgetOldestConversation()
		}
		s = &convStat{key: k, transport: p.Transport, a: p.Src, b: p.Dst, aPort: p.SrcPort, bPort: p.DstPort, first: p.Time}
		if p.Flags == "SYN,ACK" { // the answer: the other side started it
			s.a, s.b, s.aPort, s.bPort = p.Dst, p.Src, p.DstPort, p.SrcPort
		}
		t.convs[k] = s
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
	switch {
	case p.Flags == "SYN" && fromA:
		s.synAt, s.synAcked, s.handshake = p.Time, false, 0
	case p.Flags == "SYN,ACK" && !fromA:
		s.synAcked = true
	case fromA && s.synAcked && s.handshake == 0 && !s.synAt.IsZero() && slices.Contains(flags, "ACK"):
		s.handshake = max(p.Time.Sub(s.synAt), time.Microsecond)
	}
	if p.RTT > 0 {
		s.rttSum += p.RTT
		s.rtts++
	}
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
	case packet.ClassTCPControl, packet.ClassTCPReset, packet.ClassTCPProblem, packet.ClassMalformed:
		// say what went on, not what kind of traffic it is
	default:
		s.class = p.Class
	}
}

// forgetOldestConversation drops the connection whose last packet is
// oldest. It returns nothing.
func (t *totals) forgetOldestConversation() {
	oldest := ""
	for k, s := range t.convs {
		if oldest == "" || s.last.Before(t.convs[oldest].last) {
			oldest = k
		}
	}
	delete(t.convs, oldest)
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
func (s *convStat) rowClass() packet.Class {
	switch {
	case s.reset:
		return packet.ClassTCPReset
	case s.problems > 0:
		return packet.ClassTCPProblem
	}
	return s.class
}

// convColumns lists the conversations view's columns, Process only if
// processes is true: the two ends share what the others leave, and the
// less telling columns make way on narrow screens.
func convColumns(processes bool) []widget.TableColumn {
	cols := []widget.TableColumn{{Title: "A (started it)", Width: 0, Priority: 0}, {Title: "B", Width: 0, Priority: 0}, {Title: "Proto", Width: 10, Priority: 2}}
	if processes {
		cols = append(cols, widget.TableColumn{Title: "Process", Width: 14, Priority: 3})
	}
	return append(cols, widget.TableColumn{Title: "Packets", Width: 8, Priority: 3}, widget.TableColumn{Title: "A → B", Width: 10, Priority: 1}, widget.TableColumn{Title: "B → A", Width: 10, Priority: 1},
		widget.TableColumn{Title: "Duration", Width: 9, Priority: 4}, widget.TableColumn{Title: "Handshake", Width: 9, Priority: 2}, widget.TableColumn{Title: "RTT", Width: 9, Priority: 1},
		widget.TableColumn{Title: "State", Width: 9, Priority: 0}, widget.TableColumn{Title: "Problems", Width: 8, Priority: 1})
}

// avgRTT returns the average round-trip time measured for s, or 0 if none
// was.
func (s *convStat) avgRTT() time.Duration {
	if s.rtts == 0 {
		return 0
	}
	return s.rttSum / time.Duration(s.rtts)
}

// msText formats d in milliseconds for a column, e.g. "12.3 ms", or ""
// for 0 (not measured).
func msText(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	return fmt.Sprintf("%.1f ms", float64(d)/float64(time.Millisecond))
}

// refreshConversations rebuilds the conversations view from the totals:
// the graph when it is on (see refreshGraph), otherwise the table's rows, busiest first (by all bytes, then oldest first), keeping the
// highlight on the same connection. Rows are coloured like the packet
// list's, so colour rules apply. It returns nothing.
func (m *Model) refreshConversations() {
	if m.graphOn {
		m.refreshGraph()
		return
	}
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
	keep, cols := widget.FitTable(convColumns(processes), m.width)
	rows := make([]widget.Row, len(stats))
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
			durationText(s.last.Sub(s.first)), msText(s.handshake), msText(s.avgRTT()), s.state(), problems)
		rows[i] = widget.Row{Cells: widget.Pick(cells, keep), Class: s.rowClass(), Ports: [2]uint16{s.aPort, s.bPort}, Proto: s.proto, Process: s.process}
		m.convKeys[i] = s.key
		if s.key == selected {
			cursor = i
		}
	}
	m.convList = m.tableList(m.convList, cols, rows, cursor)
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
// v switches between the table and the graph; enter shows the highlighted
// connection's packets, or in the graph the picked host's (as a display
// filter); r in the table follows the highlighted connection's stream; the
// keys every view of totals shares do what tableKey says; and
// movement keys move the highlight, or pick another host in the graph. It
// returns the next model and command.
func (m Model) handleConversationsKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m.notice = ""
	if next, cmd, ok := m.tableKey(msg.String()); ok {
		return next, cmd
	}
	switch {
	case msg.String() == "v":
		m.graphOn = !m.graphOn
		m.refreshConversations()
		return m, nil
	case msg.String() == "enter" && m.graphOn:
		return m.showGraphHost(), nil
	case msg.String() == "enter":
		return m.showConversation()
	case msg.String() == "r":
		if i := m.convList.Cursor(); i >= 0 && i < len(m.convKeys) {
			return m.openStream(m.convKeys[i], modeConversations)
		}
		return m, nil
	case m.graphOn:
		m, _ = m.handleGraphKey(msg.String())
		return m, nil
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
// the width: in the graph, enter shows a host's traffic and v goes back to
// the table.
func (m Model) conversationsHelp() string {
	if m.graphOn {
		return m.tableHelp("show its traffic", widget.HelpItem{Text: "v table", Priority: 1})
	}
	return m.tableHelp("show its packets", widget.HelpItem{Text: "v graph", Priority: 1}, widget.HelpItem{Text: "r stream", Priority: 2})
}
