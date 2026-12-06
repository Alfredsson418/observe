// The DNS view (n): one row per name and record type looked up, most
// recent first, with the addresses it got, how the answer went and how long
// it took, and how many connections went to those addresses. Enter shows
// the traffic to and from them in the list. mDNS is left out: it announces
// rather than answers.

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

// nameStat is what the capture saw of one DNS name and record type.
type nameStat struct {
	key             string // name and type
	name, qtype     string
	addrs, cnames   []string // from the latest response that had any answers
	rcode           string   // the latest response's code; "" before one
	queries         int
	responses       int
	last            time.Time     // the latest query or response
	lastDelay       time.Duration // the latest timed answer; 0 if none
	delaySum        time.Duration // all timed answers, for the average
	delays          int
	process, server string // the program that asked and the server it asked, latest known
}

// countName adds packet p to its DNS name's totals, if p is DNS (not
// mDNS) with a question, starting a new name (and forgetting the least
// recently seen beyond maxNames) when needed. It returns nothing.
func (t *totals) countName(p packet.Packet) {
	d := p.DNS
	if d == nil || d.Name == "" || p.SrcPort == 5353 || p.DstPort == 5353 {
		return
	}
	k := d.Name + " " + d.Type
	s := t.names[k]
	if s == nil {
		if len(t.names) >= maxNames {
			t.forgetOldestName()
		}
		s = &nameStat{key: k, name: d.Name, qtype: d.Type}
		t.names[k] = s
	}
	s.last = p.Time
	if !d.Response {
		s.queries++
		if host, _, err := net.SplitHostPort(p.Dst); err == nil {
			s.server = host
		}
		s.process = cmp.Or(p.Process, s.process)
		return
	}
	s.responses++
	s.rcode = d.Rcode
	if len(d.Addrs)+len(d.CNAMEs) > 0 {
		s.addrs, s.cnames = d.Addrs, d.CNAMEs
	}
	if d.Answered {
		s.lastDelay = d.Delay
		s.delaySum += d.Delay
		s.delays++
	}
	s.process = cmp.Or(s.process, p.Process)
}

// forgetOldestName drops the name seen least recently. It returns nothing.
func (t *totals) forgetOldestName() {
	oldest := ""
	for k, s := range t.names {
		if oldest == "" || s.last.Before(t.names[oldest].last) {
			oldest = k
		}
	}
	delete(t.names, oldest)
}

// result says how the lookups of s went: "no answer" before any response,
// "ok" for answers, "no data" for a successful response without any, or
// the response code, such as "NXDOMAIN".
func (s *nameStat) result() string {
	switch {
	case s.responses == 0:
		return "no answer"
	case s.rcode != "NOERROR":
		return s.rcode
	case len(s.addrs)+len(s.cnames) == 0:
		return "no data"
	}
	return "ok"
}

// answerText returns what s resolved to for the Addresses column: the
// addresses, or the alias when there are none ("→ alias"), or "".
func (s *nameStat) answerText() string {
	if len(s.addrs) > 0 {
		return strings.Join(s.addrs, ", ")
	}
	if len(s.cnames) > 0 {
		return "→ " + s.cnames[len(s.cnames)-1]
	}
	return ""
}

// nameColumns lists the DNS view's columns, Process only if processes is
// true: the name and addresses share what the others leave, and the less
// telling columns make way on narrow screens.
func nameColumns(processes bool) []widget.TableColumn {
	cols := []widget.TableColumn{{Title: "Name", Width: 0, Priority: 0}, {Title: "Type", Width: 6, Priority: 3}, {Title: "Addresses", Width: 0, Priority: 0}, {Title: "Result", Width: 9, Priority: 0},
		{Title: "Answer time", Width: 11, Priority: 0}, {Title: "Average", Width: 9, Priority: 3}, {Title: "Queries", Width: 8, Priority: 2}, {Title: "Conns", Width: 6, Priority: 2}}
	if processes {
		cols = append(cols, widget.TableColumn{Title: "Process", Width: 14, Priority: 3})
	}
	return append(cols, widget.TableColumn{Title: "Server", Width: 16, Priority: 4})
}

// refreshNames rebuilds the DNS view's rows from the totals, most recently
// seen first, keeping the highlight on the same name. Conns counts the
// conversations (see countConversation) with an end at one of the name's
// addresses. Failed lookups are coloured as errors. It returns nothing.
func (m *Model) refreshNames() {
	stats := make([]*nameStat, 0, len(m.names))
	for _, s := range m.names {
		stats = append(stats, s)
	}
	slices.SortFunc(stats, func(x, y *nameStat) int {
		return cmp.Or(y.last.Compare(x.last), cmp.Compare(x.key, y.key))
	})
	conns := map[string]int{}
	for _, c := range m.convs {
		for _, end := range []string{c.a, c.b} {
			if host, _, err := net.SplitHostPort(end); err == nil {
				conns[host]++
			}
		}
	}

	selected := ""
	if i := m.nameList.Cursor(); i >= 0 && i < len(m.nameKeys) {
		selected = m.nameKeys[i]
	}
	processes := m.src.HasProcesses()
	keep, cols := widget.FitTable(nameColumns(processes), m.width)
	rows := make([]widget.Row, len(stats))
	m.nameKeys = make([]string, len(stats))
	cursor := 0
	for i, s := range stats {
		n := 0
		for _, a := range s.addrs {
			n += conns[a]
		}
		avg := time.Duration(0)
		if s.delays > 0 {
			avg = s.delaySum / time.Duration(s.delays)
		}
		cells := []string{s.name, s.qtype, s.answerText(), s.result(), msText(s.lastDelay), msText(avg),
			strconv.Itoa(s.queries), strconv.Itoa(n)}
		if processes {
			cells = append(cells, s.process)
		}
		cells = append(cells, s.server)
		class := packet.ClassDNS
		if r := s.result(); r != "ok" && r != "no data" {
			class = packet.ClassICMPError
		}
		rows[i] = widget.Row{Cells: widget.Pick(cells, keep), Class: class, Ports: [2]uint16{53, 53}, Proto: "DNS", Process: s.process}
		m.nameKeys[i] = s.key
		if s.key == selected {
			cursor = i
		}
	}
	m.nameList = m.tableList(m.nameList, cols, rows, cursor)
}

// openNames shows the DNS view. It returns the updated model.
func (m Model) openNames() (tea.Model, tea.Cmd) {
	m.mode = modeNames
	m.refreshNames()
	return m, nil
}

// handleNamesKey applies key press msg to the DNS view: enter shows the
// traffic to and from the highlighted name's addresses (as a display
// filter), the keys every view of totals shares do what tableKey says, and
// movement keys move the highlight. It returns the next model and command.
func (m Model) handleNamesKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m.notice = ""
	if next, cmd, ok := m.tableKey(msg.String()); ok {
		return next, cmd
	}
	if msg.String() == "enter" {
		return m.showName()
	}
	m.nameList.Update(msg)
	return m, nil
}

// nameFilter returns a display filter expression matching traffic to or
// from any of addrs, the first maxFilterHosts of them, or "" if there are
// none.
func nameFilter(addrs []string) string {
	terms := make([]string, 0, len(addrs))
	for _, a := range addrs[:min(len(addrs), maxFilterHosts)] {
		terms = append(terms, "host "+a)
	}
	return strings.Join(terms, " or ")
}

// showName sets the display filter to the traffic of the highlighted
// name's addresses and goes back to the packet list. A name without
// addresses only says so. It returns the updated model.
func (m Model) showName() (tea.Model, tea.Cmd) {
	i := m.nameList.Cursor()
	if i < 0 || i >= len(m.nameKeys) {
		return m, nil
	}
	s := m.names[m.nameKeys[i]]
	if s == nil {
		return m, nil
	}
	expr := nameFilter(s.addrs)
	if expr == "" {
		m.notice, m.noticeErr = "no addresses for "+s.name+" · esc packets", true
		return m, nil
	}
	f, err := m.compileFilter(expr)
	if err != nil || f == nil {
		m.notice, m.noticeErr = "can't filter for "+s.name+" · esc packets", true
		return m, nil
	}
	m.mode = modeNormal
	m.applyFilter(f)
	m.notice, m.noticeErr = fmt.Sprintf("showing %d packets to or from %s · / to change", len(m.shown), s.name), false
	return m, nil
}

// namesHelp returns the DNS view's key help, fitted to the width.
func (m Model) namesHelp() string { return m.tableHelp("show its traffic") }
