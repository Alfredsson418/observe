// The Alerts tab: one list of everything that looks wrong, newest first,
// so problems don't have to be found tab by tab. Alerts come from what the
// other tabs count (hosts, ARP, DNS names, blocklists), so they follow the display
// filter. Enter shows the packets behind the highlighted alert, or, for a
// DNS lookup, its name in the DNS tab.

package ui

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/Alfredsson418/observe/internal/oui"
	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/ui/style"
	"github.com/Alfredsson418/observe/internal/ui/widget"
)

// alertLevel is how serious an alert is.
type alertLevel int

const (
	alertInfo alertLevel = iota // worth knowing
	alertWarn                   // something isn't working
	alertHigh                   // a security problem or a broken network
)

// String names level l for the Level column.
func (l alertLevel) String() string { return [...]string{"info", "warn", "high"}[l] }

// alert is one row of the Alerts tab: how serious it is, when it last
// happened, the host it is about (as shown), what happened, how many times,
// and what enter does: filter the packet list (filter) or show a DNS name
// (dnsKey). key tells alerts apart, to keep the highlight on one.
type alert struct {
	level  alertLevel
	when   time.Time
	host   string
	what   string
	count  int
	filter string
	dnsKey string
	key    string
}

// cleartextKind returns the protocol that carried p's clear-text password
// (from the "[Clear-text password: FTP]" in front of its Info), and false
// if p carries none.
func cleartextKind(p packet.Packet) (string, bool) {
	if p.Problem != packet.ProblemCleartext {
		return "", false
	}
	tag, _, _ := strings.Cut(p.Info, "] ")
	kind := strings.TrimPrefix(tag, "["+packet.ProblemCleartext+": ")
	if kind == tag {
		kind = "?"
	}
	return kind, true
}

// listedStat counts the packets to or from one host on one blocklist:
// the list, the host (a name or an address), how many, the last one's
// time, and the last local program seen talking to it.
type listedStat struct {
	list, host string
	count      int
	last       time.Time
	process    string
}

// listedKey returns the key of list and host in totals.listed.
func listedKey(list, host string) string { return list + " " + host }

// countListed adds packet p to the count of its listed host, if it has
// one (see packet.Packet.Listed). It returns nothing.
func (t *totals) countListed(p packet.Packet) {
	if p.Listed == "" {
		return
	}
	k := listedKey(p.Listed, p.ListedHost)
	s := t.listed[k]
	if s == nil {
		s = &listedStat{list: p.Listed, host: p.ListedHost}
		t.listed[k] = s
	}
	s.count++
	s.last = p.Time
	s.process = cmp.Or(p.Process, s.process)
}

// listLevel returns the alert level of a match on the blocklist called
// list, from its setting: high unless the setting says info or warn.
func (m Model) listLevel(list string) alertLevel {
	for _, b := range m.prefs.Config.Blocklists {
		if strings.EqualFold(b.ListName(), list) {
			switch b.Level {
			case "info":
				return alertInfo
			case "warn":
				return alertWarn
			}
		}
	}
	return alertHigh
}

// alerts returns everything that looks wrong in the totals, newest first
// (then the most serious first):
//   - traffic to or from a host on a blocklist (the list's level, high
//     unless set)
//   - an IP address claimed by more than one MAC address (high)
//   - a password sent to a host in clear text (high)
//   - a host with alertTCPTrouble or more TCP problems and resets (warn)
//   - DNS lookups that fail or get no answer (warn; NXDOMAIN is info,
//     since search domains and blockers cause many)
//   - ARP requests for an address, alertARPAsks or more, nobody answered
//     (info)
//   - a device on the local network first seen alertNewDevice or more
//     after the capture's first packet (info)
func (m Model) alerts() []alert {
	gw := m.gatewayMAC()
	roles := m.roles(gw, m.src.Networks())
	label := func(ip string) string {
		if h := m.hosts[ip]; h != nil && m.hostnames && h.name != "" {
			return h.name
		}
		return ip
	}
	var out []alert
	for ip, h := range m.hosts {
		if len(h.otherMACs) > 0 {
			macs := append(slices.Sorted(func(yield func(string) bool) {
				for mac := range h.otherMACs {
					if !yield(mac) {
						return
					}
				}
			}), h.arpMAC)
			out = append(out, alert{level: alertHigh, when: h.last, host: label(ip), count: len(macs),
				what:   "address claimed by more than one MAC address: " + strings.Join(macs, ", "),
				filter: "arp and host " + ip, key: "dup " + ip})
		}
		for kind, n := range h.cleartext {
			out = append(out, alert{level: alertHigh, when: h.clearLast, host: label(ip), count: n,
				what:   "password sent to it in clear text over " + kind,
				filter: "host " + ip + " and problem clear-text", key: "clear " + kind + " " + ip})
		}
		if h.trouble >= alertTCPTrouble && roles[ip] != roleSelf {
			out = append(out, alert{level: alertWarn, when: h.troubleLast, host: label(ip), count: h.trouble,
				what:   "TCP problems and resets in its connections",
				filter: "host " + ip + " and (problem or tcp[tcpflags] & tcp-rst != 0)", key: "tcp " + ip})
		}
		if roles[ip] == roleLocal && h.first.Sub(m.start) >= alertNewDevice {
			what := "new device on the local network"
			if maker := oui.Maker(cmp.Or(h.arpMAC, h.mac)); maker != "" {
				what += " (" + maker + ")"
			}
			out = append(out, alert{level: alertInfo, when: h.first, host: label(ip), count: 1,
				what: what, filter: "host " + ip, key: "new " + ip})
		}
	}
	for target, q := range m.arp {
		if !q.answered && q.asked >= alertARPAsks {
			out = append(out, alert{level: alertInfo, when: q.last, host: target, count: q.asked,
				what: "ARP requests for it, nobody answers", filter: "arp and host " + target, key: "arp " + target})
		}
	}
	for _, s := range m.listed {
		what := "on blocklist " + s.list
		if s.process != "" {
			what += ", talked to by " + s.process
		}
		out = append(out, alert{level: m.listLevel(s.list), when: s.last, host: s.host, count: s.count,
			what: what, filter: "listed " + s.host, key: "listed " + listedKey(s.list, s.host)})
	}
	waited := time.Unix(m.procsNow, 0).Add(-alertDNSWait)
	for k, s := range m.names {
		result := s.result()
		if result == "ok" || result == "no data" || (result == "no answer" && s.last.After(waited)) {
			continue
		}
		level := alertWarn
		if result == "NXDOMAIN" {
			level = alertInfo
		}
		out = append(out, alert{level: level, when: s.last, host: s.server, count: s.queries,
			what: fmt.Sprintf("DNS lookup of %s (%s): %s", s.name, s.qtype, result), dnsKey: k, key: "dns " + k})
	}
	slices.SortFunc(out, func(a, b alert) int {
		return cmp.Or(b.when.Compare(a.when), cmp.Compare(b.level, a.level), cmp.Compare(a.key, b.key))
	})
	return out
}

// alertColumns lists the Alerts tab's columns: the alert takes what the
// others leave; the count and host make way first on narrow screens.
var alertColumns = []widget.TableColumn{
	{Title: "Level", Width: 6, Priority: 0}, {Title: "When", Width: 9, Priority: 1},
	{Title: "Host", Width: 18, Priority: 2}, {Title: "Alert", Width: 0}, {Title: "Count", Width: 7, Priority: 3},
}

// alertStyle returns the colour of an alert's row at level l, or nil for
// the terminal's normal colour.
func alertStyle(l alertLevel) *lipgloss.Style {
	switch l {
	case alertHigh:
		return &style.AlertHigh
	case alertWarn:
		return &style.AlertWarn
	}
	return nil
}

// refreshAlerts rebuilds the Alerts tab's rows from the totals, keeping the
// highlight on the same alert. It returns nothing.
func (m *Model) refreshAlerts() {
	list := m.alerts()
	m.alertCount = len(list)
	selected := ""
	if i := m.alertList.Cursor(); i >= 0 && i < len(m.alertRows) {
		selected = m.alertRows[i].key
	}
	keep, cols := widget.FitTable(alertColumns, m.width)
	rows := make([]widget.Row, len(list))
	cursor := 0
	for i, a := range list {
		rows[i] = widget.Row{Cells: widget.Pick([]string{
			a.level.String(), a.when.Format("15:04:05"), a.host, a.what, strconv.Itoa(a.count),
		}, keep), Style: alertStyle(a.level)}
		if a.key == selected {
			cursor = i
		}
	}
	m.alertRows = list
	m.alertList = m.tableList(m.alertList, cols, rows, cursor)
}

// openAlerts shows the Alerts tab. It returns the updated model.
func (m Model) openAlerts() (tea.Model, tea.Cmd) {
	m.mode = modeAlerts
	m.refreshAlerts()
	return m, nil
}

// handleAlertsKey applies key press msg to the Alerts tab: enter shows
// what is behind the highlighted alert, the keys every view of totals
// shares do what tableKey says, and movement keys move the highlight. It
// returns the next model and command.
func (m Model) handleAlertsKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m.notice = ""
	if next, cmd, ok := m.tableKey(msg.String()); ok {
		return next, cmd
	}
	if msg.String() == "enter" {
		return m.showAlert()
	}
	m.alertList.Update(msg)
	return m, nil
}

// showAlert shows what is behind the highlighted alert: its packets in the
// list (as a display filter), or, for a DNS lookup, its name in the DNS
// tab. It returns the next model and command.
func (m Model) showAlert() (tea.Model, tea.Cmd) {
	i := m.alertList.Cursor()
	if i < 0 || i >= len(m.alertRows) {
		return m, nil
	}
	a := m.alertRows[i]
	if a.dnsKey != "" {
		next, cmd := m.openNames()
		names := next.(Model)
		if j := slices.Index(names.nameKeys, a.dnsKey); j >= 0 {
			names.nameList.SetCursor(j)
		}
		return names, cmd
	}
	return m.showFilter(a.filter, a.host)
}

// alertsHelp returns the Alerts tab's key help, fitted to the width.
func (m Model) alertsHelp() string { return m.tableHelp("show its packets") }
