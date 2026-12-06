// The host popup on the Map tab: enter (or a second click) on a host opens
// it over the map. It shows what the host is, the ports it listens on (from
// the last port scan, and those seen accepting connections), and what to do
// next: show its traffic or one port's, scan it, or find it in the
// conversations graph. ↑/↓ pick a row, enter runs it, esc closes.

package ui

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"

	"github.com/Alfredsson418/observe/internal/scan"
	"github.com/Alfredsson418/observe/internal/ui/style"
	"github.com/Alfredsson418/observe/internal/ui/widget"
)

// What a row of the host popup does when run.
const (
	hostShowAll   = iota // show the host's traffic
	hostShowPort         // show the host's traffic on one port
	hostOpenHost         // open the popup of a remote host (on the internet node)
	hostScan             // open the scan popup for the host
	hostStopScan         // stop the running scan
	hostInGraph          // show the host in the conversations graph
	hostTrace            // trace the route to the host (picked twice: the first time warns)
	hostStopTrace        // stop the running trace route
	hostClose            // close the popup
)

// hostRow is a row of the host popup that can be picked: what it does, its
// text, and what it does it to (a port and transport, or an address).
type hostRow struct {
	do        int
	text      string
	port      uint16
	transport string // "TCP" or "UDP"
	ip        string
}

// openPort is a port the picked host listens on: from a scan (with its
// state) or seen accepting connections in the traffic, or both.
type openPort struct {
	port      uint16
	transport string
	state     string // "open", "open|filtered", or "" if only seen
	seen      bool   // a connection to it was seen in the traffic
	name      string // what the traffic called it, e.g. "SSH"; "" if unknown
	banner    string // the first line the scan read from it; "" if none
}

// hostPorts returns the ports host ip listens on, by port then transport:
// those its last scan found open (not open|filtered, which says too little
// to list) and those seen accepting connections in the traffic.
func (m Model) hostPorts(ip string) []openPort {
	byKey := map[string]*openPort{}
	at := func(transport string, port uint16) *openPort {
		k := fmt.Sprintf("%s %d", transport, port)
		if byKey[k] == nil {
			byKey[k] = &openPort{port: port, transport: transport}
		}
		return byKey[k]
	}
	if r := m.scans[ip]; r != nil {
		for _, res := range r.open {
			if res.State == scan.Open {
				p := at(res.Transport, res.Port)
				p.state, p.banner = res.State.String(), res.Banner
			}
		}
	}
	for _, s := range m.netmap.offered[ip] {
		p := at(s.transport, s.port)
		p.seen, p.name = true, s.name
	}
	out := make([]openPort, 0, len(byKey))
	for _, p := range byKey {
		out = append(out, *p)
	}
	slices.SortFunc(out, func(a, b openPort) int {
		return cmp.Or(cmp.Compare(a.port, b.port), cmp.Compare(a.transport, b.transport))
	})
	return out
}

// hostPopupNode returns the map node the host popup is about, and false if
// it is no longer on the map. A remote host folded into the internet node
// has no node of its own, so it gets one made up for it.
func (m Model) hostPopupNode() (mapNode, bool) {
	for _, n := range m.netmap.nodes {
		if n.key == m.hostKey {
			return n, true
		}
	}
	for _, n := range m.netmap.nodes {
		for _, h := range n.remote {
			if h.ip == m.hostKey {
				return mapNode{key: h.ip, role: roleRemote, host: h, bytes: h.sent + h.recv}, true
			}
		}
	}
	return mapNode{}, false
}

// hostRows returns the rows of the host popup that can be picked, in
// order: for a host, one per open port and then its actions; for the
// internet, one per busiest remote host and then its actions.
func (m Model) hostRows() []hostRow {
	node, ok := m.hostPopupNode()
	if !ok {
		return []hostRow{{do: hostClose, text: "Close"}}
	}
	var rows []hostRow
	if node.key == routeGapKey {
		for i, h := range node.remote {
			label := h.ip
			if h.name != "" {
				label = h.name + " " + h.ip
			}
			rows = append(rows, hostRow{do: hostOpenHost, ip: h.ip, text: fmt.Sprintf("hop %-3d %s", node.hops[i], label)})
		}
		return append(rows, hostRow{do: hostClose, text: "Close"})
	}
	if node.host == nil {
		for _, h := range node.remote[:min(len(node.remote), hostPopupRemote)] {
			label := h.ip
			if h.name != "" {
				label = h.name + " " + h.ip
			}
			rows = append(rows, hostRow{do: hostOpenHost, ip: h.ip,
				text: fmt.Sprintf("%-9s %s", humanBytes(h.sent+h.recv), label)})
		}
		if m.netmap.gateway != "" {
			rows = append(rows, hostRow{do: hostShowAll, text: "Show all traffic through the gateway"})
		}
		return append(rows, hostRow{do: hostClose, text: "Close"})
	}
	for _, p := range m.hostPorts(node.host.ip) {
		state := p.state
		if state == "" {
			state = "seen"
		} else if p.seen {
			state += ", seen"
		}
		about := strings.TrimSpace(p.name + " " + p.banner)
		rows = append(rows, hostRow{do: hostShowPort, port: p.port, transport: p.transport,
			text: fmt.Sprintf("%-10s %-12s %s", fmt.Sprintf("%d/%s", p.port, strings.ToLower(p.transport)), state, runewidth.Truncate(about, hostPortAbout, "…"))})
	}
	rows = append(rows, hostRow{do: hostShowAll, text: "Show its traffic"})
	if r := m.scans[node.host.ip]; r.running() {
		rows = append(rows, hostRow{do: hostStopScan, text: "Stop the scan"})
	} else {
		rows = append(rows, hostRow{do: hostScan, text: "Scan its ports…"})
	}
	switch {
	case node.role == roleSelf: // nothing to trace
	case m.tracing.running() && m.tracing.host == node.host.ip:
		rows = append(rows, hostRow{do: hostStopTrace, text: "Stop the trace route"})
	case m.traceArmed == node.host.ip:
		rows = append(rows, hostRow{do: hostTrace, text: "Start the trace route (sends packets)"})
	default:
		rows = append(rows, hostRow{do: hostTrace, text: "Trace the route to it…"})
	}
	return append(rows, hostRow{do: hostInGraph, text: "Show it in the conversations graph"},
		hostRow{do: hostClose, text: "Close"})
}

// openHost opens the host popup for the picked map node, with its first
// row picked. It returns the updated model.
func (m Model) openHost() (tea.Model, tea.Cmd) {
	i := m.mapPicked()
	if i < 0 {
		return m, nil
	}
	m.hostKey, m.hostCursor, m.hostBack, m.traceArmed = m.netmap.nodes[i].key, 0, "", ""
	m.under, m.mode = modeMap, modeHost
	return m, nil
}

// handleHostKey applies key press msg to the host popup: esc closes it, or
// goes back to the internet node's list it was opened from; ↑/↓ (k/j) and home/end (g/G) pick a row, and enter runs it. Keys every
// screen has (q, ctrl+c) work as on the map. It returns the next model and
// command.
func (m Model) handleHostKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	n := len(m.hostRows())
	switch msg.String() {
	case "esc":
		m.traceArmed = ""
		if m.hostBack != "" {
			m.hostKey, m.hostCursor, m.hostBack = m.hostBack, m.hostBackCursor, ""
			return m, nil
		}
		m.leaveOverlay()
	case "up", "k":
		m.hostCursor = max(m.hostCursor-1, 0)
	case "down", "j":
		m.hostCursor = min(m.hostCursor+1, n-1)
	case "home", "g":
		m.hostCursor = 0
	case "end", "G":
		m.hostCursor = n - 1
	case "enter", " ":
		return m.runHostRow()
	case "q":
		m.leaveOverlay()
		return m.leave(quit)
	}
	return m, nil
}

// runHostRow runs the picked row of the host popup. It returns the next
// model and command.
func (m Model) runHostRow() (tea.Model, tea.Cmd) {
	rows := m.hostRows()
	row := rows[clamp(m.hostCursor, 0, len(rows)-1)]
	node, ok := m.hostPopupNode()
	switch {
	case ok && row.do == hostOpenHost:
		m.hostBack, m.hostBackCursor = m.hostKey, m.hostCursor
		m.hostKey, m.hostCursor = row.ip, 0
		return m, nil
	case ok && row.do == hostTrace && m.traceArmed != node.host.ip:
		m.traceArmed = node.host.ip // say what it sends first; picked again, it starts
		return m, nil
	case ok && row.do == hostTrace:
		return m.startTrace(node.host.ip), nil // the popup stays open and fills in
	case ok && row.do == hostStopTrace:
		m.stopTrace()
		return m, nil
	}
	m.leaveOverlay()
	if !ok {
		return m, nil
	}
	switch row.do {
	case hostShowAll:
		if node.host == nil {
			return m.showFilter("ether host "+m.netmap.gateway, "traffic through the gateway")
		}
		return m.showFilter("host "+node.host.ip, m.mapLabel(node))
	case hostShowPort:
		return m.showFilter(fmt.Sprintf("host %s and %s port %d", node.host.ip, strings.ToLower(row.transport), row.port),
			fmt.Sprintf("%s %d/%s", m.mapLabel(node), row.port, strings.ToLower(row.transport)))
	case hostScan:
		return m.openScanFor(node.host.ip)
	case hostStopScan:
		m.stopScan()
		m.notice, m.noticeErr = "scan stopped · p scan again", false
	case hostInGraph:
		m.graphOn, m.graphPlot.Pick = true, node.host.ip
		return m.openConversations()
	}
	return m, nil
}

// showFilter sets the display filter to expr and goes back to the packet
// list, saying how many packets of what it shows; or, if expr doesn't
// compile, says it can't. It returns the updated model.
func (m Model) showFilter(expr, what string) (tea.Model, tea.Cmd) {
	f, err := m.compileFilter(expr)
	if err != nil || f == nil {
		m.notice, m.noticeErr = "can't filter for "+what+" · esc packets", true
		return m, nil
	}
	m.mode = modeNormal
	m.applyFilter(f)
	m.notice, m.noticeErr = fmt.Sprintf("showing %d packets of %s · / to change", len(m.shown), what), false
	return m, nil
}

// hostView returns the host popup and, for each of its lines, the index
// of the row (see hostRows) on it, or -1: the title, what the host is,
// its open ports, its last trace route, its actions, the warning before a
// trace route starts and the key help, scrolled to keep the picked row in
// view when the screen is short.
func (m Model) hostView() (string, []int) {
	node, ok := m.hostPopupNode()
	rows := m.hostRows()
	var head []string
	if !ok {
		head = []string{style.PopupTitle.Render("Host"), style.Dim.Render("no longer on the map")}
	} else {
		head = m.hostAbout(node)
	}
	body, rowOf := []string{}, []int{}
	line := func(text string, row int) {
		body, rowOf = append(body, text), append(rowOf, row)
	}
	cursorLine := 0
	heading := ""
	for i, r := range rows {
		want := "Actions"
		switch r.do {
		case hostShowPort:
			want = "Open ports"
		case hostOpenHost:
			want = "Busiest remote hosts"
			if ok && node.key == routeGapKey {
				want = "Routers"
			}
		}
		if want != heading {
			if want == "Actions" && ok && node.host != nil {
				if route := m.traceLines(node.host.ip); route != nil {
					line("", -1)
					line(style.PopupHeader.Render("Route"), -1)
					line(style.Dim.Render(route[0]), -1)
					for _, l := range route[1:] {
						line("  "+l, -1)
					}
				}
			}
			line("", -1)
			line(style.PopupHeader.Render(want), -1)
			heading = want
		}
		mark := "  "
		if i == m.hostCursor {
			mark, cursorLine = style.PopupCursor.Render("▸ "), len(body)
		}
		line(mark+r.text, i)
	}
	foot := []string{"", style.Dim.Render("enter run · ↑/↓ move · esc close")}
	if m.hostBack != "" {
		foot[1] = style.Dim.Render("enter run · ↑/↓ move · esc back")
	}
	if ok && node.host != nil && m.traceArmed == node.host.ip {
		foot = append([]string{"", style.Warn.Render(scanWarning),
			style.Dim.Render("Sends UDP probes to it and the routers on the way: enter again to start.")}, foot...)
	}
	room := len(body)
	if m.height > 0 {
		room = max(m.height-2-2-len(head)-len(foot), 3) // the box's border, then the foot
	}
	start := widget.ScrollStart(len(body), cursorLine, room)
	window := widget.ScrollLines(body, cursorLine, room)
	lines := slices.Concat(head, window, foot)
	rowAt := make([]int, len(lines))
	for i := range rowAt {
		rowAt[i] = -1
		if j := i - len(head); j >= 0 && j < len(window) {
			rowAt[i] = rowOf[start+j]
			if (j == 0 && start > 0) || (j == len(window)-1 && start+len(window) < len(body)) {
				rowAt[i] = -1 // a "more" marker
			}
		}
	}
	return style.PopupBox.Render(strings.Join(lines, "\n")), rowAt
}

// hostAbout returns the top of the host popup for node: its name as the
// title, then its address, MAC address and role, traffic and warnings, and
// how its last scan went.
func (m Model) hostAbout(node mapNode) []string {
	lines := []string{style.PopupTitle.Render(m.mapLabel(node))}
	if node.host == nil {
		switch node.key {
		case internetKey:
			lines = append(lines, fmt.Sprintf("%s with %s", humanBytes(node.bytes), plural(len(node.remote), "remote host")))
		case routeGapKey:
			lines = append(lines, fmt.Sprintf("hops %d to %d on the route to %s", node.hops[0], node.hops[len(node.hops)-1], m.lastTrace))
		default:
			lines = append(lines, "MAC "+m.netmap.gateway, style.Dim.Render("no address claimed in ARP yet"))
		}
		return lines
	}
	h := node.host
	var about []string
	if m.mapLabel(node) != h.ip {
		about = append(about, h.ip)
	}
	if mac := cmp.Or(h.arpMAC, h.mac); mac != "" && node.role != roleRemote {
		about = append(about, "MAC "+macText(mac))
	}
	if len(about) > 0 {
		lines = append(lines, strings.Join(about, " · "))
	}
	about = []string{node.role.String(), "sent " + humanBytes(h.sent), "received " + humanBytes(h.recv)}
	if hops := hopsText(h); hops != "" && node.role == roleRemote {
		about = append(about, hops)
	}
	lines = append(lines, style.Dim.Render(strings.Join(about, " · ")))
	for _, warn := range m.mapWarnings(h) {
		lines = append(lines, style.Bad.Render("! "+warn))
	}
	switch r := m.scans[h.ip]; {
	case r == nil:
		lines = append(lines, style.Dim.Render("not scanned yet: open ports are those seen in use"))
	case r.running():
		lines = append(lines, style.Live.Render(fmt.Sprintf("scanning %d/%d · %d open", r.done, r.total, len(r.open))))
	default:
		lines = append(lines, style.Dim.Render(fmt.Sprintf("scanned %s ago: %d closed, %d filtered, %d UDP open|filtered",
			durationText(time.Since(r.ended).Round(time.Second)), r.closed, r.filtered, len(r.open)-countOpen(r.open))))
	}
	return lines
}

// countOpen returns how many of results are open, as opposed to
// open|filtered.
func countOpen(results []scan.Result) int {
	n := 0
	for _, r := range results {
		if r.State == scan.Open {
			n++
		}
	}
	return n
}

// clickHost applies a click on column x of line y of the screen to the
// host popup: on a row it picks it, and on the row already picked it runs
// it; outside the popup it closes it. It returns the next model and
// command.
func (m Model) clickHost(x, y int) (tea.Model, tea.Cmd) {
	box, rowAt := m.hostView()
	top, left := widget.BoxOrigin(box, m.height, m.width)
	if x < left || x >= left+lipgloss.Width(box) || y < top || y >= top+lipgloss.Height(box) {
		m.leaveOverlay()
		return m, nil
	}
	line := y - top - 1 // under the border
	if line < 0 || line >= len(rowAt) || rowAt[line] < 0 {
		return m, nil
	}
	if rowAt[line] == m.hostCursor {
		return m.runHostRow()
	}
	m.hostCursor = rowAt[line]
	return m, nil
}
