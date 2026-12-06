// The Map tab: the local network as a map. This machine and the other hosts
// on the link sit around the gateway, and everything beyond the gateway is
// one "internet" node. ↑/↓ pick a node; a panel shows what it is, the
// services it offers and uses, and warnings (an address claimed by two
// machines, ARP requests nobody answered). Enter shows its traffic.

package ui

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/mattn/go-runewidth"

	"github.com/Alfredsson418/observe/internal/ui/style"
	"github.com/Alfredsson418/observe/internal/ui/widget"
)

// internetKey is the key of the map node that stands for every remote
// host.
const internetKey = "internet"

// mapNode is one node of the network map: a host on the local link (key
// is its IP address), the gateway when only its MAC address is known (key
// "mac " and the address), or the internet.
type mapNode struct {
	key    string
	role   netRole
	host   *hostStat // nil for the internet and a gateway known only by MAC
	bytes  int
	remote []*hostStat // for the internet: the remote hosts, busiest first
}

// netMap is the network map as last built: its nodes (this machine, the
// gateway, then local hosts busiest first, then the internet), the links
// between them, their places, the gateway's MAC address, the services each
// host offers and uses, and how many local hosts didn't fit.
type netMap struct {
	nodes   []mapNode
	links   [][2]int
	pos     []widget.Point
	gateway string
	offered map[string]map[string]*service
	used    map[string]map[string]*service
	hidden  int
	noMACs  bool // no host was seen with a MAC address: the capture has no Ethernet
}

// mapPanelWidth returns the width of the panel at the right of the map on
// a screen width cells wide, or 0 when the screen is too narrow and the
// panel goes under the map instead.
func mapPanelWidth(width int) int {
	if width < mapSidePanelMin {
		return 0
	}
	return min(mapPanelMax, width/3)
}

// mapArea returns the size of the map's drawing in cells, leaving room for
// the panel at its side or under it.
func (m Model) mapArea() (w, h int) {
	h = max(m.height-3, 4)
	if pw := mapPanelWidth(m.width); pw > 0 {
		return max(m.width-pw-1, 10), h
	}
	return max(m.width, 10), max(h-mapPanelLines, 3)
}

// refreshMap rebuilds the network map from the totals: each host's role,
// the nodes that fit (at most maxGraphNodes, the quietest local hosts left
// out first), the links (every local host to the gateway, the gateway to
// the internet, and hosts that talked directly), their places (kept steady
// as in the conversations graph), and the services. The picked node stays
// picked while it is shown; otherwise this machine, or the first node, is.
// It returns nothing.
func (m *Model) refreshMap() {
	gw := m.gatewayMAC()
	roles := m.roles(gw)
	nm := netMap{gateway: gw, noMACs: true}
	self := map[string]bool{}
	var locals []mapNode
	internet := mapNode{key: internetKey, role: roleRemote}
	gatewayFound := false
	for ip, h := range m.hosts {
		if h.mac != "" || h.arpMAC != "" {
			nm.noMACs = false
		}
		n := mapNode{key: ip, role: roles[ip], host: h, bytes: h.sent + h.recv}
		switch n.role {
		case roleRemote:
			internet.remote = append(internet.remote, h)
			internet.bytes += n.bytes
			continue
		case roleSelf:
			self[ip] = true
		case roleGateway:
			gatewayFound = true
		}
		locals = append(locals, n)
	}
	if gw != "" && !gatewayFound {
		locals = append(locals, mapNode{key: "mac " + gw, role: roleGateway})
	}
	slices.SortFunc(locals, func(a, b mapNode) int {
		return cmp.Or(cmp.Compare(b.role, a.role), cmp.Compare(b.bytes, a.bytes), cmp.Compare(a.key, b.key))
	})
	slices.SortFunc(internet.remote, func(a, b *hostStat) int {
		return cmp.Or(cmp.Compare(b.sent+b.recv, a.sent+a.recv), cmp.Compare(a.ip, b.ip))
	})

	w, h := m.mapArea()
	room := max(3, w*h/(graphLabelWidth(w)*graphLabelRoom))
	keep := min(len(locals), maxGraphNodes, room)
	nm.nodes, nm.hidden = locals[:keep], len(locals)-keep
	if len(internet.remote) > 0 {
		nm.nodes = append(nm.nodes, internet)
	}
	index := map[string]int{}
	for i, n := range nm.nodes {
		index[n.key] = i
	}
	nodeOf := func(ip string) (int, bool) {
		if roles[ip] == roleRemote {
			i, ok := index[internetKey]
			return i, ok
		}
		i, ok := index[ip]
		return i, ok
	}

	gwNode := slices.IndexFunc(nm.nodes, func(n mapNode) bool { return n.role == roleGateway })
	linked := map[[2]int]bool{}
	link := func(a, b int) {
		if a == b || a < 0 || b < 0 {
			return
		}
		l := [2]int{min(a, b), max(a, b)}
		if !linked[l] {
			linked[l] = true
			nm.links = append(nm.links, l)
		}
	}
	for i, n := range nm.nodes {
		switch {
		case gwNode >= 0 && n.key == internetKey:
			link(gwNode, i)
		case gwNode >= 0:
			link(gwNode, i) // on the same link as the gateway
		}
	}
	for _, c := range m.convs {
		a, okA := machineIP(c.a)
		b, okB := machineIP(c.b)
		if !okA || !okB {
			continue
		}
		i, okI := nodeOf(a)
		j, okJ := nodeOf(b)
		if !okI || !okJ {
			continue
		}
		if gwNode >= 0 && (nm.nodes[i].key == internetKey || nm.nodes[j].key == internetKey) {
			continue // the internet is reached through the gateway, linked above
		}
		link(i, j)
	}
	nm.offered, nm.used = m.services(self)

	prev := map[int]widget.Point{}
	for i, n := range nm.nodes {
		if p, ok := m.mapPos[n.key]; ok {
			prev[i] = p
		}
	}
	var shape strings.Builder
	fmt.Fprintf(&shape, "%dx%d", w, h)
	for _, n := range nm.nodes {
		shape.WriteString(" " + n.key)
	}
	for _, l := range nm.links {
		fmt.Fprintf(&shape, " %d-%d", l[0], l[1])
	}
	if shape.String() == m.mapShape && len(prev) == len(nm.nodes) {
		nm.pos = make([]widget.Point, len(nm.nodes))
		for i := range nm.nodes {
			nm.pos[i] = prev[i]
		}
	} else {
		nm.pos = widget.Layout(len(nm.nodes), nm.links, float64(w)/float64(2*max(h, 1)), prev)
		m.mapShape = shape.String()
	}
	m.mapPos = make(map[string]widget.Point, len(nm.nodes))
	for i, n := range nm.nodes {
		m.mapPos[n.key] = nm.pos[i]
	}
	if _, ok := index[m.mapPick]; !ok {
		m.mapPick = ""
		if len(nm.nodes) > 0 {
			m.mapPick = nm.nodes[0].key // this machine when known: roles sort first
		}
	}
	m.netmap = nm
}

// mapLabel returns node n's label on the map: "internet", the gateway by MAC address when that is all that is known, and
// otherwise the host's name when host names are on and one is known, or
// its address.
func (m Model) mapLabel(n mapNode) string {
	switch {
	case n.key == internetKey:
		return "internet"
	case n.host == nil:
		return "gateway " + strings.TrimPrefix(n.key, "mac ")
	case m.hostnames && n.host.name != "":
		return n.host.name
	}
	return n.host.ip
}

// mapPicked returns the index of the picked node, or -1 if there is none.
func (m Model) mapPicked() int {
	return slices.IndexFunc(m.netmap.nodes, func(n mapNode) bool { return n.key == m.mapPick })
}

// mapView returns the Map tab as the lines between the title and the
// status line: the map, with the panel about the picked node at its right
// (or under it on narrow screens). Links of the picked node are drawn in
// the normal colour, the rest dimmed; this machine is green and the
// gateway yellow.
func (m Model) mapView() string {
	w, h := m.mapArea()
	c := widget.NewCanvas(w, h)
	nm := m.netmap
	if len(nm.nodes) == 0 {
		msg := "no hosts yet"
		c.Text((w-runewidth.StringWidth(msg))/2, h/2, msg, c.AddStyle(style.Dim))
		return m.withPanel(c.View(), w, h)
	}
	labelW := graphLabelWidth(w)
	margin := min(labelW/2, w/4)
	places := make([][2]int, len(nm.nodes))
	for i, p := range nm.pos {
		places[i] = [2]int{margin + int(p.X*float64(max(w-1-2*margin, 0))+0.5), int(p.Y*float64(h-1) + 0.5)}
	}
	picked := m.mapPicked()
	dim := c.AddStyle(style.ListRule)
	for pass := range 2 { // the picked node's links last, so they show on top
		for _, l := range nm.links {
			mine := l[0] == picked || l[1] == picked
			if mine != (pass == 1) {
				continue
			}
			st := dim
			if mine {
				st = -1
			}
			a, b := places[l[0]], places[l[1]]
			c.Line(a[0]*2+1, a[1]*4+2, b[0]*2+1, b[1]*4+2, st)
		}
	}
	styles := map[netRole]int{roleSelf: c.AddStyle(style.Live), roleGateway: c.AddStyle(style.Warn),
		roleLocal: c.AddStyle(style.ListHeader), roleRemote: c.AddStyle(style.ListHeader)}
	pick := c.AddStyle(style.SelectedFocused)
	order := make([]int, 0, len(nm.nodes))
	for i := range nm.nodes {
		if i != picked {
			order = append(order, i)
		}
	}
	if picked >= 0 {
		order = append(order, picked)
	}
	for _, i := range order {
		label := " " + runewidth.Truncate(m.mapLabel(nm.nodes[i]), labelW, "…") + " "
		lw := runewidth.StringWidth(label)
		x, y := freeSpot(c, places[i][0]-lw/2, places[i][1], lw)
		st := styles[nm.nodes[i].role]
		if i == picked {
			st = pick
		}
		c.Text(x, y, label, st)
	}
	return m.withPanel(c.View(), w, h)
}

// withPanel returns drawing, the map's h lines w cells wide, with the
// panel about the picked node beside it, or under it when the screen is
// too narrow for that.
func (m Model) withPanel(drawing string, w, h int) string {
	pw := mapPanelWidth(m.width)
	if pw == 0 {
		lines := m.mapPanel(m.width, mapPanelLines)
		return drawing + "\n" + strings.Join(lines, "\n")
	}
	lines := m.mapPanel(pw, h)
	rows := strings.Split(drawing, "\n")
	for i := range rows {
		rows[i] += style.ListRule.Render("│")
		if i < len(lines) {
			rows[i] += lines[i]
		}
	}
	return strings.Join(rows, "\n")
}

// mapPanel returns the panel about the picked node as at most n lines,
// each cut to width cells: what it is, its addresses and traffic, the
// services it offers and uses (or, for the internet, its busiest hosts),
// and warnings.
func (m Model) mapPanel(width, n int) []string {
	var lines []string
	add := func(st func(...string) string, format string, args ...any) {
		lines = append(lines, ansi.Truncate(st(fmt.Sprintf(format, args...)), width, "…"))
	}
	head, dim, bad := style.ListHeader.Render, style.Dim.Render, style.Bad.Render
	i := m.mapPicked()
	if i < 0 {
		add(dim, " %d/%d · ↑/↓ pick a host", 0, len(m.netmap.nodes))
		return lines
	}
	node := m.netmap.nodes[i]
	add(head, " %s", m.mapLabel(node))
	add(dim, " %d/%d · %s", i+1, len(m.netmap.nodes), node.role)

	switch {
	case node.key == internetKey:
		add(plain, " %s with %s", humanBytes(node.bytes), plural(len(node.remote), "remote host"))
		if m.netmap.gateway != "" {
			add(dim, " reached through %s", m.netmap.gateway)
		}
		add(head, " Busiest")
		for _, h := range node.remote[:min(len(node.remote), n)] {
			label := h.ip
			if h.name != "" {
				label = h.name + " " + h.ip
			}
			add(plain, "  %s  %s", humanBytes(h.sent+h.recv), label)
		}
	case node.host == nil:
		add(plain, " MAC %s", m.netmap.gateway)
		add(dim, " no address claimed in ARP yet")
	default:
		h := node.host
		if m.hostnames && h.name != "" {
			add(plain, " %s", h.ip)
		}
		if mac := cmp.Or(h.arpMAC, h.mac); mac != "" && node.role != roleRemote {
			add(plain, " MAC %s", mac)
		}
		add(plain, " sent %s · received %s", humanBytes(h.sent), humanBytes(h.recv))
		for _, warn := range m.mapWarnings(h) {
			add(bad, " ! %s", warn)
		}
		m.serviceLines(add, "Services", m.netmap.offered[h.ip], true)
		m.serviceLines(add, "Uses", m.netmap.used[h.ip], false)
	}
	if m.netmap.hidden > 0 {
		add(dim, " %d quieter local hosts not shown", m.netmap.hidden)
	}
	if m.netmap.noMACs {
		add(dim, " no Ethernet addresses here: hosts are")
		add(dim, " placed by address only")
	}
	return lines[:min(len(lines), n)]
}

// serviceLines adds the lines about services to the panel through add: a
// heading title, then one line per service, the most used first. offered
// says they are the host's own (with clients and program) rather than ones
// it used (with how often).
func (m Model) serviceLines(add func(func(...string) string, string, ...any), title string, services map[string]*service, offered bool) {
	if len(services) == 0 {
		return
	}
	add(style.ListHeader.Render, " %s (%d)", title, len(services))
	for _, s := range sortedServices(services) {
		if !offered {
			add(plain, "  %-18s ×%d", s.text(), s.conns)
			continue
		}
		who := plural(len(s.clients), "client")
		if s.process != "" {
			who = s.process + " · " + who
		}
		add(plain, "  %-18s %s · %s ago", s.text(), who, durationText(m.mapNow().Sub(s.last).Truncate(time.Second)))
	}
}

// plain returns the text in s joined, unstyled: the panel's style for
// ordinary lines.
func plain(s ...string) string { return strings.Join(s, "") }

// mapNow returns the map's clock: the newest packet's time, moved on by
// wall time in a live capture (see advanceClock).
func (m Model) mapNow() time.Time { return time.Unix(m.procsNow, 0) }

// mapWarnings returns what looks wrong about host h: its address claimed
// in ARP by more than one MAC address, and addresses it asked for in ARP
// that no one answered.
func (m Model) mapWarnings(h *hostStat) []string {
	var out []string
	if len(h.otherMACs) > 0 {
		others := slices.Sorted(func(yield func(string) bool) {
			for mac := range h.otherMACs {
				if !yield(mac) {
					return
				}
			}
		})
		out = append(out, "address also claimed by "+strings.Join(others, ", "))
	}
	for _, target := range slices.Sorted(func(yield func(string) bool) {
		for ip := range m.arp {
			if !yield(ip) {
				return
			}
		}
	}) {
		if q := m.arp[target]; !q.answered && q.askers[h.ip] {
			out = append(out, fmt.Sprintf("asked who has %s %s, no answer", target, plural(q.asked, "time")))
		}
	}
	return out
}

// openMap shows the Map tab. It returns the updated model.
func (m Model) openMap() (tea.Model, tea.Cmd) {
	m.mode = modeMap
	m.refreshMap()
	return m, nil
}

// handleMapKey applies key press msg to the Map tab: the keys every view
// of totals shares do what tableKey says; ↑/↓ (k/j) pick the next or
// previous node, home/end (g/G) the first or last; enter shows the picked
// node's traffic. It returns the next model and command.
func (m Model) handleMapKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m.notice = ""
	if next, cmd, ok := m.tableKey(msg.String()); ok {
		return next, cmd
	}
	n := len(m.netmap.nodes)
	if n == 0 {
		return m, nil
	}
	i := max(m.mapPicked(), 0)
	switch msg.String() {
	case "up", "k":
		i--
	case "down", "j":
		i++
	case "home", "g":
		i = 0
	case "end", "G":
		i = n - 1
	case "enter":
		return m.showMapNode()
	}
	m.mapPick = m.netmap.nodes[clamp(i, 0, n-1)].key
	return m, nil
}

// showMapNode sets the display filter to the picked node's traffic: a
// host's address, or for the internet (and a gateway known only by MAC)
// everything through the gateway's MAC address. It goes back to the packet
// list, or says why it can't. It returns the updated model.
func (m Model) showMapNode() (tea.Model, tea.Cmd) {
	i := m.mapPicked()
	if i < 0 {
		return m, nil
	}
	node := m.netmap.nodes[i]
	expr := ""
	switch {
	case node.host != nil:
		expr = "host " + node.host.ip
	case m.netmap.gateway != "":
		expr = "ether host " + m.netmap.gateway
	}
	f, err := m.compileFilter(expr)
	if expr == "" || err != nil || f == nil {
		m.notice, m.noticeErr = "can't filter for "+m.mapLabel(node)+" · esc packets", true
		return m, nil
	}
	m.mode = modeNormal
	m.applyFilter(f)
	m.notice, m.noticeErr = fmt.Sprintf("showing %d packets of %s · / to change", len(m.shown), m.mapLabel(node)), false
	return m, nil
}

// mapHelp returns the Map tab's key help, fitted to the width.
func (m Model) mapHelp() string { return m.tableHelp("show its traffic") }
