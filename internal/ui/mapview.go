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

// routeGapKey is the key of the map node that stands for the routers in
// the middle of a long trace route.
const routeGapKey = "route gap"

// mapNode is one node of the network map: a host on the local link (key
// is its IP address), the gateway when only its MAC address is known (key
// "mac " and the address), or the internet.
type mapNode struct {
	key    string
	role   netRole
	host   *hostStat // nil for the internet and a gateway known only by MAC
	bytes  int
	remote []*hostStat // for the internet: the remote hosts, busiest first; for a route's gap: its routers
	hop    int         // its hop on the last trace route (a gap's first); 0 if it isn't on it
	hops   []int       // for a route's gap: the hop of each of its routers
}

// netMap is the network map as last built: its nodes (this machine, the
// gateway, then local hosts busiest first, then the internet), the links
// between them, their places, the gateway's MAC address, the services each
// host offers and uses, and how many local hosts didn't fit.
type netMap struct {
	nodes    []mapNode
	links    [][2]int
	external []bool // per link: traffic leaves the local network over it
	frames   []mapFrame
	pos      []widget.Point
	gateway  string
	offered  map[string]map[string]*service
	used     map[string]map[string]*service
	hidden   int
	noMACs   bool // no host was seen with a MAC address: the capture has no Ethernet
}

// mapFrame is a frame drawn around a zone of the map: its top left cell,
// size in cells, and title.
type mapFrame struct {
	x, y, w, h int
	title      string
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

// refreshMap rebuilds the network map from the totals. Each host gets its
// role; the local hosts that fit (at most maxGraphNodes, the quietest left
// out first) go in the local network's zone, the busiest remote hosts
// (mapRemoteNodes) in the internet's zone, with the rest folded into one
// "internet" node, and the gateway is pinned on the edge between them. The
// links join every local host to the gateway, the gateway to the remote
// nodes, and hosts that talked directly; a link is external when traffic
// leaves the local network over it. The last trace route is drawn as a
// chain from the gateway through its routers to its target (see
// mapRoute). Places are kept steady as in the conversations graph, and the
// picked node stays picked while it is shown. It returns nothing.
func (m *Model) refreshMap() {
	gw := m.gatewayMAC()
	roles := m.roles(gw, m.src.Networks())
	nm := netMap{gateway: gw, noMACs: true}
	self := map[string]bool{}
	var locals, remotes []mapNode
	gatewayFound := false
	for ip, h := range m.hosts {
		if h.mac != "" || h.arpMAC != "" {
			nm.noMACs = false
		}
		n := mapNode{key: ip, role: roles[ip], host: h, bytes: h.sent + h.recv}
		switch n.role {
		case roleRemote:
			remotes = append(remotes, n)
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
	busiest := func(a, b mapNode) int {
		return cmp.Or(cmp.Compare(b.role, a.role), cmp.Compare(b.bytes, a.bytes), cmp.Compare(a.key, b.key))
	}
	slices.SortFunc(locals, busiest)
	slices.SortFunc(remotes, busiest)
	// The last trace route's hops and target get nodes of their own.
	route := m.mapRoute(roles)
	onRoute := map[string]bool{}
	for _, n := range route {
		onRoute[n.key] = true
	}
	remotes = slices.DeleteFunc(remotes, func(n mapNode) bool { return onRoute[n.key] })

	w, h := m.mapArea()
	room := max(3, w*h/(graphLabelWidth(w)*graphLabelRoom))
	keepRemote := min(len(remotes), mapRemoteNodes, max(room/3, 1))
	keepLocal := min(len(locals), maxGraphNodes, max(room-keepRemote, 1))
	nm.nodes, nm.hidden = slices.Clone(locals[:keepLocal]), len(locals)-keepLocal
	nm.nodes = append(nm.nodes, remotes[:keepRemote]...)
	if rest := remotes[keepRemote:]; len(rest) > 0 {
		internet := mapNode{key: internetKey, role: roleRemote}
		for _, r := range rest {
			internet.remote = append(internet.remote, r.host)
			internet.bytes += r.bytes
		}
		nm.nodes = append(nm.nodes, internet)
	}
	index := map[string]int{}
	for i, n := range nm.nodes {
		index[n.key] = i
	}
	var chain []int // the route's nodes in order, the target last
	for _, n := range route {
		i, ok := index[n.key]
		if !ok {
			i = len(nm.nodes)
			index[n.key] = i
			nm.nodes = append(nm.nodes, n)
		}
		chain = append(chain, i)
	}
	nodeOf := func(ip string) (int, bool) {
		if i, ok := index[ip]; ok {
			return i, true
		}
		if roles[ip] == roleRemote {
			i, ok := index[internetKey]
			return i, ok
		}
		return 0, false
	}
	outside := func(i int) bool { return nm.nodes[i].role == roleRemote }

	// Which local hosts send traffic out of the local network.
	goesOut := map[int]bool{}
	for _, c := range m.convs {
		a, okA := machineIP(c.a)
		b, okB := machineIP(c.b)
		if !okA || !okB {
			continue
		}
		i, okI := nodeOf(a)
		j, okJ := nodeOf(b)
		if okI && okJ && outside(i) != outside(j) {
			goesOut[i], goesOut[j] = true, true
		}
	}
	gwNode := slices.IndexFunc(nm.nodes, func(n mapNode) bool { return n.role == roleGateway })
	linked := map[[2]int]int{} // link → its index in nm.links
	link := func(a, b int, external bool) {
		if a == b || a < 0 || b < 0 {
			return
		}
		l := [2]int{min(a, b), max(a, b)}
		if k, ok := linked[l]; ok {
			nm.external[k] = nm.external[k] || external
			return
		}
		linked[l] = len(nm.links)
		nm.links = append(nm.links, l)
		nm.external = append(nm.external, external)
	}
	if gwNode >= 0 {
		for i := range nm.nodes {
			if !slices.Contains(chain, i) {
				link(gwNode, i, outside(i) || goesOut[i]) // every local host is on the gateway's link
			}
		}
	}
	for k, i := range chain { // the route: gateway, hop, hop, …, target
		prev := gwNode
		if k > 0 {
			prev = chain[k-1]
		}
		link(prev, i, prev >= 0 && (outside(prev) || outside(i)))
	}
	for _, c := range m.convs {
		a, okA := machineIP(c.a)
		b, okB := machineIP(c.b)
		if !okA || !okB {
			continue
		}
		i, okI := nodeOf(a)
		j, okJ := nodeOf(b)
		switch {
		case !okI || !okJ:
		case outside(i) && outside(j):
		case outside(i) != outside(j) && gwNode >= 0:
			// Through the gateway, linked above.
		default:
			link(i, j, outside(i) != outside(j))
		}
	}
	nm.offered, nm.used = m.services(self)

	zoneOf, zones := m.mapZones(&nm, w, h)
	keys := make([]string, len(nm.nodes))
	for i, n := range nm.nodes {
		keys[i] = n.key // the first is this machine when known: roles sort first
	}
	nm.pos = m.mapPlot.PlaceIn(keys, nm.links, zoneOf, zones, w, h)
	m.netmap = nm
}

// mapRoute returns the nodes the last trace route draws on the map, in
// order: the remote routers that answered (at most mapRouteHops, the
// middle ones left out beyond it), then the target. Routers on the local
// network (the gateway) are left out, since the chain starts there; roles
// says which those are. Beyond mapRouteHops routers, those in the middle
// are folded into one node (routeGapKey), so a long route doesn't crowd
// the map. A router not among the hosts counted (the display
// filter hid it) gets stats of its own. It returns nil when there is no
// trace or its target isn't counted.
func (m Model) mapRoute(roles map[string]netRole) []mapNode {
	r := m.traces[m.lastTrace]
	if r == nil || m.hosts[r.host] == nil {
		return nil
	}
	var hops []mapNode
	seen := map[string]bool{r.host: true}
	for _, h := range r.hops {
		if h.Addr == "" || seen[h.Addr] || (roles[h.Addr] != roleRemote && m.hosts[h.Addr] != nil) {
			continue
		}
		seen[h.Addr] = true
		host := m.hosts[h.Addr]
		if host == nil {
			host = &hostStat{ip: h.Addr, otherMACs: map[string]bool{}, cleartext: map[string]int{}, hops: -1}
		}
		hops = append(hops, mapNode{key: h.Addr, role: roleRemote, host: host, bytes: host.sent + host.recv, hop: h.TTL})
	}
	if len(hops) > mapRouteHops {
		keep := mapRouteHops / 2
		middle := hops[keep : len(hops)-keep]
		gap := mapNode{key: routeGapKey, role: roleRemote, hop: middle[0].hop}
		for _, n := range middle {
			gap.remote, gap.hops = append(gap.remote, n.host), append(gap.hops, n.hop)
			gap.bytes += n.bytes
		}
		hops = slices.Concat(hops[:keep], []mapNode{gap}, hops[len(hops)-keep:])
	}
	target := m.hosts[r.host]
	last := 0
	if len(r.hops) > 0 && r.hops[len(r.hops)-1].Reached {
		last = r.hops[len(r.hops)-1].TTL
	}
	return append(hops, mapNode{key: r.host, role: roles[r.host], host: target, bytes: target.sent + target.recv, hop: last})
}

// Zones of the map, as mapZones numbers them.
const (
	zoneLocal = iota
	zoneInternet
	zoneGateway
)

// mapZones divides the map's drawing, w cells by h, between the local
// network and the internet, with a frame around each that has nodes, and
// the gateway pinned on the local network's edge facing the internet. On
// screens narrower than mapSplitMin both share the whole drawing. It sets
// nm.frames and returns each node's zone and the zones, as
// widget.Graph.PlaceIn takes them.
func (m Model) mapZones(nm *netMap, w, h int) ([]int, []widget.Zone) {
	zoneOf := make([]int, len(nm.nodes))
	hasLocal, hasRemote := false, false
	for i, n := range nm.nodes {
		switch n.role {
		case roleRemote:
			zoneOf[i], hasRemote = zoneInternet, true
		case roleGateway:
			zoneOf[i] = zoneGateway
		default:
			hasLocal = true
		}
	}
	frameH := max(h-1, 2) // the last line holds the legend
	split := w
	if hasRemote && (hasLocal || slices.Contains(zoneOf, zoneGateway)) && w >= mapSplitMin {
		split = w * mapLocalShare / 100
		nm.frames = []mapFrame{{0, 0, split, frameH, m.localTitle()}, {split + 1, 0, w - split - 2, frameH, "Internet"}}
	} else if hasRemote && !hasLocal {
		nm.frames = []mapFrame{{0, 0, w, frameH, "Internet"}}
	} else {
		nm.frames = []mapFrame{{0, 0, w, frameH, m.localTitle()}}
	}
	labelW := graphLabelWidth(w)
	inner := func(x, width int) widget.Zone {
		x0, x1 := x+labelW/2+1, x+width-2-labelW/2
		if x1 < x0 {
			x0, x1 = x+width/2, x+width/2
		}
		y0, y1 := 1, max(frameH-2, 1)
		return widget.Zone{X: float64(x0) / float64(max(w-1, 1)), Y: float64(y0) / float64(max(h-1, 1)),
			W: float64(x1-x0) / float64(max(w-1, 1)), H: float64(y1-y0) / float64(max(h-1, 1))}
	}
	zones := make([]widget.Zone, 3)
	zones[zoneLocal], zones[zoneInternet] = inner(0, w), inner(0, w)
	gateway := widget.Zone{X: 0.5, Y: float64(frameH/2) / float64(max(h-1, 1))}
	if len(nm.frames) == 2 {
		zones[zoneLocal], zones[zoneInternet] = inner(0, split), inner(split+1, w-split-2)
		gateway.X = float64(split) / float64(max(w-1, 1))
	} else if !hasLocal {
		zones[zoneGateway] = inner(0, w)
	}
	if hasLocal || len(nm.frames) == 2 {
		zones[zoneGateway] = gateway
	}
	return zoneOf, zones
}

// localTitle returns the title of the local network's frame: "Local
// network" and the capture interface's IPv4 networks, e.g.
// "192.168.1.0/24".
func (m Model) localTitle() string {
	title := "Local network"
	for _, n := range m.src.Networks() {
		if ip := n.IP.To4(); ip != nil {
			ones, _ := n.Mask.Size()
			title += fmt.Sprintf(" %s/%d", ip.Mask(n.Mask), ones)
		}
	}
	return title
}

// mapLabel returns node n's label on the map: how many remote hosts the
// internet node holds, the gateway by MAC address when that is all that is known, and
// otherwise the host's name when host names are on and one is known, or
// its address.
func (m Model) mapLabel(n mapNode) string {
	switch {
	case n.key == internetKey:
		return fmt.Sprintf("+%d more hosts", len(n.remote))
	case n.key == routeGapKey:
		return fmt.Sprintf("… %s", plural(len(n.remote), "hop"))
	case n.host == nil:
		return "gateway " + strings.TrimPrefix(n.key, "mac ")
	case m.hostnames && n.host.name != "":
		return n.host.name
	}
	return n.host.ip
}

// mapPicked returns the index of the picked node, or -1 if there is none.
func (m Model) mapPicked() int { return m.mapPlot.Picked() }

// mapView returns the Map tab as the lines between the title and the
// status line: the map, with the panel about the picked node at its right
// (or under it on narrow screens). Links of the picked node are drawn in
// the normal colour, the rest dimmed; this machine is green and the
// gateway yellow.
func (m Model) mapView() string {
	w, h := m.mapArea()
	c, _ := m.mapDrawing()
	return m.withPanel(c.View(), w, h)
}

// mapDrawing draws the map without its panel (see mapView) on a canvas the
// size of the drawing, or says there is nothing to draw. It returns the
// canvas and where each node's label went, in node order (nil when empty).
func (m Model) mapDrawing() (*widget.Canvas, []widget.Box) {
	w, h := m.mapArea()
	c := widget.NewCanvas(w, h)
	nm := m.netmap
	if len(nm.nodes) == 0 {
		msg := "no hosts yet"
		c.Text((w-runewidth.StringWidth(msg))/2, h/2, msg, c.AddStyle(style.Dim))
		return c, nil
	}
	frame := c.AddStyle(style.MapFrame)
	for _, f := range nm.frames {
		c.Frame(f.x, f.y, f.w, f.h, f.title, frame)
	}
	look := widget.GraphLook{Label: make([]int, len(nm.nodes)), Picked: c.AddStyle(style.SelectedFocused),
		Line: make([]int, len(nm.links)), Idle: make([]int, len(nm.links)), Dim: c.AddStyle(style.ListRule), Exact: true}
	out, outFaint := c.AddStyle(style.MapOut), c.AddStyle(style.MapOutFaint)
	roleStyle := map[netRole]int{roleSelf: c.AddStyle(style.Live), roleGateway: c.AddStyle(style.Warn),
		roleLocal: c.AddStyle(style.ListHeader), roleRemote: c.AddStyle(style.ListHeader)}
	labels := make([]string, len(nm.nodes))
	for i, n := range nm.nodes {
		labels[i], look.Label[i] = m.mapLabel(n), roleStyle[n.role]
	}
	for i := range nm.links {
		look.Line[i], look.Idle[i] = -1, look.Dim
		if nm.external[i] {
			look.Line[i], look.Idle[i] = out, outFaint
		}
	}
	legend := "── inside   ── out of the network"
	x := max(w-runewidth.StringWidth(legend)-1, 0)
	c.Text(x, h-1, "── inside", look.Dim)
	c.Text(x+12, h-1, "── out of the network", out)
	return c, widget.DrawGraph(c, nm.pos, nm.links, labels, m.mapPicked(), graphLabelWidth(w), look)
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
	if s := m.sweepLine(); s != "" {
		lines = append(lines, ansi.Truncate(s, width, "…"))
	}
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
	case node.key == routeGapKey:
		add(plain, " hops %d to %d on the route to %s", node.hops[0], node.hops[len(node.hops)-1], m.lastTrace)
		add(dim, " enter lists them")
	case node.host == nil:
		add(plain, " MAC %s", m.netmap.gateway)
		add(dim, " no address claimed in ARP yet")
	default:
		h := node.host
		if m.hostnames && h.name != "" {
			add(plain, " %s", h.ip)
		}
		if mac := cmp.Or(h.arpMAC, h.mac); mac != "" && node.role != roleRemote {
			add(plain, " MAC %s", macText(mac))
		}
		add(plain, " sent %s · received %s", humanBytes(h.sent), humanBytes(h.recv))
		if hops := hopsText(h); hops != "" && node.role == roleRemote {
			add(plain, " %s", hops)
		}
		if node.hop > 0 && node.key != m.lastTrace {
			add(dim, " hop %d on the route to %s", node.hop, m.lastTrace)
		}
		for _, warn := range m.mapWarnings(h) {
			add(bad, " ! %s", warn)
		}
		m.scanLines(add, h.ip)
		picked := m.mapServicePicked()
		m.serviceLines(add, "Services", sortedServices(m.netmap.offered[h.ip]), true, picked)
		m.serviceLines(add, "Uses", sortedServices(m.netmap.used[h.ip]), false, picked)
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
// heading title, then one line per service in order. offered says they are
// the host's own (with clients and program) rather than ones it used (with
// how often). The service picked (nil for none) is marked with › and
// highlighted.
func (m Model) serviceLines(add func(func(...string) string, string, ...any), title string, services []*service, offered bool, picked *service) {
	if len(services) == 0 {
		return
	}
	add(style.ListHeader.Render, " %s (%d)", title, len(services))
	for _, s := range services {
		st, mark := plain, " "
		if s == picked {
			st, mark = style.SelectedFocused.Render, "›"
		}
		if !offered {
			add(st, " %s%-18s ×%d", mark, s.text(), s.conns)
			continue
		}
		who := plural(len(s.clients), "client")
		if s.process != "" {
			who = s.process + " · " + who
		}
		add(st, " %s%-18s %s · %s ago", mark, s.text(), who, durationText(m.mapNow().Sub(s.last).Truncate(time.Second)))
	}
}

// mapServices returns the picked host's services as tab steps through
// them: those it offers, then those it uses, each most used first. It
// returns nil when the picked node is not a host.
func (m Model) mapServices() []*service {
	i := m.mapPicked()
	if i < 0 || m.netmap.nodes[i].host == nil {
		return nil
	}
	ip := m.netmap.nodes[i].host.ip
	return append(sortedServices(m.netmap.offered[ip]), sortedServices(m.netmap.used[ip])...)
}

// mapServicePicked returns the service picked with tab, or nil if none is
// (or the one picked is gone since the map was rebuilt).
func (m Model) mapServicePicked() *service {
	services := m.mapServices()
	if m.mapService < 1 || m.mapService > len(services) {
		return nil
	}
	return services[m.mapService-1]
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
// previous node, home/end (g/G) the first or last; tab (l) and shift+tab
// (h) step through the picked host's services and back to none; enter
// opens the host popup, or shows the picked service's traffic; p opens the
// scan popup; x stops the scan or else the trace route running; f finds
// quiet hosts. It returns the next model and command.
func (m Model) handleMapKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m.notice = ""
	if msg.String() == "f" {
		return m.sweepKey(), nil
	}
	m.sweepArmed = false
	if next, cmd, ok := m.tableKey(msg.String()); ok {
		return next, cmd
	}
	if len(m.netmap.nodes) == 0 {
		return m, nil
	}
	had := m.mapPlot.Pick
	switch msg.String() {
	case "tab", "l", "shift+tab", "h":
		step := 1
		if msg.String() == "shift+tab" || msg.String() == "h" {
			step = -1
		}
		// 0 is no service; steps wrap around through it.
		k := len(m.mapServices()) + 1
		m.mapService = ((m.mapService+step)%k + k) % k
		return m, nil
	case "enter":
		if m.mapServicePicked() != nil {
			return m.showMapNode()
		}
		return m.openHost()
	case "p":
		return m.openScan()
	case "x":
		switch {
		case m.scanning.running():
			m.stopScan()
			m.notice, m.noticeErr = "scan stopped · p scan again", false
		case m.tracing.running():
			m.stopTrace()
			m.notice, m.noticeErr = "trace route stopped", false
		}
		return m, nil
	}
	if m.mapPlot.Move(msg.String()) && m.mapPlot.Pick != had {
		m.mapService = 0
	}
	return m, nil
}

// showMapNode sets the display filter to the service picked with tab on
// the picked host and goes back to the packet list, or says why it can't.
// It returns the updated model.
func (m Model) showMapNode() (tea.Model, tea.Cmd) {
	i, s := m.mapPicked(), m.mapServicePicked()
	if i < 0 || s == nil {
		return m, nil
	}
	node := m.netmap.nodes[i]
	return m.showFilter(fmt.Sprintf("host %s and %s port %d", node.host.ip, strings.ToLower(s.transport), s.port),
		m.mapLabel(node)+" "+s.text())
}

// mapHelp returns the Map tab's key help, fitted to the width.
func (m Model) mapHelp() string {
	items := []widget.HelpItem{{Text: "p scan ports", Priority: 1}, {Text: "f find hosts", Priority: 2}, {Text: "tab service", Priority: 3}}
	if m.scanning.running() {
		items = append([]widget.HelpItem{{Text: "x stop scan", Priority: 1}}, items...)
	} else if m.tracing.running() {
		items = append([]widget.HelpItem{{Text: "x stop trace", Priority: 1}}, items...)
	}
	return m.tableHelp("details", items...)
}
