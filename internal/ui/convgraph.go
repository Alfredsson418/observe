// The Conversations tab as a graph (v): one node per host, joined by a line
// for each pair of hosts that talked, so who talks to whom shows at a
// glance. ↑/↓ pick a host, whose lines are drawn in their traffic's colour
// while the rest dim; enter shows its traffic in the list.

package ui

import (
	"cmp"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"
	"github.com/mattn/go-runewidth"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/ui/style"
	"github.com/Alfredsson418/observe/internal/ui/widget"
)

// graphNode is one host in the conversations graph.
type graphNode struct {
	ip         string // the address, without a port
	name       string // the name learned for it; "" if none
	sent, recv int    // bytes it sent and received
	conns      int    // connections it took part in
	peers      int    // hosts it talked to
	problems   int    // packets with a TCP problem in its connections
}

// graphEdge is the traffic between two hosts of the graph: all their
// connections together.
type graphEdge struct {
	a, b  int // node indexes
	bytes int
	conns int
	row   widget.Row // what picks its colour, as for a row of the table
}

// convGraph is the conversations graph as last built: the busiest hosts,
// busiest first, the lines between them, where each host goes (see
// widget.Layout), and how many hosts were left out for lack of room.
type convGraph struct {
	nodes  []graphNode
	edges  []graphEdge
	pos    []widget.Point
	hidden int
}

// hostOf returns the host part of addr, an "ip:port" address, or addr
// itself if it has no port.
func hostOf(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// graphArea returns the size of the graph's drawing in cells: the screen
// between the title and the status line, less the line about the picked
// host.
func (m Model) graphArea() (w, h int) { return max(m.width, 1), max(m.height-4, 2) }

// graphLabelWidth returns how many cells a host's label may take on a
// screen width cells wide: never less than an IPv4 address needs.
func graphLabelWidth(width int) int { return clamp(width/6, minGraphLabel, maxGraphLabel) }

// refreshGraph rebuilds the conversations graph from the totals: the
// busiest hosts that fit the screen (at most maxGraphNodes), the lines
// between them, and their places, starting from where they were drawn last
// so the picture stays steady. The picked host stays picked while it is
// shown; otherwise the busiest is picked. Hosts are only moved when the
// hosts shown, the lines between them or the screen size change. It
// returns nothing.
func (m *Model) refreshGraph() {
	index := map[string]int{}
	var nodes []graphNode
	node := func(addr, name string) int {
		ip := hostOf(addr)
		i, ok := index[ip]
		if !ok {
			i = len(nodes)
			index[ip] = i
			nodes = append(nodes, graphNode{ip: ip})
		}
		nodes[i].name = cmp.Or(name, nodes[i].name)
		return i
	}
	type pair struct{ a, b string }
	peers := map[pair]bool{}
	for _, s := range m.convs {
		i, j := node(s.a, s.aHost), node(s.b, s.bHost) // indexes: appending moves the nodes
		a, b := &nodes[i], &nodes[j]
		a.sent, a.recv = a.sent+s.aBytes, a.recv+s.bBytes
		b.sent, b.recv = b.sent+s.bBytes, b.recv+s.aBytes
		a.conns++
		b.conns++
		a.problems += s.problems
		b.problems += s.problems
		if i != j {
			peers[pair{a.ip, b.ip}], peers[pair{b.ip, a.ip}] = true, true
		}
	}
	for p := range peers {
		nodes[index[p.a]].peers++
	}
	slices.SortFunc(nodes, func(x, y graphNode) int {
		return cmp.Or(cmp.Compare(y.sent+y.recv, x.sent+x.recv), cmp.Compare(x.ip, y.ip))
	})

	w, h := m.graphArea()
	room := max(2, w*h/(graphLabelWidth(w)*graphLabelRoom)) // leave space around each label
	keep := min(len(nodes), maxGraphNodes, room)
	g := convGraph{nodes: nodes[:keep], hidden: len(nodes) - keep}
	clear(index)
	for i, n := range g.nodes {
		index[n.ip] = i
	}

	type link struct{ a, b int }
	edgeAt := map[link]int{}
	// Each line is coloured like its most telling connection: one that was
	// reset, then one with problems, then the busiest.
	rank := func(c packet.Class) int {
		switch c {
		case packet.ClassTCPReset:
			return 2
		case packet.ClassTCPProblem:
			return 1
		}
		return 0
	}
	telling := map[link][2]int{}                          // rank and bytes of the connection colouring each line
	for _, k := range slices.Sorted(maps.Keys(m.convs)) { // in order, so ties pick the same connection
		s := m.convs[k]
		i, okA := index[hostOf(s.a)]
		j, okB := index[hostOf(s.b)]
		if !okA || !okB || i == j {
			continue
		}
		l := link{min(i, j), max(i, j)}
		e, seen := edgeAt[l]
		if !seen {
			e = len(g.edges)
			edgeAt[l] = e
			g.edges = append(g.edges, graphEdge{a: l.a, b: l.b})
		}
		edge := &g.edges[e]
		edge.bytes += s.aBytes + s.bBytes
		edge.conns++
		row := widget.Row{Class: s.rowClass(), Ports: [2]uint16{s.aPort, s.bPort}, Proto: s.proto, Process: s.process}
		score := [2]int{rank(row.Class), s.aBytes + s.bBytes}
		if best := telling[l]; !seen || score[0] > best[0] || (score[0] == best[0] && score[1] > best[1]) {
			edge.row, telling[l] = row, score
		}
	}

	prev := map[int]widget.Point{}
	for i, n := range g.nodes {
		if p, ok := m.graphPos[n.ip]; ok {
			prev[i] = p
		}
	}
	links := make([][2]int, len(g.edges))
	var shape strings.Builder // what the picture depends on
	fmt.Fprintf(&shape, "%dx%d", w, h)
	for _, n := range g.nodes {
		shape.WriteString(" " + n.ip)
	}
	for i, e := range g.edges {
		links[i] = [2]int{e.a, e.b}
		fmt.Fprintf(&shape, " %d-%d", e.a, e.b)
	}
	if shape.String() == m.graphShape && len(prev) == len(g.nodes) {
		// Nothing moved: keep the picture exactly as it was.
		g.pos = make([]widget.Point, len(g.nodes))
		for i := range g.nodes {
			g.pos[i] = prev[i]
		}
	} else {
		// Cells are about twice as tall as they are wide.
		g.pos = widget.Layout(len(g.nodes), links, float64(w)/float64(2*max(h-1, 1)), prev)
		m.graphShape = shape.String()
	}
	m.graphPos = make(map[string]widget.Point, len(g.nodes))
	for i, n := range g.nodes {
		m.graphPos[n.ip] = g.pos[i]
	}
	if _, ok := index[m.graphPick]; !ok {
		m.graphPick = ""
		if len(g.nodes) > 0 {
			m.graphPick = g.nodes[0].ip
		}
	}
	m.graph = g
}

// graphLabel returns host n's label: its name when host names are on and
// one is known, otherwise its address.
func (m Model) graphLabel(n graphNode) string {
	if m.hostnames && n.name != "" {
		return n.name
	}
	return n.ip
}

// graphPicked returns the index of the picked host in the graph, or -1 if
// there is none.
func (m Model) graphPicked() int {
	return slices.IndexFunc(m.graph.nodes, func(n graphNode) bool { return n.ip == m.graphPick })
}

// graphView returns the conversations graph as the lines between the
// title and the status line: the drawing, then a line about the picked
// host. Lines to and from the picked host are drawn last, in their
// traffic's colour (see widget.Colours.RowStyle); the others are dimmed.
// Each host is its label, centred on its place, moved a line up or down
// when another label is in the way.
func (m Model) graphView() string {
	w, h := m.graphArea()
	c := widget.NewCanvas(w, h-1)
	g := m.graph
	if len(g.nodes) == 0 {
		msg := "no TCP or UDP conversations yet"
		c.Text((w-runewidth.StringWidth(msg))/2, (h-1)/2, msg, c.AddStyle(style.Dim))
		return c.View() + "\n"
	}

	labelW := graphLabelWidth(w)
	margin := min(labelW/2, w/4)
	places := make([][2]int, len(g.nodes)) // cell column and row per node
	for i, p := range g.pos {
		places[i] = [2]int{margin + int(p.X*float64(max(w-1-2*margin, 0))+0.5), int(p.Y*float64(h-2) + 0.5)}
	}
	picked := m.graphPicked()
	dim := c.AddStyle(style.ListRule)
	styles := map[int]int{} // edge index → canvas style id
	for i, e := range g.edges {
		styles[i] = -1
		if st, ok := m.list.RowStyle(e.row); ok {
			styles[i] = c.AddStyle(st)
		}
	}
	draw := func(e graphEdge, st int) {
		a, b := places[e.a], places[e.b]
		c.Line(a[0]*2+1, a[1]*4+2, b[0]*2+1, b[1]*4+2, st)
	}
	for _, e := range g.edges {
		if e.a != picked && e.b != picked {
			draw(e, dim)
		}
	}
	for i, e := range g.edges {
		if e.a == picked || e.b == picked {
			draw(e, styles[i])
		}
	}

	plain, pick := c.AddStyle(style.ListHeader), c.AddStyle(style.SelectedFocused)
	order := make([]int, 0, len(g.nodes))
	for i := range g.nodes {
		if i != picked {
			order = append(order, i)
		}
	}
	if picked >= 0 {
		order = append(order, picked) // last, so nothing covers it
	}
	for _, i := range order {
		label := " " + runewidth.Truncate(m.graphLabel(g.nodes[i]), labelW, "…") + " "
		lw := runewidth.StringWidth(label)
		x, y := freeSpot(c, places[i][0]-lw/2, places[i][1], lw)
		st := plain
		if i == picked {
			st = pick
		}
		c.Text(x, y, label, st)
	}
	return c.View() + "\n" + m.graphInfo()
}

// freeSpot returns where on c to put a label lw cells wide that belongs at
// column x of row y: there if those cells are free, otherwise the nearest
// free place a line or two up or down or half a label sideways, and
// otherwise there anyway (covering what is in the way). The column is kept
// on the canvas.
func freeSpot(c *widget.Canvas, x, y, lw int) (int, int) {
	w, _ := c.Size()
	fit := func(x int) int { return clamp(x, 0, max(w-lw, 0)) }
	for _, d := range [][2]int{{0, 0}, {0, -1}, {0, 1}, {-lw / 2, 0}, {lw / 2, 0}, {0, -2}, {0, 2}, {-lw / 2, -1}, {lw / 2, 1}} {
		if c.Free(fit(x+d[0]), y+d[1], lw) {
			return fit(x + d[0]), y + d[1]
		}
	}
	return fit(x), y
}

// graphInfo returns the line under the graph: the picked host, its place
// in the busiest-first order, its address, peers, connections, bytes each
// way and problems, and how many hosts didn't fit, cut to the width.
func (m Model) graphInfo() string {
	i := m.graphPicked()
	if i < 0 {
		return ""
	}
	n := m.graph.nodes[i]
	parts := []string{fmt.Sprintf("%d/%d", i+1, len(m.graph.nodes)), m.graphLabel(n)}
	if m.graphLabel(n) != n.ip {
		parts = append(parts, n.ip)
	}
	parts = append(parts, plural(n.peers, "peer"), plural(n.conns, "connection"),
		"sent "+humanBytes(n.sent), "received "+humanBytes(n.recv))
	if n.problems > 0 {
		parts = append(parts, plural(n.problems, "TCP problem"))
	}
	line := style.ListHeader.Render(strings.Join(parts, " · "))
	if m.graph.hidden > 0 {
		line += style.Dim.Render(fmt.Sprintf(" · %d quieter hosts not shown", m.graph.hidden))
	}
	return ansi.Truncate(line, m.width, "")
}

// plural returns n and word, with an s unless n is 1, e.g. "3 peers".
func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// moveGraphPick picks the host delta places after the picked one in the
// busiest-first order (before it for a negative delta), stopping at the
// ends. It returns nothing.
func (m *Model) moveGraphPick(delta int) {
	if len(m.graph.nodes) == 0 {
		return
	}
	i := clamp(m.graphPicked()+delta, 0, len(m.graph.nodes)-1)
	m.graphPick = m.graph.nodes[i].ip
}

// handleGraphKey applies key, a key press in the conversations graph that
// isn't one every view of totals shares: ↑/↓ (k/j) pick the next busier or
// quieter host, and home/end (g/G) the busiest or quietest. It returns the
// updated model, and false if key is none of these.
func (m Model) handleGraphKey(key string) (Model, bool) {
	switch key {
	case "up", "k":
		m.moveGraphPick(-1)
	case "down", "j":
		m.moveGraphPick(1)
	case "home", "g":
		m.moveGraphPick(-len(m.graph.nodes))
	case "end", "G":
		m.moveGraphPick(len(m.graph.nodes))
	default:
		return m, false
	}
	return m, true
}

// showGraphHost sets the display filter to the picked host's traffic and
// goes back to the packet list. It returns the updated model.
func (m Model) showGraphHost() Model {
	i := m.graphPicked()
	if i < 0 {
		return m
	}
	n := m.graph.nodes[i]
	f, err := m.compileFilter("host " + n.ip)
	if err != nil || f == nil {
		m.notice, m.noticeErr = "can't filter for "+n.ip+" · esc packets", true
		return m
	}
	m.mode = modeNormal
	m.applyFilter(f)
	m.notice, m.noticeErr = fmt.Sprintf("showing %d packets to or from %s · / to change", len(m.shown), m.graphLabel(n)), false
	return m
}
