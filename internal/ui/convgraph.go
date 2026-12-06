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

	keys := make([]string, len(g.nodes))
	for i, n := range g.nodes {
		keys[i] = n.ip
	}
	links := make([][2]int, len(g.edges))
	for i, e := range g.edges {
		links[i] = [2]int{e.a, e.b}
	}
	g.pos = m.graphPlot.Place(keys, links, w, h-1) // less the line about the picked host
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

// graphView returns the conversations graph as the lines between the
// title and the status line: the drawing, then a line about the picked
// host. Lines to and from the picked host are drawn last, in their
// traffic's colour (see widget.Colours.RowStyle); the others are dimmed.
// Each host is its label, centred on its place, moved a line up or down
// when another label is in the way.
func (m Model) graphView() string {
	c, _ := m.graphDrawing()
	if len(m.graph.nodes) == 0 {
		return c.View() + "\n"
	}
	return c.View() + "\n" + m.graphInfo()
}

// graphDrawing draws the conversations graph (see graphView) on a canvas
// the size of the drawing, or says there is nothing to draw. It returns the
// canvas and where each host's label went, in node order (nil when empty).
func (m Model) graphDrawing() (*widget.Canvas, []widget.Box) {
	w, h := m.graphArea()
	c := widget.NewCanvas(w, h-1)
	g := m.graph
	if len(g.nodes) == 0 {
		msg := "no TCP or UDP conversations yet"
		c.Text((w-runewidth.StringWidth(msg))/2, (h-1)/2, msg, c.AddStyle(style.Dim))
		return c, nil
	}

	look := widget.GraphLook{Label: make([]int, len(g.nodes)), Picked: c.AddStyle(style.SelectedFocused),
		Line: make([]int, len(g.edges)), Dim: c.AddStyle(style.ListRule)}
	plain := c.AddStyle(style.ListHeader)
	labels := make([]string, len(g.nodes))
	for i, n := range g.nodes {
		labels[i], look.Label[i] = m.graphLabel(n), plain
	}
	links := make([][2]int, len(g.edges))
	for i, e := range g.edges {
		links[i], look.Line[i] = [2]int{e.a, e.b}, -1
		if st, ok := m.list.RowStyle(e.row); ok {
			look.Line[i] = c.AddStyle(st)
		}
	}
	return c, widget.DrawGraph(c, g.pos, links, labels, m.graphPlot.Picked(), graphLabelWidth(w), look)
}

// graphInfo returns the line under the graph: the picked host, its place
// in the busiest-first order, its address, peers, connections, bytes each
// way and problems, and how many hosts didn't fit, cut to the width.
func (m Model) graphInfo() string {
	i := m.graphPlot.Picked()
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

// handleGraphKey applies key, a key press in the conversations graph that
// isn't one every view of totals shares: ↑/↓ (k/j) pick the next busier or
// quieter host, and home/end (g/G) the busiest or quietest. It returns the
// updated model, and false if key is none of these.
func (m Model) handleGraphKey(key string) (Model, bool) {
	ok := m.graphPlot.Move(key)
	return m, ok
}

// showGraphHost sets the display filter to the picked host's traffic and
// goes back to the packet list. It returns the updated model.
func (m Model) showGraphHost() Model {
	i := m.graphPlot.Picked()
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
