// A picture of nodes joined by lines that stays steady as it is redrawn,
// with one node picked: what the conversations graph and the network map
// share.

package widget

import (
	"fmt"
	"slices"
	"strings"

	"github.com/mattn/go-runewidth"
)

// Graph is what a picture of nodes and lines keeps between redraws: the
// nodes' keys in their order, where each was placed (by key), what that
// placement was for, and the key of the picked node ("" for none). The
// zero value is ready to use.
type Graph struct {
	Pick  string
	keys  []string
	pos   map[string]Point
	shape string
}

// Place returns where each node goes in a drawing w cells wide and h tall
// (see Layout): keys names the nodes, in order, and links joins them by
// index. Nodes drawn before start where they were, and when the nodes, the
// links and the size are all unchanged nothing moves at all, so the
// picture only shifts when what it shows does. The picked node stays
// picked while it is among keys; otherwise the first node is picked. It
// returns a Point per node.
func (g *Graph) Place(keys []string, links [][2]int, w, h int) []Point {
	return g.PlaceIn(keys, links, make([]int, len(keys)), []Zone{{W: 1, H: 1}}, w, h)
}

// Zone is a part of a drawing that some nodes are kept in: from X, Y (the
// top left corner, as shares of the drawing's width and height, as Point
// is) W wide and H tall. A zone with no width and no height pins its
// nodes at X, Y.
type Zone struct{ X, Y, W, H float64 }

// PlaceIn is Place with each node kept in a zone: zoneOf gives the index
// in zones of each node's. Each zone is laid out on its own, with the
// links between its nodes; links between zones are drawn but don't pull.
// It returns a Point per node, as shares of the whole drawing.
func (g *Graph) PlaceIn(keys []string, links [][2]int, zoneOf []int, zones []Zone, w, h int) []Point {
	var shape strings.Builder // what the picture depends on
	fmt.Fprintf(&shape, "%dx%d %v", w, h, zones)
	for i, k := range keys {
		fmt.Fprintf(&shape, " %s@%d", k, zoneOf[i])
	}
	for _, l := range links {
		fmt.Fprintf(&shape, " %d-%d", l[0], l[1])
	}
	pos := make([]Point, len(keys))
	steady := shape.String() == g.shape
	for i, k := range keys {
		p, ok := g.pos[k]
		steady = steady && ok
		pos[i] = p
	}
	if !steady {
		for z, zone := range zones {
			g.placeZone(pos, keys, links, zoneOf, z, zone, w, h)
		}
		g.shape = shape.String()
	}
	g.keys = slices.Clone(keys)
	g.pos = make(map[string]Point, len(keys))
	for i, k := range keys {
		g.pos[k] = pos[i]
	}
	if !slices.Contains(keys, g.Pick) {
		g.Pick = ""
		if len(keys) > 0 {
			g.Pick = keys[0]
		}
	}
	return pos
}

// placeZone sets pos for the nodes of zone number z, laid out in zone with
// the links between them, starting from where they were drawn before if
// that was inside it. keys, links and zoneOf are as PlaceIn takes them,
// and w and h the drawing's size in cells. It returns nothing.
func (g *Graph) placeZone(pos []Point, keys []string, links [][2]int, zoneOf []int, z int, zone Zone, w, h int) {
	var idx []int
	local := map[int]int{} // node index → index in the zone
	for i := range keys {
		if zoneOf[i] == z {
			local[i] = len(idx)
			idx = append(idx, i)
		}
	}
	if zone.W <= 0 && zone.H <= 0 {
		for _, i := range idx {
			pos[i] = Point{zone.X, zone.Y}
		}
		return
	}
	var sub [][2]int
	for _, l := range links {
		a, okA := local[l[0]]
		b, okB := local[l[1]]
		if okA && okB {
			sub = append(sub, [2]int{a, b})
		}
	}
	prev := map[int]Point{}
	for j, i := range idx {
		p, ok := g.pos[keys[i]]
		if ok && p.X >= zone.X && p.X <= zone.X+zone.W && p.Y >= zone.Y && p.Y <= zone.Y+zone.H {
			prev[j] = Point{(p.X - zone.X) / max(zone.W, 1e-9), (p.Y - zone.Y) / max(zone.H, 1e-9)}
		}
	}
	// Cells are about twice as tall as they are wide.
	aspect := zone.W * float64(w) / (2 * max(zone.H*float64(h), 1))
	for j, p := range Layout(len(idx), sub, aspect, prev) {
		pos[idx[j]] = Point{zone.X + p.X*zone.W, zone.Y + p.Y*zone.H}
	}
}

// Picked returns the index of the picked node among the keys last placed,
// or -1 if none is picked.
func (g Graph) Picked() int { return slices.Index(g.keys, g.Pick) }

// Move applies key, a key press, to the pick: ↑/↓ (k/j) pick the node
// before or after the picked one, home/end (g/G) the first or last,
// stopping at the ends. It returns false, changing nothing, if key is none
// of these.
func (g *Graph) Move(key string) bool {
	i, last := g.Picked(), len(g.keys)-1
	switch key {
	case "up", "k":
		i--
	case "down", "j":
		i++
	case "home", "g":
		i = 0
	case "end", "G":
		i = last
	default:
		return false
	}
	if last >= 0 {
		g.Pick = g.keys[max(0, min(i, last))]
	}
	return true
}

// GraphLook says how DrawGraph colours a picture, as style ids from
// Canvas.AddStyle (-1 for the terminal's colour): each node's label, the
// picked node's label, each line when it touches the picked node, and the
// other lines: Idle per line, or Dim for all of them if Idle is nil.
// Exact says the places fill the whole canvas, edge to edge; otherwise
// DrawGraph keeps half a label's room at the sides.
type GraphLook struct {
	Label  []int
	Picked int
	Line   []int
	Idle   []int
	Dim    int
	Exact  bool
}

// Box is where a node's label was drawn: its first cell, column X of line
// Y, and how many cells wide it is.
type Box struct{ X, Y, W int }

// Contains reports whether cell x of line y is inside b.
func (b Box) Contains(x, y int) bool { return y == b.Y && x >= b.X && x < b.X+b.W }

// DrawGraph draws nodes at places pos (from Graph.Place) joined by links
// on c, which fills the drawing. Each node is its label from labels, cut
// to labelW cells and centred on its place, moved a line or two when
// another label is in the way. The picked node (an index, -1 for none) is
// drawn last, and so are its lines, so nothing covers them. look gives the
// colours. It returns where each node's label went, for finding the node
// under a mouse click.
func DrawGraph(c *Canvas, pos []Point, links [][2]int, labels []string, picked, labelW int, look GraphLook) []Box {
	w, h := c.Size()
	margin := min(labelW/2, w/4)
	if look.Exact {
		margin = 0
	}
	places := make([][2]int, len(pos)) // cell column and row per node
	for i, p := range pos {
		places[i] = [2]int{margin + int(p.X*float64(max(w-1-2*margin, 0))+0.5), int(p.Y*float64(h-1) + 0.5)}
	}
	for pass := range 2 { // the picked node's lines last
		for i, l := range links {
			mine := l[0] == picked || l[1] == picked
			if mine != (pass == 1) {
				continue
			}
			st := look.Dim
			switch {
			case mine:
				st = look.Line[i]
			case look.Idle != nil:
				st = look.Idle[i]
			}
			a, b := places[l[0]], places[l[1]]
			c.Line(a[0]*2+1, a[1]*4+2, b[0]*2+1, b[1]*4+2, st)
		}
	}
	order := make([]int, 0, len(pos))
	for i := range pos {
		if i != picked {
			order = append(order, i)
		}
	}
	if picked >= 0 && picked < len(pos) {
		order = append(order, picked)
	}
	boxes := make([]Box, len(pos))
	for _, i := range order {
		label := " " + runewidth.Truncate(labels[i], labelW, "…") + " "
		lw := runewidth.StringWidth(label)
		x, y := freeSpot(c, places[i][0]-lw/2, places[i][1], lw)
		st := look.Label[i]
		if i == picked {
			st = look.Picked
		}
		c.Text(x, y, label, st)
		boxes[i] = Box{X: x, Y: y, W: lw}
	}
	return boxes
}

// freeSpot returns where on c to put a label lw cells wide that belongs at
// column x of row y: there if those cells are free, otherwise the nearest
// free place a line or two up or down or half a label sideways, and
// otherwise there anyway (covering what is in the way). The column is kept
// on the canvas.
func freeSpot(c *Canvas, x, y, lw int) (int, int) {
	w, _ := c.Size()
	fit := func(x int) int { return max(0, min(x, max(w-lw, 0))) }
	for _, d := range [][2]int{{0, 0}, {0, -1}, {0, 1}, {-lw / 2, 0}, {lw / 2, 0}, {0, -2}, {0, 2}, {-lw / 2, -1}, {lw / 2, 1}} {
		if c.Free(fit(x+d[0]), y+d[1], lw) {
			return fit(x + d[0]), y + d[1]
		}
	}
	return fit(x), y
}
