package widget

import "math"

// Point is a place in a layout: X and Y each run from 0 (left, top) to 1
// (right, bottom).
type Point struct{ X, Y float64 }

// Layout places n nodes joined by edges (pairs of node indexes) in an area
// aspect times as wide as it is tall, as seen on screen, so that joined
// nodes sit near each other and the rest spread out: a force-directed
// layout (Fruchterman and Reingold's). It has no randomness, so the same
// input gives the same picture. prev holds where nodes were in an earlier
// layout, by node index: those start there and only settle a little, so a
// picture that is redrawn as traffic comes in stays steady, and new nodes
// start next to a placed neighbour. It returns a Point per node, nil for
// n 0. Edges naming nodes out of range are ignored.
func Layout(n int, edges [][2]int, aspect float64, prev map[int]Point) []Point {
	if n == 0 {
		return nil
	}
	aspect = max(aspect, 0.1)
	pos := make([]Point, n) // in layout units: X from 0 to aspect, Y from 0 to 1
	placed := make([]bool, n)
	for i, p := range prev {
		if i >= 0 && i < n {
			pos[i], placed[i] = Point{p.X * aspect, p.Y}, true
		}
	}
	var valid [][2]int
	for _, e := range edges {
		if e[0] >= 0 && e[0] < n && e[1] >= 0 && e[1] < n && e[0] != e[1] {
			valid = append(valid, e)
		}
	}
	fresh := 0
	for i := range n {
		if placed[i] {
			continue
		}
		fresh++
		angle := float64(i) * goldenAngle
		centre, r := Point{aspect / 2, 0.5}, 0.35
		for _, e := range valid { // next to a placed neighbour, if there is one
			if j := other(e, i); j >= 0 && placed[j] {
				centre, r = pos[j], 0.12
				break
			}
		}
		pos[i] = Point{centre.X + r*math.Cos(angle)*min(aspect, 1), centre.Y + r*math.Sin(angle)}
		placed[i] = true
	}

	k := 0.75 * math.Sqrt(aspect/float64(n)) // the distance nodes settle at
	steps, heat := layoutSettle, layoutSettleHeat
	if fresh*2 > n {
		steps, heat = layoutSteps, layoutHeat*aspect
	}
	disp := make([]Point, n)
	for step := range steps {
		clear(disp)
		for i := range n {
			for j := i + 1; j < n; j++ {
				dx, dy, d := apart(pos[i], pos[j], i, j)
				f := k * k / d
				disp[i].X += dx / d * f
				disp[i].Y += dy / d * f
				disp[j].X -= dx / d * f
				disp[j].Y -= dy / d * f
			}
			// A pull to the middle keeps separate groups from drifting apart.
			disp[i].X += (aspect/2 - pos[i].X) * layoutGravity * k
			disp[i].Y += (0.5 - pos[i].Y) * layoutGravity * k
		}
		for _, e := range valid {
			i, j := e[0], e[1]
			dx, dy, d := apart(pos[i], pos[j], i, j)
			f := d * d / k
			disp[i].X -= dx / d * f
			disp[i].Y -= dy / d * f
			disp[j].X += dx / d * f
			disp[j].Y += dy / d * f
		}
		t := heat * (1 - float64(step)/float64(steps))
		for i := range n {
			d := math.Hypot(disp[i].X, disp[i].Y)
			if d == 0 {
				continue
			}
			move := min(d, t)
			pos[i].X = clampFloat(pos[i].X+disp[i].X/d*move, layoutMargin, aspect-layoutMargin)
			pos[i].Y = clampFloat(pos[i].Y+disp[i].Y/d*move, layoutMargin, 1-layoutMargin)
		}
	}
	out := make([]Point, n)
	for i, p := range pos {
		out[i] = Point{p.X / aspect, p.Y}
	}
	return out
}

// goldenAngle spreads nodes placed one after another evenly around a
// circle.
var goldenAngle = math.Pi * (3 - math.Sqrt(5))

// other returns the node at the other end of edge e from node i, or -1 if
// e doesn't touch i.
func other(e [2]int, i int) int {
	switch i {
	case e[0]:
		return e[1]
	case e[1]:
		return e[0]
	}
	return -1
}

// apart returns how far p is from q, as x and y differences and a
// distance. Nodes i and j that sit on the same spot are pushed apart in a
// direction that depends on their indexes, so the result is never 0.
func apart(p, q Point, i, j int) (dx, dy, d float64) {
	dx, dy = p.X-q.X, p.Y-q.Y
	d = math.Hypot(dx, dy)
	if d < 1e-6 {
		a := float64(i*7+j) * goldenAngle
		dx, dy, d = 1e-3*math.Cos(a), 1e-3*math.Sin(a), 1e-3
	}
	return dx, dy, d
}

// clampFloat returns v limited to lo to hi.
func clampFloat(v, lo, hi float64) float64 { return max(lo, min(v, hi)) }
