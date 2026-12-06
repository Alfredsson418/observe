package widget

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"
)

// Canvas is a block of terminal cells to draw lines and text on. Lines are
// drawn in braille dots, two across and four down per cell, so they look
// finer than whole characters; text is drawn over them. Each cell has one
// style (see AddStyle): the last thing drawn in it decides.
type Canvas struct {
	w, h   int
	dots   []uint8  // braille dot bits per cell
	text   []string // text per cell; "" for none, and for the cell after a wide character
	taken  []bool   // cells holding text, including the second half of wide characters
	style  []int    // index into styles per cell; -1 for the terminal's own colour
	styles []lipgloss.Style
}

// brailleBits are the bits of the braille dot at column x (0–1) and row y
// (0–3) of a cell, as Unicode numbers them.
var brailleBits = [2][4]uint8{{0x01, 0x02, 0x04, 0x40}, {0x08, 0x10, 0x20, 0x80}}

// NewCanvas returns an empty canvas w cells wide and h cells tall (at
// least 0 each).
func NewCanvas(w, h int) *Canvas {
	w, h = max(w, 0), max(h, 0)
	c := &Canvas{w: w, h: h, dots: make([]uint8, w*h), text: make([]string, w*h),
		taken: make([]bool, w*h), style: make([]int, w*h)}
	for i := range c.style {
		c.style[i] = -1
	}
	return c
}

// Size returns the canvas's width and height in cells.
func (c *Canvas) Size() (w, h int) { return c.w, c.h }

// AddStyle registers st for drawing and returns its id for Line and Text.
func (c *Canvas) AddStyle(st lipgloss.Style) int {
	c.styles = append(c.styles, st)
	return len(c.styles) - 1
}

// Line draws a straight line of dots from dot (x0, y0) to dot (x1, y1), in
// dot coordinates (twice the width and four times the height in cells),
// with style id st (-1 for none). Dots off the canvas are skipped. Cells
// holding text keep it. It returns nothing.
func (c *Canvas) Line(x0, y0, x1, y1, st int) {
	dx, dy := abs(x1-x0), -abs(y1-y0)
	sx, sy := sign(x1-x0), sign(y1-y0)
	e := dx + dy
	for {
		c.dot(x0, y0, st)
		if x0 == x1 && y0 == y1 {
			return
		}
		e2 := 2 * e // Bresenham's algorithm: step along x, y or both
		if e2 >= dy {
			e += dy
			x0 += sx
		}
		if e2 <= dx {
			e += dx
			y0 += sy
		}
	}
}

// dot sets dot (x, y), in dot coordinates, with style id st, unless it is
// off the canvas or its cell holds text. It returns nothing.
func (c *Canvas) dot(x, y, st int) {
	if x < 0 || y < 0 || x >= 2*c.w || y >= 4*c.h {
		return
	}
	i := y/4*c.w + x/2
	if c.taken[i] {
		return
	}
	c.dots[i] |= brailleBits[x%2][y%4]
	c.style[i] = st
}

// Free reports whether the n cells from column x of row y are on the
// canvas and hold no text yet.
func (c *Canvas) Free(x, y, n int) bool {
	if y < 0 || y >= c.h || x < 0 || x+n > c.w {
		return false
	}
	for i := range n {
		if c.taken[y*c.w+x+i] {
			return false
		}
	}
	return true
}

// Text writes s from column x of row y with style id st (-1 for none),
// over any dots, cutting it at the canvas's right edge. Wide characters
// take two cells. It returns nothing.
func (c *Canvas) Text(x, y int, s string, st int) {
	if y < 0 || y >= c.h {
		return
	}
	for _, r := range s {
		rw := runewidth.RuneWidth(r)
		if rw == 0 {
			continue
		}
		if x >= 0 && x+rw <= c.w {
			i := y*c.w + x
			c.text[i], c.taken[i], c.style[i], c.dots[i] = string(r), true, st, 0
			if rw == 2 {
				c.text[i+1], c.taken[i+1], c.dots[i+1] = "", true, 0
			}
		}
		x += rw
	}
}

// Frame draws a box with rounded corners around the cells from column x of
// row y, w cells wide and h tall, with title on its top edge, in style id
// st (-1 for none). Its edges count as text, so lines stop at them and
// labels keep off them. A box smaller than 2 by 2 is not drawn. It returns
// nothing.
func (c *Canvas) Frame(x, y, w, h int, title string, st int) {
	if w < 2 || h < 2 {
		return
	}
	top := "╭" + strings.Repeat("─", w-2) + "╮"
	c.Text(x, y, top, st)
	for row := y + 1; row < y+h-1; row++ {
		c.Text(x, row, "│", st)
		c.Text(x+w-1, row, "│", st)
	}
	c.Text(x, y+h-1, "╰"+strings.Repeat("─", w-2)+"╯", st)
	if title != "" && w > 6 {
		c.Text(x+2, y, " "+runewidth.Truncate(title, w-6, "…")+" ", st)
	}
}

// View returns the canvas as h lines of w cells, each run of cells with the
// same style rendered once.
func (c *Canvas) View() string {
	lines := make([]string, c.h)
	for y := range c.h {
		var b, run strings.Builder
		cur := -1
		flush := func() {
			if cur >= 0 {
				b.WriteString(c.styles[cur].Render(run.String()))
			} else {
				b.WriteString(run.String())
			}
			run.Reset()
		}
		for x := range c.w {
			i := y*c.w + x
			var cell string
			switch {
			case c.taken[i]:
				cell = c.text[i] // "" for the second half of a wide character
			case c.dots[i] != 0:
				cell = string(rune(0x2800 + int(c.dots[i])))
			default:
				cell = " "
			}
			st := c.style[i]
			if cell == " " {
				st = -1
			}
			if st != cur && cell != "" {
				flush()
				cur = st
			}
			run.WriteString(cell)
		}
		flush()
		lines[y] = b.String()
	}
	return strings.Join(lines, "\n")
}

// abs returns the absolute value of n.
func abs(n int) int { return max(n, -n) }

// sign returns -1, 0 or 1 as n is negative, zero or positive.
func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}
