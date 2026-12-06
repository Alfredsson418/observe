package widget

import "slices"

// TableColumn is a column of a view of totals: its title, its width in
// cells (0 for a column that shares the room the others leave, at least
// minFlexWidth), and how readily it is dropped when the screen is too
// narrow (higher numbers go first; 0 never goes).
type TableColumn struct {
	Title    string
	Width    int
	Priority int
}

// FitTable chooses which of cols fit a screen width cells wide, dropping
// the highest-priority-number columns (the rightmost first among equals)
// until the flexible ones get at least minFlexWidth each, and sizes them.
// It returns the indexes in cols of the columns kept, in order, and those
// columns sized for the list.
func FitTable(cols []TableColumn, width int) ([]int, []Column) {
	keep := make([]int, len(cols))
	for i := range keep {
		keep[i] = i
	}
	room := func() (rest, flex int) {
		rest = width
		for _, i := range keep {
			rest -= 2 // one cell of padding either side
			if cols[i].Width == 0 {
				flex++
			} else {
				rest -= cols[i].Width
			}
		}
		return rest, flex
	}
	for {
		rest, flex := room()
		if rest >= flex*minFlexWidth {
			break
		}
		drop := -1
		for n, i := range keep {
			if cols[i].Priority > 0 && (drop < 0 || cols[i].Priority >= cols[keep[drop]].Priority) {
				drop = n
			}
		}
		if drop < 0 {
			break
		}
		keep = slices.Delete(keep, drop, drop+1)
	}
	rest, flex := room()
	out := make([]Column, len(keep))
	for n, i := range keep {
		w := cols[i].Width
		if w == 0 {
			w = max(rest/max(flex, 1), minFlexWidth)
		}
		out[n] = Column{cols[i].Title, w}
	}
	return keep, out
}

// Pick returns the cells at the indexes keep, in that order.
func Pick(cells []string, keep []int) []string {
	out := make([]string, len(keep))
	for n, i := range keep {
		out[n] = cells[i]
	}
	return out
}
