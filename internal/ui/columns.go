// The packet list's columns: which ones exist, which the user shows and in
// what order (the "columns" setting and the options popup), how wide each
// is, and what each shows for a packet.

package ui

import (
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/ui/widget"
)

// numColumns is how many columns the packet list can show.
const numColumns = 12

// columnInfo lists every column the packet list can show, in its default
// order: its id in the config file, its title, its name in the options
// popup, and its width in cells. A width of 0 means the width depends on the
// screen (see listColumns).
var columnInfo = [numColumns]struct {
	id, title, name string
	width           int
}{
	{"no", "No.", "Packet number", 7},
	{"time", "Time", "Time", 11},
	{"source", "Source", "Source", 0},
	{"destination", "Destination", "Destination", 0},
	{"proto", "Proto", "Protocol", 10},
	{"process", "Process", "Process", 0},
	{"length", "Len", "Length on the wire", 6},
	{"captured", "Cap", "Captured length", 6},
	{"ttl", "TTL", "TTL / hop limit", 4},
	{"flags", "Flags", "TCP flags", 11},
	{"problem", "Problem", "TCP problem", 14},
	{"info", "Info", "Info", 0},
}

// ColumnIDs returns the config file ids of every column, for validating
// the "columns" setting.
func ColumnIDs() []string {
	ids := make([]string, numColumns)
	for i, c := range columnInfo {
		ids[i] = c.id
	}
	return ids
}

// columnIndex returns the index in columnInfo of the column with config id
// id, or -1 if there is none.
func columnIndex(id string) int {
	for i, c := range columnInfo {
		if c.id == id {
			return i
		}
	}
	return -1
}

// columnChoice is one column in the options popup: which column (an index
// into columnInfo) and whether it is shown.
type columnChoice struct {
	col int
	on  bool
}

// newColumnChoices returns every column, the ones named in ids (config ids,
// as the "columns" setting lists them) first, shown and in that order, then
// the rest, hidden, in columnInfo's order. Unknown ids are skipped.
func newColumnChoices(ids []string) []columnChoice {
	var out []columnChoice
	for _, id := range ids {
		if i := columnIndex(id); i >= 0 && !slices.ContainsFunc(out, func(c columnChoice) bool { return c.col == i }) {
			out = append(out, columnChoice{i, true})
		}
	}
	for i := range columnInfo {
		if !slices.ContainsFunc(out, func(c columnChoice) bool { return c.col == i }) {
			out = append(out, columnChoice{i, false})
		}
	}
	return out
}

// columnSetting returns the "columns" setting for choices: the ids of the
// shown columns, in order.
func columnSetting(choices []columnChoice) []string {
	var ids []string
	for _, c := range choices {
		if c.on {
			ids = append(ids, columnInfo[c.col].id)
		}
	}
	return ids
}

// visibleColumns returns the columns the list shows for choices, as indexes
// into columnInfo, in order: the shown ones, except Process when the
// capture doesn't know processes (processes is false).
func visibleColumns(choices []columnChoice, processes bool) []int {
	var out []int
	for _, c := range choices {
		if c.on && (processes || columnInfo[c.col].id != "process") {
			out = append(out, c.col)
		}
	}
	return out
}

// listColumns returns the list's columns for the columns in cols (indexes
// into columnInfo), sized for a terminal width cells wide. Most columns
// have fixed widths. Process gets an eighth of the width, between 10 and
// 20. With an Info column, Source and Destination get a quarter each of
// what's left, between 12 and 40, and Info the rest, at least 10; without
// one, they share what's left, between 12 and 60 each.
func listColumns(cols []int, width int) []widget.Column {
	rest, addrs, info := width-2*len(cols), 0, false // one cell of padding either side
	process := clamp(width/8, 10, 20)
	for _, i := range cols {
		switch columnInfo[i].id {
		case "source", "destination":
			addrs++
		case "info":
			info = true
		case "process":
			rest -= process
		default:
			rest -= columnInfo[i].width
		}
	}
	addr := clamp(rest/max(addrs, 1), 12, 60)
	if info {
		addr = clamp(rest/4, 12, 40)
	}
	out := make([]widget.Column, len(cols))
	for n, i := range cols {
		w := columnInfo[i].width
		switch columnInfo[i].id {
		case "source", "destination":
			w = addr
		case "process":
			w = process
		case "info":
			w = max(rest-addrs*addr, 10)
		}
		out[n] = widget.Column{Title: columnInfo[i].title, Width: w}
	}
	return out
}

// cell returns the text column col (an index into columnInfo) shows for
// packet p: addresses are src and dst as the list shows them (with host
// names or not), and the time counts from start.
func cell(col int, p packet.Packet, src, dst string, start time.Time) string {
	switch columnInfo[col].id {
	case "no":
		return strconv.Itoa(p.No)
	case "time":
		return fmt.Sprintf("%.6f", p.Time.Sub(start).Seconds())
	case "source":
		return src
	case "destination":
		return dst
	case "proto":
		return p.Proto
	case "process":
		return p.Process
	case "length":
		return strconv.Itoa(p.Length)
	case "captured":
		return strconv.Itoa(len(p.Data))
	case "ttl":
		if p.TTL == 0 {
			return ""
		}
		return strconv.Itoa(int(p.TTL))
	case "flags":
		return p.Flags
	case "problem":
		return p.Problem
	}
	return p.Info
}

// setColumns makes the list show the columns m.columns chooses, sized for
// the screen, and remakes every row to match. It returns nothing.
func (m *Model) setColumns() {
	m.visible = visibleColumns(m.columns, m.src.HasProcesses())
	m.list.SetColumns(listColumns(m.visible, max(m.width, 100)))
	m.rebuildRows()
}

// isColumnRow reports whether popup row is one of the column rows, and
// which entry of m.columns it is.
func isColumnRow(row int) (int, bool) {
	i := row - optFirstColumn
	return i, i >= 0 && i < numColumns
}

// toggleColumn shows or hides the column on popup row i of the column
// rows. The last shown column can't be hidden. It returns nothing.
func (m *Model) toggleColumn(i int) {
	if m.columns[i].on && len(columnSetting(m.columns)) == 1 {
		return
	}
	m.columns = slices.Clone(m.columns) // may be shared with an earlier copy of the model
	m.columns[i].on = !m.columns[i].on
	m.setColumns()
}

// moveColumn moves the column on popup row i of the column rows delta
// places (−1 is left, 1 right), and the popup's highlight with it. It does
// nothing at the ends. It returns nothing.
func (m *Model) moveColumn(i, delta int) {
	j := i + delta
	if j < 0 || j >= numColumns {
		return
	}
	m.columns = slices.Clone(m.columns)
	m.columns[i], m.columns[j] = m.columns[j], m.columns[i]
	m.options.cursor = optFirstColumn + j
	m.setColumns()
}
