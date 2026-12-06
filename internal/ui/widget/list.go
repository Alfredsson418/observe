// Package widget holds the pieces of the terminal UI that don't know about
// any one screen: the scrolling, coloured List and its Colours, columns
// that make way on narrow screens (FitTable), a help line fitted to the
// width (FitHelp), and drawing a popup over the screen (Overlay,
// ScrollLines).
package widget

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/ui/style"
)

// Column is one Column of the packet list: its header and width in cells.
type Column struct {
	Title string
	Width int
}

// Row is one line of the packet list: the text of each column, and the
// packet's class, TCP/UDP ports (0 if none), Proto name and process, which
// pick its colour, or a colour of its own (the Alerts tab's).
type Row struct {
	Cells   []string
	Class   packet.Class
	Ports   [2]uint16
	Proto   string
	Process string
	Style   *lipgloss.Style // a colour of the row's own, over rules and class; nil for none
}

// List is a scrolling, keyboard-driven list of rows, each coloured by
// its packet's class or a colour rule. It replaces the bubbles table, which
// can't colour individual rows. Its colours come from the config file, via
// Colours.ApplyConfig.
type List struct {
	cols    []Column
	rows    []Row
	cursor  int // index of the selected row
	offset  int // index of the first row on screen
	height  int // total lines, including the two header lines
	Focused bool

	Colours // how rows are coloured
}

// SetColumns replaces the columns. It returns nothing.
func (l *List) SetColumns(cols []Column) { l.cols = cols }

// Columns returns the list's columns.
func (l *List) Columns() []Column { return l.cols }

// Reshow returns l, colours and all, showing columns cols and rows rows in
// h lines (header included), focused, with row cursor selected. It
// scrolls from where prev was, so that swapping one list's rows for
// another's moves the view as little as possible.
func (l List) Reshow(prev List, cols []Column, rows []Row, cursor, h int) List {
	l.cols, l.rows, l.Focused = cols, nil, true
	l.cursor, l.offset = prev.cursor, prev.offset
	l.SetHeight(h)
	l.SetRows(rows)
	l.SetCursor(cursor)
	return l
}

// SetRows replaces the rows, keeping the cursor within them. The list keeps
// rows itself rather than a copy, so the caller must not change it later. It
// returns nothing.
func (l *List) SetRows(rows []Row) {
	l.rows = rows
	l.SetCursor(l.cursor)
}

// SetHeight sets the total number of lines the list takes, h, including the
// header, and scrolls to keep the cursor on screen. It returns nothing.
func (l *List) SetHeight(h int) {
	l.height = h
	l.scroll()
}

// ListHeight returns how many lines a List needs to show rows rows under
// its header.
func ListHeight(rows int) int { return rows + headerLines }

// Height returns how many lines the list takes, its header included.
func (l *List) Height() int { return l.height }

// RowAt returns the index of the row drawn on line y of the list's view
// (0 is the header's first line), and false if y shows no row: the header,
// blank lines under the last row, or outside the list.
func (l *List) RowAt(y int) (int, bool) {
	i := l.offset + y - headerLines
	if y < headerLines || y >= l.height || i >= len(l.rows) {
		return 0, false
	}
	return i, true
}

// bodyHeight returns how many rows fit under the header, at least 1.
func (l *List) bodyHeight() int { return max(l.height-headerLines, 1) }

// Cursor returns the index of the selected row; 0 when the list is empty.
func (l *List) Cursor() int { return l.cursor }

// SetCursor selects row i, limited to the rows that exist, and scrolls to
// keep it on screen. It returns nothing.
func (l *List) SetCursor(i int) {
	l.cursor = max(min(i, len(l.rows)-1), 0)
	l.scroll()
}

// GotoBottom selects the last row. It returns nothing.
func (l *List) GotoBottom() { l.SetCursor(len(l.rows) - 1) }

// scroll moves offset as little as possible so the cursor's row is on
// screen. It returns nothing.
func (l *List) scroll() {
	h := l.bodyHeight()
	if l.cursor < l.offset {
		l.offset = l.cursor
	}
	if l.cursor >= l.offset+h {
		l.offset = l.cursor - h + 1
	}
	l.offset = max(min(l.offset, len(l.rows)-h), 0)
}

// Update moves the cursor for key press msg: up/k and down/j by one row,
// pgup/ctrl+b and pgdown/ctrl+f by a page, u/ctrl+u and d/ctrl+d by half a
// page, home/g and end/G to the ends. Other keys are ignored. It returns
// nothing.
func (l *List) Update(msg tea.KeyMsg) {
	page := l.bodyHeight()
	switch msg.String() {
	case "up", "k":
		l.SetCursor(l.cursor - 1)
	case "down", "j":
		l.SetCursor(l.cursor + 1)
	case "pgup", "ctrl+b":
		l.SetCursor(l.cursor - page)
	case "pgdown", "ctrl+f":
		l.SetCursor(l.cursor + page)
	case "u", "ctrl+u":
		l.SetCursor(l.cursor - page/2)
	case "d", "ctrl+d":
		l.SetCursor(l.cursor + page/2)
	case "home", "g":
		l.SetCursor(0)
	case "end", "G":
		l.GotoBottom()
	}
}

// View returns the list as exactly height lines: the column titles, a rule,
// then the visible rows coloured by colour rule or class (see Colours.RowStyle), with
// the selected row highlighted
// (dimmer when the list doesn't have focus), padded with blank lines.
func (l *List) View() string {
	var b strings.Builder
	titles := make([]string, len(l.cols))
	for i, col := range l.cols {
		titles[i] = col.Title
	}
	header := l.Line(titles)
	b.WriteString(style.ListHeader.Render(header) + "\n")
	b.WriteString(style.ListRule.Render(strings.Repeat("─", runewidth.StringWidth(header))))

	end := min(l.offset+l.bodyHeight(), len(l.rows))
	for i := l.offset; i < end; i++ {
		text := l.Line(l.rows[i].Cells)
		switch st, ok := l.RowStyle(l.rows[i]); {
		case i == l.cursor && l.Focused:
			text = style.SelectedFocused.Render(text)
		case i == l.cursor:
			text = style.SelectedBlurred.Render(text)
		case ok:
			text = st.Render(text)
		}
		b.WriteString("\n" + text)
	}
	for i := end - l.offset; i < l.bodyHeight(); i++ {
		b.WriteString("\n")
	}
	return b.String()
}

// Line lays out cells as one plain-text Line: each cut to its column's width
// (ending in … when cut), padded to that width, with one space either side.
// Cells beyond the last column are ignored.
func (l *List) Line(cells []string) string {
	var b strings.Builder
	for i, col := range l.cols {
		text := ""
		if i < len(cells) {
			text = cells[i]
		}
		b.WriteString(" " + runewidth.FillRight(runewidth.Truncate(text, col.Width, "…"), col.Width) + " ")
	}
	return b.String()
}
