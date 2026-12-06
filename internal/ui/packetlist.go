package ui

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"

	"github.com/Alfredsson418/observe/internal/capture"
)

// column is one column of the packet list: its header and width in cells.
type column struct {
	title string
	width int
}

// row is one line of the packet list: the text of each column, and the
// packet's class, which picks its colour.
type row struct {
	cells []string
	class capture.Class
}

// packetList is a scrolling, keyboard-driven list of rows, each coloured by
// its packet's class. It replaces the bubbles table, which can't colour
// individual rows.
type packetList struct {
	cols    []column
	rows    []row
	cursor  int // index of the selected row
	offset  int // index of the first row on screen
	height  int // total lines, including the two header lines
	focused bool

	plain bool                   // true turns all row colours off
	off   map[capture.Class]bool // classes whose rows are not coloured
}

// classInfo lists every coloured class, in the order the options popup
// shows them, with the name it uses.
var classInfo = []struct {
	class capture.Class
	name  string
}{
	{capture.ClassTCP, "TCP"},
	{capture.ClassTLS, "TLS / HTTPS"},
	{capture.ClassHTTP, "HTTP"},
	{capture.ClassTCPControl, "TCP setup/teardown (SYN, FIN)"},
	{capture.ClassTCPReset, "TCP reset (RST)"},
	{capture.ClassUDP, "UDP"},
	{capture.ClassDNS, "DNS, mDNS"},
	{capture.ClassICMP, "ICMP, e.g. ping"},
	{capture.ClassICMPError, "ICMP errors"},
	{capture.ClassARP, "ARP"},
	{capture.ClassMalformed, "Malformed packets"},
}

// rowStyle returns the style for rows of class, and false when they should
// use the terminal's normal colour: colours are off, the class is switched
// off, or it has no colour (ClassOther).
func (l *packetList) rowStyle(class capture.Class) (lipgloss.Style, bool) {
	if l.plain || l.off[class] {
		return lipgloss.Style{}, false
	}
	style, ok := classStyles[class]
	return style, ok
}

// headerLines is how many lines the column titles and the rule under them
// take.
const headerLines = 2

// c is shorthand for a colour that differs between light and dark terminals.
func c(light, dark string) lipgloss.AdaptiveColor {
	return lipgloss.AdaptiveColor{Light: light, Dark: dark}
}

// classStyles maps each packet class to the style of its rows. Classes not
// listed (ClassOther) use the terminal's normal colour.
var classStyles = map[capture.Class]lipgloss.Style{
	capture.ClassTCP:        lipgloss.NewStyle().Foreground(c("25", "153")),
	capture.ClassTCPControl: lipgloss.NewStyle().Foreground(c("243", "245")),
	capture.ClassTCPReset:   lipgloss.NewStyle().Foreground(c("160", "203")),
	capture.ClassTLS:        lipgloss.NewStyle().Foreground(c("91", "183")),
	capture.ClassHTTP:       lipgloss.NewStyle().Foreground(c("28", "150")),
	capture.ClassUDP:        lipgloss.NewStyle().Foreground(c("30", "116")),
	capture.ClassDNS:        lipgloss.NewStyle().Foreground(c("130", "222")),
	capture.ClassICMP:       lipgloss.NewStyle().Foreground(c("162", "218")),
	capture.ClassICMPError:  lipgloss.NewStyle().Foreground(c("166", "208")),
	capture.ClassARP:        lipgloss.NewStyle().Foreground(c("94", "187")),
	capture.ClassMalformed:  lipgloss.NewStyle().Foreground(lipgloss.Color("231")).Background(lipgloss.Color("124")),
}

var (
	listHeader      = lipgloss.NewStyle().Bold(true)
	listRule        = lipgloss.NewStyle().Foreground(lipgloss.Color("240"))
	selectedFocused = lipgloss.NewStyle().Foreground(lipgloss.Color("230")).Background(lipgloss.Color("62"))
	selectedBlurred = lipgloss.NewStyle().Foreground(lipgloss.Color("230")).Background(lipgloss.Color("238"))
)

// SetColumns replaces the columns. It returns nothing.
func (l *packetList) SetColumns(cols []column) { l.cols = cols }

// SetRows replaces the rows, keeping the cursor within them. The list keeps
// rows itself rather than a copy, so the caller must not change it later. It
// returns nothing.
func (l *packetList) SetRows(rows []row) {
	l.rows = rows
	l.SetCursor(l.cursor)
}

// SetHeight sets the total number of lines the list takes, h, including the
// header, and scrolls to keep the cursor on screen. It returns nothing.
func (l *packetList) SetHeight(h int) {
	l.height = h
	l.scroll()
}

// bodyHeight returns how many rows fit under the header, at least 1.
func (l *packetList) bodyHeight() int { return max(l.height-headerLines, 1) }

// Cursor returns the index of the selected row; 0 when the list is empty.
func (l *packetList) Cursor() int { return l.cursor }

// SetCursor selects row i, limited to the rows that exist, and scrolls to
// keep it on screen. It returns nothing.
func (l *packetList) SetCursor(i int) {
	l.cursor = max(min(i, len(l.rows)-1), 0)
	l.scroll()
}

// GotoBottom selects the last row. It returns nothing.
func (l *packetList) GotoBottom() { l.SetCursor(len(l.rows) - 1) }

// scroll moves offset as little as possible so the cursor's row is on
// screen. It returns nothing.
func (l *packetList) scroll() {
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
func (l *packetList) Update(msg tea.KeyMsg) {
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
// then the visible rows coloured by class (unless colours are off or the
// class is switched off), with the selected row highlighted
// (dimmer when the list doesn't have focus), padded with blank lines.
func (l *packetList) View() string {
	var b strings.Builder
	titles := make([]string, len(l.cols))
	for i, col := range l.cols {
		titles[i] = col.title
	}
	header := l.line(titles)
	b.WriteString(listHeader.Render(header) + "\n")
	b.WriteString(listRule.Render(strings.Repeat("─", runewidth.StringWidth(header))))

	end := min(l.offset+l.bodyHeight(), len(l.rows))
	for i := l.offset; i < end; i++ {
		text := l.line(l.rows[i].cells)
		switch style, ok := l.rowStyle(l.rows[i].class); {
		case i == l.cursor && l.focused:
			text = selectedFocused.Render(text)
		case i == l.cursor:
			text = selectedBlurred.Render(text)
		case ok:
			text = style.Render(text)
		}
		b.WriteString("\n" + text)
	}
	for i := end - l.offset; i < l.bodyHeight(); i++ {
		b.WriteString("\n")
	}
	return b.String()
}

// line lays out cells as one plain-text line: each cut to its column's width
// (ending in … when cut), padded to that width, with one space either side.
// Cells beyond the last column are ignored.
func (l *packetList) line(cells []string) string {
	var b strings.Builder
	for i, col := range l.cols {
		text := ""
		if i < len(cells) {
			text = cells[i]
		}
		b.WriteString(" " + runewidth.FillRight(runewidth.Truncate(text, col.width, "…"), col.width) + " ")
	}
	return b.String()
}
