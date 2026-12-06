package ui

import (
	"cmp"
	"fmt"
	"maps"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"

	"github.com/Alfredsson418/observe/internal/capture"
	"github.com/Alfredsson418/observe/internal/config"
)

// column is one column of the packet list: its header and width in cells.
type column struct {
	title string
	width int
}

// row is one line of the packet list: the text of each column, and the
// packet's class, TCP/UDP ports (0 if none), Proto name and process, which
// pick its colour.
type row struct {
	cells   []string
	class   capture.Class
	ports   [2]uint16
	proto   string
	process string
}

// colourRule colours rows with the packetList's palette[colour]. Exactly
// one of its matchers is set: port matches rows with that source or
// destination port; protocol matches the Proto name, compared without case;
// process matches rows whose process name contains it, without case.
type colourRule struct {
	port     uint16
	protocol string
	process  string
	colour   int
}

// matches reports whether rule r applies to row.
func (r colourRule) matches(row row) bool {
	switch {
	case r.port != 0:
		return row.ports[0] == r.port || row.ports[1] == r.port
	case r.protocol != "":
		return strings.EqualFold(row.proto, r.protocol)
	}
	return row.process != "" && strings.Contains(strings.ToLower(row.process), strings.ToLower(r.process))
}

// String names what r matches, e.g. "port 8080", "proto SSH" or "process
// chrome", for the popup.
func (r colourRule) String() string {
	switch {
	case r.port != 0:
		return fmt.Sprintf("port %d", r.port)
	case r.protocol != "":
		return "proto " + r.protocol
	}
	return "process " + r.process
}

// paletteColour is one named colour from the config's palette.
type paletteColour struct {
	name  string
	style lipgloss.Style
}

// packetList is a scrolling, keyboard-driven list of rows, each coloured by
// its packet's class or a colour rule. It replaces the bubbles table, which
// can't colour individual rows. Its colours come from the config file, via
// applyConfig.
type packetList struct {
	cols    []column
	rows    []row
	cursor  int // index of the selected row
	offset  int // index of the first row on screen
	height  int // total lines, including the two header lines
	focused bool

	styles  map[capture.Class]lipgloss.Style // row style per class
	palette []paletteColour                  // colours rules can use
	plain   bool                             // true turns all row colours off
	off     map[capture.Class]bool           // classes whose rows are not coloured
	rules   []colourRule                     // first match wins, before classes
}

// classInfo lists every coloured class, in the order the options popup
// shows them, with its id in the config file and the name the popup uses.
var classInfo = []struct {
	class capture.Class
	id    string
	name  string
}{
	{capture.ClassTCP, "tcp", "TCP"},
	{capture.ClassTLS, "tls", "TLS / HTTPS"},
	{capture.ClassHTTP, "http", "HTTP"},
	{capture.ClassTCPControl, "tcp_control", "TCP setup/teardown (SYN, FIN)"},
	{capture.ClassTCPReset, "tcp_reset", "TCP reset (RST)"},
	{capture.ClassTCPProblem, "tcp_problem", "TCP problems (retransmission, dup ACK…)"},
	{capture.ClassUDP, "udp", "UDP"},
	{capture.ClassDNS, "dns", "DNS, mDNS"},
	{capture.ClassICMP, "icmp", "ICMP, e.g. ping"},
	{capture.ClassICMPError, "icmp_error", "ICMP errors"},
	{capture.ClassARP, "arp", "ARP"},
	{capture.ClassMalformed, "malformed", "Malformed packets"},
}

// ClassIDs returns the config file ids of every coloured class, for
// validating the "classes" setting.
func ClassIDs() []string {
	ids := make([]string, len(classInfo))
	for i, c := range classInfo {
		ids[i] = c.id
	}
	return ids
}

// styleFor returns the lipgloss style for a colour from the config: an
// adaptive foreground (Light on light terminals, Dark on dark ones; if only
// one is set it is used for both) and an optional background.
func styleFor(c config.Colour) lipgloss.Style {
	s := lipgloss.NewStyle()
	light, dark := cmp.Or(c.Light, c.Dark), cmp.Or(c.Dark, c.Light)
	if light != "" {
		s = s.Foreground(lipgloss.AdaptiveColor{Light: light, Dark: dark})
	}
	if c.Background != "" {
		s = s.Background(lipgloss.Color(c.Background))
	}
	return s
}

// applyConfig sets the list's colours, switches and colour rules from cfg,
// which should have passed cfg.Validate(KnownIDs()). Classes cfg doesn't
// mention are left uncoloured, and colour rules naming a colour not in the
// palette are skipped. It returns nothing.
func (l *packetList) applyConfig(cfg config.Config) {
	l.plain = !cfg.Colours
	l.styles = map[capture.Class]lipgloss.Style{}
	l.off = map[capture.Class]bool{}
	for _, c := range classInfo {
		cl, ok := cfg.Classes[c.id]
		if !ok {
			continue
		}
		l.styles[c.class] = styleFor(cl.Colour)
		l.off[c.class] = !cl.Enabled
	}

	l.palette = nil
	index := map[string]int{}
	for i, p := range cfg.Palette {
		l.palette = append(l.palette, paletteColour{p.Name, styleFor(p.Colour)})
		index[p.Name] = i
	}
	l.rules = nil
	for _, pc := range cfg.Rules {
		if i, ok := index[pc.Colour]; ok {
			l.rules = append(l.rules, colourRule{port: uint16(pc.Port), protocol: pc.Protocol, process: pc.Process, colour: i})
		}
	}
}

// toConfig returns base with the settings the options popup can change
// (colours on/off, each class on/off, the colour rules) replaced by the
// list's current ones. Colour values, the palette and port names are kept
// from base, since the popup doesn't edit them.
func (l *packetList) toConfig(base config.Config) config.Config {
	out := base
	out.Colours = !l.plain
	out.Classes = maps.Clone(base.Classes)
	for _, c := range classInfo {
		if cl, ok := out.Classes[c.id]; ok {
			cl.Enabled = !l.off[c.class]
			out.Classes[c.id] = cl
		}
	}
	out.Rules = []config.Rule{}
	for _, r := range l.rules {
		out.Rules = append(out.Rules, config.Rule{Port: int(r.port), Protocol: r.protocol, Process: r.process, Colour: l.palette[r.colour].name})
	}
	return out
}

// classStyle returns the style for rows of class, and false when they should
// use the terminal's normal colour: colours are off, the class is switched
// off, or it has no colour (ClassOther). Colour rules are not considered.
func (l *packetList) classStyle(class capture.Class) (lipgloss.Style, bool) {
	if l.plain || l.off[class] {
		return lipgloss.Style{}, false
	}
	style, ok := l.styles[class]
	return style, ok
}

// rowStyle returns the style for row r, and false when it should use the
// terminal's normal colour. With colours on, the first colour rule matching
// r (by either of its ports, or its Proto name) wins; otherwise r is coloured by its class, as
// classStyle decides.
func (l *packetList) rowStyle(r row) (lipgloss.Style, bool) {
	if l.plain {
		return lipgloss.Style{}, false
	}
	for _, rule := range l.rules {
		if rule.matches(r) && rule.colour < len(l.palette) {
			return l.palette[rule.colour].style, true
		}
	}
	return l.classStyle(r.class)
}

// headerLines is how many lines the column titles and the rule under them
// take.
const headerLines = 2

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
// then the visible rows coloured by colour rule or class (see rowStyle), with
// the selected row highlighted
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
		switch style, ok := l.rowStyle(l.rows[i]); {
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
