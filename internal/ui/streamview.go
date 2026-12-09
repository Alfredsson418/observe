// Follow stream (r): what one TCP connection carried, reassembled from the
// held packets, full screen. Each side has its own colour; the data shows
// as text, with unprintable bytes as dots, or as hex (x).

package ui

import (
	"fmt"
	"net"
	"strings"

	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/Alfredsson418/observe/internal/analyze"
	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/ui/style"
	"github.com/Alfredsson418/observe/internal/ui/widget"
)

// streamState is the open stream view: the stream, the names learned for
// its ends (by "ip:port"), whether it shows hex, the view that scrolls it,
// and the mode esc goes back to.
type streamState struct {
	s     analyze.Stream
	names map[string]string
	hex   bool
	view  viewport.Model
	from  mode
}

// connectionPackets returns the held packets of TCP connection key (see
// convKey), in capture order, with the names learned for its ends.
func (m *Model) connectionPackets(key string) ([]packet.Packet, map[string]string) {
	var ps []packet.Packet
	names := map[string]string{}
	for _, p := range m.packets {
		if k, ok := convKey(p); ok && k == key {
			ps = append(ps, p)
			if p.SrcHost != "" {
				names[p.Src] = p.SrcHost
			}
			if p.DstHost != "" {
				names[p.Dst] = p.DstHost
			}
		}
	}
	return ps, names
}

// openStream shows the stream of the TCP connection key (see convKey),
// reassembled from the packets held now, and remembers from, the mode esc
// goes back to. If key isn't a TCP connection, or no packet of it is held,
// it stays where it is and says why in the notice. It returns the next
// model and command.
func (m Model) openStream(key string, from mode) (tea.Model, tea.Cmd) {
	if !strings.HasPrefix(key, "TCP ") {
		m.notice, m.noticeErr = "only TCP connections can be followed", true
		return m, nil
	}
	ps, names := m.connectionPackets(key)
	s := analyze.Reassemble(ps)
	if s.A == "" {
		m.notice, m.noticeErr = "no packets of this connection are held", true
		return m, nil
	}
	m.stream = streamState{s: s, names: names, hex: false, from: from, view: viewport.New(0, 0)}
	m.mode = modeStream
	m.layoutStream()
	return m, nil
}

// followSelected opens the stream of the selected packet's connection. It
// returns the next model and command; with no packet selected, or one that
// isn't TCP, it says why in the notice instead.
func (m Model) followSelected() (tea.Model, tea.Cmd) {
	p, ok := m.selected()
	if !ok {
		return m, nil
	}
	k, ok := convKey(p)
	if !ok || p.Transport != "TCP" {
		m.notice, m.noticeErr = "only TCP connections can be followed", true
		return m, nil
	}
	return m.openStream(k, modeNormal)
}

// layoutStream sizes the stream view to the screen, under the title line
// and its own header, above the status and help lines, and lays out its
// text again for the width. It keeps the scroll position. It returns
// nothing.
func (m *Model) layoutStream() {
	v := &m.stream.view
	v.Width, v.Height = max(m.width, 1), max(m.height-4, 1)
	at := v.YOffset
	v.SetContent(streamContent(m.stream.s, m.stream.hex, v.Width))
	v.SetYOffset(at)
}

// streamStyle returns the style of side A's bytes if fromA is true, and
// otherwise of side B's.
func streamStyle(fromA bool) lipgloss.Style {
	if fromA {
		return style.StreamA
	}
	return style.StreamB
}

// streamContent returns stream s laid out for a view width cells wide:
// each chunk on its own lines in its side's colour, as text (wrapped at
// width) or, if hex is true, as hex dumps that count each side's bytes
// from 0. Bytes that weren't captured show as a dim line saying how many.
// A stream with no data says so.
func streamContent(s analyze.Stream, hex bool, width int) string {
	if len(s.Chunks) == 0 {
		return style.Dim.Render("No data was captured on this connection.")
	}
	var lines []string
	var at [2]int // bytes of each side shown so far, for the hex offsets
	for _, c := range s.Chunks {
		side := 1
		if c.FromA {
			side = 0
		}
		if c.Missing > 0 {
			lines = append(lines, style.Dim.Render(fmt.Sprintf("··· %s bytes not captured ···", thousands(c.Missing))))
			at[side] += c.Missing
		}
		if len(c.Data) == 0 {
			continue
		}
		var text []string
		if hex {
			text = hexLines(c.Data, at[side])
		} else {
			text = textLines(c.Data, width)
		}
		at[side] += len(c.Data)
		st := streamStyle(c.FromA)
		for _, l := range text {
			lines = append(lines, st.Render(l))
		}
	}
	return strings.Join(lines, "\n")
}

// textLines returns data as lines of text at most width cells wide: line
// feeds end lines, carriage returns are dropped, tabs become spaces, and
// any other byte outside printable ASCII shows as a dot.
func textLines(data []byte, width int) []string {
	width = max(width, 1)
	var lines []string
	var b strings.Builder
	n := 0
	flush := func() {
		lines = append(lines, b.String())
		b.Reset()
		n = 0
	}
	for _, c := range data {
		switch {
		case c == '\n':
			flush()
			continue
		case c == '\r':
			continue
		case c == '\t':
			c = ' '
		case c < 0x20 || c > 0x7e:
			c = '.'
		}
		if n == width {
			flush()
		}
		b.WriteByte(c)
		n++
	}
	if n > 0 {
		flush()
	}
	return lines
}

// hexLines returns data as hex dump lines of 16 bytes each, with offsets
// counted from start: offset, the bytes in hex, then as text with dots for
// unprintable bytes.
func hexLines(data []byte, start int) []string {
	var lines []string
	for i := 0; i < len(data); i += 16 {
		row := data[i:min(i+16, len(data))]
		var hx, txt strings.Builder
		for j := range 16 {
			switch {
			case j < len(row):
				fmt.Fprintf(&hx, "%02x ", row[j])
			default:
				hx.WriteString("   ")
			}
			if j == 7 {
				hx.WriteByte(' ')
			}
		}
		for _, c := range row {
			if c < 0x20 || c > 0x7e {
				c = '.'
			}
			txt.WriteByte(c)
		}
		lines = append(lines, fmt.Sprintf("%08x  %s |%s|", start+i, hx.String(), txt.String()))
	}
	return lines
}

// streamEnd returns end, an "ip:port" of the stream, as the header shows
// it: with the name learned for its address instead when host names are
// on and one is known.
func (m Model) streamEnd(end string) string {
	host := m.stream.names[end]
	if !m.hostnames || host == "" {
		return end
	}
	if _, port, err := net.SplitHostPort(end); err == nil {
		return host + ":" + port
	}
	return host
}

// streamHeader returns the line above the stream: both ends in their
// colours, the bytes each sent, and how many weren't captured, cut to the
// width.
func (m Model) streamHeader() string {
	s := m.stream.s
	line := streamStyle(true).Render("A "+m.streamEnd(s.A)) + style.Dim.Render(" ⇄ ") +
		streamStyle(false).Render("B "+m.streamEnd(s.B)) +
		style.Dim.Render(fmt.Sprintf(" · A sent %s · B sent %s", humanBytes(s.Bytes[0]), humanBytes(s.Bytes[1])))
	if missing := s.Missing[0] + s.Missing[1]; missing > 0 {
		line += style.Warn.Render(fmt.Sprintf(" · %s bytes not captured", thousands(missing)))
	}
	return lipgloss.NewStyle().MaxWidth(m.width).Render(line)
}

// streamView returns the stream view: its header and the scrolling stream.
func (m Model) streamView() string {
	return m.streamHeader() + "\n" + m.stream.view.View()
}

// handleStreamKey applies key press msg to the stream view: esc goes back
// to where it was opened, x switches between text and hex, q and b leave
// as in the packet view, and the list's movement keys scroll. It returns
// the next model and command.
func (m Model) handleStreamKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m.notice = ""
	v := &m.stream.view
	switch msg.String() {
	case "esc":
		m.mode = m.stream.from
		m.stream = streamState{}
		m.refreshTables()
	case "q":
		return m.leave(quit)
	case "b":
		if m.back != nil {
			return m.leave(goBack)
		}
	case "x":
		m.stream.hex = !m.stream.hex
		v.SetContent(streamContent(m.stream.s, m.stream.hex, v.Width))
		v.GotoTop()
	case "up", "k":
		v.LineUp(1)
	case "down", "j":
		v.LineDown(1)
	case "pgup", "ctrl+b":
		v.ViewUp()
	case "pgdown", "ctrl+f", " ":
		v.ViewDown()
	case "u", "ctrl+u":
		v.HalfViewUp()
	case "d", "ctrl+d":
		v.HalfViewDown()
	case "g", "home":
		v.GotoTop()
	case "G", "end":
		v.GotoBottom()
	}
	return m, nil
}

// streamHelp returns the stream view's key help, fitted to the width.
func (m Model) streamHelp() string {
	items := []widget.HelpItem{{Text: "q quit", Priority: 0}}
	if m.back != nil {
		items = append(items, widget.HelpItem{Text: "b setup", Priority: 0})
	}
	what := "hex"
	if m.stream.hex {
		what = "text"
	}
	items = append(items, widget.HelpItem{Text: "esc back", Priority: 0}, widget.HelpItem{Text: "x " + what, Priority: 1},
		widget.HelpItem{Text: "↑/↓ scroll", Priority: 2}, widget.HelpItem{Text: "u/d half page", Priority: 3},
		widget.HelpItem{Text: "g/G start/end", Priority: 3})
	return widget.FitHelp(items, m.width)
}
