package ui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/Alfredsson418/observe/internal/capture"
)

// Rows of the options popup, top to bottom. The class toggles follow
// optColours, one per entry in classInfo.
const (
	optFilter  = iota // display filter field
	optColours        // colour rows on/off
	optFirstClass
)

// optionsState is the options popup's own state; the settings it changes
// live in the Model (filter) and its packetList (colours).
type optionsState struct {
	cursor int             // highlighted row, see optFilter
	field  textinput.Model // the display filter being edited
	err    string          // why the expression in field doesn't compile
	status string          // result of the last filter applied here
}

// newOptionsState returns the popup state with an empty filter field.
func newOptionsState() optionsState {
	ti := textinput.New()
	ti.Prompt = "› "
	ti.Placeholder = "e.g. udp port 53 (empty shows all)"
	ti.CharLimit = 1024
	ti.Width = 40
	return optionsState{field: ti}
}

// optionRows returns how many rows the popup has.
func optionRows() int { return optFirstClass + len(classInfo) }

// openOptions opens the options popup on the filter row, with the field
// holding the current display filter. It returns the updated model and the
// command that starts the field's cursor blinking.
func (m Model) openOptions() (tea.Model, tea.Cmd) {
	m.mode = modeOptions
	m.options.cursor, m.options.err, m.options.status = optFilter, "", ""
	m.options.field.SetValue(m.filter.String())
	m.options.field.CursorEnd()
	return m, m.options.field.Focus()
}

// handleOptionsKey applies key press msg to the options popup. esc closes
// it; up/down and tab/shift+tab move between rows. On the filter row, enter
// applies the typed filter (if it compiles) and other keys edit it, checked
// as you type. On the other rows space, enter or x toggles the row, k/j also
// move, a switches every class on, n every class off, and o closes. Changes
// take effect at once. It returns the next model and command.
func (m Model) handleOptionsKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		return m.closeOptions(), nil
	case "up", "shift+tab":
		return m.moveOption(-1)
	case "down", "tab":
		return m.moveOption(1)
	}

	if m.options.cursor == optFilter {
		if msg.String() == "enter" {
			m.applyOptionsFilter()
			return m, nil
		}
		var cmd tea.Cmd
		m.options.field, cmd = m.options.field.Update(msg)
		m.options.err, m.options.status = "", ""
		if _, err := capture.NewDisplayFilter(m.options.field.Value(), m.src.LinkType()); err != nil {
			m.options.err = err.Error()
		}
		return m, cmd
	}

	switch msg.String() {
	case "k":
		return m.moveOption(-1)
	case "j":
		return m.moveOption(1)
	case "o":
		return m.closeOptions(), nil
	case " ", "enter", "x":
		m.toggleOption(m.options.cursor)
	case "a", "n":
		for _, c := range classInfo {
			m.list.off[c.class] = msg.String() == "n"
		}
	}
	return m, nil
}

// closeOptions closes the popup, dropping any filter typed but not applied,
// and returns the updated model.
func (m Model) closeOptions() Model {
	m.mode = modeNormal
	m.options.field.Blur()
	return m
}

// moveOption moves the popup's highlight by delta rows, stopping at the
// ends, and focuses the filter field only while it is highlighted. It
// returns the updated model and, when the field gains focus, its blink
// command.
func (m Model) moveOption(delta int) (tea.Model, tea.Cmd) {
	m.options.cursor = max(min(m.options.cursor+delta, optionRows()-1), 0)
	if m.options.cursor == optFilter {
		return m, m.options.field.Focus()
	}
	m.options.field.Blur()
	return m, nil
}

// toggleOption flips the setting on popup row: colours on/off for
// optColours, or one class's colour for the class rows. Other rows are
// ignored. It returns nothing.
func (m *Model) toggleOption(row int) {
	switch {
	case row == optColours:
		m.list.plain = !m.list.plain
	case row >= optFirstClass && row < optionRows():
		c := classInfo[row-optFirstClass].class
		m.list.off[c] = !m.list.off[c]
	}
}

// applyOptionsFilter applies the expression in the popup's filter field as
// the display filter, or records why it can't. On success the popup stays
// open and reports how many packets are shown. It returns nothing.
func (m *Model) applyOptionsFilter() {
	f, err := capture.NewDisplayFilter(m.options.field.Value(), m.src.LinkType())
	if err != nil {
		m.options.err, m.options.status = err.Error(), ""
		return
	}
	m.applyFilter(f)
	m.options.err = ""
	m.options.status = fmt.Sprintf("applied · showing %d of %d packets", len(m.shown), len(m.packets))
	if f == nil {
		m.options.status = "cleared · showing all packets"
	}
}

var (
	popupBox    = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("62")).Padding(0, 1)
	popupTitle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("230")).Background(lipgloss.Color("62")).Padding(0, 1)
	popupHeader = lipgloss.NewStyle().Bold(true)
	popupCursor = lipgloss.NewStyle().Foreground(lipgloss.Color("62")).Bold(true)
)

// optionsView returns the popup as a bordered box: the filter field with
// its error or result, the colours switch, one checkbox per class (each
// name in its own colour, dimmed when off or when colours are off), and the
// key help.
func (m Model) optionsView() string {
	var b strings.Builder
	mark := func(row int) string {
		if row == m.options.cursor {
			return popupCursor.Render("▸ ")
		}
		return "  "
	}
	check := func(on bool) string {
		if on {
			return "[x] "
		}
		return "[ ] "
	}

	b.WriteString(popupTitle.Render("Analysis options") + "\n\n")
	b.WriteString(popupHeader.Render("Display filter") + dim.Render("  hides rows, keeps packets") + "\n")
	b.WriteString(mark(optFilter) + m.options.field.View() + "\n")
	switch {
	case m.options.err != "":
		b.WriteString("  " + bad.Render("✗ "+m.options.err) + "\n")
	case m.options.status != "":
		b.WriteString("  " + live.Render(m.options.status) + "\n")
	case m.options.cursor == optFilter:
		b.WriteString("  " + dim.Render("enter to apply") + "\n")
	default:
		b.WriteString("\n")
	}

	b.WriteString("\n" + popupHeader.Render("Colours") + "\n")
	b.WriteString(mark(optColours) + check(!m.list.plain) + "Colour rows by kind of traffic\n")
	for i, c := range classInfo {
		row := optFirstClass + i
		name := c.name
		if style, ok := m.list.rowStyle(c.class); ok {
			name = style.Render(name)
		} else {
			name = dim.Render(name)
		}
		b.WriteString(mark(row) + "  " + check(!m.list.off[c.class]) + name + "\n")
	}

	b.WriteString("\n" + dim.Render("↑/↓ move · space toggle · a all · n none · esc close"))
	return popupBox.Render(b.String())
}

// overlay draws box, a block of lines, centred on top of screen, a block of
// lines width cells wide, and returns the result. Screen lines the box
// doesn't cover are unchanged; where it does, the line is cut around it
// without breaking colour codes. A box taller or wider than the screen is
// cut to fit.
func overlay(screen, box string, width int) string {
	lines := strings.Split(screen, "\n")
	boxLines := strings.Split(box, "\n")
	boxWidth := min(lipgloss.Width(box), width)
	top := max((len(lines)-len(boxLines))/2, 0)
	left := max((width-boxWidth)/2, 0)
	const reset = "\x1b[0m" // stop colours on one side bleeding into the other
	for i, bl := range boxLines {
		y := top + i
		if y >= len(lines) {
			break
		}
		bg := lines[y]
		if w := ansi.StringWidth(bg); w < width {
			bg += strings.Repeat(" ", width-w) // so the box lands at the same column on every line
		}
		lines[y] = ansi.Truncate(bg, left, "") + reset +
			ansi.Truncate(bl, boxWidth, "") + reset +
			ansi.TruncateLeft(bg, left+boxWidth, "")
	}
	return strings.Join(lines, "\n")
}
