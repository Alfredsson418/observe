package ui

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/Alfredsson418/observe/internal/config"
)

// Rows of the options popup, top to bottom: the filter field, the host
// names switch, one row per column of the packet list, the colours switch,
// one toggle per entry in classInfo, one row per colour rule, and finally
// the row for adding a rule. Rows after the classes move as rules are
// added, so use firstRuleRow and addRuleRow for them.
const (
	optFilter      = iota                        // display filter field
	optHostnames                                 // host names instead of addresses on/off
	optFirstColumn                               // first column row; there are numColumns
	optColours     = optFirstColumn + numColumns // colour rows on/off
	optFirstClass  = optColours + 1              // first class toggle
)

// optionsState is the options popup's own state; the settings it changes
// live in the Model (filter) and its packetList (colours and colour rules).
type optionsState struct {
	cursor     int             // highlighted row, see optFilter
	field      textinput.Model // the display filter being edited
	err        string          // why the expression in field doesn't compile
	status     string          // result of the last filter applied here
	ruleField  textinput.Model // the port, protocol or process being added
	ruleErr    string          // why the last rule couldn't be added
	ruleStatus string          // result of the last colour rule change
}

// newOptionsState returns the popup state with empty text fields.
func newOptionsState() optionsState {
	ti := textinput.New()
	ti.Prompt = "› "
	ti.Placeholder = "e.g. udp port 53 or process chrome (empty shows all)"
	ti.CharLimit = 1024
	ti.Width = 40

	pi := textinput.New()
	pi.Prompt = ""
	pi.Placeholder = "port, process or proto:NAME"
	pi.CharLimit = 64
	pi.Width = 28
	return optionsState{field: ti, ruleField: pi}
}

// firstRuleRow returns the popup row of the first colour rule.
func firstRuleRow() int { return optFirstClass + len(classInfo) }

// addRuleRow returns the popup row for adding a rule, the last row.
func (m Model) addRuleRow() int { return firstRuleRow() + len(m.list.rules) }

// ruleAt returns the index into m.list.rules of popup row, and false if row
// is not a colour rule row.
func (m Model) ruleAt(row int) (int, bool) {
	i := row - firstRuleRow()
	return i, i >= 0 && i < len(m.list.rules)
}

// openOptions opens the options popup on the filter row, with the field
// holding the current display filter. It returns the updated model and the
// command that starts the field's cursor blinking.
func (m Model) openOptions() (tea.Model, tea.Cmd) {
	m.mode = modeOptions
	m.options.err, m.options.status = "", ""
	m.options.ruleErr, m.options.ruleStatus = "", ""
	m.options.field.SetValue(m.filter.String())
	m.options.field.CursorEnd()
	m.options.ruleField.SetValue("")
	m.options.cursor = optFilter
	return m.focusOptionRow()
}

// handleOptionsKey applies key press msg to the options popup. Wherever the
// highlight is: esc closes the popup, and up/down or tab/shift+tab move
// between rows. On the filter row, enter applies the typed filter (if it
// compiles) and other keys edit it, checked as you type. The add-rule row
// is handled by handleAddRuleKey. On the other rows: space, enter or x
// toggles the row; on a column, ←/→ (or h/l) moves it left or right; on a
// colour rule, ←/→ changes its colour and d, delete or backspace removes
// it; k/j also move, g/G jump to the top and to the add-rule row, on the
// colour rows a switches every class on and n every class off, and o
// closes. Changes take effect at once. It returns the next model and
// command.
func (m Model) handleOptionsKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		return m.closeOptions()
	case "up", "shift+tab":
		return m.moveOption(-1)
	case "down", "tab":
		return m.moveOption(1)
	}

	switch m.options.cursor {
	case optFilter:
		if msg.String() == "enter" {
			m.applyOptionsFilter()
			return m, nil
		}
		var cmd tea.Cmd
		m.options.field, cmd = m.options.field.Update(msg)
		m.options.err, m.options.status = "", ""
		if _, err := m.compileFilter(m.options.field.Value()); err != nil {
			m.options.err = err.Error()
		}
		return m, cmd
	case m.addRuleRow():
		return m.handleAddRuleKey(msg)
	}

	switch msg.String() {
	case "k":
		return m.moveOption(-1)
	case "j":
		return m.moveOption(1)
	case "g", "home":
		return m.moveOption(-m.options.cursor)
	case "G", "end":
		return m.moveOption(m.addRuleRow() - m.options.cursor)
	case "o":
		return m.closeOptions()
	case " ", "enter", "x":
		m.toggleOption(m.options.cursor)
	case "a", "n":
		if m.options.cursor >= optColours && m.options.cursor < firstRuleRow() {
			for _, c := range classInfo {
				m.list.off[c.class] = msg.String() == "n"
			}
		}
	case "left", "h", "right", "l":
		delta := 1
		if k := msg.String(); k == "left" || k == "h" {
			delta = -1
		}
		if i, ok := isColumnRow(m.options.cursor); ok {
			m.moveColumn(i, delta)
		} else {
			m.cycleRuleColour(delta)
		}
	case "d", "delete", "backspace":
		return m.removeRule()
	}
	return m, nil
}

// handleAddRuleKey handles key press msg on the add-rule row: enter adds a
// rule for the typed port, process or protocol, and other keys, spaces
// included (process names can have them), edit the text. Letters are text
// here, so only the arrow keys, tab and esc (handled by handleOptionsKey)
// move or close. It returns the next model and command.
func (m Model) handleAddRuleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if msg.String() == "enter" {
		m.addRule()
		return m, nil
	}
	var cmd tea.Cmd
	m.options.ruleField, cmd = m.options.ruleField.Update(msg)
	m.options.ruleErr, m.options.ruleStatus = "", ""
	return m, cmd
}

// closeOptions closes the popup, dropping any filter or rule typed but not
// applied, and keeps the colour settings for next time (see storeSettings).
// It returns the updated model and, if the settings changed and are saved
// to a file, the command that saves them.
func (m Model) closeOptions() (tea.Model, tea.Cmd) {
	m.mode = modeNormal
	m.options.field.Blur()
	m.options.ruleField.Blur()
	return m, m.storeSettings()
}

// moveOption moves the popup's highlight by delta rows, stopping at the
// ends. It returns the model and command from focusOptionRow.
func (m Model) moveOption(delta int) (tea.Model, tea.Cmd) {
	m.options.cursor = max(min(m.options.cursor+delta, m.addRuleRow()), 0)
	return m.focusOptionRow()
}

// focusOptionRow gives keyboard focus to the text field on the highlighted
// row, if it has one, and takes it from the other field. It returns the
// updated model and, when a field gains focus, its blink command.
func (m Model) focusOptionRow() (tea.Model, tea.Cmd) {
	m.options.field.Blur()
	m.options.ruleField.Blur()
	switch m.options.cursor {
	case optFilter:
		return m, m.options.field.Focus()
	case m.addRuleRow():
		return m, m.options.ruleField.Focus()
	}
	return m, nil
}

// toggleOption flips the setting on popup row: colours on/off for
// optColours, host names for optHostnames, showing a column for the column
// rows, or one class's colour for the class rows. Other rows are ignored.
// It returns nothing.
func (m *Model) toggleOption(row int) {
	if i, ok := isColumnRow(row); ok {
		m.toggleColumn(i)
		return
	}
	switch {
	case row == optHostnames:
		m.hostnames = !m.hostnames
		m.rebuildRows()
	case row == optColours:
		m.list.plain = !m.list.plain
	case row >= optFirstClass && row < firstRuleRow():
		c := classInfo[row-optFirstClass].class
		m.list.off[c] = !m.list.off[c]
	}
}

// addRule adds a colour rule for what is typed on the add-rule row: a
// number is a port, "proto:NAME" a protocol matched against the Proto column
// without case, and anything else part of a process name. The rule gets the first palette colour no rule uses
// yet (or the next one in turn once all are used), and the field is
// cleared. The highlight stays on the add-rule row so more can be added. If
// the text is empty, not a port from 1 to 65535, not a protocol name, or
// already has a rule, it records why instead. It returns nothing.
func (m *Model) addRule() {
	text := strings.TrimSpace(m.options.ruleField.Value())
	var r colourRule
	if port, err := strconv.Atoi(text); err == nil {
		if port < 1 || port > 65535 {
			m.options.ruleErr = fmt.Sprintf("%d is not a port: use 1 to 65535", port)
			return
		}
		r.port = uint16(port)
	} else if prefix, name, ok := strings.Cut(text, ":"); ok && strings.EqualFold(prefix, "proto") {
		r.protocol = strings.TrimSpace(name)
		if !config.ProtocolPattern.MatchString(r.protocol) {
			m.options.ruleErr = fmt.Sprintf("%q is not a protocol name, e.g. proto:SSH", r.protocol)
			return
		}
	} else {
		r.process = text
	}
	switch {
	case text == "":
		m.options.ruleErr = "type a port, a process or proto:NAME first"
		return
	case slices.ContainsFunc(m.list.rules, func(o colourRule) bool { return strings.EqualFold(o.String(), r.String()) }):
		m.options.ruleErr = r.String() + " already has a colour"
		return
	case len(m.list.palette) == 0:
		m.options.ruleErr = "no colours to use: add some to palette in the config file"
		return
	}

	r.colour = len(m.list.rules) % len(m.list.palette)
	for i := range m.list.palette {
		if !slices.ContainsFunc(m.list.rules, func(o colourRule) bool { return o.colour == i }) {
			r.colour = i
			break
		}
	}
	m.list.rules = append(m.list.rules, r)
	m.options.ruleField.SetValue("")
	m.options.ruleErr = ""
	m.options.ruleStatus = fmt.Sprintf("%s is now %s", r, m.list.palette[r.colour].name)
	m.options.cursor = m.addRuleRow()
}

// cycleRuleColour moves the highlighted colour rule's colour delta steps
// through the palette, wrapping around. It does nothing unless a rule row
// is highlighted. It returns nothing.
func (m *Model) cycleRuleColour(delta int) {
	i, ok := m.ruleAt(m.options.cursor)
	n := len(m.list.palette)
	if !ok || n == 0 {
		return
	}
	m.list.rules[i].colour = ((m.list.rules[i].colour+delta)%n + n) % n
}

// removeRule deletes the highlighted colour rule. The highlight stays at
// the same position, which is now the next rule or the add-rule row. It does
// nothing unless a rule row is highlighted. It returns the model and
// command from focusOptionRow.
func (m Model) removeRule() (tea.Model, tea.Cmd) {
	i, ok := m.ruleAt(m.options.cursor)
	if !ok {
		return m, nil
	}
	gone := m.list.rules[i]
	// Copy: the old slice may be shared with an earlier copy of the model.
	m.list.rules = slices.Delete(slices.Clone(m.list.rules), i, i+1)
	m.options.ruleErr, m.options.ruleStatus = "", gone.String()+" removed"
	return m.focusOptionRow()
}

// applyOptionsFilter applies the expression in the popup's filter field as
// the display filter, or records why it can't. On success the popup stays
// open and reports how many packets are shown. It returns nothing.
func (m *Model) applyOptionsFilter() {
	f, err := m.compileFilter(m.options.field.Value())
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

// optionsView returns the popup as a bordered box: the title, then the
// filter field with its error or result, the colours switch, one checkbox
// per class (each name in its own colour, dimmed when off), the colour
// rules (each in its colour) and the add-rule row with its error or result, and
// finally the key help for the highlighted row. When the box would be
// taller than the screen, the middle part scrolls to keep the highlighted
// row in view, with markers where rows are hidden.
func (m Model) optionsView() string {
	var body []string
	cursorLine := 0
	add := func(row int, text string) {
		mark := "  "
		if row == m.options.cursor {
			mark, cursorLine = popupCursor.Render("▸ "), len(body)
		}
		body = append(body, mark+text)
	}
	note := func(err, status, idle string) {
		switch {
		case err != "":
			body = append(body, "  "+bad.Render("✗ "+err))
		case status != "":
			body = append(body, "  "+live.Render(status))
		default:
			body = append(body, "  "+dim.Render(idle))
		}
	}
	check := func(on bool) string {
		if on {
			return "[x] "
		}
		return "[ ] "
	}

	body = append(body, popupHeader.Render("Display filter")+dim.Render("  hides rows, keeps packets"))
	add(optFilter, m.options.field.View())
	idle := ""
	if m.options.cursor == optFilter {
		idle = "enter to apply"
	}
	note(m.options.err, m.options.status, idle)

	body = append(body, "", popupHeader.Render("Display"))
	add(optHostnames, check(m.hostnames)+"Show host names"+dim.Render("  from DNS and TLS, instead of addresses"))
	body = append(body, "  Columns"+dim.Render("  left to right"))
	for i, c := range m.columns {
		info := columnInfo[c.col]
		text := "  " + check(c.on) + info.name
		if info.id == "process" && !m.src.HasProcesses() {
			text += dim.Render("  (not in this capture)")
		}
		add(optFirstColumn+i, text)
	}

	body = append(body, "", popupHeader.Render("Colours"))
	add(optColours, check(!m.list.plain)+"Colour rows")
	for i, c := range classInfo {
		name := dim.Render(c.name)
		if style, ok := m.list.classStyle(c.class); ok {
			name = style.Render(c.name)
		}
		add(optFirstClass+i, "  "+check(!m.list.off[c.class])+name)
	}

	body = append(body, "", popupHeader.Render("Port, process & protocol colours")+dim.Render("  beat the colours above"))
	for i, r := range m.list.rules {
		swatch := m.list.palette[r.colour].name
		if !m.list.plain {
			swatch = m.list.palette[r.colour].style.Render(swatch)
		}
		add(firstRuleRow()+i, fmt.Sprintf("  %-22s %s", r, swatch))
	}
	add(m.addRuleRow(), "  + add  "+m.options.ruleField.View())
	idle = ""
	if m.options.cursor == m.addRuleRow() {
		idle = "8080 · chrome (part of a process name) · proto:SSH"
	}
	note(m.options.ruleErr, m.options.ruleStatus, idle)

	header := []string{popupTitle.Render("Analysis options"), ""}
	footer := []string{"", dim.Render(m.optionsHelp())}
	if m.height > 0 {
		// Leave the screen's first and last line uncovered (the box is
		// centred, so it must be at most height-2 tall): the bottom line says
		// how to close the popup. The border takes 2 more lines. Keep at
		// least 3 body rows even on tiny screens.
		room := max(m.height-2-2-len(header)-len(footer), 3)
		body = scrollLines(body, cursorLine, room)
	}
	return popupBox.Render(strings.Join(slices.Concat(header, body, footer), "\n"))
}

// optionsHelp returns the key help for the highlighted popup row, unstyled.
func (m Model) optionsHelp() string {
	_, isColumn := isColumnRow(m.options.cursor)
	switch _, isRule := m.ruleAt(m.options.cursor); {
	case isColumn:
		return "space show/hide · ←/→ move left/right · ↑/↓ move · esc close"
	case m.options.cursor == optHostnames:
		return "↑/↓ move · space toggle · esc close"
	case m.options.cursor == optFilter:
		return "type a filter · enter apply · ↑/↓ move · esc close"
	case m.options.cursor == m.addRuleRow():
		return "type a port, process or proto:NAME · enter add · ↑/↓ move · esc close"
	case isRule:
		return "←/→ colour · d remove · ↑/↓ move · esc close"
	}
	return "↑/↓ move · space toggle · a all · n none · esc close"
}

// scrollLines returns at most room of lines, a window chosen to keep line
// cursor in view (roughly centred). When lines are cut off above or below,
// the first or last line of the window becomes a dim "more" marker. All of
// lines is returned when it fits.
func scrollLines(lines []string, cursor, room int) []string {
	if len(lines) <= room {
		return lines
	}
	start := max(min(cursor-room/2, len(lines)-room), 0)
	window := slices.Clone(lines[start : start+room])
	if start > 0 {
		window[0] = dim.Render(fmt.Sprintf("  ↑ %d more", start+1))
	}
	if end := start + room; end < len(lines) {
		window[room-1] = dim.Render(fmt.Sprintf("  ↓ %d more", len(lines)-end+1))
	}
	return window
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
