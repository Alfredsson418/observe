package ui

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"

	"github.com/Alfredsson418/observe/internal/config"
	"github.com/Alfredsson418/observe/internal/ui/style"
	"github.com/Alfredsson418/observe/internal/ui/widget"
)

// Rows of the options popup, top to bottom: the filter field, the host
// names switch, one row per column of the packet list, the memory limit,
// the disk cache switch, the blocklists (read only), the colours switch,
// one toggle per entry in widget.ClassInfo, one row per colour rule, and finally
// the row for adding a rule. Rows after the classes move as rules are
// added, so use firstRuleRow and addRuleRow for them.
const (
	optFilter      = iota                        // display filter field
	optHostnames                                 // host names instead of addresses on/off
	optFirstColumn                               // first column row; there are numColumns
	optMaxPackets  = optFirstColumn + numColumns // packets kept in memory (←/→)
	optDiskCache   = optMaxPackets + 1           // disk cache on/off
	optBlocklists  = optDiskCache + 1            // the blocklists loaded (nothing to change)
	optColours     = optBlocklists + 1           // colour rows on/off
	optFirstClass  = optColours + 1              // first class toggle
)

// Tabs of the options popup, left to right. Each holds a run of rows: see
// optionTab and tabRows.
const (
	optTabFilter     = iota // the display filter
	optTabDisplay           // host names and columns
	optTabMemory            // the memory limit and disk cache
	optTabBlocklists        // the blocklists loaded, read only
	optTabColours           // colour switches and colour rules
	numOptTabs
)

// optTabNames are the popup tabs' names, by tab.
var optTabNames = [numOptTabs]string{"Filter", "Display", "Memory", "Blocklists", "Colours"}

// optionTab returns the popup tab that row is on.
func optionTab(row int) int {
	switch {
	case row == optFilter:
		return optTabFilter
	case row < optMaxPackets:
		return optTabDisplay
	case row < optBlocklists:
		return optTabMemory
	case row == optBlocklists:
		return optTabBlocklists
	}
	return optTabColours
}

// tabRows returns the first and last rows of popup tab tab.
func (m Model) tabRows(tab int) (first, last int) {
	switch tab {
	case optTabFilter:
		return optFilter, optFilter
	case optTabDisplay:
		return optHostnames, optFirstColumn + numColumns - 1
	case optTabMemory:
		return optMaxPackets, optDiskCache
	case optTabBlocklists:
		return optBlocklists, optBlocklists
	}
	return optColours, m.addRuleRow()
}

// optionsState is the options popup's own state; the settings it changes
// live in the Model (filter) and its packet list (colours and colour rules).
type optionsState struct {
	cursor     int             // highlighted row, see optFilter
	field      textinput.Model // the display filter being edited
	err        string          // why the expression in field doesn't compile
	status     string          // result of the last filter applied here
	ruleField  textinput.Model // the port, protocol or process being added
	ruleErr    string          // why the last rule couldn't be added
	ruleStatus string          // result of the last colour rule change
	memErr     string          // why the disk cache couldn't start
	memStatus  string          // result of the last memory change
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
func firstRuleRow() int { return optFirstClass + len(widget.ClassInfo) }

// addRuleRow returns the popup row for adding a rule, the last row.
func (m Model) addRuleRow() int { return firstRuleRow() + len(m.list.Rules) }

// ruleAt returns the index into m.list.rules of popup row, and false if row
// is not a colour rule row.
func (m Model) ruleAt(row int) (int, bool) {
	i := row - firstRuleRow()
	return i, i >= 0 && i < len(m.list.Rules)
}

// openOptions opens the options popup over the tab on screen, on the filter row, with the field
// holding the current display filter. It returns the updated model and the
// command that starts the field's cursor blinking.
func (m Model) openOptions() (tea.Model, tea.Cmd) {
	m.under, m.mode = m.tab(), modeOptions
	m.options.err, m.options.status = "", ""
	m.options.ruleErr, m.options.ruleStatus = "", ""
	m.options.memErr, m.options.memStatus = "", ""
	m.options.field.SetValue(m.filter.String())
	m.options.field.CursorEnd()
	m.options.ruleField.SetValue("")
	m.options.cursor = optFilter
	return m.focusOptionRow()
}

// handleOptionsKey applies key press msg to the options popup. Wherever the
// highlight is: esc closes the popup, tab and shift+tab switch tabs, and
// up/down move between the tab's rows. On the filter row, enter applies the typed filter (if it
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
	case "tab":
		return m.switchOptionTab(1)
	case "shift+tab":
		return m.switchOptionTab(-1)
	case "up":
		return m.moveOption(-1)
	case "down":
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
		first, _ := m.tabRows(optionTab(m.options.cursor))
		return m.moveOption(first - m.options.cursor)
	case "G", "end":
		_, last := m.tabRows(optionTab(m.options.cursor))
		return m.moveOption(last - m.options.cursor)
	case "o":
		return m.closeOptions()
	case " ", "enter", "x":
		m.toggleOption(m.options.cursor)
	case "a", "n":
		if m.options.cursor >= optColours && m.options.cursor < firstRuleRow() {
			for _, c := range widget.ClassInfo {
				m.list.Off[c.Class] = msg.String() == "n"
			}
		}
	case "left", "h", "right", "l":
		delta := 1
		if k := msg.String(); k == "left" || k == "h" {
			delta = -1
		}
		switch i, ok := isColumnRow(m.options.cursor); {
		case ok:
			m.moveColumn(i, delta)
		case m.options.cursor == optMaxPackets:
			m.stepMaxPackets(delta)
			m.options.memErr, m.options.memStatus = "", fmt.Sprintf("holding %d packets", len(m.packets))
		default:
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
// move, switch tabs or close. It returns the next model and command.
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

// closeOptions closes the popup, back to the tab it was opened over,
// dropping any filter or rule typed but not applied, and keeps the colour settings for next time (see storeSettings).
// It returns the updated model and, if the settings changed and are saved
// to a file, the command that saves them.
func (m Model) closeOptions() (tea.Model, tea.Cmd) {
	m.options.field.Blur()
	m.options.ruleField.Blur()
	m.leaveOverlay()
	return m, m.storeSettings()
}

// moveOption moves the popup's highlight by delta rows, stopping at the
// ends of its tab. It returns the model and command from focusOptionRow.
func (m Model) moveOption(delta int) (tea.Model, tea.Cmd) {
	first, last := m.tabRows(optionTab(m.options.cursor))
	m.options.cursor = clamp(m.options.cursor+delta, first, last)
	return m.focusOptionRow()
}

// switchOptionTab shows the popup tab delta tabs along (−1 left, 1 right),
// wrapping around, with its first row highlighted. It returns the model and
// command from focusOptionRow.
func (m Model) switchOptionTab(delta int) (tea.Model, tea.Cmd) {
	tab := (optionTab(m.options.cursor) + delta + numOptTabs) % numOptTabs
	m.options.cursor, _ = m.tabRows(tab)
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
	case row == optDiskCache:
		m.setDiskCache(!m.diskCache)
	case row == optHostnames:
		m.hostnames = !m.hostnames
		m.rebuildRows()
	case row == optColours:
		m.list.Plain = !m.list.Plain
	case row >= optFirstClass && row < firstRuleRow():
		c := widget.ClassInfo[row-optFirstClass].Class
		m.list.Off[c] = !m.list.Off[c]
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
	var r widget.Rule
	if port, err := strconv.Atoi(text); err == nil {
		if port < 1 || port > 65535 {
			m.options.ruleErr = fmt.Sprintf("%d is not a port: use 1 to 65535", port)
			return
		}
		r.Port = uint16(port)
	} else if prefix, name, ok := strings.Cut(text, ":"); ok && strings.EqualFold(prefix, "proto") {
		r.Protocol = strings.TrimSpace(name)
		if !config.ProtocolPattern.MatchString(r.Protocol) {
			m.options.ruleErr = fmt.Sprintf("%q is not a protocol name, e.g. proto:SSH", r.Protocol)
			return
		}
	} else {
		r.Process = text
	}
	switch {
	case text == "":
		m.options.ruleErr = "type a port, a process or proto:NAME first"
		return
	case slices.ContainsFunc(m.list.Rules, func(o widget.Rule) bool { return strings.EqualFold(o.String(), r.String()) }):
		m.options.ruleErr = r.String() + " already has a colour"
		return
	case len(m.list.Palette) == 0:
		m.options.ruleErr = "no colours to use: add some to palette in the config file"
		return
	}

	r.Colour = len(m.list.Rules) % len(m.list.Palette)
	for i := range m.list.Palette {
		if !slices.ContainsFunc(m.list.Rules, func(o widget.Rule) bool { return o.Colour == i }) {
			r.Colour = i
			break
		}
	}
	m.list.Rules = append(m.list.Rules, r)
	m.options.ruleField.SetValue("")
	m.options.ruleErr = ""
	m.options.ruleStatus = fmt.Sprintf("%s is now %s", r, m.list.Palette[r.Colour].Name)
	m.options.cursor = m.addRuleRow()
}

// cycleRuleColour moves the highlighted colour rule's colour delta steps
// through the palette, wrapping around. It does nothing unless a rule row
// is highlighted. It returns nothing.
func (m *Model) cycleRuleColour(delta int) {
	i, ok := m.ruleAt(m.options.cursor)
	n := len(m.list.Palette)
	if !ok || n == 0 {
		return
	}
	m.list.Rules[i].Colour = ((m.list.Rules[i].Colour+delta)%n + n) % n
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
	gone := m.list.Rules[i]
	// Copy: the old slice may be shared with an earlier copy of the model.
	m.list.Rules = slices.Delete(slices.Clone(m.list.Rules), i, i+1)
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

// optionsView returns the popup as a bordered box: the title, the tab bar,
// the rows of the highlighted row's tab, and the key help for that row.
// The box is as wide as its widest tab, so it keeps its size when the tab
// changes. When it would be taller than the screen, the rows scroll to keep
// the highlighted one in view, with markers where rows are hidden.
func (m Model) optionsView() string {
	tab := optionTab(m.options.cursor)
	body, cursorLine := m.optionsBody(tab)

	width := 0
	for t := range numOptTabs {
		lines, _ := m.optionsBody(t)
		for _, l := range lines {
			width = max(width, lipgloss.Width(l))
		}
		first, last := m.tabRows(t)
		for _, row := range []int{first, last} {
			width = max(width, lipgloss.Width(m.optionsHelpFor(row)))
		}
	}

	var bar strings.Builder
	for t, name := range optTabNames {
		if t == tab {
			bar.WriteString(style.TabActive.Render("[" + name + "]"))
		} else {
			bar.WriteString(style.TabIdle.Render(name))
		}
	}
	bar.WriteString(style.Dim.Render("  tab next"))
	header := []string{style.PopupTitle.Render("Analysis options"), "", bar.String(), ""}
	footer := []string{"", style.Dim.Render(m.optionsHelp())}
	if m.height > 0 {
		// Leave the screen's first and last line uncovered (the box is
		// centred, so it must be at most height-2 tall): the bottom line says
		// how to close the popup. The border takes 2 more lines. Keep at
		// least 3 body rows even on tiny screens.
		room := max(m.height-2-2-len(header)-len(footer), 3)
		body = widget.ScrollLines(body, cursorLine, room)
	}
	box := style.PopupBox
	if m.width == 0 || width+4 <= m.width { // padding and border: 2 cells each
		box = box.Width(width + 2)
	}
	return box.Render(strings.Join(slices.Concat(header, body, footer), "\n"))
}

// optionsBody returns the lines of popup tab tab and the line the
// highlighted row is on (0 if it isn't on this tab): the filter field with
// its error or result; the host names switch and one checkbox per column;
// the memory limit and disk cache switch with a note on them; the
// blocklists loaded (see blocklistLines); or the
// colours switch, one checkbox per class (each name in its own colour,
// dimmed when off), the colour rules (each in its colour) and the add-rule
// row with its error or result.
func (m Model) optionsBody(tab int) ([]string, int) {
	var body []string
	cursorLine := 0
	add := func(row int, text string) {
		mark := "  "
		if row == m.options.cursor {
			mark, cursorLine = style.PopupCursor.Render("▸ "), len(body)
		}
		body = append(body, mark+text)
	}
	note := func(err, status, idle string) {
		switch {
		case err != "":
			body = append(body, "  "+style.Bad.Render("✗ "+err))
		case status != "":
			body = append(body, "  "+style.Live.Render(status))
		default:
			body = append(body, "  "+style.Dim.Render(idle))
		}
	}
	check := func(on bool) string {
		if on {
			return "[x] "
		}
		return "[ ] "
	}

	switch tab {
	case optTabFilter:
		body = append(body, style.PopupHeader.Render("Display filter")+style.Dim.Render("  hides rows, keeps packets; the tabs follow it"))
		add(optFilter, m.options.field.View())
		note(m.options.err, m.options.status, "enter to apply")

	case optTabDisplay:
		add(optHostnames, check(m.hostnames)+"Show host names"+style.Dim.Render("  from DNS and TLS, instead of addresses"))
		body = append(body, "", style.PopupHeader.Render("Columns")+style.Dim.Render("  left to right"))
		for i, c := range m.columns {
			info := columnInfo[c.col]
			text := check(c.on) + info.name
			if info.id == "process" && !m.src.HasProcesses() {
				text += style.Dim.Render("  (not in this capture)")
			}
			add(optFirstColumn+i, text)
		}

	case optTabMemory:
		add(optMaxPackets, fmt.Sprintf("Keep in memory: %s packets", thousands(m.maxPackets))+style.Dim.Render("  ←/→ change; older ones are dropped"))
		add(optDiskCache, check(m.diskCache)+"Write packets to a disk cache"+style.Dim.Render("  keeps them all; w saves them all"))
		idle := fmt.Sprintf("holding %d packets", len(m.packets))
		if m.cache != nil {
			idle += " · cache " + m.cache.Path()
		}
		note(m.options.memErr, m.options.memStatus, idle)

	case optTabBlocklists:
		lines := m.blocklistLines()
		body = append(body, style.PopupHeader.Render("Blocklists")+style.Dim.Render("  read only: set in the settings file"))
		add(optBlocklists, lines[0])
		body = append(body, lines[1:]...)

	case optTabColours:
		add(optColours, check(!m.list.Plain)+"Colour rows")
		for i, c := range widget.ClassInfo {
			name := style.Dim.Render(c.Name)
			if st, ok := m.list.ClassStyle(c.Class); ok {
				name = st.Render(c.Name)
			}
			add(optFirstClass+i, "  "+check(!m.list.Off[c.Class])+name)
		}
		body = append(body, "", style.PopupHeader.Render("Port, process & protocol colours")+style.Dim.Render("  beat the colours above"))
		for i, r := range m.list.Rules {
			swatch := m.list.Palette[r.Colour].Name
			if !m.list.Plain {
				swatch = m.list.Palette[r.Colour].Style.Render(swatch)
			}
			add(firstRuleRow()+i, fmt.Sprintf("  %-22s %s", r, swatch))
		}
		add(m.addRuleRow(), "  + add  "+m.options.ruleField.View())
		idle := ""
		if m.options.cursor == m.addRuleRow() {
			idle = "8080 · chrome (part of a process name) · proto:SSH"
		}
		note(m.options.ruleErr, m.options.ruleStatus, idle)
	}
	return body, cursorLine
}

// optionsHelp returns the key help for the highlighted popup row, unstyled.
func (m Model) optionsHelp() string { return m.optionsHelpFor(m.options.cursor) }

// optionsHelpFor returns the key help for popup row, unstyled.
func (m Model) optionsHelpFor(row int) string {
	_, isColumn := isColumnRow(row)
	switch _, isRule := m.ruleAt(row); {
	case isColumn:
		return "space show/hide · ←/→ move left/right · ↑/↓ move · tab next tab · esc close"
	case row == optHostnames, row == optDiskCache:
		return "space toggle · ↑/↓ move · tab next tab · esc close"
	case row == optMaxPackets:
		return "←/→ fewer/more · ↑/↓ move · tab next tab · esc close"
	case row == optBlocklists:
		return "edit blocklists in the settings file · tab next tab · esc close"
	case row == optFilter:
		return "type a filter · enter apply · tab next tab · esc close"
	case row == m.addRuleRow():
		return "type a port, process or proto:NAME · enter add · tab next tab · esc close"
	case isRule:
		return "←/→ colour · d remove · ↑/↓ move · tab next tab · esc close"
	}
	return "space toggle · a all · n none · ↑/↓ move · tab next tab · esc close"
}

// blocklistLines returns the Blocklists tab's lines under its title: the
// folder searched for lists and how many came from it, then a table of
// the lists loaded (name, level, entries, where from, lines skipped), or
// how to add lists when there are none. Long values are cut, so the popup
// stays narrow.
func (m Model) blocklistLines() []string {
	lists, dir := m.prefs.Blocklists, m.prefs.BlocklistDir
	fromFolder := 0
	for _, l := range lists {
		if l.Folder {
			fromFolder++
		}
	}
	folder := "Folder: turned off" + style.Dim.Render("  (blocklist_folder is empty)")
	if dir != "" {
		from := "no lists in it yet"
		switch {
		case fromFolder == 1:
			from = "1 list from it"
		case fromFolder > 1:
			from = fmt.Sprintf("%d lists from it", fromFolder)
		}
		folder = "Folder: " + shortPath(dir, blocklistPathWidth) + style.Dim.Render("  "+from)
	}
	lines := []string{folder, ""}
	if len(lists) == 0 {
		return append(lines,
			style.Dim.Render("  No blocklists loaded. Put list files in the folder,"),
			style.Dim.Render(`  or list them under "blocklists" in the settings file,`),
			style.Dim.Render("  and start observe again. See docs/analysis.md."))
	}
	lines = append(lines, style.PopupHeader.Render(fmt.Sprintf("  %-16s %-5s %9s  %s", "List", "Level", "Entries", "From")))
	for _, l := range lists {
		from := "settings"
		if l.Folder {
			from = "folder"
		}
		line := fmt.Sprintf("  %-16s %-5s %9s  %s", runewidth.Truncate(l.Name, 16, "…"), cmp.Or(l.Level, "high"),
			thousands(l.Entries), from)
		if l.Skipped > 0 {
			line += style.Warn.Render(fmt.Sprintf("  %s lines skipped", thousands(l.Skipped)))
		}
		lines = append(lines, line)
	}
	return append(lines, "", style.Dim.Render("  Changes to the lists take effect when observe starts."))
}

// shortPath returns path cut to at most w cells by dropping its start, so
// the file and the folders nearest it stay readable.
func shortPath(path string, w int) string {
	if runewidth.StringWidth(path) <= w {
		return path
	}
	r := []rune(path)
	for len(r) > 0 && runewidth.StringWidth(string(r))+1 > w {
		r = r[1:]
	}
	return "…" + string(r)
}
