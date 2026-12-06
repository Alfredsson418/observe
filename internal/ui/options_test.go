package ui

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/muesli/termenv"

	"github.com/Alfredsson418/observe/internal/capture"
)

// esc is the esc key press.
var esc = tea.KeyMsg{Type: tea.KeyEsc}

// down is the down-arrow key press.
var down = tea.KeyMsg{Type: tea.KeyDown}

// TestOptionsOpenAndClose checks that o opens the popup over the list, that
// the bottom line says how to close it, and that esc closes it.
func TestOptionsOpenAndClose(t *testing.T) {
	m, _ := filterable(t, 4)
	m = send(m, key("o"))
	if m.mode != modeOptions {
		t.Fatal("o should open the options popup")
	}
	v := m.View()
	if !strings.Contains(v, "Analysis options") || !strings.Contains(lastLine(m), "esc close options") {
		t.Fatalf("popup or its way out not shown:\n%s", v)
	}
	if got := strings.Count(v, "\n"); got != strings.Count(send(m, esc).View(), "\n") {
		t.Fatal("the popup must not change the screen's height")
	}
	if m = send(m, esc); m.mode != modeNormal || strings.Contains(m.View(), "Analysis options") {
		t.Fatal("esc should close the popup")
	}
}

// TestOptionsFilter checks the popup's filter field: typing doesn't trigger
// popup or list keys, enter applies a valid filter and keeps the popup open,
// an invalid one is flagged and not applied, and closing drops unapplied
// text.
func TestOptionsFilter(t *testing.T) {
	m, _ := filterable(t, 6)
	m = send(m, key("o"))
	for _, k := range typeText("udp and not port 9 or j o q") {
		m = send(m, key(k))
	}
	if m.mode != modeOptions || m.options.cursor != optFilter {
		t.Fatalf("letters should go into the field: mode=%d cursor=%d", m.mode, m.options.cursor)
	}

	m.options.field.SetValue("udp")
	m = send(m, key("enter"))
	if m.filter.String() != "udp" || len(m.shownRows) != 3 || m.mode != modeOptions {
		t.Fatalf("filter not applied or popup closed: %q shown=%d", m.filter.String(), len(m.shownRows))
	}
	if !strings.Contains(m.View(), "showing 3 of 6") {
		t.Fatal("popup should report the result")
	}

	m.options.field.SetValue("")
	m = send(m, key("t"), key("c"), key("p"), key(" "), key("p"))
	if !strings.Contains(m.View(), "✗") {
		t.Fatal("invalid filter not flagged")
	}
	m = send(m, key("enter"))
	if m.filter.String() != "udp" {
		t.Fatal("an invalid filter must not replace the current one")
	}

	m = send(m, esc, key("o"))
	if m.options.field.Value() != "udp" {
		t.Fatalf("reopening should start from the applied filter, got %q", m.options.field.Value())
	}
}

// TestOptionsColours checks the colour switches: the master switch, one
// class, and switching every class on or off.
func TestOptionsColours(t *testing.T) {
	m, _ := filterable(t, 2)
	m = toRow(t, send(m, key("o")), optColours)
	m = send(m, key(" "))
	if !m.list.plain {
		t.Fatal("space on the colours row should turn colours off")
	}
	m = send(m, key("x"))
	if m.list.plain {
		t.Fatal("x should turn them back on")
	}

	m = send(m, key("j"), key("enter")) // first class: TCP
	if !m.list.off[capture.ClassTCP] || m.list.off[capture.ClassUDP] {
		t.Fatalf("only TCP should be off: %v", m.list.off)
	}
	m = send(m, key("n"))
	for _, c := range classInfo {
		if !m.list.off[c.class] {
			t.Fatalf("n should switch %s off", c.name)
		}
	}
	m = send(m, key("a"))
	for _, c := range classInfo {
		if m.list.off[c.class] {
			t.Fatalf("a should switch %s on", c.name)
		}
	}

	for range m.addRuleRow() + 3 {
		m = send(m, down)
	}
	if m.options.cursor != m.addRuleRow() {
		t.Fatalf("cursor should stop at the last row, got %d", m.options.cursor)
	}
	if m = send(m, key("o")); m.mode != modeOptions {
		t.Fatal("o is typed on the add-rule row, not used to close")
	}
	if m = send(m, esc); m.mode != modeNormal {
		t.Fatal("esc should close the popup from the add-rule row")
	}
}

// toRow presses tab in the open popup until popup row's tab shows, then
// down until the row is highlighted, and returns the model.
func toRow(t *testing.T, m Model, row int) Model {
	t.Helper()
	for i := 0; optionTab(m.options.cursor) != optionTab(row); i++ {
		if i > numOptTabs {
			t.Fatalf("never reached the tab of popup row %d", row)
		}
		m = send(m, key("tab"))
	}
	for i := 0; m.options.cursor != row; i++ {
		if i > 100 {
			t.Fatalf("never reached popup row %d", row)
		}
		m = send(m, down)
	}
	return m
}

// toAddRuleRow presses down in the open popup until the add-rule row is
// highlighted, and returns the model.
func toAddRuleRow(t *testing.T, m Model) Model {
	t.Helper()
	return toRow(t, m, m.addRuleRow())
}

// typeRule types text on the add-rule row, presses enter and returns the
// model.
func typeRule(m Model, text string) Model {
	for _, k := range typeText(text) {
		m = send(m, key(k))
	}
	return send(m, key("enter"))
}

// TestColourRules checks adding rules for ports, processes (spaces
// allowed) and proto:NAME protocols, with bad or duplicate entries refused,
// that letters are typed rather than used as movement keys, changing a
// rule's colour with wrap-around, and removing one.
func TestColourRules(t *testing.T) {
	m, _ := filterable(t, 2)
	m = toAddRuleRow(t, send(m, key("o")))
	if !m.options.ruleField.Focused() {
		t.Fatal("the rule field should have focus on its row")
	}

	m = typeRule(m, "8080")
	if len(m.list.rules) != 1 || m.list.rules[0] != (colourRule{port: 8080}) {
		t.Fatalf("rules = %v, want port 8080 in the first colour", m.list.rules)
	}
	if !strings.Contains(m.View(), "port 8080 is now red") || m.options.cursor != m.addRuleRow() {
		t.Fatal("should confirm the new rule and stay on the add-rule row")
	}

	for text, want := range map[string]string{
		"8080":      "already has a colour",
		"0":         "is not a port",
		"70000":     "is not a port",
		"":          "type a port, a process or proto:NAME",
		"proto:a b": "not a protocol name",
		"proto:":    "not a protocol name",
	} {
		m = typeRule(m, text)
		if !strings.Contains(m.options.ruleErr, want) || len(m.list.rules) != 1 {
			t.Errorf("%q: error %q, want it to mention %q", text, m.options.ruleErr, want)
		}
		m.options.ruleField.SetValue("")
	}

	m = send(m, key("k"), key("j"), key("o"))
	if m.options.ruleField.Value() != "kjo" || m.mode != modeOptions || m.options.cursor != m.addRuleRow() {
		t.Fatalf("letters should be typed on the add-rule row, got %q", m.options.ruleField.Value())
	}
	m.options.ruleField.SetValue("")

	m = typeRule(m, "Google Chrome")
	if m.list.rules[1] != (colourRule{process: "Google Chrome", colour: 1}) || !strings.Contains(m.View(), "process Google Chrome is now orange") {
		t.Fatalf("second rule should be the process in the next unused colour: %v", m.list.rules[1])
	}
	if m = typeRule(m, "google chrome"); !strings.Contains(m.options.ruleErr, "already has a colour") {
		t.Errorf("processes should be compared without case: %q", m.options.ruleErr)
	}
	m.options.ruleField.SetValue("")
	if m = typeRule(m, "Proto:SSH"); len(m.list.rules) != 3 || m.list.rules[2].protocol != "SSH" {
		t.Fatalf("proto:SSH should add a protocol rule: %v", m.list.rules)
	}
	m = send(m, tea.KeyMsg{Type: tea.KeyUp})
	m = send(m, key("d")) // remove the protocol rule again

	m = send(m, tea.KeyMsg{Type: tea.KeyUp}) // up to the process rule
	if i, ok := m.ruleAt(m.options.cursor); !ok || i != 1 {
		t.Fatalf("expected the process rule highlighted, cursor %d", m.options.cursor)
	}
	m = send(m, key("right"))
	if m.list.rules[1].colour != 2 {
		t.Fatalf("→ should move to the next colour, got %d", m.list.rules[1].colour)
	}
	m = send(m, key("left"), key("left"), key("left"))
	if m.list.rules[1].colour != len(m.list.palette)-1 {
		t.Fatalf("← should wrap around to the last colour, got %d", m.list.rules[1].colour)
	}

	m = send(m, key("d"))
	if len(m.list.rules) != 1 || m.list.rules[0].port != 8080 {
		t.Fatalf("d should remove the process rule: %v", m.list.rules)
	}
	if m.options.cursor != m.addRuleRow() || !m.options.ruleField.Focused() {
		t.Fatal("after removing the last rule the add-rule row should be highlighted and focused")
	}
	if !strings.Contains(m.View(), "process Google Chrome removed") {
		t.Fatal("removal not confirmed")
	}
}

// TestRuleColoursRows checks that port rules colour matching rows in
// either direction, that service rules match the Proto name without case,
// that the first matching rule wins, that rules beat
// class colours even when the class is switched off, and that the colours
// switch turns them off too.
func TestRuleColoursRows(t *testing.T) {
	m, _ := filterable(t, 2)
	if m.rows[0].ports != [2]uint16{50000, 53} || m.rows[0].proto != m.packets[0].Proto {
		t.Fatalf("rows should carry the packet's ports and Proto, got %v %q", m.rows[0].ports, m.rows[0].proto)
	}

	l := defaultList(nil)
	l.off[capture.ClassDNS] = true
	l.rules = []colourRule{{port: 53, colour: 3}, {port: 50000, colour: 5}, {protocol: "ssh", colour: 6}}
	dns := row{class: capture.ClassDNS, ports: [2]uint16{50000, 53}, proto: "DNS"}
	style, ok := l.rowStyle(dns)
	if !ok || style.GetForeground() != l.palette[3].style.GetForeground() {
		t.Fatal("the first matching rule (port 53, green) should win, even with DNS switched off")
	}
	other := row{class: capture.ClassTCP, ports: [2]uint16{50000, 443}}
	if style, _ := l.rowStyle(other); style.GetForeground() != l.palette[5].style.GetForeground() {
		t.Fatal("a source-port match should colour the row")
	}
	if style, _ := l.rowStyle(row{class: capture.ClassTCP, ports: [2]uint16{1, 2}}); style.GetForeground() != l.styles[capture.ClassTCP].GetForeground() {
		t.Fatal("rows matching no rule keep their class colour")
	}
	ssh := row{class: capture.ClassTCP, ports: [2]uint16{22, 60000}, proto: "SSH"}
	if style, _ := l.rowStyle(ssh); style.GetForeground() != l.palette[6].style.GetForeground() {
		t.Fatal("a service rule should colour rows whose Proto matches, in any case")
	}
	l.plain = true
	if _, ok := l.rowStyle(dns); ok {
		t.Fatal("with colours off, colour rules must not colour rows either")
	}
}

// TestOptionsScrollsOnShortScreens checks that on a short terminal the popup
// leaves the first and last screen lines visible and scrolls to keep the
// highlighted row in view.
func TestOptionsScrollsOnShortScreens(t *testing.T) {
	m, _ := filterable(t, 2)
	m = toRow(t, send(m, tea.WindowSizeMsg{Width: 100, Height: 18}, key("o")), optColours)
	box := m.optionsView()
	if h := lipgloss.Height(box); h > 16 {
		t.Fatalf("popup is %d lines on an 18-line screen, want at most 16", h)
	}
	if !strings.Contains(box, "Colour rows") || !strings.Contains(box, "more") {
		t.Fatalf("top of the Colours tab should show, with a marker for hidden rows:\n%s", box)
	}
	lines := strings.Split(m.View(), "\n")
	if !strings.Contains(lines[0], "observe") || !strings.Contains(lines[len(lines)-1], "esc close options") {
		t.Fatal("the title and bottom lines must stay visible")
	}

	m = toAddRuleRow(t, m)
	if box = m.optionsView(); !strings.Contains(box, "+ add") || strings.Contains(box, "Colour rows") {
		t.Fatalf("popup should have scrolled down to the add-rule row:\n%s", box)
	}
}

// TestClassStyleRespectsSwitches checks that rows lose their colour when
// colours are off or their class is switched off.
func TestClassStyleRespectsSwitches(t *testing.T) {
	l := defaultList(nil)
	if _, ok := l.classStyle(capture.ClassDNS); !ok {
		t.Fatal("DNS should be coloured by default")
	}
	l.off[capture.ClassDNS] = true
	if _, ok := l.classStyle(capture.ClassDNS); ok {
		t.Fatal("DNS switched off should not be coloured")
	}
	if _, ok := l.classStyle(capture.ClassTCP); !ok {
		t.Fatal("other classes should keep their colour")
	}
	l.plain = true
	if _, ok := l.classStyle(capture.ClassTCP); ok {
		t.Fatal("no class should be coloured with colours off")
	}
}

// TestOverlay checks that overlay centres the box, keeps every line the
// screen's width, pads short lines, and stops colours bleeding into or out
// of the box.
func TestOverlay(t *testing.T) {
	profile := lipgloss.ColorProfile()
	t.Cleanup(func() { lipgloss.SetColorProfile(profile) })
	lipgloss.SetColorProfile(termenv.ANSI256)

	red := lipgloss.NewStyle().Background(lipgloss.Color("124"))
	screen := strings.Join([]string{
		strings.Repeat(".", 20),
		red.Render(strings.Repeat("r", 20)),
		"short",
		strings.Repeat(".", 20),
	}, "\n")
	got := strings.Split(overlay(screen, "AB\nCD", 20), "\n")

	if plain := ansi.Strip(got[1]); plain != "rrrrrrrrrABrrrrrrrrr" {
		t.Errorf("line 1: %q", plain)
	}
	if plain := ansi.Strip(got[2]); plain != "short    CD         " {
		t.Errorf("line 2 (padded): %q", plain)
	}
	if ansi.Strip(got[0]) != strings.Repeat(".", 20) || ansi.Strip(got[3]) != strings.Repeat(".", 20) {
		t.Error("lines the box doesn't cover must not change")
	}
	for i, line := range got {
		if w := ansi.StringWidth(line); w != 20 {
			t.Errorf("line %d is %d wide", i, w)
		}
	}
	if !strings.Contains(got[1], "\x1b[0mAB\x1b[0m") {
		t.Errorf("box not separated from the coloured background by resets: %q", got[1])
	}
}

// TestHostnames checks that learned names replace addresses by default,
// that the popup switch shows the addresses again at once, and that the
// switch is kept in the settings.
func TestHostnames(t *testing.T) {
	m, ch := stoppable(t, 0, nil)
	p := makePacket(t, 1, false)
	p.DstHost = "example.org"
	ch <- p
	m = send(m, tickMsg{})
	if got := m.rows[0].cells[3]; got != fmt.Sprintf("example.org:%d", p.DstPort) || m.rows[0].cells[2] != p.Src {
		t.Fatalf("destination %q, source %q: want the name with its port, and the address where no name is known", got, m.rows[0].cells[2])
	}

	m = send(toRow(t, send(m, key("o")), optHostnames), key(" "))
	if m.hostnames || m.rows[0].cells[3] != p.Dst || m.shownRows[0].cells[3] != p.Dst {
		t.Fatalf("switching names off should show addresses at once, got %q", m.rows[0].cells[3])
	}
	if !strings.Contains(stripANSI(m.optionsView()), "[ ] Show host names") {
		t.Error("the popup should show the switch off")
	}
	m = send(m, esc)
	if m.prefs.Config.Hostnames {
		t.Error("the switch should be kept in the settings")
	}
	if named("1.2.3.4", "dns.example", 0) != "dns.example" {
		t.Error("a name without a port should stand alone")
	}
}

// TestOptionsTabs checks that tab and shift+tab go through the popup's
// tabs, wrapping around, that ↑/↓ stay within a tab, that the tab bar
// shows which tab is open, and that the box keeps its width.
func TestOptionsTabs(t *testing.T) {
	m, _ := filterable(t, 2)
	m = send(m, key("o"))
	width := lipgloss.Width(m.optionsView())
	var seen []int
	for range numOptTabs + 1 {
		seen = append(seen, optionTab(m.options.cursor))
		if !strings.Contains(stripANSI(m.optionsView()), "["+optTabNames[optionTab(m.options.cursor)]+"]") {
			t.Errorf("the tab bar should mark %s:\n%s", optTabNames[optionTab(m.options.cursor)], stripANSI(m.optionsView()))
		}
		if w := lipgloss.Width(m.optionsView()); w != width {
			t.Errorf("tab %d: box is %d wide, want %d like the others", optionTab(m.options.cursor), w, width)
		}
		m = send(m, key("tab"))
	}
	if !slices.Equal(seen, []int{optTabFilter, optTabDisplay, optTabMemory, optTabColours, optTabFilter}) {
		t.Fatalf("tab went through %v", seen)
	}
	back := tea.KeyMsg{Type: tea.KeyShiftTab}
	if m = send(m, back, back); optionTab(m.options.cursor) != optTabColours { // Display → Filter → Colours
		t.Fatal("shift+tab should go back, wrapping to Colours")
	}

	m = send(m, key("tab"), key("tab"), key("tab"), down, down, down) // Memory
	if m.options.cursor != optDiskCache {
		t.Fatalf("↓ should stop at the Memory tab's last row, got row %d", m.options.cursor)
	}
	if m = send(m, key("up"), key("up"), key("up")); m.options.cursor != optMaxPackets {
		t.Fatalf("↑ should stop at the tab's first row, got row %d", m.options.cursor)
	}
	if box := stripANSI(m.optionsView()); strings.Contains(box, "Colour rows") || !strings.Contains(box, "Keep in memory") {
		t.Errorf("only the Memory tab's rows should show:\n%s", box)
	}
}
