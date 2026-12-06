// Drawing the packet view: the title, list, detail pane, status line and
// the bottom line with its help.

package ui

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"
)

// refreshDetail shows the selected packet in the detail pane, as layers or
// hex depending on showHex, and scrolls to the top. It does nothing while
// the pane is hidden. It skips the work when the selected packet is already
// shown, unless force is true, as it must be after the view mode changes.
// It returns nothing.
func (m *Model) refreshDetail(force bool) {
	if !m.showDetail {
		return
	}
	p, ok := m.selected()
	if !ok {
		m.detail.SetContent(dim.Render("No packet selected"))
		m.detailFor = 0
		return
	}
	if p.No == m.detailFor && !force {
		return
	}
	m.detailFor = p.No
	if m.showHex {
		m.detail.SetContent(p.Hex())
	} else {
		m.detail.SetContent(p.Details())
	}
	m.detail.GotoTop()
}

// tableList returns the list for a view of totals (processes,
// conversations) that replaces the packet list: the packet list's colours
// and rules, columns cols, rows rows with row cursor selected, and prev's
// scroll position, sized to fill the screen between the title and the
// status line.
func (m *Model) tableList(prev packetList, cols []column, rows []row, cursor int) packetList {
	l := m.list
	l.cols, l.rows, l.focused = cols, nil, true
	l.cursor, l.offset = prev.cursor, prev.offset
	l.SetHeight(max(m.height-3, 3))
	l.SetRows(rows)
	l.SetCursor(cursor)
	return l
}

// refreshTables rebuilds the view of totals on screen, if one is (see
// refreshProcesses and refreshConversations). It returns nothing.
func (m *Model) refreshTables() {
	switch m.mode {
	case modeProcesses:
		m.refreshProcesses()
	case modeConversations:
		m.refreshConversations()
	}
}

// layout sizes the table and detail pane to the terminal. Three lines are
// kept for the title, status and help lines; when the detail pane is open it
// takes two fifths of the rest, including its border. It returns nothing.
func (m *Model) layout() {
	// title (1) + status (1) + help (1)
	avail := max(m.height-3, 4)
	if m.showDetail {
		dh := avail * 2 / 5
		m.detail.Width = m.width - 2
		m.detail.Height = max(dh-2, 1) // minus border
		avail -= dh
	}
	m.list.SetHeight(max(avail, 3))
}

// View implements tea.Model. It returns the whole screen: title line (with
// the source, capture filter and any display filter), packet table, detail
// pane when open, status line and bottom line. Before the first
// window size arrives it returns a placeholder.
func (m Model) View() string {
	if m.width == 0 {
		return "starting…"
	}
	var b strings.Builder

	filter := m.src.Filter()
	if filter == "" {
		filter = "none"
	}
	source := "interface " + m.src.Name()
	if m.src.IsFile() {
		source = "file " + filepath.Base(m.src.Name())
	}
	// The display filter goes first: it hides rows, so it must never be the
	// part that gets cut off on a narrow screen.
	title := titleStyle.Render("observe") + " "
	switch m.mode {
	case modeProcesses:
		title += live.Render("processes") + dim.Render(" · ")
	case modeConversations:
		title += live.Render("conversations") + dim.Render(" · ")
	}
	if m.filter != nil {
		title += warn.Render("display filter "+m.filter.String()) + dim.Render(" · ")
	}
	title += dim.Render(fmt.Sprintf("%s · capture filter %s", source, filter))
	b.WriteString(lipgloss.NewStyle().MaxWidth(m.width).Render(title) + "\n")

	switch m.mode {
	case modeProcesses:
		b.WriteString(m.procList.View() + "\n")
	case modeConversations:
		b.WriteString(m.convList.View() + "\n")
	default:
		b.WriteString(m.list.View() + "\n")
	}

	if m.showDetail && m.mode != modeProcesses && m.mode != modeConversations {
		style := boxStyle
		if m.focusDetail {
			style = boxFocus
		}
		b.WriteString(style.Width(m.width-2).Render(m.detail.View()) + "\n")
	}

	b.WriteString(m.statusLine() + "\n")
	b.WriteString(m.bottomLine())
	if m.mode == modeOptions {
		return overlay(b.String(), m.optionsView(), m.width)
	}
	return b.String()
}

// bottomLine returns the last line of the screen, cut to the terminal width:
// the file name field while saving (saying that hidden packets are saved too
// when a display filter is set), the display filter field (with the
// error if the expression doesn't compile) while filtering, the
// unsaved-packets question while confirming, otherwise the latest notice if
// there is one, or the key help.
func (m Model) bottomLine() string {
	var line string
	switch {
	case m.mode == modeSave:
		label := "Save as "
		if m.filter != nil {
			label = fmt.Sprintf("Save all %d packets, hidden ones too, as ", len(m.packets)+len(m.pending))
		}
		line = live.Render(label) + m.input.View() + dim.Render("  enter save · esc cancel")
	case m.mode == modeOptions:
		line = dim.Render(fitHelp([]helpItem{{"esc close options", 0}, {"ctrl+c quit", 0}}, m.width))
	case m.mode == modeFilter && m.filterErr != "":
		line = live.Render("Display filter ") + m.input.View() + bad.Render("  ✗ "+m.filterErr)
	case m.mode == modeFilter:
		line = live.Render("Display filter ") + m.input.View() +
			dim.Render("  enter apply · esc cancel · empty shows all")
	case m.mode == modeConfirm:
		what := "quitting"
		if m.after == goBack {
			what = "going back"
		}
		line = warn.Render(fmt.Sprintf("%d unsaved packets. Save before %s?", m.unsaved(), what)) +
			dim.Render("  s save · d discard · esc cancel")
	case m.notice != "" && m.noticeErr:
		line = bad.Render(m.notice)
	case m.notice != "":
		line = live.Render(m.notice)
	case m.mode == modeProcesses:
		line = dim.Render(m.processesHelp())
	case m.mode == modeConversations:
		line = dim.Render(m.conversationsHelp())
	default:
		line = dim.Render(m.helpLine())
	}
	if m.width > 0 {
		line = lipgloss.NewStyle().MaxWidth(m.width).Render(line)
	}
	return line
}

// statusLine returns the styled status line: the capture state (live,
// paused, stopped by an error, stopped by the user, or end of file; STOPPED
// shows as soon as the user presses s), whether the list is following, how
// many held packets the display filter lets through (only while one is set),
// and the packet, byte and per-protocol counts of everything captured. It is
// cut to the terminal width.
func (m Model) statusLine() string {
	var state string
	switch {
	case m.stopped && m.src.Err() != nil:
		state = bad.Render("■ STOPPED " + m.src.Err().Error())
	case m.userStopped:
		state = warn.Render("■ STOPPED")
	case m.stopped && m.src.IsFile():
		state = live.Render("■ END OF FILE")
	case m.stopped:
		state = bad.Render("■ STOPPED")
	case m.paused:
		state = warn.Render(fmt.Sprintf("❚❚ PAUSED (%d buffered)", len(m.pending)))
	default:
		state = live.Render("● LIVE")
	}
	if m.follow {
		state += dim.Render(" · following")
	}
	shown := ""
	if m.filter != nil {
		shown = warn.Render(fmt.Sprintf("showing %d of %d", len(m.shown), len(m.packets))) + "  "
	}
	stats := fmt.Sprintf("packets %d · %s · TCP %d · UDP %d · ICMP %d · ARP %d · other %d",
		m.total, humanBytes(m.bytes),
		m.counts["TCP"], m.counts["UDP"], m.counts["ICMP"], m.counts["ARP"], m.counts["Other"])
	return lipgloss.NewStyle().MaxWidth(m.width).Render(state + "  " + shown + stats)
}

// helpItem is one hint on the help line, such as "q quit". Lower priority
// numbers are more important: they are the last to be dropped when the line
// doesn't fit.
type helpItem struct {
	text     string
	priority int
}

// helpLine returns the key help for whichever part of the screen has focus,
// unstyled, fitted to the terminal width by fitHelp. The ways out (q, and b
// when there is a screen to go back to) come first and are never dropped.
// Hints that don't apply, like s and space once the capture has stopped,
// are left out.
func (m Model) helpLine() string {
	if m.focusDetail {
		return fitHelp([]helpItem{
			{"q quit", 0}, {"esc close", 0}, {"tab back to list", 1},
			{"↑/↓ scroll", 2}, {"x hex/layers", 3},
		}, m.width)
	}
	items := []helpItem{{"q quit", 0}}
	if m.back != nil {
		items = append(items, helpItem{"b setup", 0})
	}
	running := !m.stopped && !m.userStopped
	if running {
		items = append(items, helpItem{"s stop", 1})
	}
	items = append(items, helpItem{"w save", 1})
	items = append(items, helpItem{"t conversations", 2})
	if m.src.HasProcesses() {
		items = append(items, helpItem{"p processes", 2})
	}
	items = append(items, helpItem{"o options", 2}, helpItem{"/ filter", 2},
		helpItem{"enter details", 2}, helpItem{"↑/↓ select", 3})
	if running {
		items = append(items, helpItem{"space pause", 3})
	}
	items = append(items, helpItem{"f follow", 4}, helpItem{"c clear", 4},
		helpItem{"x hex", 5}, helpItem{"tab focus details", 5})
	return fitHelp(items, m.width)
}

// fitHelp joins the texts of items with " · ", in order, dropping the least
// important items (highest priority number, latest first among equals) until
// the line is at most width cells wide. Priority-0 items are never dropped,
// so the line can still be wider than width if they alone don't fit; the
// caller cuts it. A width of 0 or less means no limit.
func fitHelp(items []helpItem, width int) string {
	const sep = " · "
	items = slices.Clone(items) // slices.Delete below must not touch the caller's slice
	join := func() string {
		texts := make([]string, len(items))
		for i, it := range items {
			texts[i] = it.text
		}
		return strings.Join(texts, sep)
	}
	for width > 0 && runewidth.StringWidth(join()) > width {
		drop := -1
		for i, it := range items {
			if it.priority > 0 && (drop < 0 || it.priority >= items[drop].priority) {
				drop = i
			}
		}
		if drop < 0 {
			break
		}
		items = slices.Delete(items, drop, drop+1)
	}
	return join()
}

// humanBytes formats a count of n bytes in binary units, such as "512 B" or
// "4.0 KiB", with one decimal from 1 KiB up.
func humanBytes(n int) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := unit, 0
	for x := n / unit; x >= unit; x /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
