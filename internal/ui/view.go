// Drawing the packet view: the title, list, detail pane, status line and
// the bottom line with its help.

package ui

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Alfredsson418/observe/internal/ui/style"
	"github.com/Alfredsson418/observe/internal/ui/widget"
	"github.com/charmbracelet/lipgloss"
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
		m.detail.SetContent(style.Dim.Render("No packet selected"))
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
	// The tabs, short when the screen is narrow, then the display filter: it
	// hides rows, so it must never be the part that gets cut off.
	title := style.Title.Render("observe") + " " + m.tabBar(m.shortTabs()) + " "

	if m.filter != nil {
		title += style.Warn.Render("display filter "+m.filter.String()) + style.Dim.Render(" · ")
	}
	title += style.Dim.Render(fmt.Sprintf("%s · capture filter %s", source, filter))
	b.WriteString(titleLine(title, buildCommit(), m.width) + "\n")

	switch m.tab() {
	case modeStream:
		b.WriteString(m.streamView() + "\n")
	case modeProcesses:
		b.WriteString(m.procList.View() + "\n")
	case modeConversations:
		if m.graphOn {
			b.WriteString(m.graphView() + "\n")
		} else {
			b.WriteString(m.convList.View() + "\n")
		}
	case modeNames:
		b.WriteString(m.nameList.View() + "\n")
	case modeTraffic:
		b.WriteString(m.trafficView() + "\n")
	case modeMap:
		b.WriteString(m.mapView() + "\n")
	case modeAlerts:
		b.WriteString(m.alertList.View() + "\n")
	default:
		b.WriteString(m.list.View() + "\n")
	}

	if m.showDetail && m.tab() == modeNormal {
		box := style.Box
		if m.focusDetail {
			box = style.BoxFocus
		}
		b.WriteString(box.Width(m.width-2).Render(m.detail.View()) + "\n")
	}

	b.WriteString(m.statusLine() + "\n")
	b.WriteString(m.bottomLine())
	if m.mode == modeOptions {
		return widget.Overlay(b.String(), m.optionsView(), m.width)
	}
	if m.mode == modeScan {
		return widget.Overlay(b.String(), m.scanView(), m.width)
	}
	if m.mode == modeHost {
		box, _ := m.hostView()
		return widget.Overlay(b.String(), box, m.width)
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
			label = fmt.Sprintf("Save all %d packets, hidden ones too, as ", m.saveCount())
		}
		line = style.Live.Render(label) + m.input.View() + style.Dim.Render("  enter save · esc cancel")
	case m.mode == modeOptions:
		line = style.Dim.Render(widget.FitHelp([]widget.HelpItem{{Text: "esc close options", Priority: 0}, {Text: "ctrl+c quit", Priority: 0}}, m.width))
	case m.mode == modeFilter && m.filterErr != "":
		line = style.Live.Render("Display filter ") + m.input.View() + style.Bad.Render("  ✗ "+m.filterErr)
	case m.mode == modeFilter:
		line = style.Live.Render("Display filter ") + m.input.View() +
			style.Dim.Render("  enter apply · esc cancel · empty shows all")
	case m.mode == modeTime && m.filterErr != "":
		line = style.Live.Render("Go to time ") + m.input.View() + style.Bad.Render("  ✗ "+m.filterErr)
	case m.mode == modeTime:
		line = style.Live.Render("Go to time ") + m.input.View() +
			style.Dim.Render("  enter go · esc cancel · 14:03:20, +90s or 2024-05-01 14:03")
	case m.mode == modeSearch && m.filterErr != "":
		line = style.Live.Render("Search ") + m.input.View() + style.Bad.Render("  ✗ "+m.filterErr)
	case m.mode == modeSearch:
		line = style.Live.Render("Search ") + m.input.View() +
			style.Dim.Render("  enter search · esc cancel · text, 0x16 03 01 or /regexp/")
	case m.mode == modeConfirm:
		what := "quitting"
		if m.after == goBack {
			what = "going back"
		}
		line = style.Warn.Render(fmt.Sprintf("%d unsaved packets. Save before %s?", m.unsaved(), what)) +
			style.Dim.Render("  s save · d discard · esc cancel")
	case m.notice != "" && m.sweepArmed:
		line = style.Warn.Render(m.notice)
	case m.notice != "" && m.noticeErr:
		line = style.Bad.Render(m.notice)
	case m.notice != "":
		line = style.Live.Render(m.notice)
	case m.mode == modeProcesses:
		line = style.Dim.Render(m.processesHelp())
	case m.mode == modeConversations:
		line = style.Dim.Render(m.conversationsHelp())
	case m.mode == modeNames:
		line = style.Dim.Render(m.namesHelp())
	case m.mode == modeTraffic:
		line = style.Dim.Render(m.trafficHelp())
	case m.mode == modeAlerts:
		line = style.Dim.Render(m.alertsHelp())
	case m.mode == modeMap:
		line = style.Dim.Render(m.mapHelp())
	case m.mode == modeScan:
		line = style.Dim.Render(m.scanHelp())
	case m.mode == modeHost:
		line = style.Dim.Render("enter run · ↑/↓ move · esc close · q quit")
	case m.mode == modeStream:
		line = style.Dim.Render(m.streamHelp())
	default:
		line = style.Dim.Render(m.helpLine())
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
		state = style.Bad.Render("■ STOPPED " + m.src.Err().Error())
	case m.userStopped:
		state = style.Warn.Render("■ STOPPED")
	case m.stopped && m.src.IsFile():
		state = style.Live.Render("■ END OF FILE")
	case m.stopped:
		state = style.Bad.Render("■ STOPPED")
	case m.paused:
		state = style.Warn.Render(fmt.Sprintf("❚❚ PAUSED (%d buffered)", len(m.pending)))
	default:
		state = style.Live.Render("● LIVE")
	}
	if m.follow {
		state += style.Dim.Render(" · following")
	}
	shown := ""
	if m.filter != nil {
		shown = style.Warn.Render(fmt.Sprintf("showing %d of %d", len(m.shown), len(m.packets))) + "  "
	}
	stats := fmt.Sprintf("packets %d · %s · TCP %d · UDP %d · ICMP %d · ARP %d · other %d",
		m.total, humanBytes(m.bytes),
		m.counts["TCP"], m.counts["UDP"], m.counts["ICMP"], m.counts["ARP"], m.counts["Other"])
	if c := m.cacheStatus(); c != "" {
		stats += style.Dim.Render(" · ") + c
	}
	return lipgloss.NewStyle().MaxWidth(m.width).Render(state + "  " + shown + stats)
}

// helpLine returns the key help for whichever part of the screen has focus,
// unstyled, fitted to the terminal width by widget.FitHelp. The ways out (q, and b
// when there is a screen to go back to) come first and are never dropped.
// Hints that don't apply, like s and space once the capture has stopped,
// are left out.
func (m Model) helpLine() string {
	if m.focusDetail {
		return widget.FitHelp([]widget.HelpItem{
			{Text: "q quit", Priority: 0}, {Text: "esc close", Priority: 0}, {Text: "tab back to list", Priority: 1},
			{Text: "↑/↓ scroll", Priority: 2}, {Text: "x hex/layers", Priority: 3},
		}, m.width)
	}
	items := []widget.HelpItem{{Text: "q quit", Priority: 0}}
	if m.back != nil {
		items = append(items, widget.HelpItem{Text: "b setup", Priority: 0})
	}
	running := !m.stopped && !m.userStopped
	if running {
		items = append(items, widget.HelpItem{Text: "s stop", Priority: 1})
	}
	items = append(items, widget.HelpItem{Text: "w save", Priority: 1}, widget.HelpItem{Text: "r stream", Priority: 3},
		widget.HelpItem{Text: "F search", Priority: 3}, widget.HelpItem{Text: "t go to time", Priority: 4})
	if m.search.query != "" {
		items = append(items, widget.HelpItem{Text: "n/N next/prev match", Priority: 4})
	}
	items = append(items, widget.HelpItem{Text: "←/→ tabs", Priority: 2})
	items = append(items, widget.HelpItem{Text: "o options", Priority: 2}, widget.HelpItem{Text: "/ filter", Priority: 2},
		widget.HelpItem{Text: "enter details", Priority: 2}, widget.HelpItem{Text: "↑/↓ select", Priority: 3})
	if running {
		items = append(items, widget.HelpItem{Text: "space pause", Priority: 3})
	}
	items = append(items, widget.HelpItem{Text: "f follow", Priority: 4}, widget.HelpItem{Text: "c clear", Priority: 4},
		widget.HelpItem{Text: "x hex", Priority: 5}, widget.HelpItem{Text: "tab focus details", Priority: 5})
	return widget.FitHelp(items, m.width)
}

// thousands formats n with commas between thousands, e.g. "1,000,000".
func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0 && s[i-1] != '-'; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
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
