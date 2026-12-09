// The mouse. Terminals differ in what they do with the wheel when a program
// fills the screen (some send arrow keys, some scroll their own window,
// some do nothing), so observe asks for mouse events itself and turns each
// wheel tick into arrow-key presses. A left click picks what is under it:
// a tab, a row, a host on a graph, the detail pane; a second click on what
// is already picked does what enter does. Both go through the same code as
// the keys.

package ui

import (
	"slices"
	"time"

	"github.com/Alfredsson418/observe/internal/ui/widget"
	tea "github.com/charmbracelet/bubbletea"
)

// wheelKey returns the key a wheel event msg stands for, "up" or "down",
// and false for any other mouse event, which observe ignores.
func wheelKey(msg tea.MouseMsg) (tea.KeyMsg, bool) {
	if msg.Action != tea.MouseActionPress {
		return tea.KeyMsg{}, false
	}
	switch msg.Button {
	case tea.MouseButtonWheelUp:
		return tea.KeyMsg{Type: tea.KeyUp}, true
	case tea.MouseButtonWheelDown:
		return tea.KeyMsg{Type: tea.KeyDown}, true
	}
	return tea.KeyMsg{}, false
}

// scrollWheel applies wheel event msg to model m as wheelLines presses of
// the arrow key it stands for. It returns the resulting model and the
// commands those presses returned, batched; for other mouse events it
// returns m unchanged and nil.
func scrollWheel(m tea.Model, msg tea.MouseMsg) (tea.Model, tea.Cmd) {
	key, ok := wheelKey(msg)
	if !ok {
		return m, nil
	}
	var cmds []tea.Cmd
	for range wheelLines {
		var cmd tea.Cmd
		m, cmd = m.Update(key)
		cmds = append(cmds, cmd)
	}
	return m, tea.Batch(cmds...)
}

// clickAt returns the cell a left-button press msg was on, column x of line
// y counted from the top left, and false for any other mouse event.
func clickAt(msg tea.MouseMsg) (x, y int, ok bool) {
	if msg.Action != tea.MouseActionPress || msg.Button != tea.MouseButtonLeft {
		return 0, 0, false
	}
	return msg.X, msg.Y, true
}

// enterKey is the key press a second click on something already picked
// stands for.
var enterKey = tea.KeyMsg{Type: tea.KeyEnter}

// click applies a left click on column x of line y to the packet view. On
// the title line it opens the tab clicked. Below it, on a tab with a list,
// it selects the row clicked, and a click on the row already selected does
// what enter does; on a graph or the map it picks the host clicked, and
// again does what enter does. A click on the Traffic chart goes to the
// packets of the second clicked. A click on the detail pane gives it focus,
// and one on the packet list takes it back. Clicks do nothing while a
// prompt, the filter field or the options popup is open. It returns the
// next model and command.
func (m Model) click(x, y int) (tea.Model, tea.Cmd) {
	tabs := m.tabs()
	if m.mode == modeHost {
		return m.clickHost(x, y)
	}
	if !slices.Contains(tabs, m.mode) {
		return m, nil
	}
	if y == 0 {
		t, ok := m.tabAt(x)
		if !ok || t == m.mode {
			return m, nil
		}
		return m.switchTab(slices.Index(tabs, t) - slices.Index(tabs, m.mode))
	}
	y-- // from the top of the tab's own area
	switch {
	case m.mode == modeConversations && m.graphOn:
		_, boxes := m.graphDrawing()
		i := nodeAt(boxes, x, y)
		switch {
		case i < 0:
		case m.graph.nodes[i].ip == m.graphPlot.Pick:
			return m.Update(enterKey)
		default:
			m.graphPlot.Pick = m.graph.nodes[i].ip
		}
		return m, nil
	case m.mode == modeMap:
		_, boxes := m.mapDrawing()
		i := nodeAt(boxes, x, y)
		switch {
		case i < 0:
		case m.netmap.nodes[i].key == m.mapPlot.Pick:
			return m.Update(enterKey)
		default:
			m.mapPlot.Pick, m.mapService = m.netmap.nodes[i].key, 0
		}
		return m, nil
	case m.mode == modeTraffic && y < m.chartRows():
		if sec, ok := m.chartSecond(x); ok {
			return m.jumpToTime(time.Unix(sec, 0)), nil
		}
		return m, nil
	case m.mode == modeNormal && m.showDetail && y >= m.list.Height():
		m.focusDetail, m.list.Focused = true, false
		return m, nil
	}
	l := m.tabList()
	if l == nil {
		return m, nil
	}
	if m.mode == modeTraffic { // the table is under the chart
		chart, _ := m.trafficSplit(len(m.protoNames))
		y -= chart
	}
	i, ok := l.RowAt(y)
	if !ok {
		return m, nil
	}
	if m.mode == modeNormal && m.focusDetail {
		m.focusDetail, m.list.Focused = false, true
	} else if i == l.Cursor() {
		return m.Update(enterKey)
	}
	l.SetCursor(i)
	if m.mode == modeNormal {
		m.follow = i >= len(m.shownRows)-1
		m.refreshDetail(false)
	}
	return m, nil
}

// nodeAt returns the index of the node whose label, drawn at boxes, holds
// column x of line y, or -1 if none does.
func nodeAt(boxes []widget.Box, x, y int) int {
	return slices.IndexFunc(boxes, func(b widget.Box) bool { return b.Contains(x, y) })
}

// tabList returns the list on the tab on screen, or nil if it shows none
// (the map, the conversations graph).
func (m *Model) tabList() *widget.List {
	switch m.mode {
	case modeNormal:
		return &m.list
	case modeProcesses:
		return &m.procList
	case modeConversations:
		if !m.graphOn {
			return &m.convList
		}
	case modeTraffic:
		return &m.protoList
	case modeAlerts:
		return &m.alertList
	case modeNames:
		return &m.nameList
	}
	return nil
}

// click applies a left click on column x of line y to the setup screen: on
// an interface it selects it (and gives the list focus), and on the one
// already selected it starts capturing, as enter does; on the filter line
// it gives the filter field focus. It returns the next screen and command.
func (s Setup) click(x, y int) (tea.Model, tea.Cmd) {
	row := y - setupListTop
	shown := min(s.listHeight(), len(s.devices)-s.offset)
	if row >= 0 && row < shown {
		i := s.offset + row
		if i == s.cursor && !s.editing {
			return s.start()
		}
		s.cursor = i
		return s.setEditing(false)
	}
	if y == setupListTop+max(shown, 1)+1 { // under a blank line: the filter
		return s.setEditing(true)
	}
	return s, nil
}
