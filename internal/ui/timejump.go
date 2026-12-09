// Going to a time (t): the packet list jumps to the first shown packet at
// or after a time typed as a clock time, time since the start or a date
// and time (see filter.ParseTime). A click on the Traffic tab's chart
// jumps to the second clicked.

package ui

import (
	"fmt"
	"sort"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/filter"
)

// openTime opens the field that asks for a time to go to, empty, over the
// tab on screen. It returns the updated model and the command that starts
// the field's cursor blinking.
func (m Model) openTime() (tea.Model, tea.Cmd) {
	m.under, m.mode, m.filterErr = m.tab(), modeTime, ""
	m.input.SetValue("")
	return m, m.input.Focus()
}

// handleTimeKey edits the time field with key press msg. Enter goes to the
// time typed in the packet list, unless it doesn't parse, which keeps the
// field open with the error; esc closes the field and goes back to the
// tab it was opened over. It returns the next model and command.
func (m Model) handleTimeKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "enter":
		at, err := filter.ParseTime(m.input.Value(), m.start)
		if err != nil {
			m.filterErr = err.Error()
			return m, nil
		}
		m.input.Blur()
		m.filterErr, m.under = "", modeNormal
		return m.jumpToTime(at), nil
	case "esc":
		m.input.Blur()
		m.filterErr = ""
		m.leaveOverlay()
		return m, nil
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	m.filterErr = ""
	return m, cmd
}

// jumpToTime shows the packet list with the first shown packet at or
// after at selected, or the last one if all are earlier, turning following
// off, and says where it went (with the date when the capture spans more
// than one day). Packets are held in time order, so it is a binary search.
// It returns the updated model.
func (m Model) jumpToTime(at time.Time) Model {
	m.mode = modeNormal
	if len(m.shown) == 0 {
		m.notice, m.noticeErr = "no packets to go to", true
		return m
	}
	i := sort.Search(len(m.shown), func(i int) bool { return !m.packets[m.shown[i]].Time.Before(at) })
	late := i == len(m.shown)
	i = min(i, len(m.shown)-1)
	m.follow = false
	m.list.SetCursor(i)
	m.refreshDetail(false)
	p := m.packets[m.shown[i]]
	m.notice, m.noticeErr = fmt.Sprintf("packet %d at %s", p.No, m.timeText(p.Time)), false
	switch {
	case late:
		m.notice = fmt.Sprintf("no packets after %s · last is %d at %s", m.timeText(at), p.No, m.timeText(p.Time))
	case i == 0 && at.Before(p.Time.Add(-time.Second)):
		m.notice += " · nothing held before it"
	}
	return m
}

// timeText formats t as a clock time with milliseconds, in front of the
// date when the held packets span more than one day.
func (m Model) timeText(t time.Time) string {
	clock := t.Format("15:04:05.000")
	if len(m.packets) == 0 {
		return clock
	}
	first, last := m.packets[0].Time, m.packets[len(m.packets)-1].Time
	if first.Format(time.DateOnly) != last.Format(time.DateOnly) {
		return t.Format("Mon 2 Jan ") + clock
	}
	return clock
}

// chartRows returns how many lines at the top of the Traffic tab show
// the chart, its problem marks and its time axis, which a click goes to a
// time on.
func (m Model) chartRows() int {
	chart, _ := m.trafficSplit(len(m.protoNames))
	return chart - 1 // less the info line
}

// chartSecond returns the first second (Unix time) shown in the Traffic
// chart's column at x, and false if x is left of the chart. It mirrors
// trafficChart: two dots per cell, the last dot ending at the chart's end.
func (m Model) chartSecond(x int) (int64, bool) {
	w := max(m.width-trafficLabelWidth, 10)
	cell := x - trafficLabelWidth
	if cell < 0 || cell >= w {
		return 0, false
	}
	zoom := int64(trafficZooms[m.trafficZoom])
	end := m.procsNow - m.trafficBack
	lastDot := end - int64(2*w-1-2*cell)*zoom // the cell's first dot's last second
	return lastDot - zoom + 1, true
}
