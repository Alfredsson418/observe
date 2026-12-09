// The Traffic tab: bytes (or packets) per second over time as a chart, so
// bursts, stalls and the moment a problem started show at a glance, over
// the table of protocols (protoview.go). The chart draws all traffic, or
// the protocol picked in the table. Seconds with TCP problems or resets are
// marked under the chart.

package ui

import (
	"fmt"
	"math"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/mattn/go-runewidth"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/ui/style"
	"github.com/Alfredsson418/observe/internal/ui/widget"
)

// timeline counts packets, bytes and problems per second of packet time
// over the last timelineSeconds seconds, as a ring indexed by second; secs
// says which second each slot holds.
type timeline struct {
	secs     [timelineSeconds]int64
	bytes    [timelineSeconds]int
	packets  [timelineSeconds]int
	problems [timelineSeconds]int
}

// countTraffic adds packet p to the timeline of all traffic and to the
// last minute's activity of the All row. It returns nothing.
func (t *totals) countTraffic(p packet.Packet) {
	t.timeline.add(p)
	t.allActivity.add(p.Time, p.Length)
}

// add counts packet p in tl: its bytes, and a problem if it has a TCP
// problem or is a reset. A nil tl counts nothing. It returns nothing.
func (tl *timeline) add(p packet.Packet) {
	if tl == nil {
		return
	}
	sec := p.Time.Unix()
	i := int(sec % timelineSeconds)
	if i < 0 {
		return // before 1970: not a real capture time
	}
	if tl.secs[i] != sec {
		tl.secs[i], tl.bytes[i], tl.packets[i], tl.problems[i] = sec, 0, 0, 0
	}
	tl.bytes[i] += p.Length
	tl.packets[i]++
	if p.Problem != "" || p.Class == packet.ClassTCPReset {
		tl.problems[i]++
	}
}

// at returns what tl counted in second sec (Unix time): bytes, packets and
// problems, all 0 if nothing was, the second is no longer held, or tl is
// nil.
func (tl *timeline) at(sec int64) (bytes, packets, problems int) {
	i := int(sec % timelineSeconds)
	if tl == nil || sec < 0 || tl.secs[i] != sec {
		return 0, 0, 0
	}
	return tl.bytes[i], tl.packets[i], tl.problems[i]
}

// trafficZooms are the seconds per dot column the chart steps through with
// + and -, fewest first.
var trafficZooms = []int{1, 2, 5, 10, 15, 30}

// trafficPoint is one dot column of the chart: the average per second over
// its seconds, and whether any of them had a problem.
type trafficPoint struct {
	rate    float64
	problem bool
}

// trafficPoints returns n dot columns of the chart, oldest first, each
// covering zoom seconds and the last ending at second end (Unix time): the
// bytes per second, or packets per second if packets is true.
func (tl *timeline) trafficPoints(n, zoom int, end int64, packets bool) []trafficPoint {
	pts := make([]trafficPoint, n)
	for c := range n {
		last := end - int64((n-1-c)*zoom)
		total := 0
		for sec := last - int64(zoom) + 1; sec <= last; sec++ {
			b, p, prob := tl.at(sec)
			if packets {
				b = p
			}
			total += b
			pts[c].problem = pts[c].problem || prob > 0
		}
		pts[c].rate = float64(total) / float64(zoom)
	}
	return pts
}

// niceCeil returns the smallest of 1, 2 and 5 times a power of ten that is
// at least v, for the chart's scale; 1 for v at most 1.
func niceCeil(v float64) float64 {
	if v <= 1 {
		return 1
	}
	p := math.Pow(10, math.Floor(math.Log10(v)))
	for _, f := range []float64{1, 2, 5} {
		if f*p >= v {
			return f * p
		}
	}
	return 10 * p
}

// chartTop returns the top of the chart's scale for a peak rate of peak
// per second: a round number of the unit it is shown in (see niceCeil), so
// 46.9 KiB/s gives 50 KiB/s rather than 48.8 KiB/s. packets says the unit
// is packets rather than bytes.
func chartTop(peak float64, packets bool) float64 {
	unit := 1.0
	if !packets {
		for unit*1024 <= peak {
			unit *= 1024
		}
	}
	top := niceCeil(peak/unit) * unit
	if !packets && top >= 1024*unit {
		top = 1024 * unit // e.g. 1000 KiB/s: show it as 1 MiB/s
	}
	return top
}

// rateText formats rate v, per second, in the chart's unit: bytes (as in
// "1.2 MiB/s") or packets ("340 pkt/s").
func rateText(v float64, packets bool) string {
	if packets {
		if v < 10 && v != float64(int(v)) {
			return fmt.Sprintf("%.1f pkt/s", v)
		}
		return fmt.Sprintf("%d pkt/s", int(v+0.5))
	}
	return humanBytes(int(v+0.5)) + "/s"
}

// trafficSplit returns how many lines of the Traffic tab the chart and
// the table under it take, for a table of rows rows: the table gets what
// its rows need, at most half, and the chart the rest.
func (m Model) trafficSplit(rows int) (chart, table int) {
	h := max(m.height-3, 2*trafficMinChart)
	table = min(widget.ListHeight(rows), h/2)
	table = max(table, min(widget.ListHeight(1), h-trafficMinChart))
	return h - table, table
}

// trafficTimeline returns the timeline the chart draws: all traffic's on
// the All row, else the picked protocol's (nil if it has none), and what
// it is of, for the summary line.
func (m Model) trafficTimeline() (*timeline, string) {
	name := m.pickedProtocol()
	if name == "" {
		return m.timeline, "all traffic"
	}
	if s := m.protos[name]; s != nil {
		return s.timeline, name
	}
	return nil, name
}

// trafficView returns the Traffic tab as the lines between the title and
// the status line: the chart (see trafficChart), then the table of
// protocols.
func (m Model) trafficView() string {
	chartH, _ := m.trafficSplit(len(m.protoNames))
	return m.trafficChart(chartH) + "\n" + m.protoList.View()
}

// trafficChart returns the chart as h lines: the scale on the left and the
// chart, a row of problem marks, a time axis, and a line with what it
// shows and the peak, average and latest rate. The chart ends at
// m.procsNow less m.trafficBack seconds.
func (m Model) trafficChart(h int) string {
	labelW := trafficLabelWidth
	w := max(m.width-labelW, 10)
	chartH := max(h-3, 1) // less the marks, the axis and the info line
	zoom := trafficZooms[m.trafficZoom]
	end := m.procsNow - m.trafficBack
	tl, what := m.trafficTimeline()
	pts := tl.trafficPoints(2*w, zoom, end, m.trafficPackets)

	peak, sum, at := 0.0, 0.0, 0
	for i, p := range pts {
		sum += p.rate
		if p.rate > peak {
			peak, at = p.rate, i
		}
	}
	top := chartTop(peak, m.trafficPackets)

	c := widget.NewCanvas(m.width, h-1)
	area := -1
	if st, ok := m.list.ClassStyle(packet.ClassTCP); ok {
		area = c.AddStyle(st)
	}
	dots := 4 * chartH
	for i, p := range pts {
		if p.rate <= 0 {
			continue
		}
		height := max(int(p.rate/top*float64(dots)+0.5), 1)
		x := 2*labelW + i
		c.Line(x, dots-1, x, dots-height, area)
	}

	dim := c.AddStyle(style.Dim)
	for row, v := range map[int]float64{0: top, chartH / 2: top / 2, chartH - 1: 0} {
		text := rateText(v, m.trafficPackets)
		c.Text(labelW-1-runewidth.StringWidth(text), row, text, dim)
		c.Text(labelW-1, row, "┤", dim)
	}

	mark := c.AddStyle(style.Bad)
	if st, ok := m.list.ClassStyle(packet.ClassTCPProblem); ok {
		mark = c.AddStyle(st)
	}
	for cell := range w {
		if pts[2*cell].problem || pts[2*cell+1].problem {
			c.Text(labelW+cell, chartH, "▲", mark)
		}
	}
	c.Text(labelW-1, chartH+1, "└"+strings.Repeat("─", w), dim)
	// The time at every few cells, from the right, ending at its cell.
	for cell := w - 1; cell >= trafficTickCells; cell -= trafficTickCells {
		sec := end - int64((2*w-1-(2*cell+1))*zoom)
		label := time.Unix(sec, 0).Format("15:04:05")
		c.Text(labelW+cell-runewidth.StringWidth(label)+1, chartH+1, label, dim)
	}

	unit := "bytes"
	if m.trafficPackets {
		unit = "packets"
	}
	info := what + ": " + unit + " per second"
	if tl == nil {
		info = what + ": no timeline kept (only the first " + fmt.Sprint(maxProtoTimelines) + " protocols seen get one)"
	}
	if m.trafficBack > 0 {
		info += fmt.Sprintf(" · ending %s ago", durationText(time.Duration(m.trafficBack)*time.Second))
	}
	info += fmt.Sprintf(" · %ds per dot, %s across · peak %s", zoom,
		durationText(time.Duration(len(pts)*zoom)*time.Second), rateText(peak, m.trafficPackets))
	if peak > 0 {
		info += " at " + time.Unix(end-int64((len(pts)-1-at)*zoom), 0).Format("15:04:05")
	}
	info += fmt.Sprintf(" · average %s · latest %s",
		rateText(sum/float64(len(pts)), m.trafficPackets), rateText(pts[len(pts)-1].rate, m.trafficPackets))
	return c.View() + "\n" + style.ListHeader.Render(runewidth.Truncate(info, m.width, "…"))
}

// openTraffic shows the Traffic tab. It returns the updated model.
func (m Model) openTraffic() (tea.Model, tea.Cmd) {
	m.mode = modeTraffic
	m.refreshProtocols()
	return m, nil
}

// handleTrafficKey applies key press msg to the Traffic tab: the keys
// every view of totals shares do what tableKey says; enter shows the
// picked protocol's packets; u switches between bytes and packets; + and -
// zoom in and out; [ and ] move back and forward in time by half a screen;
// n goes back to the latest second; t asks for a time to go to in the
// packet list; movement keys pick a row of the table,
// which the chart then draws. It returns the next model and command.
func (m Model) handleTrafficKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	m.notice = ""
	if next, cmd, ok := m.tableKey(msg.String()); ok {
		return next, cmd
	}
	span := int64(max(m.width-trafficLabelWidth, 10)) * int64(trafficZooms[m.trafficZoom]) // half a screen of dots
	switch msg.String() {
	case "u":
		m.trafficPackets = !m.trafficPackets
	case "+", "=":
		m.trafficZoom = max(m.trafficZoom-1, 0)
	case "-", "_":
		m.trafficZoom = min(m.trafficZoom+1, len(trafficZooms)-1)
	case "[":
		m.trafficBack = min(m.trafficBack+span, timelineSeconds)
	case "]":
		m.trafficBack = max(m.trafficBack-span, 0)
	case "n":
		m.trafficBack = 0
	case "enter":
		return m.showProtocol()
	case "t":
		return m.openTime()
	default:
		m.protoList.Update(msg)
	}
	return m, nil
}

// trafficHelp returns the Traffic tab's key help, fitted to the width.
func (m Model) trafficHelp() string {
	return m.tableHelp("show its packets", widget.HelpItem{Text: "u bytes/packets", Priority: 1},
		widget.HelpItem{Text: "+/- zoom", Priority: 1}, widget.HelpItem{Text: "[/] earlier/later", Priority: 2},
		widget.HelpItem{Text: "n latest", Priority: 3}, widget.HelpItem{Text: "t go to time", Priority: 3})
}
