// Scanning a host for open ports from the Map tab: p opens a popup over
// the map to choose the ports, TCP and/or UDP, the order and the speed;
// enter starts the scan, which runs in the background (package scan) while
// its results come in on the tick and show in the map's panel; x stops it.
// The popup's settings are saved like the options popup's.

package ui

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/config"
	"github.com/Alfredsson418/observe/internal/scan"
	"github.com/Alfredsson418/observe/internal/ui/style"
)

// The scan popup's rows, top to bottom.
const (
	scanRowPorts = iota
	scanRowTCP
	scanRowUDP
	scanRowRandom
	scanRowParallel
	scanRowTimeout
	scanRowDelay
	scanRowBanners
	scanRowStart
	numScanRows
)

// scanForm is the scan popup: the host it scans, the highlighted row, the
// ports field, the settings, and why the last start failed ("" if it
// didn't).
type scanForm struct {
	host   string
	cursor int
	ports  textinput.Model
	set    config.Scan
	err    string
}

// newScanForm returns the scan popup holding settings set.
func newScanForm(set config.Scan) scanForm {
	ti := textinput.New()
	ti.Prompt = ""
	ti.Placeholder = "e.g. 1-1024 or 22,80,443"
	ti.CharLimit = 256
	ti.Width = 24
	ti.SetValue(set.Ports)
	return scanForm{ports: ti, set: set}
}

// settings returns the popup's settings, with the ports as typed.
func (f scanForm) settings() config.Scan {
	s := f.set
	s.Ports = strings.TrimSpace(f.ports.Value())
	return s
}

// scanRun is one scan of a host: its probes made and to make, what they
// found, and when it started and ended (zero while running).
type scanRun struct {
	host     string
	scan     *scan.Scan
	total    int
	done     int
	open     []scan.Result // open, and UDP open|filtered
	closed   int
	filtered int
	started  time.Time
	ended    time.Time
	stopped  bool
}

// running reports whether r is still scanning.
func (r *scanRun) running() bool { return r != nil && r.ended.IsZero() }

// openScan opens the scan popup for the picked host, or says why it can't:
// the internet and a gateway known only by its MAC address have no address
// to scan. It returns the updated model and the command that starts the
// ports field's cursor.
func (m Model) openScan() (tea.Model, tea.Cmd) {
	i := m.mapPicked()
	if i < 0 || m.netmap.nodes[i].host == nil {
		m.notice, m.noticeErr = "pick a host with an address to scan · esc packets", true
		return m, nil
	}
	return m.openScanFor(m.netmap.nodes[i].host.ip)
}

// openScanFor opens the scan popup for the host at address ip, over the
// map. It returns the updated model and no command.
func (m Model) openScanFor(ip string) (tea.Model, tea.Cmd) {
	m.scanForm.host = ip
	m.scanForm.err = ""
	m.scanForm.cursor = scanRowStart
	m.under, m.mode = modeMap, modeScan
	return m, nil
}

// closeScan closes the scan popup, back to the map, and saves its settings
// if they changed. It returns the updated model and the command that saves
// them, if any.
func (m Model) closeScan() (tea.Model, tea.Cmd) {
	m.scanForm.ports.Blur()
	m.leaveOverlay()
	return m, m.storeSettings()
}

// handleScanKey applies key press msg to the scan popup: esc closes it;
// ↑/↓ move between rows (k/j too, except in the ports field, which takes
// letters as text); space switches TCP, UDP and random order; ←/→ step the
// numbers; enter starts the scan from any row. Other keys edit the ports.
// It returns the next model and command.
func (m Model) handleScanKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	f := &m.scanForm
	key := msg.String()
	inField := f.cursor == scanRowPorts
	switch {
	case key == "esc":
		return m.closeScan()
	case key == "enter":
		return m.startScan()
	case key == "up" || key == "shift+tab" || (key == "k" && !inField):
		f.cursor = max(f.cursor-1, 0)
	case key == "down" || key == "tab" || (key == "j" && !inField):
		f.cursor = min(f.cursor+1, numScanRows-1)
	case inField:
		var cmd tea.Cmd
		f.ports, cmd = f.ports.Update(msg)
		f.err = ""
		return m, cmd
	case key == " ":
		switch f.cursor {
		case scanRowTCP:
			f.set.TCP = !f.set.TCP
		case scanRowUDP:
			f.set.UDP = !f.set.UDP
		case scanRowRandom:
			f.set.Random = !f.set.Random
		case scanRowBanners:
			f.set.Banners = !f.set.Banners
		case scanRowStart:
			return m.startScan()
		}
	case key == "left" || key == "right" || key == "h" || key == "l":
		up := key == "right" || key == "l"
		switch f.cursor {
		case scanRowParallel:
			f.set.Parallel = stepTo(scanParallelSteps, f.set.Parallel, up)
		case scanRowTimeout:
			f.set.TimeoutMS = stepTo(scanTimeoutSteps, f.set.TimeoutMS, up)
		case scanRowDelay:
			f.set.DelayMS = stepTo(scanDelaySteps, f.set.DelayMS, up)
		}
	}
	if f.cursor == scanRowPorts {
		f.ports.Focus()
	} else {
		f.ports.Blur()
	}
	return m, nil
}

// stepTo returns the step in steps (smallest first) after v, or before it
// if up is false, stopping at the ends; a v between steps goes to the
// nearest one that way.
func stepTo(steps []int, v int, up bool) int {
	if up {
		if i := slices.IndexFunc(steps, func(s int) bool { return s > v }); i >= 0 {
			return steps[i]
		}
		return steps[len(steps)-1]
	}
	for i := len(steps) - 1; i >= 0; i-- {
		if steps[i] < v {
			return steps[i]
		}
	}
	return steps[0]
}

// startScan starts scanning the popup's host with its settings, stopping
// any scan still running, and closes the popup. If the ports don't parse
// or nothing is chosen, it says so in the popup instead. It returns the
// updated model and the command that saves the settings, if they changed.
func (m Model) startScan() (tea.Model, tea.Cmd) {
	set := m.scanForm.settings()
	ports, err := scan.ParsePorts(set.Ports)
	if err != nil {
		m.scanForm.err = err.Error()
		return m, nil
	}
	s, err := scan.Start(m.scanForm.host, scan.Options{TCP: set.TCP, UDP: set.UDP, Ports: ports, Random: set.Random,
		Parallel: set.Parallel, Timeout: time.Duration(set.TimeoutMS) * time.Millisecond, Delay: time.Duration(set.DelayMS) * time.Millisecond,
		Banners: set.Banners})
	if err != nil {
		m.scanForm.err = err.Error()
		return m, nil
	}
	m.stopScan()
	run := &scanRun{host: m.scanForm.host, scan: s, total: s.Total(), started: time.Now()}
	m.scanning = run
	m.scans[run.host] = run
	m.notice, m.noticeErr = fmt.Sprintf("scanning %s: %s · x stop", run.host, plural(run.total, "probe")), false
	return m.closeScan()
}

// stopScan stops the scan running, if any; its results so far stay. It
// returns nothing.
func (m *Model) stopScan() {
	if m.scanning.running() {
		m.scanning.scan.Stop()
		m.scanning.stopped = true
	}
}

// drainScan takes in the running scan's new results, at most
// maxScanPerTick, without waiting, and notes when the scan is over. It
// returns nothing.
func (m *Model) drainScan() {
	r := m.scanning
	if !r.running() {
		return
	}
	for range maxScanPerTick {
		select {
		case res, ok := <-r.scan.Results():
			if !ok {
				r.ended, m.scanning = time.Now(), nil
				return
			}
			r.done++
			switch res.State {
			case scan.Open, scan.OpenFiltered:
				r.open = append(r.open, res)
			case scan.Closed:
				r.closed++
			default:
				r.filtered++
			}
		default:
			return
		}
	}
}

// scanLines adds what scanning host ip found to the map's panel through
// add, if it was scanned: how far the scan got, then each open port, by
// port. It returns nothing.
func (m Model) scanLines(add func(func(...string) string, string, ...any), ip string) {
	r := m.scans[ip]
	if r == nil {
		return
	}
	switch {
	case r.running():
		add(style.Live.Render, " Scanning %d/%d · %d open · x stop", r.done, r.total, len(r.open))
	case r.stopped:
		add(style.ListHeader.Render, " Scan stopped at %d/%d: %d open", r.done, r.total, len(r.open))
	default:
		add(style.ListHeader.Render, " Scan done in %s: %d open", durationText(r.ended.Sub(r.started).Round(time.Second)), len(r.open))
	}
	if !r.running() || r.closed+r.filtered > 0 {
		add(style.Dim.Render, "  %d closed · %d filtered", r.closed, r.filtered)
	}
	open := slices.Clone(r.open)
	slices.SortFunc(open, func(a, b scan.Result) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.Transport, b.Transport))
	})
	for _, res := range open {
		add(plain, "  %-10s %s %s", fmt.Sprintf("%d/%s", res.Port, strings.ToLower(res.Transport)), res.State, res.Banner)
	}
}

// scanView returns the scan popup: its title with the host, a warning that
// scanning sends packets and needs permission, a row per setting with the highlighted one
// marked, why the last start failed, and its key help.
func (m Model) scanView() string {
	f := m.scanForm
	lines := []string{style.PopupTitle.Render("Scan " + f.host),
		style.Warn.Render(scanWarning),
		style.Dim.Render("Sends packets to this host: only scan hosts you have permission to."), ""}
	row := func(r int, text string) {
		mark := "  "
		if r == f.cursor {
			mark = style.PopupCursor.Render("▸ ")
		}
		lines = append(lines, mark+text)
	}
	check := func(on bool, label string) string {
		if on {
			return "[x] " + label
		}
		return "[ ] " + label
	}
	count := ""
	if ports, err := scan.ParsePorts(f.ports.Value()); err == nil {
		count = style.Dim.Render("  " + plural(len(ports), "port"))
	}
	row(scanRowPorts, "Ports     "+f.ports.View()+count)
	row(scanRowTCP, check(f.set.TCP, "TCP: connect to each port"))
	row(scanRowUDP, check(f.set.UDP, "UDP: send an empty datagram"))
	row(scanRowRandom, check(f.set.Random, "Random order"))
	row(scanRowParallel, fmt.Sprintf("Parallel  ‹ %d › probes at once", f.set.Parallel))
	row(scanRowTimeout, fmt.Sprintf("Timeout   ‹ %d ms › per probe", f.set.TimeoutMS))
	row(scanRowDelay, fmt.Sprintf("Delay     ‹ %d ms › between probes", f.set.DelayMS))
	row(scanRowBanners, check(f.set.Banners, "Banners: read what open TCP ports say first"))
	start := "Start scan"
	if m.scanning.running() {
		start = "Start scan (stops the one running)"
	}
	row(scanRowStart, style.PopupHeader.Render(start))
	if f.err != "" {
		lines = append(lines, "", style.Bad.Render("✗ "+f.err))
	}
	lines = append(lines, "", style.Dim.Render(m.scanHelp()))
	return style.PopupBox.Render(strings.Join(lines, "\n"))
}

// scanHelp returns the scan popup's key help, unstyled.
func (m Model) scanHelp() string {
	return "enter start · ↑/↓ move · space toggle · ←/→ change · esc close"
}
