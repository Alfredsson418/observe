package ui

import (
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/scan"
)

// listenLocal returns a TCP port on 127.0.0.1 that accepts connections,
// and one nothing listens on; the listener closes when test t ends.
func listenLocal(t *testing.T) (open, closed int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	gone, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed = gone.Addr().(*net.TCPAddr).Port
	gone.Close()
	return ln.Addr().(*net.TCPAddr).Port, closed
}

// untilScanned sends ticks to m until its scan is over, failing test t if
// that takes too long. It returns the model after the last tick.
func untilScanned(t *testing.T, m Model) Model {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); m.scanning.running(); {
		if time.Now().After(deadline) {
			t.Fatal("the scan never finished")
		}
		time.Sleep(10 * time.Millisecond)
		m = send(m, tickMsg{})
	}
	return m
}

// TestScanPopup checks the popup opens only for a host with an address,
// changes its settings, refuses bad ports, scans, shows the results in the
// panel and saves the settings.
func TestScanPopup(t *testing.T) {
	m := mapModelWith(t, 140, 6)
	if m = send(m, key("G"), key("p")); m.mode != modeMap || !m.noticeErr {
		t.Fatalf("the internet has no address to scan, got mode %v notice %q", m.mode, m.notice)
	}
	m = send(m, key("g"), key("p"))
	if m.mode != modeScan || m.tab() != modeMap {
		t.Fatalf("p should open the scan popup over the map, got %v", m.mode)
	}
	if view := stripANSI(m.View()); !containsAll(view, "Scan 192.168.1.10", "may be illegal", "only scan hosts you have permission to", "1024 ports", "esc close") {
		t.Errorf("popup missing parts:\n%s", view)
	}

	// From Start: up to Banners and space switches it on; up to Delay and →
	// steps it; up past Timeout, Parallel and Random to UDP, and space
	// switches it on.
	m = send(m, key("up"), key(" "), key("up"), key("right"), key("up"), key("up"), key("up"), key("up"), key(" "))
	if !m.scanForm.set.UDP || m.scanForm.set.DelayMS != 1 || !m.scanForm.set.Banners {
		t.Fatalf("space on UDP should switch it on and → on Delay step it, got %+v", m.scanForm.set)
	}
	m = send(m, key(" ")) // back off: loopback UDP needs no testing here
	m = send(m, key("up"), key("up"), key("x"), tea.KeyMsg{Type: tea.KeyEnter})
	if m.mode != modeScan || !strings.Contains(stripANSI(m.View()), "ports are numbers") {
		t.Fatalf("bad ports should be refused in the popup:\n%s", stripANSI(m.View()))
	}

	open, closed := listenLocal(t)
	m.scanForm.host = "127.0.0.1"
	m.scanForm.ports.SetValue(strconv.Itoa(open) + "," + strconv.Itoa(closed))
	m = send(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.mode != modeMap || !m.scanning.running() || !strings.Contains(m.notice, "scanning 127.0.0.1") {
		t.Fatalf("enter should start the scan and close the popup, got mode %v notice %q", m.mode, m.notice)
	}
	if !strings.Contains(lastLine(m), "x stop scan") && !strings.Contains(m.notice, "x stop") {
		t.Errorf("the way to stop the scan should show: %q", lastLine(m))
	}
	m = untilScanned(t, m)
	r := m.scans["127.0.0.1"]
	if r == nil || r.done != 2 || r.closed != 1 || len(r.open) != 1 || r.open[0] != (scan.Result{Port: uint16(open), Transport: "TCP", State: scan.Open}) {
		t.Fatalf("want one open and one closed port, got %+v", r)
	}
	m.scans["192.168.1.10"] = r // the panel shows the picked host's scan
	if view := stripANSI(m.View()); !containsAll(view, "Scan done", strconv.Itoa(open)+"/tcp", "1 closed") {
		t.Errorf("the panel should show the scan:\n%s", view)
	}
	if got := m.prefs.Config.Scan; got.DelayMS != 1 || got.Ports != strconv.Itoa(open)+","+strconv.Itoa(closed) {
		t.Errorf("the popup's settings should be kept, got %+v", got)
	}
}

// TestScanStop checks x stops a scan, keeping what it found, and that
// stopping the capture with q stops it too.
func TestScanStop(t *testing.T) {
	m := mapModel(t, 140)
	m = send(m, key("p"))
	m.scanForm.host = "127.0.0.1"
	m.scanForm.ports.SetValue("1-2000")
	m.scanForm.set.Parallel, m.scanForm.set.DelayMS = 1, 1000
	m = send(m, tea.KeyMsg{Type: tea.KeyEnter})
	run := m.scanning
	if m = send(m, key("x")); run.running() && !run.stopped {
		t.Fatal("x should stop the scan")
	}
	m = untilScanned(t, m)
	if !run.stopped || run.done >= run.total {
		t.Errorf("the scan should end early, stopped: %+v", run)
	}

	m = send(m, key("p"), tea.KeyMsg{Type: tea.KeyEnter}) // same settings, again
	run = m.scanning
	send(m, key("ctrl+c"))
	if !run.stopped {
		t.Error("ctrl+c should stop the scan")
	}
}
