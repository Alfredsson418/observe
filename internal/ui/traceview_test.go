package ui

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/scan"
)

// hostRowIndex returns the index of the host popup's first row that does
// do, failing test t if there is none.
func hostRowIndex(t *testing.T, m Model, do int) int {
	t.Helper()
	i := slices.IndexFunc(m.hostRows(), func(r hostRow) bool { return r.do == do })
	if i < 0 {
		t.Fatalf("no host popup row %d in %+v", do, m.hostRows())
	}
	return i
}

// TestTraceWarnsFirst checks the trace row says what it sends, with the
// scanning warning, before it starts anything, and that esc takes that
// back; and that a file can't trace.
func TestTraceWarnsFirst(t *testing.T) {
	m := mapModel(t, 140)
	m.mapPlot.Pick = "93.184.216.34"
	m = send(m, key("enter"))
	m.hostCursor = hostRowIndex(t, m, hostTrace)
	if m = send(m, key("enter")); m.mode != modeHost || m.traceArmed != "93.184.216.34" || m.tracing != nil {
		t.Fatalf("the first enter should only warn: mode %v armed %q", m.mode, m.traceArmed)
	}
	if view := stripANSI(m.View()); !containsAll(view, "may be illegal", "Start the trace route", "enter again to start") {
		t.Fatalf("the popup should warn before tracing:\n%s", view)
	}
	if m = send(m, tea.KeyMsg{Type: tea.KeyEsc}); m.traceArmed != "" {
		t.Error("closing the popup should take the warning back")
	}

	file := m
	file.src.(*fakeSource).file = true
	file = send(file, key("enter"))
	file.hostCursor = hostRowIndex(t, file, hostTrace)
	if file = send(file, key("enter"), key("enter")); file.tracing != nil || !strings.Contains(file.notice, "live capture") {
		t.Errorf("a file can't send: notice %q", file.notice)
	}
}

// TestTraceRuns checks a trace started from the popup runs, shows in the
// popup, and that x on the map stops it. It traces this machine only.
func TestTraceRuns(t *testing.T) {
	m, ch := stoppable(t, 0, nil)
	m = send(m, tea.WindowSizeMsg{Width: 140, Height: 30})
	ch <- packet.Packet{No: 1, Time: time.Unix(1_700_000_000, 0), Src: "127.0.0.1:50000", Dst: "127.0.0.1:443",
		SrcPort: 50000, DstPort: 443, Transport: "TCP", Proto: "TLS", Length: 60}
	m = toTab(t, send(m, tickMsg{}), modeMap)
	m.mapPlot.Pick = "127.0.0.1"
	m.scanForm.set.TraceWaitMS = 60_000 // nothing answers here: it keeps waiting
	m = send(m, key("enter"))
	m.hostCursor = hostRowIndex(t, m, hostTrace)
	m = send(m, key("enter"), key("enter"))
	if !m.tracing.running() || m.tracing.host != "127.0.0.1" || m.mode != modeHost {
		t.Fatalf("the second enter should start tracing and keep the popup: mode %v notice %q", m.mode, m.notice)
	}
	if view := stripANSI(send(m, tickMsg{}).View()); !containsAll(view, "Route", "tracing…", "Stop the trace route") {
		t.Errorf("the popup should show the route filling in:\n%s", view)
	}
	m = send(m, tea.KeyMsg{Type: tea.KeyEsc}, key("x"))
	if m.tracing.running() || !m.traces["127.0.0.1"].stopped {
		t.Error("x on the map should stop the trace")
	}
}

// TestTraceRoute checks a finished route: the popup lists its hops, the
// map draws its routers as a chain from the gateway (leaving out the
// gateway itself) to the target, and the panel says which hop a router is.
func TestTraceRoute(t *testing.T) {
	m := mapModel(t, 140)
	ms := time.Millisecond
	m.traces["93.184.216.34"] = &traceRun{host: "93.184.216.34", ended: time.Now(), hops: []scan.Hop{
		{TTL: 1, Addr: "192.168.1.1", Answered: 2, Probes: 2, RTT: ms},
		{TTL: 2, Addr: "10.9.0.1", Answered: 1, Probes: 2, RTT: 8 * ms},
		{TTL: 3, Probes: 2},
		{TTL: 4, Addr: "93.184.216.34", Answered: 2, Probes: 2, RTT: 20 * ms, Reached: true},
	}}
	m.lastTrace = "93.184.216.34"
	m.refreshMap()

	index := func(key string) int {
		return slices.IndexFunc(m.netmap.nodes, func(n mapNode) bool { return n.key == key })
	}
	router, target := index("10.9.0.1"), index("93.184.216.34")
	gw := slices.IndexFunc(m.netmap.nodes, func(n mapNode) bool { return n.role == roleGateway })
	if router < 0 || target < 0 || gw < 0 {
		t.Fatalf("router %d, target %d, gateway %d should all be on the map", router, target, gw)
	}
	has := func(a, b int) bool {
		return slices.Contains(m.netmap.links, [2]int{min(a, b), max(a, b)})
	}
	if !has(gw, router) || !has(router, target) || has(gw, target) {
		t.Errorf("the route should go gateway → 10.9.0.1 → target, links %v", m.netmap.links)
	}
	if n := m.netmap.nodes[router]; n.hop != 2 || n.role != roleRemote {
		t.Errorf("the router should be hop 2, remote: %+v", n)
	}

	m.mapPlot.Pick = "10.9.0.1"
	if view := stripANSI(m.View()); !strings.Contains(view, "hop 2 on the route to 93.184.216.34") {
		t.Errorf("the panel should say which hop it is:\n%s", view)
	}
	m.mapPlot.Pick = "93.184.216.34"
	view := stripANSI(send(m, key("enter")).View())
	if !containsAll(view, "Route", "reached in 4 hops", "2  10.9.0.1  8.0 ms", "3  *", "Trace the route to it") {
		t.Errorf("the popup should list the route:\n%s", view)
	}
}

// TestTraceReply checks an ICMP error packet is handed to a trace with
// what it says.
func TestTraceReply(t *testing.T) {
	at := time.Unix(1_700_000_000, 0)
	r := traceReply(packet.Packet{Time: at, ICMPErr: &packet.ICMPError{From: "10.9.0.1", Dst: "93.184.216.34",
		SrcPort: 40000, DstPort: 33434, UDPLength: 48, Reached: true}})
	if r.From != "10.9.0.1" || r.Dst != "93.184.216.34" || r.SrcPort != 40000 || r.DstPort != 33434 ||
		r.UDPLength != 48 || !r.Reached || !r.At.Equal(at) {
		t.Errorf("reply %+v", r)
	}
}

// TestLongRouteFolds checks a route with more routers than mapRouteHops
// keeps those at each end and folds the middle into one node, whose popup
// lists them by hop and opens each one's own popup.
func TestLongRouteFolds(t *testing.T) {
	m := mapModel(t, 140)
	r := &traceRun{host: "93.184.216.34", ended: time.Now()}
	for i := 1; i <= 9; i++ {
		r.hops = append(r.hops, scan.Hop{TTL: i, Addr: fmt.Sprintf("10.9.0.%d", i), Answered: 1, Probes: 1})
	}
	r.hops = append(r.hops, scan.Hop{TTL: 10, Addr: "93.184.216.34", Answered: 1, Probes: 1, Reached: true})
	m.traces[r.host], m.lastTrace = r, r.host
	m.refreshMap()

	var route []string
	for _, n := range m.netmap.nodes {
		if n.hop > 0 && n.key != r.host {
			route = append(route, m.mapLabel(n))
		}
	}
	if want := []string{"10.9.0.1", "10.9.0.2", "… 5 hops", "10.9.0.8", "10.9.0.9"}; !slices.Equal(route, want) {
		t.Fatalf("route on the map %v, want %v", route, want)
	}

	m.mapPlot.Pick = routeGapKey
	m = send(m, key("enter"))
	if view := stripANSI(m.View()); !containsAll(view, "hops 3 to 7 on the route", "Routers", "hop 3", "10.9.0.3", "hop 7") {
		t.Fatalf("the gap's popup should list its routers:\n%s", view)
	}
	if m = send(m, key("enter")); m.hostKey != "10.9.0.3" || m.hostBack != routeGapKey {
		t.Errorf("enter on a router should open its popup, got %q", m.hostKey)
	}
}
