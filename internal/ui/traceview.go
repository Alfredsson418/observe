// Trace route from the host popup on the Map tab: starting one (behind the
// same warning as a port scan), handing it the ICMP errors the capture
// sees, taking in its hops, and the route's lines for the popup. The map
// draws the last route as a chain of hops (see refreshMap).

package ui

import (
	"fmt"
	"time"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/scan"
)

// traceRun is one trace route to a host: the trace (nil once taken in, or
// in tests), the hops found so far, when it started and ended (zero while
// running), and why it ended early ("" if it didn't).
type traceRun struct {
	host    string
	trace   *scan.Trace
	hops    []scan.Hop
	started time.Time
	ended   time.Time
	err     string
	stopped bool
}

// running reports whether r is still tracing.
func (r *traceRun) running() bool { return r != nil && r.ended.IsZero() }

// startTrace starts a trace route to the host at address ip with the trace
// settings, stopping any trace still running, and says so; or says why it
// can't: a file can't send. It returns the updated model.
func (m Model) startTrace(ip string) Model {
	m.traceArmed = ""
	if m.src.IsFile() {
		m.notice, m.noticeErr = "trace route needs a live capture · esc packets", true
		return m
	}
	m.stopTrace()
	set := m.scanForm.set
	t, err := scan.StartTrace(ip, scan.TraceOptions{MaxHops: set.TraceMaxHops,
		Wait: time.Duration(set.TraceWaitMS) * time.Millisecond, Probes: set.TraceProbes})
	if err != nil {
		m.notice, m.noticeErr = err.Error(), true
		return m
	}
	r := &traceRun{host: ip, trace: t, started: time.Now()}
	m.traces[ip], m.tracing, m.lastTrace = r, r, ip
	m.notice, m.noticeErr = "tracing the route to "+ip+" · x stop", false
	return m
}

// stopTrace stops the trace running, if any, keeping what it found. It
// returns nothing.
func (m *Model) stopTrace() {
	r := m.tracing
	if !r.running() {
		return
	}
	r.trace.Stop()
	r.stopped = true
	m.drainTrace()
}

// drainTrace takes in the running trace's hops, and ends it once the trace
// is over. It returns nothing.
func (m *Model) drainTrace() {
	r := m.tracing
	if !r.running() || r.trace == nil {
		return
	}
	r.hops = r.trace.Hops()
	if r.trace.Done() {
		r.ended = time.Now()
		if err := r.trace.Err(); err != nil {
			r.err = err.Error()
		}
		r.trace = nil
	}
}

// feedTrace hands p to the running trace if p is an ICMP error about a UDP
// packet, which may be the answer to one of its probes. It returns
// nothing.
func (m *Model) feedTrace(p packet.Packet) {
	r := m.tracing
	if !r.running() || r.trace == nil || p.ICMPErr == nil {
		return
	}
	r.trace.Answer(traceReply(p))
}

// traceReply returns ICMP error packet p as a trace matches it.
func traceReply(p packet.Packet) scan.Reply {
	e := p.ICMPErr
	return scan.Reply{From: e.From, At: p.Time, Reached: e.Reached, Unreachable: e.Unreachable,
		Dst: e.Dst, SrcPort: e.SrcPort, DstPort: e.DstPort, UDPLength: e.UDPLength}
}

// traceLines returns the lines about the last trace route to the host at
// ip for the host popup: how it went, then one line per hop with its
// number, the address that answered and its name (or * when nothing did),
// and the round trip. It returns nil if ip was never traced.
func (m Model) traceLines(ip string) []string {
	r := m.traces[ip]
	if r == nil {
		return nil
	}
	var status string
	reached := len(r.hops) > 0 && r.hops[len(r.hops)-1].Reached
	switch {
	case r.err != "":
		status = "stopped: " + r.err
	case r.running():
		status = fmt.Sprintf("tracing… hop %d", len(r.hops)+1)
	case r.stopped:
		status = fmt.Sprintf("stopped after %s", plural(len(r.hops), "hop"))
	case reached:
		status = fmt.Sprintf("reached in %s", plural(len(r.hops), "hop"))
	case len(r.hops) > 0 && r.hops[len(r.hops)-1].Unreachable:
		status = "the last hop says it can't be reached"
	default:
		status = fmt.Sprintf("not reached in %s", plural(len(r.hops), "hop"))
	}
	lines := []string{status}
	for _, h := range r.hops {
		if h.Answered == 0 {
			lines = append(lines, fmt.Sprintf("%3d  *", h.TTL))
			continue
		}
		name := ""
		if s := m.hosts[h.Addr]; s != nil && s.name != "" {
			name = " " + s.name
		}
		lines = append(lines, fmt.Sprintf("%3d  %s%s  %s", h.TTL, h.Addr, name, rttText(h.RTT)))
	}
	return lines
}

// rttText returns round trip d for the route, e.g. "12.3 ms".
func rttText(d time.Duration) string {
	return fmt.Sprintf("%.1f ms", float64(d.Microseconds())/1000)
}
