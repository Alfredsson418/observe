package scan

import (
	"errors"
	"fmt"
	"net"
	"testing"
	"time"
)

// fakeProber pretends to be the network for a trace to 198.51.100.7:
// routers 10.0.0.1 and 10.0.0.2 answer at hops 1 and 2 (hop 2 only to its
// second probe, after a stray answer with the wrong size), and the target
// answers at hop 3. Its answers go on replies.
type fakeProber struct {
	replies chan Reply
	sends   int
	fail    error
}

// Send answers the probe of size bytes with TTL ttl as the network
// described above would, or returns p.fail if set.
func (p *fakeProber) Send(ttl, size int) error {
	if p.fail != nil {
		return p.fail
	}
	p.sends++
	r := Reply{Dst: "198.51.100.7", SrcPort: 40000, DstPort: tracePort, UDPLength: uint16(8 + size), At: time.Now().Add(time.Millisecond)}
	switch {
	case ttl == 1:
		r.From = "10.0.0.1"
	case ttl == 2 && p.sends == 3: // hop 2's first probe: an answer to something else
		r.From, r.UDPLength = "10.0.0.2", 1
	case ttl == 2:
		r.From = "10.0.0.2"
	default:
		r.From, r.Reached = "198.51.100.7", true
	}
	p.replies <- r
	return nil
}

// Ports returns the ports every probe goes from and to.
func (p *fakeProber) Ports() (src, dst uint16) { return 40000, tracePort }

// Close does nothing.
func (p *fakeProber) Close() error { return nil }

// runTrace runs a trace to 198.51.100.7 through p to its end, handing it
// p's answers, and returns it.
func runTrace(t *testing.T, p *fakeProber, opt TraceOptions) *Trace {
	t.Helper()
	tr := startTrace(net.ParseIP("198.51.100.7"), opt, p)
	deadline := time.After(5 * time.Second)
	for !tr.Done() {
		select {
		case r := <-p.replies:
			tr.Answer(r)
		case <-time.After(time.Millisecond):
		case <-deadline:
			t.Fatal("the trace never ended")
		}
	}
	return tr
}

// TestTrace checks each hop gets the router that answered and its round
// trip, a stray answer is skipped, and the trace stops at the target.
func TestTrace(t *testing.T) {
	p := &fakeProber{replies: make(chan Reply, 16)}
	tr := runTrace(t, p, TraceOptions{MaxHops: 10, Wait: 100 * time.Millisecond, Probes: 2})
	hops := tr.Hops()
	got := ""
	for _, h := range hops {
		got += fmt.Sprintf("%d %s %d/%d %v|", h.TTL, h.Addr, h.Answered, h.Probes, h.Reached)
	}
	if want := "1 10.0.0.1 2/2 false|2 10.0.0.2 1/2 false|3 198.51.100.7 2/2 true|"; got != want {
		t.Fatalf("hops %q, want %q", got, want)
	}
	if hops[0].RTT <= 0 || tr.Err() != nil || tr.Target() != "198.51.100.7" {
		t.Errorf("rtt %v err %v", hops[0].RTT, tr.Err())
	}
}

// TestTraceSilentAndFailing checks hops nobody answers are kept as such up
// to MaxHops, and that a send that fails ends the trace with its error.
func TestTraceSilentAndFailing(t *testing.T) {
	silent := &fakeProber{replies: make(chan Reply, 16)}
	tr := startTrace(net.ParseIP("198.51.100.7"), TraceOptions{MaxHops: 2, Wait: 10 * time.Millisecond, Probes: 1}, silent)
	for !tr.Done() {
		time.Sleep(time.Millisecond) // the answers are never handed over
	}
	if hops := tr.Hops(); len(hops) != 2 || hops[0].Addr != "" || hops[1].Answered != 0 {
		t.Errorf("unanswered hops: %+v", hops)
	}

	broken := &fakeProber{fail: errors.New("no route")}
	if tr := runTrace(t, broken, TraceOptions{MaxHops: 5, Wait: time.Second, Probes: 1}); tr.Err() == nil || len(tr.Hops()) != 0 {
		t.Errorf("a failed send should end the trace: err %v hops %v", tr.Err(), tr.Hops())
	}
}

// TestTraceStop checks Stop ends a trace that is waiting for answers.
func TestTraceStop(t *testing.T) {
	tr := startTrace(net.ParseIP("198.51.100.7"), TraceOptions{MaxHops: 30, Wait: time.Hour, Probes: 3},
		&fakeProber{replies: make(chan Reply, 16)})
	tr.Stop()
	tr.Stop()
	if !tr.Done() {
		t.Error("the trace should be over after Stop")
	}
}

// TestStartTraceBadHost checks a host that isn't an address is refused.
func TestStartTraceBadHost(t *testing.T) {
	if _, err := StartTrace("example.org", TraceOptions{}); err == nil {
		t.Error("a name should be refused")
	}
}

// TestUDPProber checks the real prober sets a TTL and sends, to this
// machine only.
func TestUDPProber(t *testing.T) {
	p, err := newUDPProber(net.ParseIP("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.Send(1, traceMinPayload); err != nil {
		t.Errorf("send: %v", err)
	}
	if src, dst := p.Ports(); src == 0 || dst != tracePort {
		t.Errorf("ports %d → %d", src, dst)
	}
}
