package scan

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"
)

// TraceOptions says how a trace route runs: the most hops it tries, how
// long it waits for each probe's answer, and how many probes it sends per
// hop.
type TraceOptions struct {
	MaxHops int
	Wait    time.Duration
	Probes  int
}

// Hop is what a trace route found at one hop: its number (the TTL its
// probes went with), the address that answered ("" if none did), the
// shortest round trip, how many of its probes were answered and sent, and
// whether the answer came from the destination (Reached) or said it can't
// be reached (Unreachable).
type Hop struct {
	TTL         int
	Addr        string
	RTT         time.Duration
	Answered    int
	Probes      int
	Reached     bool
	Unreachable bool
}

// Reply is an ICMP error the capture saw, as a trace matches it to its
// probes: who sent it, when, and what it says about which UDP packet (see
// packet.ICMPError).
type Reply struct {
	From             string
	At               time.Time
	Reached          bool
	Unreachable      bool
	Dst              string
	SrcPort, DstPort uint16
	UDPLength        uint16
}

// prober sends a trace's probes: UDP packets of size bytes of data, to the
// target, with IP TTL ttl, all from and to the same ports, which Ports
// returns (source, destination).
type prober interface {
	Send(ttl, size int) error
	Ports() (src, dst uint16)
	Close() error
}

// Trace finds the routers on the way to a host in the background: it sends
// UDP probes with a rising TTL, one at a time, and each router where a
// probe runs out of hops answers with an ICMP "time exceeded". Those
// answers arrive in the capture, which hands them over with Answer. All
// probes go from one port to one port, so load balancers send them down
// one path (as Paris traceroute does); their sizes tell them apart.
type Trace struct {
	target  net.IP
	opt     TraceOptions
	probe   prober
	replies chan Reply

	mu   sync.Mutex
	hops []Hop
	err  error

	done   chan struct{}
	cancel context.CancelFunc
}

// StartTrace starts a trace route to host, an IP address, with options
// opt, and returns at once. It returns an error if host isn't an IP
// address or no UDP socket can be opened for the probes.
func StartTrace(host string, opt TraceOptions) (*Trace, error) {
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("can't trace %s: not an IP address", host)
	}
	p, err := newUDPProber(ip)
	if err != nil {
		return nil, fmt.Errorf("can't trace %s: %w", host, err)
	}
	return startTrace(ip, opt, p), nil
}

// startTrace is StartTrace with the probes sent by p, which it closes when
// the trace ends. It returns the running trace.
func startTrace(target net.IP, opt TraceOptions, p prober) *Trace {
	ctx, cancel := context.WithCancel(context.Background())
	t := &Trace{target: target, opt: opt, probe: p, replies: make(chan Reply, traceReplies),
		done: make(chan struct{}), cancel: cancel}
	go func() {
		defer close(t.done)
		defer p.Close()
		t.run(ctx)
	}()
	return t
}

// run sends the probes hop by hop until the target answers, says it can't
// be reached, MaxHops is passed, ctx is cancelled or sending fails (then
// Err says why). It returns nothing.
func (t *Trace) run(ctx context.Context) {
	src, dst := t.probe.Ports()
	seq := 0
	for ttl := 1; ttl <= max(t.opt.MaxHops, 1); ttl++ {
		hop := Hop{TTL: ttl}
		for range max(t.opt.Probes, 1) {
			seq++
			size := traceMinPayload + seq%traceSizes
			sent := time.Now()
			if err := t.probe.Send(ttl, size); err != nil {
				t.mu.Lock()
				t.err = err
				t.mu.Unlock()
				return
			}
			hop.Probes++
			r, ok := t.await(ctx, src, dst, uint16(8+size))
			if ctx.Err() != nil {
				return
			}
			if ok {
				rtt := r.At.Sub(sent)
				if rtt <= 0 {
					rtt = time.Since(sent)
				}
				if hop.Answered == 0 || rtt < hop.RTT {
					hop.RTT = rtt
				}
				hop.Answered++
				hop.Addr = r.From
				hop.Reached = hop.Reached || r.Reached || r.From == t.target.String()
				hop.Unreachable = hop.Unreachable || r.Unreachable
			}
			t.mu.Lock()
			if len(t.hops) < ttl {
				t.hops = append(t.hops, hop)
			} else {
				t.hops[ttl-1] = hop
			}
			t.mu.Unlock()
		}
		if hop.Reached || hop.Unreachable {
			return
		}
	}
}

// await waits up to the trace's Wait for the answer to the probe just
// sent from port src to port dst with UDP length udpLen, skipping answers
// to other packets and to earlier probes. It returns the answer, and false
// if none came in time or ctx was cancelled.
func (t *Trace) await(ctx context.Context, src, dst, udpLen uint16) (Reply, bool) {
	timer := time.NewTimer(t.opt.Wait)
	defer timer.Stop()
	for {
		select {
		case r := <-t.replies:
			if r.SrcPort == src && r.DstPort == dst && r.UDPLength == udpLen && r.Dst == t.target.String() {
				return r, true
			}
		case <-timer.C:
			return Reply{}, false
		case <-ctx.Done():
			return Reply{}, false
		}
	}
}

// Answer hands the trace an ICMP error r the capture saw; it is matched to
// the probe waiting for one, and ignored if it isn't about it. It never
// blocks: answers that arrive faster than the trace takes them are
// dropped. It returns nothing.
func (t *Trace) Answer(r Reply) {
	select {
	case t.replies <- r:
	default:
	}
}

// Target returns the address being traced.
func (t *Trace) Target() string { return t.target.String() }

// Hops returns what the trace found so far, one Hop per hop tried, in
// order.
func (t *Trace) Hops() []Hop {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]Hop(nil), t.hops...)
}

// Done reports whether the trace is over.
func (t *Trace) Done() bool {
	select {
	case <-t.done:
		return true
	default:
		return false
	}
}

// Err returns why the trace stopped early, or nil.
func (t *Trace) Err() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.err
}

// Stop ends the trace and waits for it to finish. It is safe to call more
// than once. It returns nothing.
func (t *Trace) Stop() {
	t.cancel()
	<-t.done
}

// udpProber sends probes from one UDP socket, setting the TTL (or IPv6 hop
// limit) of each. The socket isn't connected, so the ICMP errors the
// probes cause don't fail later sends.
type udpProber struct {
	conn   *net.UDPConn
	target *net.UDPAddr
	v6     bool
}

// newUDPProber opens a UDP socket for probes to target. It returns an
// error if the socket can't be opened.
func newUDPProber(target net.IP) (*udpProber, error) {
	network, v6 := "udp4", target.To4() == nil
	if v6 {
		network = "udp6"
	}
	conn, err := net.ListenUDP(network, nil)
	if err != nil {
		return nil, err
	}
	return &udpProber{conn: conn, target: &net.UDPAddr{IP: target, Port: tracePort}, v6: v6}, nil
}

// Send sends one probe of size bytes of zeros with TTL ttl. It returns an
// error if the TTL can't be set or the probe can't be sent.
func (u *udpProber) Send(ttl, size int) error {
	raw, err := u.conn.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	err = raw.Control(func(fd uintptr) {
		if u.v6 {
			serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, ttl)
		} else {
			serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
		}
	})
	if err = cmp.Or(err, serr); err != nil {
		return fmt.Errorf("can't set the TTL: %w", err)
	}
	_, err = u.conn.WriteToUDP(make([]byte, size), u.target)
	return err
}

// Ports returns the probes' source port (the socket's) and destination
// port.
func (u *udpProber) Ports() (src, dst uint16) {
	return uint16(u.conn.LocalAddr().(*net.UDPAddr).Port), tracePort
}

// Close closes the socket. It returns an error if closing fails.
func (u *udpProber) Close() error { return u.conn.Close() }
