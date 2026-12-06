// Package scan checks which TCP and UDP ports of one host are open, by
// trying them: a TCP connection (no root needed), or a UDP datagram and
// whether anything answers. Unlike the rest of observe it sends packets,
// so the UI starts it only when asked.
package scan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
)

// State is what a probe found out about a port.
type State int

const (
	// Open: a TCP connection was accepted, or a UDP datagram was answered.
	Open State = iota
	// Closed: the host refused (a TCP reset, or ICMP port unreachable).
	Closed
	// Filtered: TCP got no answer at all, so something dropped the probe.
	Filtered
	// OpenFiltered: UDP got no answer, which open ports that ignore an
	// empty datagram and dropped probes both give.
	OpenFiltered
)

// String names s as the panel shows it, e.g. "open|filtered".
func (s State) String() string {
	return [...]string{"open", "closed", "filtered", "open|filtered"}[s]
}

// Result is what probing one port found.
type Result struct {
	Port      uint16
	Transport string // "TCP" or "UDP"
	State     State
	Banner    string // the first line an open TCP port sent by itself, with Options.Banners; "" if none
}

// Options say what a scan tries and how fast.
type Options struct {
	TCP, UDP bool          // the transports to try; at least one
	Ports    []uint16      // the ports to try on each
	Random   bool          // try the ports in random order rather than in order
	Parallel int           // probes at once; at least 1
	Timeout  time.Duration // how long a probe waits for an answer
	Delay    time.Duration // the least time between starting two probes; 0 for none
	Banners  bool          // read what open TCP ports send first, waiting up to Timeout
}

// Scan is a scan running in the background. Read its results from Results
// until it is closed; Stop ends it early.
type Scan struct {
	results chan Result
	total   int
	cancel  context.CancelFunc
}

// probe is one port to try on one transport.
type probe struct {
	port      uint16
	transport string
}

// Start begins scanning host (an IP address or name) with opt and returns
// at once. Every probe sends one Result, so Total results arrive in all,
// fewer if the scan is stopped. It returns an error, starting nothing, if
// opt asks for no transport or no port.
func Start(host string, opt Options) (*Scan, error) {
	var probes []probe
	for _, p := range opt.Ports {
		if opt.TCP {
			probes = append(probes, probe{p, "TCP"})
		}
		if opt.UDP {
			probes = append(probes, probe{p, "UDP"})
		}
	}
	if len(probes) == 0 {
		return nil, errors.New("nothing to scan: choose TCP or UDP and at least one port")
	}
	if opt.Random {
		rand.Shuffle(len(probes), func(i, j int) { probes[i], probes[j] = probes[j], probes[i] })
	}
	ctx, cancel := context.WithCancel(context.Background())
	// Room for every result, so probes never wait for the reader.
	s := &Scan{results: make(chan Result, len(probes)), total: len(probes), cancel: cancel}

	jobs := make(chan probe)
	go func() {
		defer close(jobs)
		var tick <-chan time.Time
		if opt.Delay > 0 {
			t := time.NewTicker(opt.Delay)
			defer t.Stop()
			tick = t.C
		}
		for i, p := range probes {
			if i > 0 && tick != nil {
				select {
				case <-tick:
				case <-ctx.Done():
					return
				}
			}
			select {
			case jobs <- p:
			case <-ctx.Done():
				return
			}
		}
	}()
	var wg sync.WaitGroup
	for range max(opt.Parallel, 1) {
		wg.Go(func() {
			for p := range jobs {
				var r Result
				if p.transport == "UDP" {
					r = Result{Port: p.port, Transport: "UDP", State: tryUDP(ctx, host, p.port, opt.Timeout)}
				} else {
					state, banner := tryTCP(ctx, host, p.port, opt.Timeout, opt.Banners)
					r = Result{Port: p.port, Transport: "TCP", State: state, Banner: banner}
				}
				if ctx.Err() != nil {
					return // stopped: the probe was cut short, so it found nothing
				}
				s.results <- r
			}
		})
	}
	go func() {
		wg.Wait()
		close(s.results)
	}()
	return s, nil
}

// Results returns the channel the results arrive on, closed when the scan
// is over or stopped.
func (s *Scan) Results() <-chan Result { return s.results }

// Total returns how many probes the scan makes: ports times transports.
func (s *Scan) Total() int { return s.total }

// Stop ends the scan: no more probes start, and those under way give up.
// It is safe to call more than once.
func (s *Scan) Stop() { s.cancel() }

// tryTCP connects to port on host, waiting at most timeout, and closes the
// connection. With banner true it first waits up to timeout for the port
// to send something by itself, never sending anything. It returns Open if
// the connection was accepted, Closed if it was refused, and Filtered if
// nothing answered or the host can't be reached, and the first line the
// port sent ("" if none).
func tryTCP(ctx context.Context, host string, port uint16, timeout time.Duration, banner bool) (State, string) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			return Closed, ""
		}
		return Filtered, ""
	}
	defer conn.Close()
	if !banner {
		return Open, ""
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, maxBanner)
	n, _ := io.ReadAtLeast(conn, buf, 1)
	return Open, bannerLine(buf[:n])
}

// bannerLine returns the first line of data, as text: cut at the first
// line break, with other control characters and invalid UTF-8 dropped,
// and spaces trimmed.
func bannerLine(data []byte) string {
	line, _, _ := strings.Cut(strings.ToValidUTF8(string(data), ""), "\n")
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, line))
}

// tryUDP sends an empty datagram to port on host and waits at most timeout
// for anything back. It returns Open if an answer came, Closed if the host
// said the port is unreachable, and OpenFiltered if nothing came.
func tryUDP(ctx context.Context, host string, port uint16, timeout time.Duration) State {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		return OpenFiltered
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(nil); err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			return Closed
		}
		return OpenFiltered
	}
	buf := make([]byte, 1)
	_, err = conn.Read(buf)
	switch {
	case err == nil, errors.Is(err, syscall.EMSGSIZE):
		return Open
	case errors.Is(err, syscall.ECONNREFUSED):
		return Closed
	}
	return OpenFiltered
}

// ParsePorts reads a list of ports such as "22,80,8000-8100": numbers and
// ranges from 1 to 65535, separated by commas, spaces allowed. It returns
// them sorted, each once, or an error saying what part is wrong.
func ParsePorts(s string) ([]uint16, error) {
	seen := map[uint16]bool{}
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, isRange := strings.Cut(part, "-")
		first, err := portNumber(lo)
		if err != nil {
			return nil, fmt.Errorf("ports: %q: %w", part, err)
		}
		last := first
		if isRange {
			if last, err = portNumber(hi); err != nil {
				return nil, fmt.Errorf("ports: %q: %w", part, err)
			}
			if last < first {
				return nil, fmt.Errorf("ports: %q: the range ends before it starts", part)
			}
		}
		for p := int(first); p <= int(last); p++ {
			seen[uint16(p)] = true
		}
	}
	if len(seen) == 0 {
		return nil, errors.New(`ports: list at least one, e.g. "1-1024" or "22,80,443"`)
	}
	out := make([]uint16, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	slices.Sort(out)
	return out, nil
}

// portNumber reads one port number from s, trimmed. It returns an error if
// s isn't a number from 1 to 65535.
func portNumber(s string) (uint16, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, errors.New("ports are numbers from 1 to 65535")
	}
	return uint16(n), nil
}
