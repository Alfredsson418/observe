// Package procs finds which process on this machine owns a TCP or UDP port,
// so packets can be shown, filtered and coloured by the program that sent or
// receives them. Packets don't carry that information, so a Watcher asks
// lsof for every open socket about once a second and looks ports up in the
// latest answer.
//
// That means: only traffic to or from this machine has a process; without
// root only your own processes are seen; and a connection that opens and
// closes between two looks (a quick DNS query, say) may have none.
package procs

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Owner is a process that has a socket open.
type Owner struct {
	PID  int
	Name string
}

// key is a local port and its transport, "tcp" or "udp".
type key struct {
	proto string
	port  uint16
}

// Table maps local ports to the processes that have them open, and knows
// this machine's addresses, so it can tell which end of a packet is local.
// It is never changed after it is built, so it is safe to share.
type Table struct {
	ports map[key]Owner
	local map[string]bool // this machine's IP addresses, as net.IP.String
}

// NewTable returns a table of the sockets in lsof's field output r (from
// "lsof -F pcPn") for a machine with addresses local. It returns an error if
// r can't be read; lines it doesn't understand are skipped.
func NewTable(r io.Reader, local []net.IP) (*Table, error) {
	t := &Table{ports: map[key]Owner{}, local: map[string]bool{}}
	for _, ip := range local {
		t.local[ip.String()] = true
	}
	var owner Owner
	var proto string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		v := line[1:]
		switch line[0] {
		case 'p': // a new process
			owner = Owner{}
			owner.PID, _ = strconv.Atoi(v)
		case 'c':
			owner.Name = v
		case 'P':
			proto = strings.ToLower(v)
		case 'n': // "local", or "local->remote"; local is "addr:port"
			local, _, _ := strings.Cut(v, "->")
			i := strings.LastIndexByte(local, ':')
			port, err := strconv.ParseUint(local[i+1:], 10, 16)
			if i < 0 || err != nil || owner.PID == 0 {
				continue // "*:*" and the like have no port
			}
			k := key{proto, uint16(port)}
			if _, seen := t.ports[k]; !seen {
				t.ports[k] = owner
			}
		}
	}
	return t, sc.Err()
}

// Lookup returns the process that has local port open for transport proto
// ("tcp" or "udp", any case), and false if none has.
func (t *Table) Lookup(proto string, port uint16) (Owner, bool) {
	o, ok := t.ports[key{strings.ToLower(proto), port}]
	return o, ok
}

// Owner returns the process on this machine at either end of a packet with
// transport ("TCP" or "UDP") from src:srcPort to dst:dstPort: the sender if
// src is a local address, otherwise the receiver if dst is. sent is true
// when the process is the sender. It returns the zero Owner if neither end
// is local or no process has the port open.
func (t *Table) Owner(transport string, src net.IP, srcPort uint16, dst net.IP, dstPort uint16) (o Owner, sent bool) {
	if t == nil || transport == "" {
		return Owner{}, false
	}
	if t.local[src.String()] {
		if o, ok := t.Lookup(transport, srcPort); ok {
			return o, true
		}
	}
	if t.local[dst.String()] {
		if o, ok := t.Lookup(transport, dstPort); ok {
			return o, false
		}
	}
	return Owner{}, false
}

// Watcher keeps a Table up to date by asking lsof every interval. Its
// methods are safe to call from any goroutine.
type Watcher struct {
	list     func(ctx context.Context) ([]byte, error) // runs lsof
	addrs    func() ([]net.IP, error)                  // this machine's addresses
	interval time.Duration

	table atomic.Pointer[Table]
	err   atomic.Pointer[error] // the last refresh's error, if it failed
	stop  context.CancelFunc
	once  sync.Once
}

// Start looks up every open socket once, then keeps doing so in the
// background every RefreshInterval until Stop is called. It returns an
// error, saying what to install, if lsof can't be found or the first look
// fails.
func Start() (*Watcher, error) {
	path, err := exec.LookPath("lsof")
	if err != nil {
		return nil, errors.New("can't show processes: lsof not found; install it (e.g. apt install lsof)")
	}
	w := &Watcher{
		list: func(ctx context.Context) ([]byte, error) {
			// -n -P: no name lookups; +c 0: whole command names; -F: fields.
			return exec.CommandContext(ctx, path, "-n", "-P", "+c", "0", "-iTCP", "-iUDP", "-F", "pcPn").Output()
		},
		addrs:    localAddrs,
		interval: RefreshInterval,
	}
	return w, w.start()
}

// start does the first refresh, then refreshes every w.interval in a new
// goroutine. It returns the first refresh's error, in which case nothing is
// started.
func (w *Watcher) start() error {
	ctx, cancel := context.WithCancel(context.Background())
	w.stop = cancel
	if err := w.refresh(ctx); err != nil {
		cancel()
		return err
	}
	go func() {
		t := time.NewTicker(w.interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				w.refresh(ctx) // on failure the last good table stays
			}
		}
	}()
	return nil
}

// refresh runs lsof and swaps in a new table. On failure it keeps the old
// table, records the error for Err, and returns it.
func (w *Watcher) refresh(ctx context.Context) error {
	err := func() error {
		out, err := w.list(ctx)
		// lsof exits 1 when some sockets can't be listed but still prints
		// the rest, so use whatever it printed.
		if err != nil && len(out) == 0 {
			return fmt.Errorf("can't list open sockets with lsof: %w", err)
		}
		addrs, err := w.addrs()
		if err != nil {
			return fmt.Errorf("can't list this machine's addresses: %w", err)
		}
		t, err := NewTable(bytes.NewReader(out), addrs)
		if err != nil {
			return err
		}
		w.table.Store(t)
		return nil
	}()
	if err != nil {
		w.err.Store(&err)
	} else {
		w.err.Store(nil)
	}
	return err
}

// Owner is Table.Owner on the latest table: the local process at either end
// of a packet, sender first, and whether it sent the packet; or the zero
// Owner if there is none.
func (w *Watcher) Owner(transport string, src net.IP, srcPort uint16, dst net.IP, dstPort uint16) (Owner, bool) {
	return w.table.Load().Owner(transport, src, srcPort, dst, dstPort)
}

// Process is Owner returning the process's name and id separately, which
// makes a Watcher a capture.ProcessFinder. sent is true when the process
// sent the packet. It returns "", 0 and false if there is no local process.
func (w *Watcher) Process(transport string, src net.IP, srcPort uint16, dst net.IP, dstPort uint16) (name string, pid int, sent bool) {
	o, sent := w.Owner(transport, src, srcPort, dst, dstPort)
	return o.Name, o.PID, sent
}

// Err returns why the last refresh failed, or nil if it worked.
func (w *Watcher) Err() error {
	if e := w.err.Load(); e != nil {
		return *e
	}
	return nil
}

// Stop ends the background refreshes. It is safe to call more than once.
func (w *Watcher) Stop() {
	w.once.Do(func() {
		if w.stop != nil {
			w.stop()
		}
	})
}

// localAddrs returns the IP addresses of this machine's interfaces, or an
// error if they can't be listed.
func localAddrs() ([]net.IP, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			ips = append(ips, n.IP)
		}
	}
	return ips, nil
}
