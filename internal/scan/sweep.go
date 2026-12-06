package scan

import (
	"context"
	"net"
	"sync/atomic"
	"time"
)

// Sweep asks every address of a list, one at a time, in the background:
// the Map tab's search for quiet hosts sends an ARP request to each
// address of the local network. What answers arrives in the capture, not
// here.
type Sweep struct {
	total  int
	sent   atomic.Int64
	err    atomic.Pointer[error]
	done   chan struct{}
	cancel context.CancelFunc
}

// StartSweep calls send for each of targets in order, at least delay
// apart, in the background, and returns at once. It stops early when Stop
// is called or send fails; Err then says why.
func StartSweep(targets []net.IP, delay time.Duration, send func(net.IP) error) *Sweep {
	ctx, cancel := context.WithCancel(context.Background())
	w := &Sweep{total: len(targets), done: make(chan struct{}), cancel: cancel}
	go func() {
		defer close(w.done)
		var tick <-chan time.Time
		if delay > 0 {
			t := time.NewTicker(delay)
			defer t.Stop()
			tick = t.C
		}
		for i, ip := range targets {
			if i > 0 && tick != nil {
				select {
				case <-tick:
				case <-ctx.Done():
					return
				}
			}
			if ctx.Err() != nil {
				return
			}
			if err := send(ip); err != nil {
				w.err.Store(&err)
				return
			}
			w.sent.Add(1)
		}
	}()
	return w
}

// Progress returns how many addresses have been asked, and how many there
// are in all.
func (w *Sweep) Progress() (sent, total int) { return int(w.sent.Load()), w.total }

// Done reports whether the sweep is over: every address asked, stopped, or
// failed.
func (w *Sweep) Done() bool {
	select {
	case <-w.done:
		return true
	default:
		return false
	}
}

// Err returns why the sweep stopped early, or nil.
func (w *Sweep) Err() error {
	if e := w.err.Load(); e != nil {
		return *e
	}
	return nil
}

// Stop ends the sweep before the next address. It is safe to call more
// than once.
func (w *Sweep) Stop() { w.cancel() }

// SweepTargets returns the addresses to ask on the IPv4 networks nets
// (each an address of this machine with its netmask): every address in
// them except the network and broadcast addresses and this machine's own,
// in order. It returns false, and nothing, if they hold more than limit
// addresses in all; IPv6 networks are left out, as ARP is IPv4 only.
func SweepTargets(nets []*net.IPNet, limit int) ([]net.IP, bool) {
	var out []net.IP
	seen := map[uint32]bool{}
	for _, n := range nets {
		ip4, mask := n.IP.To4(), n.Mask
		if ip4 == nil {
			continue
		}
		if len(mask) == net.IPv6len {
			mask = mask[12:]
		}
		ones, bits := net.IPMask(mask).Size()
		if bits != 32 || ones < 1 {
			continue
		}
		size := uint32(1) << (32 - ones)
		if len(out)+int(size) > limit+2 {
			return nil, false
		}
		self := ipNumber(ip4)
		base := self & uint32(0xffffffff<<(32-ones))
		for i := uint32(0); i < size; i++ {
			a := base + i
			if (size > 2 && (i == 0 || i == size-1)) || a == self || seen[a] {
				continue
			}
			seen[a] = true
			out = append(out, net.IPv4(byte(a>>24), byte(a>>16), byte(a>>8), byte(a)).To4())
		}
	}
	return out, len(out) <= limit
}

// ipNumber returns IPv4 address ip as a number.
func ipNumber(ip net.IP) uint32 {
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}
