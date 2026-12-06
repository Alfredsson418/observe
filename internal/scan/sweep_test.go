package scan

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// TestSweepTargets checks a /24 gives every host address but ours, a /30
// its two, and a network over the limit nothing.
func TestSweepTargets(t *testing.T) {
	_, lan, _ := net.ParseCIDR("192.168.1.0/24")
	lan.IP = net.ParseIP("192.168.1.10")
	got, ok := SweepTargets([]*net.IPNet{lan, {IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)}}, 1024)
	if !ok || len(got) != 253 || got[0].String() != "192.168.1.1" || got[252].String() != "192.168.1.254" {
		t.Fatalf("got %d targets (%v…), ok %v", len(got), got[:min(len(got), 2)], ok)
	}
	for _, ip := range got {
		if ip.String() == "192.168.1.10" {
			t.Error("this machine's own address should be left out")
		}
	}
	small := &net.IPNet{IP: net.IPv4(10, 0, 0, 1).To4(), Mask: net.CIDRMask(30, 32)}
	if got, ok := SweepTargets([]*net.IPNet{small}, 1024); !ok || len(got) != 1 || got[0].String() != "10.0.0.2" {
		t.Errorf("/30: %v %v", got, ok)
	}
	big := &net.IPNet{IP: net.IPv4(10, 0, 0, 1).To4(), Mask: net.CIDRMask(16, 32)}
	if got, ok := SweepTargets([]*net.IPNet{big}, 1024); ok || got != nil {
		t.Errorf("a /16 is over the limit: %d %v", len(got), ok)
	}
}

// TestSweep checks every target is sent in order, that Stop ends a slow
// sweep, and that a send error stops it and is kept.
func TestSweep(t *testing.T) {
	targets := []net.IP{net.IPv4(10, 0, 0, 1), net.IPv4(10, 0, 0, 2), net.IPv4(10, 0, 0, 3)}
	var mu sync.Mutex
	var sent []string
	w := StartSweep(targets, 0, func(ip net.IP) error {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, ip.String())
		return nil
	})
	waitDone(t, w)
	if n, total := w.Progress(); n != 3 || total != 3 || len(sent) != 3 || sent[2] != "10.0.0.3" || w.Err() != nil {
		t.Fatalf("sent %v (%d/%d), err %v", sent, n, total, w.Err())
	}

	slow := StartSweep(targets, time.Hour, func(net.IP) error { return nil })
	slow.Stop()
	waitDone(t, slow)
	if n, _ := slow.Progress(); n > 1 {
		t.Errorf("a stopped sweep should stop by the first address, sent %d", n)
	}

	broken := StartSweep(targets, 0, func(net.IP) error { return errors.New("no permission") })
	waitDone(t, broken)
	if n, _ := broken.Progress(); n != 0 || broken.Err() == nil {
		t.Errorf("a failing send should stop the sweep: sent %d, err %v", n, broken.Err())
	}
}

// waitDone waits for sweep w to end, failing test t if it takes too long.
func waitDone(t *testing.T, w *Sweep) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !w.Done(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the sweep never ended")
		}
	}
}
