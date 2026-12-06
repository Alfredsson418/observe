package ui

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Alfredsson418/observe/internal/packet/packettest"
)

// TestSweep checks finding quiet hosts needs two f presses (another key in
// between starts over), sends one ARP request per address of the
// network, shows its progress, and is refused for a file.
func TestSweep(t *testing.T) {
	m := mapModel(t, 140)
	src := m.src.(*fakeSource)
	src.mac = packettest.MACA
	src.nets = []*net.IPNet{{IP: net.IPv4(10, 9, 0, 1).To4(), Mask: net.CIDRMask(29, 32)}} // 6 hosts, 5 others
	m.scanForm.set.SweepDelayMS = 0

	if m = send(m, key("f")); m.sweep != nil || !strings.Contains(m.notice, "may be illegal") || !strings.Contains(m.notice, "5 addresses · f again") {
		t.Fatalf("the first f should only say what it would send, got %q", m.notice)
	}
	if m = send(m, key("down"), key("f")); m.sweep != nil {
		t.Fatal("a key between the two f presses should start over")
	}
	m = send(m, key("f"))
	if m.sweep == nil {
		t.Fatalf("a second f should start the sweep, notice %q", m.notice)
	}
	for deadline := time.Now().Add(5 * time.Second); !m.sweep.Done(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the sweep never ended")
		}
	}
	frames := src.sent()
	if len(frames) != 5 {
		t.Fatalf("want 5 ARP requests, got %d", len(frames))
	}
	if p := packettest.Decode(frames[0]); p.ARP == nil || p.ARP.TargetIP != "10.9.0.2" || p.ARP.SenderIP != "10.9.0.1" {
		t.Errorf("first frame: %+v", p.ARP)
	}
	if view := stripANSI(m.View()); !strings.Contains(view, "Asked 5 of 5 addresses") {
		t.Errorf("the panel should say how the sweep went:\n%s", view)
	}

	src.file = true
	if m = send(m, key("f")); m.sweepArmed || !m.noticeErr || !strings.Contains(m.notice, "live capture") {
		t.Errorf("a file can't send, got %q", m.notice)
	}
}
