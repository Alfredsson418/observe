package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/Alfredsson418/observe/internal/capture"
)

// dnsView returns conversationView (a TCP connection to 10.0.0.2:443 among
// others) with DNS added: example.org asked twice and answered with
// 10.0.0.2 after 12 ms, then 20 ms; missing.example answered NXDOMAIN;
// slow.example never answered; and an mDNS announcement, which the DNS
// view leaves out.
func dnsView(t *testing.T, width int) Model {
	t.Helper()
	base := time.Unix(1_700_000_010, 0)
	n := 100
	var ch chan capture.Packet
	add := func(info capture.DNSInfo, port uint16, at time.Duration) {
		n++
		p := capture.Packet{No: n, Time: base.Add(at), Transport: "UDP", Proto: "DNS", DNS: &info, Process: "curl"}
		p.Src, p.Dst, p.SrcPort, p.DstPort = "10.0.0.1:53000", "10.0.0.53:53", 53000, port
		if info.Response {
			p.Src, p.Dst, p.SrcPort, p.DstPort = p.Dst, p.Src, port, 53000
		}
		ch <- p
	}
	return conversationViewWith(t, width, func(c chan capture.Packet) {
		ch = c
		addAll(add)
	})
}

// addAll sends dnsView's DNS packets with add.
func addAll(add func(info capture.DNSInfo, port uint16, at time.Duration)) {
	ok := capture.DNSInfo{Response: true, Name: "example.org", Type: "A", Rcode: "NOERROR", Addrs: []string{"10.0.0.2"}, Answered: true}
	add(capture.DNSInfo{Name: "example.org", Type: "A"}, 53, 0)
	ok.Delay = 12 * time.Millisecond
	add(ok, 53, 12*time.Millisecond)
	add(capture.DNSInfo{Name: "example.org", Type: "A"}, 53, time.Second)
	ok.Delay = 20 * time.Millisecond
	add(ok, 53, time.Second+20*time.Millisecond)
	add(capture.DNSInfo{Name: "missing.example", Type: "AAAA"}, 53, 2*time.Second)
	add(capture.DNSInfo{Response: true, Name: "missing.example", Type: "AAAA", Rcode: "NXDOMAIN", Answered: true, Delay: 5 * time.Millisecond}, 53, 2*time.Second)
	add(capture.DNSInfo{Name: "slow.example", Type: "A"}, 53, 3*time.Second)
	add(capture.DNSInfo{Response: true, Name: "printer.local", Type: "A", Rcode: "NOERROR", Addrs: []string{"10.0.0.9"}}, 5353, 4*time.Second)
}

// TestDNSView checks the rows (newest first, mDNS left out), what each
// shows (addresses, result, answer times, queries, connections), and enter
// filtering the list to a name's addresses.
func TestDNSView(t *testing.T) {
	m := toTab(t, dnsView(t, 160), modeNames)
	if got := strings.Join(m.nameKeys, ","); got != "slow.example A,missing.example AAAA,example.org A" {
		t.Fatalf("rows %q, want newest first without mDNS", got)
	}
	s := m.names["example.org A"]
	if s.queries != 2 || s.result() != "ok" || s.lastDelay != 20*time.Millisecond || s.server != "10.0.0.53" || s.process != "curl" {
		t.Fatalf("example.org: %+v", *s)
	}
	if r := m.names["missing.example AAAA"].result(); r != "NXDOMAIN" {
		t.Errorf("missing.example: result %q", r)
	}
	if r := m.names["slow.example A"].result(); r != "no answer" {
		t.Errorf("slow.example: result %q", r)
	}
	view := stripANSI(m.View())
	for _, want := range []string{"DNS", "Answer time", "example.org", "10.0.0.2", "20.0 ms", "16.0 ms", "NXDOMAIN", "no answer"} {
		if !strings.Contains(view, want) {
			t.Errorf("view should show %q:\n%s", want, view)
		}
	}
	for _, line := range strings.Split(view, "\n") {
		if strings.Contains(line, "example.org") && !strings.Contains(line, " 2       10.0.0.53") {
			t.Errorf("example.org should have 2 connections (TCP and UDP to 10.0.0.2): %q", line)
		}
	}

	if m = send(m, key("enter")); m.mode != modeNames || !strings.Contains(lastLine(m), "no addresses for slow.example") {
		t.Fatalf("enter on a name without addresses should explain: %q", lastLine(m))
	}
	m = send(m, key("G"), key("enter"))
	if m.mode != modeNormal || m.filter.String() != "host 10.0.0.2" || len(m.shown) != 6 {
		t.Fatalf("enter should show traffic to 10.0.0.2, got filter %q and %d shown", m.filter.String(), len(m.shown))
	}
	if m = toTab(t, send(m, key("c")), modeNames); len(m.nameKeys) != 0 {
		t.Fatalf("c should clear the names too, still %v", m.nameKeys)
	}
}

// TestDNSViewWayOut checks the bottom line names the ways out at every
// width, and that ←/→ wrap around between DNS and Packets.
func TestDNSViewWayOut(t *testing.T) {
	for _, width := range []int{50, 80, 120} {
		m := toTab(t, dnsView(t, width), modeNames)
		line := lastLine(m)
		if !containsAll(line, "q quit", "b setup", "esc packets") {
			t.Errorf("width %d: ways out missing: %q", width, line)
		}
		if n := len([]rune(line)); n > width {
			t.Errorf("width %d: line is %d wide", width, n)
		}
	}
	m := send(dnsView(t, 120), key("left"))
	if m.mode != modeNames {
		t.Fatal("← from Packets should wrap around to DNS, the last tab")
	}
	if m = send(m, key("right")); m.mode != modeNormal {
		t.Fatal("→ from DNS should wrap around to Packets")
	}
}
