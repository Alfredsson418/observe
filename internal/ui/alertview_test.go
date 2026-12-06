package ui

import (
	"cmp"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/packet"
)

// alertModel returns a packet view sized width×30 on the Alerts tab,
// holding traffic that raises every kind of alert: a duplicate IP address
// (192.168.1.20), a clear-text FTP password (to 192.168.1.30), TCP
// problems with 93.184.216.34, a failed and an unanswered DNS lookup,
// unanswered ARP requests for 192.168.1.99, and a device (192.168.1.40)
// that shows up two minutes in.
func alertModel(t *testing.T, width int) Model {
	t.Helper()
	m, ch := stoppable(t, 0, nil)
	m.src.(*fakeSource).procs = true
	m = send(m, tea.WindowSizeMsg{Width: width, Height: 30})
	base := time.Unix(1_700_000_000, 0)
	n := 0
	at := func(d time.Duration) time.Time { return base.Add(d) }
	add := func(p packet.Packet) {
		n++
		p.No, p.Length = n, cmp.Or(p.Length, 60)
		ch <- p
	}
	arp := func(when time.Duration, reply bool, mac, ip, target string) {
		add(packet.Packet{Time: at(when), Proto: "ARP", SrcMAC: mac, DstMAC: "ff:ff:ff:ff:ff:ff",
			ARP: &packet.ARPInfo{Reply: reply, SenderMAC: mac, SenderIP: ip, TargetIP: target}})
	}
	dns := func(when time.Duration, name, rcode string) {
		d := &packet.DNSInfo{Name: name, Type: "A", Response: rcode != "", Rcode: rcode}
		src, dst := "192.168.1.10:53000", "192.168.1.1:53"
		if d.Response {
			src, dst = dst, src
		}
		add(packet.Packet{Time: at(when), Src: src, Dst: dst, SrcPort: 53000, DstPort: 53, Transport: "UDP", Proto: "DNS", DNS: d,
			Process: "curl", Sent: !d.Response})
	}
	arp(0, false, selfMAC, "192.168.1.10", "192.168.1.1")
	arp(time.Second, true, gwMAC, "192.168.1.1", "192.168.1.10")
	arp(2*time.Second, true, printerMAC, "192.168.1.20", "192.168.1.10")
	arp(3*time.Second, true, rogueMAC, "192.168.1.20", "192.168.1.10")
	add(packet.Packet{Time: at(4 * time.Second), Src: "192.168.1.10:50000", Dst: "192.168.1.30:21", SrcMAC: selfMAC,
		SrcPort: 50000, DstPort: 21, Transport: "TCP", Proto: "FTP", Problem: packet.ProblemCleartext,
		Info: "[" + packet.ProblemCleartext + ": FTP] 50000 → 21", Process: "ftp", Sent: true})
	for i := range alertTCPTrouble {
		add(packet.Packet{Time: at(5*time.Second + time.Duration(i)*time.Millisecond), Src: "192.168.1.10:50001",
			Dst: "93.184.216.34:443", SrcMAC: selfMAC, DstMAC: gwMAC, SrcPort: 50001, DstPort: 443, Transport: "TCP",
			Proto: "TLS", Class: packet.ClassTCPProblem, Problem: "Retransmission", Process: "curl", Sent: true})
	}
	dns(6*time.Second, "nope.example", "")
	dns(7*time.Second, "nope.example", "NXDOMAIN")
	dns(8*time.Second, "slow.example", "")
	for i := range alertARPAsks {
		arp(9*time.Second+time.Duration(i)*time.Second, false, selfMAC, "192.168.1.10", "192.168.1.99")
	}
	arp(2*time.Minute, true, "02:00:00:00:00:28", "192.168.1.40", "192.168.1.10")
	return toTab(t, send(m, tickMsg{}), modeAlerts)
}

// TestAlerts checks every kind of alert is raised with its level, newest
// first, that this machine gets no TCP alert of its own, that the tab bar
// counts them, and that a quiet capture has none.
func TestAlerts(t *testing.T) {
	m := alertModel(t, 160)
	got := map[string]alert{}
	for _, a := range m.alertRows {
		got[a.key] = a
	}
	for key, level := range map[string]alertLevel{
		"dup 192.168.1.20":       alertHigh,
		"clear FTP 192.168.1.30": alertHigh,
		"tcp 93.184.216.34":      alertWarn,
		"dns nope.example A":     alertInfo,
		"dns slow.example A":     alertWarn,
		"arp 192.168.1.99":       alertInfo,
		"new 192.168.1.40":       alertInfo,
	} {
		a, ok := got[key]
		if !ok {
			t.Errorf("no alert %q; got %v", key, m.alertRows)
			continue
		}
		if a.level != level {
			t.Errorf("%s: level %v, want %v", key, a.level, level)
		}
	}
	if _, ok := got["tcp 192.168.1.10"]; ok {
		t.Error("this machine should get no TCP alert: its peers do")
	}
	if len(got) != 7 || m.alertRows[0].key != "new 192.168.1.40" {
		t.Errorf("want 7 alerts, the new device first, got %v", m.alertRows)
	}
	view := stripANSI(m.View())
	if !containsAll(view, "[Alerts 7]", "Level", "high", "password sent to it in clear text over FTP", "nope.example (A): NXDOMAIN",
		"slow.example (A): no answer", "nobody answers", "new device") {
		t.Fatalf("the tab should list the alerts:\n%s", view)
	}

	quiet, _ := stoppable(t, 3, nil)
	if quiet = toTab(t, quiet, modeAlerts); len(quiet.alertRows) != 0 || strings.Contains(stripANSI(quiet.View()), "Alerts 0") {
		t.Errorf("a quiet capture should have no alerts, got %v", quiet.alertRows)
	}
}

// TestShowAlert checks enter filters the packet list to a host alert's
// packets, that every alert's filter compiles, and that a DNS alert shows
// its name in the DNS tab.
func TestShowAlert(t *testing.T) {
	m := alertModel(t, 160)
	for _, a := range m.alertRows {
		if a.filter == "" {
			continue
		}
		if f, err := m.compileFilter(a.filter); err != nil || f == nil {
			t.Errorf("%s: filter %q doesn't compile: %v", a.key, a.filter, err)
		}
	}
	pick := func(id string) Model {
		for i, a := range m.alertRows {
			if a.key == id {
				m.alertList.SetCursor(i)
				return send(m, key("enter"))
			}
		}
		t.Fatalf("no alert %q", id)
		return m
	}
	if got := pick("clear FTP 192.168.1.30"); got.mode != modeNormal || got.filter.String() != "host 192.168.1.30 and problem clear-text" {
		t.Errorf("enter should filter to the packets, got mode %v filter %q", got.mode, got.filter.String())
	}
	got := pick("dns slow.example A")
	if got.mode != modeNames || got.nameKeys[got.nameList.Cursor()] != "slow.example A" {
		t.Errorf("enter on a DNS alert should pick its name in the DNS tab, got mode %v", got.mode)
	}
}
