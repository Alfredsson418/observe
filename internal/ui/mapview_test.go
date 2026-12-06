package ui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/packet"
)

// MAC addresses of the test network: this machine, the gateway, a printer
// on the link, and a second machine claiming the printer's address.
const (
	selfMAC    = "02:00:00:00:00:0a"
	gwMAC      = "02:00:00:00:00:01"
	printerMAC = "02:00:00:00:00:14"
	rogueMAC   = "02:00:00:00:00:66"
)

// mapModel returns a model on the Map tab, width cells wide, after a small
// network's traffic: this machine (192.168.1.10, process curl) talks to two
// remote hosts through the gateway (192.168.1.1), which answered ARP, and
// to a printer (192.168.1.20) offering IPP on TCP 631 that a rogue machine
// also claims in ARP; this machine asked ARP for 192.168.1.99, unanswered.
func mapModel(t *testing.T, width int) Model {
	t.Helper()
	m, ch := stoppable(t, 0, nil)
	m.src.(*fakeSource).procs = true
	m = send(m, tea.WindowSizeMsg{Width: width, Height: 30})
	base := time.Unix(1_700_000_000, 0)
	n := 0
	tcp := func(src, dst, srcMAC, dstMAC string, sp, dp uint16, flags, proto string, sent bool, length int) {
		n++
		ch <- packet.Packet{No: n, Time: base.Add(time.Duration(n) * time.Second), Src: src, Dst: dst,
			SrcMAC: srcMAC, DstMAC: dstMAC, SrcPort: sp, DstPort: dp, Transport: "TCP", Proto: proto,
			Flags: flags, Length: length, Process: "curl", Sent: sent}
	}
	arp := func(reply bool, senderMAC, senderIP, targetIP string) {
		n++
		ch <- packet.Packet{No: n, Time: base.Add(time.Duration(n) * time.Second), Proto: "ARP", Length: 42,
			SrcMAC: senderMAC, DstMAC: "ff:ff:ff:ff:ff:ff",
			ARP: &packet.ARPInfo{Reply: reply, SenderMAC: senderMAC, SenderIP: senderIP, TargetIP: targetIP}}
	}
	arp(false, selfMAC, "192.168.1.10", "192.168.1.1")
	arp(true, gwMAC, "192.168.1.1", "192.168.1.10")
	for _, remote := range []string{"93.184.216.34", "1.1.1.1"} {
		tcp("192.168.1.10:50000", remote+":443", selfMAC, gwMAC, 50000, 443, "SYN", "TLS", true, 60)
		tcp(remote+":443", "192.168.1.10:50000", gwMAC, selfMAC, 443, 50000, "SYN,ACK", "TLS", false, 60)
		tcp("192.168.1.10:50000", remote+":443", selfMAC, gwMAC, 50000, 443, "PSH,ACK", "TLS", true, 1000)
	}
	tcp("192.168.1.10:50001", "192.168.1.20:631", selfMAC, printerMAC, 50001, 631, "SYN", "IPP", true, 60)
	tcp("192.168.1.20:631", "192.168.1.10:50001", printerMAC, selfMAC, 631, 50001, "SYN,ACK", "IPP", false, 60)
	arp(true, printerMAC, "192.168.1.20", "192.168.1.10")
	arp(true, rogueMAC, "192.168.1.20", "192.168.1.10")
	arp(false, selfMAC, "192.168.1.10", "192.168.1.99")
	arp(false, selfMAC, "192.168.1.10", "192.168.1.99")
	return toTab(t, send(m, tickMsg{}), modeMap)
}

// mapNodeAt returns the node with key in m's map, failing the test if
// there is none.
func mapNodeAt(t *testing.T, m Model, key string) mapNode {
	t.Helper()
	for _, n := range m.netmap.nodes {
		if n.key == key {
			return n
		}
	}
	t.Fatalf("no node %q on the map", key)
	return mapNode{}
}

// TestMapRoles checks the gateway is found from the MAC address remote
// hosts arrive with, and that every host gets its place.
func TestMapRoles(t *testing.T) {
	m := mapModel(t, 120)
	if gw := m.gatewayMAC(); gw != gwMAC {
		t.Fatalf("gateway MAC %q, want %q", gw, gwMAC)
	}
	roles := m.roles(gwMAC)
	want := map[string]netRole{"192.168.1.10": roleSelf, "192.168.1.1": roleGateway,
		"192.168.1.20": roleLocal, "93.184.216.34": roleRemote, "1.1.1.1": roleRemote}
	for ip, role := range want {
		if roles[ip] != role {
			t.Errorf("%s is %v, want %v", ip, roles[ip], role)
		}
	}
	if len(m.netmap.nodes) != 4 {
		t.Fatalf("want this machine, the gateway, the printer and the internet, got %d nodes", len(m.netmap.nodes))
	}
	if first := m.netmap.nodes[0]; first.role != roleSelf || m.mapPick != first.key {
		t.Errorf("this machine should come first and be picked, got %q (picked %q)", first.key, m.mapPick)
	}
	if in := mapNodeAt(t, m, internetKey); len(in.remote) != 2 {
		t.Errorf("the internet should hold the 2 remote hosts, got %d", len(in.remote))
	}
	if len(m.netmap.links) != 4 {
		t.Errorf("want 4 links (gateway to this machine, printer and internet; this machine to the printer), got %v", m.netmap.links)
	}
}

// TestMapServicesAndWarnings checks the services offered and used, and
// the warnings about a doubly claimed address and an unanswered ARP
// request.
func TestMapServicesAndWarnings(t *testing.T) {
	m := mapModel(t, 120)
	ipp := m.netmap.offered["192.168.1.20"]["TCP 631"]
	if ipp == nil || !ipp.clients["192.168.1.10"] || ipp.text() != "631/tcp IPP" {
		t.Fatalf("the printer should offer 631/tcp IPP to this machine, got %+v", m.netmap.offered["192.168.1.20"])
	}
	if len(m.netmap.used["192.168.1.10"]) != 2 {
		t.Errorf("this machine should use TLS 443 and IPP 631, got %v", m.netmap.used["192.168.1.10"])
	}
	if w := m.mapWarnings(m.hosts["192.168.1.20"]); len(w) != 1 || !strings.Contains(w[0], printerMAC) {
		t.Errorf("the printer's address was claimed twice, got warnings %q", w)
	}
	if w := m.mapWarnings(m.hosts["192.168.1.10"]); len(w) != 1 || !strings.Contains(w[0], "192.168.1.99 2 times") {
		t.Errorf("this machine asked for 192.168.1.99 twice, got warnings %q", w)
	}
}

// TestMapView checks the drawing and panel at a wide and a narrow width,
// picking with ↑/↓, and enter filtering to the picked host.
func TestMapView(t *testing.T) {
	for _, width := range []int{60, 140} {
		m := mapModel(t, width)
		view := stripANSI(m.View())
		if !containsAll(view, "[Map]", "192.168.1.10", "192.168.1.1", "internet", "this machine", "Uses (2)") {
			t.Errorf("width %d: map or panel missing:\n%s", width, view)
		}
		if lines := strings.Count(m.View(), "\n") + 1; lines != 30 {
			t.Errorf("width %d: view is %d lines, want the screen's 30", width, lines)
		}
		if line := lastLine(m); !containsAll(line, "q quit", "esc packets") {
			t.Errorf("width %d: ways out missing: %q", width, line)
		}
	}

	m := mapModel(t, 140)
	m = send(m, key("down"), key("down"))
	if m.mapPick != "192.168.1.20" {
		t.Fatalf("two ↓ should pick the printer, got %q", m.mapPick)
	}
	if view := stripANSI(m.View()); !containsAll(view, "631/tcp IPP", "! address also claimed by") {
		t.Errorf("the printer's panel should show its service and warning:\n%s", view)
	}
	m = send(m, key("G"))
	if m.mapPick != internetKey {
		t.Fatalf("G should pick the last node, the internet, got %q", m.mapPick)
	}
	if view := stripANSI(m.View()); !containsAll(view, "2 remote hosts", "Busiest", "93.184.216.34") {
		t.Errorf("the internet's panel should list its hosts:\n%s", view)
	}
	m = send(m, key("g"), key("enter"))
	if m.mode != modeNormal || m.filter == nil || !strings.Contains(m.notice, "192.168.1.10") {
		t.Errorf("enter should filter to this machine and show the packets, got mode %v, notice %q", m.mode, m.notice)
	}
}
