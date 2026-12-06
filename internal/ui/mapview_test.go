package ui

import (
	"fmt"
	"net"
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
	return mapModelWith(t, width, 0)
}

// mapModelWith is mapModel with extra more remote hosts this machine
// connected to (203.0.113.1 and up), so some fold into the internet node.
func mapModelWith(t *testing.T, width, extra int) Model {
	t.Helper()
	m, ch := stoppable(t, 0, nil)
	m.src.(*fakeSource).procs = true
	m = send(m, tea.WindowSizeMsg{Width: width, Height: 30})
	base := time.Unix(1_700_000_000, 0)
	n := 0
	tcp := func(src, dst, srcMAC, dstMAC string, sp, dp uint16, flags, proto string, sent bool, length int) {
		n++
		ttl := uint8(64) // local hosts' packets arrive untouched; remote ones 12 routers away
		if srcMAC == gwMAC {
			ttl = 52
		}
		ch <- packet.Packet{No: n, Time: base.Add(time.Duration(n) * time.Second), Src: src, Dst: dst,
			SrcMAC: srcMAC, DstMAC: dstMAC, SrcPort: sp, DstPort: dp, Transport: "TCP", Proto: proto,
			Flags: flags, Length: length, Process: "curl", Sent: sent, TTL: ttl}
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
	for k := range extra {
		remote := fmt.Sprintf("203.0.113.%d", k+1)
		tcp("192.168.1.10:50100", remote+":443", selfMAC, gwMAC, 50100, 443, "SYN", "TLS", true, 60)
		tcp(remote+":443", "192.168.1.10:50100", gwMAC, selfMAC, 443, 50100, "SYN,ACK", "TLS", false, 60)
	}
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
	roles := m.roles(gwMAC, nil)
	want := map[string]netRole{"192.168.1.10": roleSelf, "192.168.1.1": roleGateway,
		"192.168.1.20": roleLocal, "93.184.216.34": roleRemote, "1.1.1.1": roleRemote}
	for ip, role := range want {
		if roles[ip] != role {
			t.Errorf("%s is %v, want %v", ip, roles[ip], role)
		}
	}
	if len(m.netmap.nodes) != 5 {
		t.Fatalf("want this machine, the gateway, the printer and the 2 remote hosts, got %d nodes", len(m.netmap.nodes))
	}
	if first := m.netmap.nodes[0]; first.role != roleSelf || m.mapPlot.Pick != first.key {
		t.Errorf("this machine should come first and be picked, got %q (picked %q)", first.key, m.mapPlot.Pick)
	}
	// Links, and whether traffic leaves the local network over them.
	links := map[string]bool{}
	for i, l := range m.netmap.links {
		links[m.netmap.nodes[l[0]].key+" "+m.netmap.nodes[l[1]].key] = m.netmap.external[i]
	}
	for pair, external := range map[string]bool{
		"192.168.1.10 192.168.1.1": true, "192.168.1.1 192.168.1.20": false, "192.168.1.10 192.168.1.20": false,
		"192.168.1.1 93.184.216.34": true, "192.168.1.1 1.1.1.1": true,
	} {
		a, b, _ := strings.Cut(pair, " ")
		got, ok := links[pair]
		if !ok {
			got, ok = links[b+" "+a]
		}
		if !ok || got != external {
			t.Errorf("link %s: present %v external %v, want external %v", pair, ok, got, external)
		}
	}
	if len(m.netmap.links) != 5 {
		t.Errorf("want 5 links, got %v", links)
	}
	if len(m.netmap.frames) != 2 || !strings.HasPrefix(m.netmap.frames[0].title, "Local network") || m.netmap.frames[1].title != "Internet" {
		t.Errorf("want a local network and an internet frame, got %+v", m.netmap.frames)
	}
}

// TestMapFoldsRemoteHosts checks only the busiest remote hosts get their
// own node, the rest sharing the internet node, which says how many it
// holds.
func TestMapFoldsRemoteHosts(t *testing.T) {
	m := mapModelWith(t, 140, 6) // 8 remote hosts
	in := mapNodeAt(t, m, internetKey)
	if len(in.remote) != 8-mapRemoteNodes {
		t.Fatalf("the internet should hold %d hosts, got %d", 8-mapRemoteNodes, len(in.remote))
	}
	if label := m.mapLabel(in); label != fmt.Sprintf("+%d more hosts", 8-mapRemoteNodes) {
		t.Errorf("label %q", label)
	}
	if !strings.Contains(stripANSI(m.View()), "out of the network") {
		t.Error("the legend should show")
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
		if !containsAll(view, "[Map]", "192.168.1.10", "192.168.1.1", "Internet", "93.184.216.34", "this machine", "Uses (2)") {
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
	if m.mapPlot.Pick != "192.168.1.20" {
		t.Fatalf("two ↓ should pick the printer, got %q", m.mapPlot.Pick)
	}
	if view := stripANSI(m.View()); !containsAll(view, "631/tcp IPP", "! address also claimed by") {
		t.Errorf("the printer's panel should show its service and warning:\n%s", view)
	}
	m = send(m, key("G"))
	if i := m.mapPicked(); i != len(m.netmap.nodes)-1 || m.netmap.nodes[i].role != roleRemote {
		t.Fatalf("G should pick the last node, a remote host, got %q", m.mapPlot.Pick)
	}
	if view := stripANSI(m.View()); !strings.Contains(view, "remote host") {
		t.Errorf("the remote host's panel should say what it is:\n%s", view)
	}
	in := mapModelWith(t, 140, 6)
	in = send(in, key("G"))
	if in.mapPlot.Pick != internetKey {
		t.Fatalf("G should pick the internet node last, got %q", in.mapPlot.Pick)
	}
	if view := stripANSI(in.View()); !containsAll(view, "3 remote hosts", "Busiest") {
		t.Errorf("the internet's panel should list its hosts:\n%s", view)
	}
	m = send(m, key("g"), key("enter"))
	if m.mode != modeHost {
		t.Fatalf("enter should open the host popup, got mode %v", m.mode)
	}
	m = send(m, key("enter")) // its first action: show its traffic
	if m.mode != modeNormal || m.filter == nil || !strings.Contains(m.notice, "192.168.1.10") {
		t.Errorf("enter should filter to this machine and show the packets, got mode %v, notice %q", m.mode, m.notice)
	}
}

// TestMapRolesByNetwork checks the capture interface's address ranges:
// its own address is this machine without any process, a quiet host only
// ever sent to is local, and the router that never answered ARP is the
// gateway because remote hosts arrive with its MAC address.
func TestMapRolesByNetwork(t *testing.T) {
	tl := newTotals()
	base := time.Unix(1_700_000_000, 0)
	send := func(src, dst, srcMAC, dstMAC string) {
		tl.count(packet.Packet{Time: base, Src: src, Dst: dst, SrcMAC: srcMAC, DstMAC: dstMAC, Length: 100})
	}
	send("192.168.1.10:5000", "93.184.216.34:443", selfMAC, gwMAC)
	send("93.184.216.34:443", "192.168.1.10:5000", gwMAC, selfMAC)
	send("1.1.1.1:53", "192.168.1.10:5001", gwMAC, selfMAC)
	send("192.168.1.1:53", "192.168.1.10:5002", gwMAC, selfMAC)
	send("192.168.1.10:5003", "192.168.1.30:80", selfMAC, printerMAC)

	_, lan, _ := net.ParseCIDR("192.168.1.10/24")
	lan.IP = net.ParseIP("192.168.1.10")
	gw := tl.gatewayMAC()
	if gw != gwMAC {
		t.Fatalf("gateway MAC %q, want %q", gw, gwMAC)
	}
	without, with := tl.roles(gw, nil), tl.roles(gw, []*net.IPNet{lan})
	want := map[string]netRole{"192.168.1.10": roleSelf, "192.168.1.1": roleGateway,
		"192.168.1.30": roleLocal, "93.184.216.34": roleRemote}
	for ip, role := range want {
		if with[ip] != role {
			t.Errorf("with the interface's network, %s is %v, want %v", ip, with[ip], role)
		}
	}
	if without["192.168.1.1"] == roleGateway || without["192.168.1.10"] == roleSelf {
		t.Errorf("without it, nothing says which hosts are the gateway and this machine: %v", without)
	}
}

// TestMapServiceFilter checks tab steps through the picked host's services
// and wraps back to none, that picking another host forgets the service,
// and that enter filters to the picked service.
func TestMapServiceFilter(t *testing.T) {
	m := mapModel(t, 140)
	m = send(m, key("down"), key("down"), key("tab"))
	if s := m.mapServicePicked(); s == nil || s.text() != "631/tcp IPP" {
		t.Fatalf("tab on the printer should pick its IPP service, got %+v", s)
	}
	if view := stripANSI(m.View()); !strings.Contains(view, "›631/tcp IPP") {
		t.Errorf("the picked service should be marked:\n%s", view)
	}
	if m = send(m, key("tab")); m.mapServicePicked() != nil {
		t.Error("tab past the last service should pick none")
	}
	if m = send(m, key("shift+tab")); m.mapServicePicked() == nil {
		t.Error("shift+tab from none should pick the last service")
	}
	if m = send(m, key("up")); m.mapService != 0 {
		t.Error("picking another host should forget the service")
	}
	m = send(m, key("down"), key("tab"), key("enter"))
	if m.mode != modeNormal || m.filter == nil || !strings.Contains(m.notice, "631/tcp IPP") {
		t.Errorf("enter should filter to the service, got mode %v, notice %q", m.mode, m.notice)
	}
}

// TestHopCount checks hops are counted from the TTL senders start with,
// that a host keeps its fewest, and that the panel and host popup show
// them for remote hosts only.
func TestHopCount(t *testing.T) {
	for ttl, want := range map[uint8]int{64: 0, 52: 12, 65: 63, 128: 0, 117: 11, 255: 0, 240: 15, 1: 63} {
		if got, ok := hopCount(ttl); !ok || got != want {
			t.Errorf("hopCount(%d) = %d, %v; want %d", ttl, got, ok, want)
		}
	}
	if _, ok := hopCount(0); ok {
		t.Error("a TTL of 0 is no IP packet and says nothing")
	}
	tot := newTotals()
	for _, ttl := range []uint8{50, 52, 0} {
		tot.count(packet.Packet{Src: "93.184.216.34:443", Dst: "192.168.1.10:50000", TTL: ttl})
	}
	if h := tot.hosts["93.184.216.34"]; h.hops != 12 {
		t.Errorf("the fewest hops should be kept: got %d", h.hops)
	}
	if h := tot.hosts["192.168.1.10"]; h.hops != -1 {
		t.Errorf("a host that sent nothing has no hop count, got %d", h.hops)
	}

	m := mapModel(t, 140)
	m.mapPlot.Pick = "93.184.216.34"
	if view := stripANSI(m.View()); !strings.Contains(view, "about 12 hops away") {
		t.Errorf("the panel should say how far the remote host is:\n%s", view)
	}
	if view := stripANSI(send(m, key("enter")).View()); !strings.Contains(view, "about 12 hops away") {
		t.Errorf("the host popup should say how far the remote host is:\n%s", view)
	}
	m.mapPlot.Pick = "192.168.1.20"
	if strings.Contains(stripANSI(m.View()), "hops away") {
		t.Error("a local host is no hops away: the panel shouldn't say")
	}
}
