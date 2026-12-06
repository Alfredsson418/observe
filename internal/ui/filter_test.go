package ui

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/ui/widget"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// makePacket returns packet number no as a real Ethernet frame: a UDP packet
// to port 53 when udp is true, otherwise a TCP packet to port 443.
func makePacket(t *testing.T, no int, udp bool) packet.Packet {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: net.IPv4(10, 0, 0, 1).To4(), DstIP: net.IPv4(10, 0, 0, 2).To4()}
	var transport gopacket.SerializableLayer
	if udp {
		ip.Protocol = layers.IPProtocolUDP
		u := &layers.UDP{SrcPort: 50000, DstPort: 53}
		_ = u.SetNetworkLayerForChecksum(ip)
		transport = u
	} else {
		ip.Protocol = layers.IPProtocolTCP
		s := &layers.TCP{SrcPort: 50000, DstPort: 443, ACK: true}
		_ = s.SetNetworkLayerForChecksum(ip)
		transport = s
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, transport); err != nil {
		t.Fatal(err)
	}
	data := append([]byte(nil), buf.Bytes()...)
	proto, dst := "TCP", uint16(443)
	if udp {
		proto, dst = "UDP", 53
	}
	return packet.Packet{No: no, Time: time.Unix(0, 0), Length: len(data), Data: data,
		LinkType: layers.LinkTypeEthernet, Proto: proto, Transport: proto, SrcPort: 50000, DstPort: dst}
}

// filterable returns a packet view, sized 120x30, backed by an Ethernet file
// source, holding n packets numbered from 1 where odd numbers are UDP and
// even numbers TCP. Feed more packets with ch.
func filterable(t *testing.T, n int) (Model, chan packet.Packet) {
	t.Helper()
	m, ch := stoppable(t, 0, nil)
	for i := 1; i <= n; i++ {
		ch <- makePacket(t, i, i%2 == 1)
	}
	return send(m, tickMsg{}), ch
}

// setFilter opens the display filter field on m, replaces its text with
// expr, and presses enter. It returns the resulting model.
func setFilter(t *testing.T, m Model, expr string) Model {
	t.Helper()
	m = send(m, key("/"))
	if m.mode != modeFilter {
		t.Fatal("/ should open the display filter")
	}
	m.input.SetValue(expr)
	return send(m, key("enter"))
}

// TestDisplayFilterHidesAndRestores checks that a filter hides rows without
// discarding packets, applies to packets that arrive later, and that clearing
// it brings everything back.
func TestDisplayFilterHidesAndRestores(t *testing.T) {
	m, ch := filterable(t, 6)

	m = setFilter(t, m, "udp")
	if len(m.shownRows) != 3 || len(m.packets) != 6 || m.total != 6 {
		t.Fatalf("shown=%d held=%d total=%d, want 3/6/6", len(m.shownRows), len(m.packets), m.total)
	}
	v := m.View()
	if !strings.Contains(v, "display filter udp") || !strings.Contains(v, "showing 3 of 6") {
		t.Fatalf("filter not shown on screen:\n%s", v)
	}
	if p, _ := m.selected(); p.Transport != "UDP" {
		t.Fatalf("selected a hidden packet: %+v", p)
	}

	if v := send(m, key("w")).View(); !strings.Contains(v, "Save all 6 packets, hidden ones too") {
		t.Fatalf("save prompt should say hidden packets are saved:\n%s", v)
	}

	ch <- makePacket(t, 7, true)
	ch <- makePacket(t, 8, false)
	m = send(m, tickMsg{})
	if len(m.shownRows) != 4 || len(m.packets) != 8 {
		t.Fatalf("new packets: shown=%d held=%d, want 4/8", len(m.shownRows), len(m.packets))
	}

	// Reopening the field starts from the current filter; clear it.
	m = send(m, key("/"))
	if m.input.Value() != "udp" {
		t.Fatalf("field should start with the current filter, got %q", m.input.Value())
	}
	for range 3 {
		m = send(m, tea.KeyMsg{Type: tea.KeyBackspace})
	}
	m = send(m, key("enter"))
	if m.filter != nil || len(m.shownRows) != 8 || !strings.Contains(m.View(), "display filter cleared") {
		t.Fatalf("clearing should show all 8, got %d", len(m.shownRows))
	}
}

// TestDisplayFilterInvalid checks that a bad expression is flagged while
// typing, can't be applied, and that esc keeps the old filter.
func TestDisplayFilterInvalid(t *testing.T) {
	m, _ := filterable(t, 4)
	m = setFilter(t, m, "tcp")

	m = send(m, key("/"))
	for _, k := range typeText(" port") {
		m = send(m, key(k))
	}
	if !strings.Contains(m.View(), "✗") {
		t.Fatalf("invalid expression not flagged while typing:\n%s", m.View())
	}
	m = send(m, key("enter"))
	if m.mode != modeFilter {
		t.Fatal("enter on an invalid expression should keep the field open")
	}
	m = send(m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.mode != modeNormal || m.filter.String() != "tcp" || len(m.shownRows) != 2 {
		t.Fatalf("esc should keep the old filter: %q, shown %d", m.filter.String(), len(m.shownRows))
	}
}

// TestDisplayFilterKeepsSelection checks that, when not following, changing
// the filter keeps the selected packet if it is still shown, and otherwise
// moves to the next shown packet after it.
func TestDisplayFilterKeepsSelection(t *testing.T) {
	m, _ := filterable(t, 6)
	m = send(m, key("up"), key("up"), key("up")) // from No. 6 to No. 3
	if p, _ := m.selected(); p.No != 3 || m.follow {
		t.Fatalf("setup: selected No. %d, follow=%v", p.No, m.follow)
	}

	m = setFilter(t, m, "udp")
	if p, _ := m.selected(); p.No != 3 {
		t.Fatalf("No. 3 is UDP and should stay selected, got No. %d", p.No)
	}
	m = setFilter(t, m, "tcp")
	if p, _ := m.selected(); p.No != 4 {
		t.Fatalf("No. 3 is hidden; expected the next TCP packet No. 4, got No. %d", p.No)
	}
}

// TestDisplayFilterSurvivesTrim checks that the shown list stays correct
// when the oldest packets are dropped for going over m.maxPackets.
func TestDisplayFilterSurvivesTrim(t *testing.T) {
	m, _ := filterable(t, 0)
	m = setFilter(t, m, "udp")

	template := []packet.Packet{makePacket(t, 0, true), makePacket(t, 0, false)}
	batch := make([]packet.Packet, m.maxPackets+11)
	for i := range batch {
		batch[i] = template[i%2]
		batch[i].No = i + 1
	}
	m.appendPackets(batch)

	if len(m.packets) != m.maxPackets {
		t.Fatalf("held %d, want %d", len(m.packets), m.maxPackets)
	}
	udp := 0
	for _, p := range m.packets {
		if p.Transport == "UDP" {
			udp++
		}
	}
	if len(m.shown) != udp || len(m.shownRows) != udp {
		t.Fatalf("shown=%d rows=%d, want %d", len(m.shown), len(m.shownRows), udp)
	}
	for j, i := range m.shown {
		if m.packets[i].Transport != "UDP" || m.shownRows[j].Cells[0] != m.rows[i].Cells[0] {
			t.Fatalf("shown[%d]=%d points at the wrong packet", j, i)
		}
	}
}

// TestProcesses checks that a capture that knows processes shows a Process
// column, filters and colours by process, and that one that doesn't refuses
// a process filter instead of hiding everything.
func TestProcesses(t *testing.T) {
	src := newFakeSource("en0", "")
	src.procs = true
	ch := make(chan packet.Packet, 10)
	m := send(New(src, ch, nil), tea.WindowSizeMsg{Width: 140, Height: 30})
	for i, name := range []string{"Google Chrome Helper", "curl", ""} {
		p := makePacket(t, i+1, false)
		p.Process, p.PID = name, 100+i
		ch <- p
	}
	m = send(m, tickMsg{})
	view := m.View()
	if !containsAll(view, "Process", "Google Chrome", "curl") {
		t.Fatalf("the list should show a Process column:\n%s", view)
	}

	if m = setFilter(t, m, "process chrome or process CURL"); len(m.shown) != 2 {
		t.Fatalf("process filter shows %d packets, want 2", len(m.shown))
	}
	if m = setFilter(t, m, "tcp and not process chrome"); len(m.shown) != 2 {
		t.Fatalf("negated process filter shows %d packets, want 2 (curl and the unknown one)", len(m.shown))
	}

	l := defaultList(nil)
	l.Rules = []widget.Rule{{Process: "chrome", Colour: 4}}
	st, ok := l.RowStyle(m.rows[0])
	if !ok || st.GetForeground() != l.Palette[4].Style.GetForeground() {
		t.Fatal("a process rule should colour that process's rows")
	}
	other, _ := l.RowStyle(m.rows[1])
	if want, _ := l.ClassStyle(m.rows[1].Class); other.GetForeground() != want.GetForeground() {
		t.Fatal("other processes keep their class colour")
	}

	file, _ := filterable(t, 2) // a fake live source without processes
	if strings.Contains(file.View(), "Process") {
		t.Fatal("no Process column without processes")
	}
	file = setFilter(t, file, "process chrome")
	if file.mode != modeFilter || !strings.Contains(file.filterErr, "doesn't know processes") {
		t.Fatalf("a process filter should be refused here, got %q", file.filterErr)
	}
}
