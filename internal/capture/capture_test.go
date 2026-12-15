package capture

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alfredsson418/observe/internal/blocklist"
	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/packet/packettest"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// fakeFinder is a ProcessFinder that knows one local IP and which process
// owns each of its ports.
type fakeFinder struct {
	local net.IP
	ports map[uint16]string
}

// Process returns the owner of the local end, as ProcessFinder describes,
// with the port number as a made-up pid.
func (f fakeFinder) Process(_ string, src net.IP, srcPort uint16, dst net.IP, dstPort uint16) (string, int, bool) {
	switch {
	case src.Equal(f.local) && f.ports[srcPort] != "":
		return f.ports[srcPort], int(srcPort), true
	case dst.Equal(f.local) && f.ports[dstPort] != "":
		return f.ports[dstPort], int(dstPort), false
	}
	return "", 0, false
}

// taggedPackets returns packettest.Sample's packets with the TCP packet from "Google
// Chrome Helper" and the DNS query from "mDNSResponder", tagged the way Run
// does it.
func taggedPackets(t *testing.T) (tcp, dns packet.Packet) {
	t.Helper()
	tcp, dns = packettest.Sample(t)
	f := fakeFinder{local: packettest.IPA, ports: map[uint16]string{51000: "Google Chrome Helper", 53000: "mDNSResponder"}}
	for _, p := range []*packet.Packet{&tcp, &dns} {
		tagProcess(p, gopacket.NewPacket(p.Data, p.LinkType, gopacket.Default), f)
	}
	return tcp, dns
}

// TestTagProcess checks that packets get the process and pid of their local
// end, and nothing without a finder.
func TestTagProcess(t *testing.T) {
	tcp, dns := taggedPackets(t)
	if tcp.Process != "Google Chrome Helper" || tcp.PID != 51000 || !tcp.Sent || dns.Process != "mDNSResponder" {
		t.Fatalf("got %q/%d and %q", tcp.Process, tcp.PID, dns.Process)
	}
	plain, _ := packettest.Sample(t)
	tagProcess(&plain, gopacket.NewPacket(plain.Data, plain.LinkType, gopacket.Default), nil)
	if plain.Process != "" {
		t.Fatal("no finder should tag nothing")
	}
	if !strings.Contains(tcp.Details(), "Process: Google Chrome Helper (pid 51000)") {
		t.Errorf("details should name the process:\n%s", tcp.Details())
	}
}

// TestDefaultIndex checks that DefaultIndex prefers a routable IPv4 address,
// then a routable IPv6 one, then the first device, and handles no devices.
func TestDefaultIndex(t *testing.T) {
	tests := []struct {
		name string
		devs []Device
		want int
	}{
		{"none", nil, -1},
		{"ipv4 wins", []Device{
			{Name: "utun0", Addresses: []string{"fe80::1"}},
			{Name: "lo0", Addresses: []string{"127.0.0.1", "::1"}},
			{Name: "en6", Addresses: []string{"2001:db8::1"}},
			{Name: "en0", Addresses: []string{"fe80::2", "192.168.1.2"}},
		}, 3},
		{"routable ipv6 next", []Device{
			{Name: "utun0", Addresses: []string{"fe80::1"}},
			{Name: "en6", Addresses: []string{"2001:db8::1"}},
		}, 1},
		{"else first", []Device{{Name: "lo0", Addresses: []string{"127.0.0.1"}}, {Name: "gif0"}}, 0},
	}
	for _, tt := range tests {
		if got := DefaultIndex(tt.devs); got != tt.want {
			t.Errorf("%s: DefaultIndex = %d, want %d", tt.name, got, tt.want)
		}
	}
}

// TestARPRequest checks the frame decodes as a broadcast ARP request with
// the addresses given, and that the wrong kind of address is refused.
func TestARPRequest(t *testing.T) {
	src, target := net.IPv4(192, 168, 1, 10), net.IPv4(192, 168, 1, 77)
	data, err := ARPRequest(packettest.MACA, src, target)
	if err != nil {
		t.Fatal(err)
	}
	p := packettest.Decode(data)
	if p.ARP == nil || p.ARP.Reply || p.ARP.SenderIP != "192.168.1.10" || p.ARP.TargetIP != "192.168.1.77" ||
		p.DstMAC != "ff:ff:ff:ff:ff:ff" || p.SrcMAC != packettest.MACA.String() {
		t.Fatalf("got %+v (ARP %+v)", p, p.ARP)
	}
	if _, err := ARPRequest(packettest.MACA, net.ParseIP("fe80::1"), target); err == nil {
		t.Error("an IPv6 sender should be refused")
	}
}

// TestFileCantSend checks a file capture refuses to send.
func TestFileCantSend(t *testing.T) {
	s := &Source{file: true}
	if err := s.WritePacket([]byte{1}); err == nil {
		t.Error("a file capture should refuse to send")
	}
}

// TestFileTagsListed checks that a capture tags packets whose hosts are on
// its blocklists, and that "listed" works as a capture filter: a file with
// the sample TCP packet (to 93.184.216.34) and DNS query (for
// example.com), read with only the DNS name listed, keeps just the query.
func TestFileTagsListed(t *testing.T) {
	tcp, dns := packettest.Sample(t)
	path := filepath.Join(t.TempDir(), "two.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for _, p := range []packet.Packet{tcp, dns} {
		ci := gopacket.CaptureInfo{Timestamp: time.Unix(1_700_000_000, 0), CaptureLength: len(p.Data), Length: len(p.Data)}
		if err := w.WritePacket(ci, p.Data); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()

	lists := blocklist.New()
	lists.Add("test", strings.NewReader("example.com\n"))
	src, err := OpenFile(path, "listed", Options{Lists: lists})
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan packet.Packet, 10)
	src.Run(out)
	var got []packet.Packet
	for p := range out {
		got = append(got, p)
	}
	if len(got) != 1 || got[0].Listed != "test" || got[0].ListedHost != "example.com" ||
		!strings.HasPrefix(got[0].Info, "[Blocklist test: example.com] ") {
		t.Fatalf("got %+v", got)
	}
}
