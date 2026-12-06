package capture

import (
	"net"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

var (
	macA = net.HardwareAddr{0x02, 0, 0, 0, 0, 1}
	macB = net.HardwareAddr{0x02, 0, 0, 0, 0, 2}
	ipA  = net.IPv4(192, 168, 1, 10).To4()
	ipB  = net.IPv4(93, 184, 216, 34).To4()
)

// build serializes the layers ls, outermost first, into packet bytes, with
// lengths and checksums filled in. It fails test t if serialization fails.
func build(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, ls...); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// decode returns the Packet that Run would produce for the Ethernet frame
// data, with its list columns filled in by summarize, naming ports with the
// default overrides only.
func decode(data []byte) Packet { return decodeWith(data, testNames("")) }

// decodeWith is decode with the port names names.
func decodeWith(data []byte, names *PortNames) Packet {
	p := Packet{Data: data, Length: len(data), LinkType: layers.LinkTypeEthernet}
	summarize(&p, gopacket.NewPacket(data, p.LinkType, gopacket.Default), names)
	return p
}

// TestSummarizeTCP checks a TCP SYN to port 443: the TLS override name,
// host:port addresses, TTL and flags, the flags in Info, and the TCP layer in Details.
func TestSummarizeTCP(t *testing.T) {
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: ipA, DstIP: ipB}
	tcp := &layers.TCP{SrcPort: 51000, DstPort: 443, SYN: true, Seq: 1, Window: 65535}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	data := build(t,
		&layers.Ethernet{SrcMAC: macA, DstMAC: macB, EthernetType: layers.EthernetTypeIPv4},
		ip, tcp)

	p := decode(data)
	if p.Proto != "TLS" || p.Src != "192.168.1.10:51000" || p.Dst != "93.184.216.34:443" {
		t.Fatalf("got proto=%q src=%q dst=%q", p.Proto, p.Src, p.Dst)
	}
	if p.SrcPort != 51000 || p.DstPort != 443 {
		t.Fatalf("ports %d → %d, want 51000 → 443", p.SrcPort, p.DstPort)
	}
	if p.TTL != 64 || p.Flags != "SYN" {
		t.Fatalf("ttl %d flags %q, want 64 and SYN", p.TTL, p.Flags)
	}
	if !strings.Contains(p.Info, "[SYN]") {
		t.Fatalf("info %q missing SYN flag", p.Info)
	}
	if d := p.Details(); !strings.Contains(d, "▸ TCP") || !strings.Contains(d, "Src port: 51000") {
		t.Fatalf("details missing TCP layer:\n%s", d)
	}
}

// TestSummarizeDNS checks that a DNS query is labelled DNS and summarized
// with its ID, type and name.
func TestSummarizeDNS(t *testing.T) {
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: ipA, DstIP: ipB}
	udp := &layers.UDP{SrcPort: 53000, DstPort: 53}
	_ = udp.SetNetworkLayerForChecksum(ip)
	dns := &layers.DNS{ID: 0xbeef, RD: true, Questions: []layers.DNSQuestion{
		{Name: []byte("example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN},
	}}
	data := build(t,
		&layers.Ethernet{SrcMAC: macA, DstMAC: macB, EthernetType: layers.EthernetTypeIPv4},
		ip, udp, dns)

	p := decode(data)
	if p.Proto != "DNS" || p.Info != "Query 0xbeef A example.com" {
		t.Fatalf("got proto=%q info=%q", p.Proto, p.Info)
	}
	if p.SrcPort != 53000 || p.DstPort != 53 {
		t.Fatalf("ports %d → %d, want 53000 → 53", p.SrcPort, p.DstPort)
	}
}

// TestSummarizeARP checks that an ARP request reads "Who has X? Tell Y".
func TestSummarizeARP(t *testing.T) {
	data := build(t,
		&layers.Ethernet{SrcMAC: macA, DstMAC: layers.EthernetBroadcast, EthernetType: layers.EthernetTypeARP},
		&layers.ARP{
			AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4,
			HwAddressSize: 6, ProtAddressSize: 4, Operation: layers.ARPRequest,
			SourceHwAddress: macA, SourceProtAddress: ipA,
			DstHwAddress: make([]byte, 6), DstProtAddress: net.IPv4(192, 168, 1, 1).To4(),
		})

	p := decode(data)
	if p.Proto != "ARP" || p.Info != "Who has 192.168.1.1? Tell 192.168.1.10" {
		t.Fatalf("got proto=%q info=%q", p.Proto, p.Info)
	}
}

// TestClassify checks that packets get the right Class, and that problems
// (resets, handshakes, ICMP errors) win over the port-based protocol.
func TestClassify(t *testing.T) {
	names := testNames("http 80/tcp\n")
	eth := func() *layers.Ethernet {
		return &layers.Ethernet{SrcMAC: macA, DstMAC: macB, EthernetType: layers.EthernetTypeIPv4}
	}
	tcpTo := func(port layers.TCPPort, set func(*layers.TCP)) []byte {
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: ipA, DstIP: ipB}
		seg := &layers.TCP{SrcPort: 51000, DstPort: port, ACK: true}
		set(seg)
		_ = seg.SetNetworkLayerForChecksum(ip)
		return build(t, eth(), ip, seg)
	}
	icmp := func(typ uint8) []byte {
		return build(t, eth(),
			&layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolICMPv4, SrcIP: ipA, DstIP: ipB},
			&layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(typ, 0)})
	}
	none := func(*layers.TCP) {}

	tests := []struct {
		name string
		data []byte
		want Class
	}{
		{"plain tcp", tcpTo(9999, none), ClassTCP},
		{"tls", tcpTo(443, none), ClassTLS},
		{"http", tcpTo(80, none), ClassHTTP},
		{"syn on tls port", tcpTo(443, func(s *layers.TCP) { s.SYN = true }), ClassTCPControl},
		{"fin", tcpTo(9999, func(s *layers.TCP) { s.FIN = true }), ClassTCPControl},
		{"reset", tcpTo(80, func(s *layers.TCP) { s.RST = true }), ClassTCPReset},
		{"ping", icmp(layers.ICMPv4TypeEchoRequest), ClassICMP},
		{"unreachable", icmp(layers.ICMPv4TypeDestinationUnreachable), ClassICMPError},
		{"truncated", tcpTo(9999, none)[:20], ClassMalformed},
	}
	for _, tt := range tests {
		if got := decodeWith(tt.data, names).Class; got != tt.want {
			t.Errorf("%s: class %d, want %d", tt.name, got, tt.want)
		}
	}

	_, dns := samplePackets(t)
	if dns.Class != ClassDNS {
		t.Errorf("dns: class %d, want %d", dns.Class, ClassDNS)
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

// TestSummarizeICMP checks that an ICMP echo request shows the IP addresses
// without ports and names the message type.
func TestSummarizeICMP(t *testing.T) {
	data := build(t,
		&layers.Ethernet{SrcMAC: macA, DstMAC: macB, EthernetType: layers.EthernetTypeIPv4},
		&layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolICMPv4, SrcIP: ipA, DstIP: ipB},
		&layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoRequest, 0), Id: 7, Seq: 1})

	p := decode(data)
	if p.Proto != "ICMP" || p.Src != "192.168.1.10" || !strings.HasPrefix(p.Info, "EchoRequest") {
		t.Fatalf("got proto=%q src=%q info=%q", p.Proto, p.Src, p.Info)
	}
	if p.SrcPort != 0 || p.DstPort != 0 {
		t.Fatalf("ICMP has no ports, got %d → %d", p.SrcPort, p.DstPort)
	}
}
