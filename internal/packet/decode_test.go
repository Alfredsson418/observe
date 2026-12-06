package packet_test

import (
	"net"
	"strings"
	"testing"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/packet/packettest"
	"github.com/google/gopacket/layers"
)

// TestSummarizeTCP checks a TCP SYN to port 443: the TLS override name,
// host:port addresses, TTL and flags, the flags in Info, and the TCP layer in Details.
func TestSummarizeTCP(t *testing.T) {
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: packettest.IPA, DstIP: packettest.IPB}
	tcp := &layers.TCP{SrcPort: 51000, DstPort: 443, SYN: true, Seq: 1, Window: 65535}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	data := packettest.Build(t,
		&layers.Ethernet{SrcMAC: packettest.MACA, DstMAC: packettest.MACB, EthernetType: layers.EthernetTypeIPv4},
		ip, tcp)

	p := packettest.Decode(data)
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
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: packettest.IPA, DstIP: packettest.IPB}
	udp := &layers.UDP{SrcPort: 53000, DstPort: 53}
	_ = udp.SetNetworkLayerForChecksum(ip)
	dns := &layers.DNS{ID: 0xbeef, RD: true, Questions: []layers.DNSQuestion{
		{Name: []byte("example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN},
	}}
	data := packettest.Build(t,
		&layers.Ethernet{SrcMAC: packettest.MACA, DstMAC: packettest.MACB, EthernetType: layers.EthernetTypeIPv4},
		ip, udp, dns)

	p := packettest.Decode(data)
	if p.Proto != "DNS" || p.Info != "Query 0xbeef A example.com" {
		t.Fatalf("got proto=%q info=%q", p.Proto, p.Info)
	}
	if p.SrcPort != 53000 || p.DstPort != 53 {
		t.Fatalf("ports %d → %d, want 53000 → 53", p.SrcPort, p.DstPort)
	}
}

// TestSummarizeARP checks that an ARP request reads "Who has X? Tell Y",
// with its details in Packet.ARP and the Ethernet addresses in SrcMAC and
// DstMAC.
func TestSummarizeARP(t *testing.T) {
	data := packettest.Build(t,
		&layers.Ethernet{SrcMAC: packettest.MACA, DstMAC: layers.EthernetBroadcast, EthernetType: layers.EthernetTypeARP},
		&layers.ARP{
			AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4,
			HwAddressSize: 6, ProtAddressSize: 4, Operation: layers.ARPRequest,
			SourceHwAddress: packettest.MACA, SourceProtAddress: packettest.IPA,
			DstHwAddress: make([]byte, 6), DstProtAddress: net.IPv4(192, 168, 1, 1).To4(),
		})

	p := packettest.Decode(data)
	if p.Proto != "ARP" || p.Info != "Who has 192.168.1.1? Tell 192.168.1.10" {
		t.Fatalf("got proto=%q info=%q", p.Proto, p.Info)
	}
	want := packet.ARPInfo{SenderMAC: packettest.MACA.String(), SenderIP: "192.168.1.10", TargetMAC: "00:00:00:00:00:00", TargetIP: "192.168.1.1"}
	if p.ARP == nil || *p.ARP != want || p.SrcMAC != packettest.MACA.String() || p.DstMAC != "ff:ff:ff:ff:ff:ff" {
		t.Fatalf("ARP details %+v, MACs %q → %q", p.ARP, p.SrcMAC, p.DstMAC)
	}
}

// TestClassify checks that packets get the right packet.Class, and that problems
// (resets, handshakes, ICMP errors) win over the port-based protocol.
func TestClassify(t *testing.T) {
	names := packettest.Names("http 80/tcp\n")
	eth := func() *layers.Ethernet {
		return &layers.Ethernet{SrcMAC: packettest.MACA, DstMAC: packettest.MACB, EthernetType: layers.EthernetTypeIPv4}
	}
	tcpTo := func(port layers.TCPPort, set func(*layers.TCP)) []byte {
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: packettest.IPA, DstIP: packettest.IPB}
		seg := &layers.TCP{SrcPort: 51000, DstPort: port, ACK: true}
		set(seg)
		_ = seg.SetNetworkLayerForChecksum(ip)
		return packettest.Build(t, eth(), ip, seg)
	}
	icmp := func(typ uint8) []byte {
		return packettest.Build(t, eth(),
			&layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolICMPv4, SrcIP: packettest.IPA, DstIP: packettest.IPB},
			&layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(typ, 0)})
	}
	none := func(*layers.TCP) {}

	tests := []struct {
		name string
		data []byte
		want packet.Class
	}{
		{"plain tcp", tcpTo(9999, none), packet.ClassTCP},
		{"tls", tcpTo(443, none), packet.ClassTLS},
		{"http", tcpTo(80, none), packet.ClassHTTP},
		{"syn on tls port", tcpTo(443, func(s *layers.TCP) { s.SYN = true }), packet.ClassTCPControl},
		{"fin", tcpTo(9999, func(s *layers.TCP) { s.FIN = true }), packet.ClassTCPControl},
		{"reset", tcpTo(80, func(s *layers.TCP) { s.RST = true }), packet.ClassTCPReset},
		{"ping", icmp(layers.ICMPv4TypeEchoRequest), packet.ClassICMP},
		{"unreachable", icmp(layers.ICMPv4TypeDestinationUnreachable), packet.ClassICMPError},
		{"truncated", tcpTo(9999, none)[:20], packet.ClassMalformed},
	}
	for _, tt := range tests {
		if got := packettest.DecodeWith(tt.data, names).Class; got != tt.want {
			t.Errorf("%s: class %d, want %d", tt.name, got, tt.want)
		}
	}

	_, dns := packettest.Sample(t)
	if dns.Class != packet.ClassDNS {
		t.Errorf("dns: class %d, want %d", dns.Class, packet.ClassDNS)
	}
}

// TestSummarizeICMP checks that an ICMP echo request shows the IP addresses
// without ports and names the message type.
func TestSummarizeICMP(t *testing.T) {
	data := packettest.Build(t,
		&layers.Ethernet{SrcMAC: packettest.MACA, DstMAC: packettest.MACB, EthernetType: layers.EthernetTypeIPv4},
		&layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolICMPv4, SrcIP: packettest.IPA, DstIP: packettest.IPB},
		&layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoRequest, 0), Id: 7, Seq: 1})

	p := packettest.Decode(data)
	if p.Proto != "ICMP" || p.Src != "192.168.1.10" || !strings.HasPrefix(p.Info, "EchoRequest") {
		t.Fatalf("got proto=%q src=%q info=%q", p.Proto, p.Src, p.Info)
	}
	if p.SrcPort != 0 || p.DstPort != 0 {
		t.Fatalf("ICMP has no ports, got %d → %d", p.SrcPort, p.DstPort)
	}
}
