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

func build(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, ls...); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func decode(data []byte) Packet {
	p := Packet{Data: data, Length: len(data), LinkType: layers.LinkTypeEthernet}
	summarize(&p, gopacket.NewPacket(data, p.LinkType, gopacket.Default))
	return p
}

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
	if !strings.Contains(p.Info, "[SYN]") {
		t.Fatalf("info %q missing SYN flag", p.Info)
	}
	if d := p.Details(); !strings.Contains(d, "▸ TCP") || !strings.Contains(d, "Src port: 51000") {
		t.Fatalf("details missing TCP layer:\n%s", d)
	}
}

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
}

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

func TestSummarizeICMP(t *testing.T) {
	data := build(t,
		&layers.Ethernet{SrcMAC: macA, DstMAC: macB, EthernetType: layers.EthernetTypeIPv4},
		&layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolICMPv4, SrcIP: ipA, DstIP: ipB},
		&layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoRequest, 0), Id: 7, Seq: 1})

	p := decode(data)
	if p.Proto != "ICMP" || p.Src != "192.168.1.10" || !strings.HasPrefix(p.Info, "EchoRequest") {
		t.Fatalf("got proto=%q src=%q info=%q", p.Proto, p.Src, p.Info)
	}
}
