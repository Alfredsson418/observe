package analyze

import (
	"crypto/tls"
	"net"
	"strings"
	"testing"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/packet/packettest"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// clientHello returns the first bytes a real TLS client sends to a server
// named name: a record holding its Client Hello.
func clientHello(t *testing.T, name string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		c := tls.Client(client, &tls.Config{ServerName: name})
		_ = c.Handshake() // fails once the pipe closes; only the hello matters
		client.Close()
	}()
	buf := make([]byte, 4096)
	n, err := server.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

// TestServerName checks that the server name is read from a real Client
// Hello and that other or cut-off data yields nothing.
func TestServerName(t *testing.T) {
	hello := clientHello(t, "example.org")
	if got := packet.ServerName(hello); got != "example.org" {
		t.Fatalf("ServerName = %q, want example.org", got)
	}
	for name, b := range map[string][]byte{
		"empty":     nil,
		"http":      []byte("GET / HTTP/1.1\r\n"),
		"cut off":   hello[:60],
		"not hello": append([]byte{22, 3, 1, 0, 10, 2}, hello[6:]...),
		"alert":     append([]byte{21}, hello[1:]...),
	} {
		if got := packet.ServerName(b); got != "" {
			t.Errorf("%s: got %q, want nothing", name, got)
		}
	}
}

// TestHostNames checks that names are learned from a DNS answer (the name
// asked for, not the CNAME target) and from a Client Hello, and then label
// later packets in either direction.
func TestHostNames(t *testing.T) {
	h := NewHostTable()
	eth := func() *layers.Ethernet {
		return &layers.Ethernet{SrcMAC: packettest.MACA, DstMAC: packettest.MACB, EthernetType: layers.EthernetTypeIPv4}
	}
	see := func(data []byte) packet.Packet {
		p := packettest.Decode(data)
		h.Observe(&p, gopacket.NewPacket(data, layers.LinkTypeEthernet, gopacket.Default))
		return p
	}

	// The resolver (packettest.IPB) answers packettest.IPA: www.example.com is a CNAME for
	// example.com, which is at 10.1.1.1.
	server := net.IPv4(10, 1, 1, 1).To4()
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: packettest.IPB, DstIP: packettest.IPA}
	udp := &layers.UDP{SrcPort: 53, DstPort: 53000}
	_ = udp.SetNetworkLayerForChecksum(ip)
	dns := &layers.DNS{ID: 1, QR: true, ANCount: 2,
		Questions: []layers.DNSQuestion{{Name: []byte("www.example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
		Answers: []layers.DNSResourceRecord{
			{Name: []byte("www.example.com"), Type: layers.DNSTypeCNAME, Class: layers.DNSClassIN, CNAME: []byte("example.com")},
			{Name: []byte("example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, IP: server},
		}}
	see(packettest.Build(t, eth(), ip, udp, dns))

	tcpTo := func(src, dst net.IP, payload []byte) []byte {
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: src, DstIP: dst}
		seg := &layers.TCP{SrcPort: 51000, DstPort: 443, ACK: true, PSH: true}
		_ = seg.SetNetworkLayerForChecksum(ip)
		return packettest.Build(t, eth(), ip, seg, gopacket.Payload(payload))
	}
	if p := see(tcpTo(packettest.IPA, server, nil)); p.DstHost != "www.example.com" || p.SrcHost != "" {
		t.Fatalf("after the DNS answer: src %q dst %q", p.SrcHost, p.DstHost)
	}

	other := net.IPv4(10, 2, 2, 2).To4()
	p := see(tcpTo(packettest.IPA, other, clientHello(t, "api.example.net")))
	if p.ServerName != "api.example.net" || p.DstHost != "api.example.net" || !strings.HasPrefix(p.Info, "Client Hello api.example.net · ") {
		t.Fatalf("Client Hello: server name %q, dst %q, info %q", p.ServerName, p.DstHost, p.Info)
	}
	if !strings.Contains(p.Details(), "Hosts: ? → api.example.net") {
		t.Errorf("details should show the names:\n%s", p.Details())
	}
	if back := see(tcpTo(other, packettest.IPA, nil)); back.SrcHost != "api.example.net" {
		t.Errorf("replies should be named too, got %q", back.SrcHost)
	}
}

// TestHostTableForgetsOldest checks the table's size limit.
func TestHostTableForgetsOldest(t *testing.T) {
	h := NewHostTable()
	first := net.IPv4(10, 0, 0, 1)
	h.learn(first, "first")
	for i := range maxHosts {
		h.learn(net.IPv4(11, byte(i>>16), byte(i>>8), byte(i)), "x")
	}
	if h.name(first) != "" || len(h.names) != maxHosts {
		t.Fatalf("the oldest name should be forgotten (have %d names)", len(h.names))
	}
	h.learn(net.IPv4(11, 0, 0, 0), "renamed")
	if h.name(net.IPv4(11, 0, 0, 0)) != "renamed" || len(h.names) != maxHosts {
		t.Fatal("a known address should be renamed in place")
	}
}

// TestLocalHostNames checks names devices announce: an mDNS answer names
// an address, a DNS answer replaces it but an mDNS answer doesn't replace
// a DNS one, and a DHCP host name names the address the client is given
// later.
func TestLocalHostNames(t *testing.T) {
	h := NewHostTable()
	see := func(sp, dp uint16, payload gopacket.SerializableLayer) {
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: packettest.IPA, DstIP: packettest.IPB}
		udp := &layers.UDP{SrcPort: layers.UDPPort(sp), DstPort: layers.UDPPort(dp)}
		_ = udp.SetNetworkLayerForChecksum(ip)
		data := packettest.Build(t, &layers.Ethernet{SrcMAC: packettest.MACA, DstMAC: packettest.MACB, EthernetType: layers.EthernetTypeIPv4}, ip, udp, payload)
		p := packettest.Decode(data)
		h.Observe(&p, gopacket.NewPacket(data, layers.LinkTypeEthernet, gopacket.Default))
	}
	answer := func(name string, at net.IP) *layers.DNS {
		return &layers.DNS{QR: true, Answers: []layers.DNSResourceRecord{
			{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN, IP: at}}}
	}
	printer := net.IPv4(192, 168, 1, 20).To4()
	see(5353, 5353, answer("printer.local", printer))
	if got := h.name(printer); got != "printer.local" {
		t.Fatalf("mDNS: %q", got)
	}
	see(53, 53000, answer("printer.example.org", printer))
	see(5353, 5353, answer("printer.local", printer))
	if got := h.name(printer); got != "printer.example.org" {
		t.Errorf("a DNS name should win over mDNS, got %q", got)
	}

	phone := net.IPv4(192, 168, 1, 40).To4()
	see(68, 67, &layers.DHCPv4{Operation: layers.DHCPOpRequest, ClientHWAddr: packettest.MACA,
		Options: []layers.DHCPOption{layers.NewDHCPOption(layers.DHCPOptHostname, []byte("Pixel-7"))}})
	see(67, 68, &layers.DHCPv4{Operation: layers.DHCPOpReply, ClientHWAddr: packettest.MACA, YourClientIP: phone})
	if got := h.name(phone); got != "pixel-7" {
		t.Errorf("DHCP: the name given in the request should name the address in the reply, got %q", got)
	}
}
