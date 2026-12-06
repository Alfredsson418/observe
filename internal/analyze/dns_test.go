package analyze

import (
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/packet/packettest"
	"github.com/google/gopacket/layers"
)

// dnsPacket returns the decoded DNS message msg sent at time at, from
// packettest.IPA:53000 to the resolver packettest.IPB:53 if it is a query, and back if it is a
// response.
func dnsPacket(t *testing.T, msg *layers.DNS, at time.Time) packet.Packet {
	t.Helper()
	src, dst, sport, dport := packettest.IPA, packettest.IPB, layers.UDPPort(53000), layers.UDPPort(53)
	if msg.QR {
		src, dst, sport, dport = packettest.IPB, packettest.IPA, 53, 53000
	}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: src, DstIP: dst}
	udp := &layers.UDP{SrcPort: sport, DstPort: dport}
	_ = udp.SetNetworkLayerForChecksum(ip)
	p := packettest.Decode(packettest.Build(t, &layers.Ethernet{SrcMAC: packettest.MACA, DstMAC: packettest.MACB, EthernetType: layers.EthernetTypeIPv4}, ip, udp, msg))
	p.Time = at
	return p
}

// TestDNSAnswerTime checks that a response is timed from the first copy of
// its query, that what it answers is read, and that responses to unseen or
// already answered queries get no time.
func TestDNSAnswerTime(t *testing.T) {
	q := []layers.DNSQuestion{{Name: []byte("www.example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}
	query := &layers.DNS{ID: 7, Questions: q}
	answer := &layers.DNS{ID: 7, QR: true, ANCount: 2, Questions: q, Answers: []layers.DNSResourceRecord{
		{Name: []byte("www.example.com"), Type: layers.DNSTypeCNAME, Class: layers.DNSClassIN, CNAME: []byte("example.com")},
		{Name: []byte("example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, IP: net.IPv4(10, 1, 1, 1).To4()},
	}}
	base := time.Unix(1_700_000_000, 0)
	tr := NewDNSTracker()
	for _, at := range []time.Duration{0, time.Second} { // sent twice
		p := dnsPacket(t, query, base.Add(at))
		tr.Check(&p)
		if p.DNS == nil || p.DNS.Response || p.DNS.Name != "www.example.com" || p.DNS.Type != "A" {
			t.Fatalf("query read as %+v", p.DNS)
		}
	}
	p := dnsPacket(t, answer, base.Add(1500*time.Millisecond))
	tr.Check(&p)
	d := p.DNS
	if !d.Answered || d.Delay != 1500*time.Millisecond || d.Rcode != "NOERROR" ||
		!slices.Equal(d.Addrs, []string{"10.1.1.1"}) || !slices.Equal(d.CNAMEs, []string{"example.com"}) {
		t.Fatalf("answer read as %+v", *d)
	}
	if !strings.HasSuffix(p.Info, "(1500.0 ms)") || !strings.Contains(p.Details(), "DNS answer time: 1500.0 ms") {
		t.Errorf("the time should be in Info and the details: %q", p.Info)
	}

	again := dnsPacket(t, answer, base.Add(2*time.Second))
	tr.Check(&again)
	failed := &layers.DNS{ID: 9, QR: true, ResponseCode: layers.DNSResponseCodeNXDomain, Questions: q}
	unseen := dnsPacket(t, failed, base)
	tr.Check(&unseen)
	if again.DNS.Answered || unseen.DNS.Answered || unseen.DNS.Rcode != "NXDOMAIN" {
		t.Errorf("only the first answer to a seen query is timed: %+v %+v", *again.DNS, *unseen.DNS)
	}
}
