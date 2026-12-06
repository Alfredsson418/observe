package capture

import (
	"testing"

	"github.com/google/gopacket/layers"
)

// samplePackets returns a TCP packet to port 443 and a DNS query over UDP,
// both as Ethernet frames, in that order.
func samplePackets(t *testing.T) (tcp, dns Packet) {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: macA, DstMAC: macB, EthernetType: layers.EthernetTypeIPv4}

	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: ipA, DstIP: ipB}
	seg := &layers.TCP{SrcPort: 51000, DstPort: 443, ACK: true}
	_ = seg.SetNetworkLayerForChecksum(ip)
	tcp = decode(build(t, eth, ip, seg))

	ip2 := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: ipA, DstIP: ipB}
	udp := &layers.UDP{SrcPort: 53000, DstPort: 53}
	_ = udp.SetNetworkLayerForChecksum(ip2)
	q := &layers.DNS{ID: 1, Questions: []layers.DNSQuestion{{Name: []byte("example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	dns = decode(build(t, eth, ip2, udp, q))
	return tcp, dns
}

// TestDisplayFilterMatch checks that expressions match the right packets.
func TestDisplayFilterMatch(t *testing.T) {
	tcp, dns := samplePackets(t)
	tests := []struct {
		expr             string
		wantTCP, wantDNS bool
	}{
		{"udp port 53", false, true},
		{"tcp port 443", true, false},
		{"host 93.184.216.34", true, true},
		{"icmp", false, false},
	}
	for _, tt := range tests {
		f, err := NewDisplayFilter(tt.expr, layers.LinkTypeEthernet)
		if err != nil {
			t.Fatalf("%q: %v", tt.expr, err)
		}
		if f.String() != tt.expr {
			t.Errorf("String() = %q, want %q", f.String(), tt.expr)
		}
		if got := f.Match(tcp); got != tt.wantTCP {
			t.Errorf("%q matched TCP = %v, want %v", tt.expr, got, tt.wantTCP)
		}
		if got := f.Match(dns); got != tt.wantDNS {
			t.Errorf("%q matched DNS = %v, want %v", tt.expr, got, tt.wantDNS)
		}
	}
}

// TestDisplayFilterEmptyAndInvalid checks that an empty expression means no
// filter, that a nil filter matches everything, that packets without bytes
// don't crash the matcher, and that bad syntax is an error.
func TestDisplayFilterEmptyAndInvalid(t *testing.T) {
	f, err := NewDisplayFilter("   ", layers.LinkTypeEthernet)
	if f != nil || err != nil {
		t.Fatalf("empty expression: got %v, %v; want nil, nil", f, err)
	}
	if !f.Match(Packet{}) || f.String() != "" {
		t.Fatal("nil filter should match everything and print as empty")
	}

	f, err = NewDisplayFilter("udp", layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	if f.Match(Packet{}) {
		t.Fatal("a packet with no bytes should not match a real filter")
	}

	if _, err := NewDisplayFilter("tcp port", layers.LinkTypeEthernet); err == nil {
		t.Fatal("expected an error for incomplete syntax")
	}
}
