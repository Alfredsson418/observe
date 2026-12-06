package packet_test

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/packet/packettest"
)

// icmpError returns a decoded ICMP error of type typ and code code from
// router to packettest.IPA, quoting the first 8 bytes of a UDP probe of 40
// bytes of data from packettest.IPA port 40000 to target port 33434.
func icmpError(t *testing.T, router, target net.IP, typ, code uint8) packet.Packet {
	t.Helper()
	probeIP := &layers.IPv4{Version: 4, TTL: 1, Protocol: layers.IPProtocolUDP, SrcIP: packettest.IPA, DstIP: target}
	probeUDP := &layers.UDP{SrcPort: 40000, DstPort: 33434}
	_ = probeUDP.SetNetworkLayerForChecksum(probeIP)
	quoted := packettest.Build(t, probeIP, probeUDP, gopacket.Payload(make([]byte, 40)))[:28]
	return packettest.Decode(packettest.Build(t,
		&layers.Ethernet{SrcMAC: packettest.MACB, DstMAC: packettest.MACA, EthernetType: layers.EthernetTypeIPv4},
		&layers.IPv4{Version: 4, TTL: 250, Protocol: layers.IPProtocolICMPv4, SrcIP: router, DstIP: packettest.IPA},
		&layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(typ, code)}, gopacket.Payload(quoted)))
}

// TestICMPError checks a time exceeded and a port unreachable name their
// sender and the probe they are about, and that an echo reply is no error.
func TestICMPError(t *testing.T) {
	router, target := net.IPv4(10, 0, 0, 1).To4(), net.IPv4(198, 51, 100, 7).To4()
	p := icmpError(t, router, target, layers.ICMPv4TypeTimeExceeded, 0)
	e := p.ICMPErr
	if e == nil || e.From != "10.0.0.1" || e.Reached || e.Unreachable || e.Dst != "198.51.100.7" ||
		e.SrcPort != 40000 || e.DstPort != 33434 || e.UDPLength != 48 {
		t.Fatalf("time exceeded: %+v", e)
	}
	if e := icmpError(t, target, target, layers.ICMPv4TypeDestinationUnreachable, layers.ICMPv4CodePort).ICMPErr; e == nil || !e.Reached || e.Unreachable {
		t.Errorf("port unreachable: %+v", e)
	}
	if e := icmpError(t, router, target, layers.ICMPv4TypeDestinationUnreachable, layers.ICMPv4CodeHost).ICMPErr; e == nil || e.Reached || !e.Unreachable {
		t.Errorf("host unreachable: %+v", e)
	}
	if e := icmpError(t, router, target, layers.ICMPv4TypeEchoReply, 0).ICMPErr; e != nil {
		t.Errorf("an echo reply is no error: %+v", e)
	}
}
