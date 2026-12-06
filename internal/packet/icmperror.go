package packet

import (
	"encoding/binary"
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// ICMPError is what an ICMP error about a UDP packet says, as a trace
// route reads it: who sent it, whether the packet reached its destination
// (port unreachable) or could not get there at all (another destination
// unreachable), or else ran out of hops (time exceeded); and the quoted
// packet's destination, UDP ports and UDP length, which say what packet it
// was about.
type ICMPError struct {
	From             string
	Reached          bool
	Unreachable      bool
	Dst              string
	SrcPort, DstPort uint16
	UDPLength        uint16
}

// NewICMPError returns what ICMP error pkt says about a UDP packet: an
// ICMPv4 time exceeded (type 11) or destination unreachable (3), or an
// ICMPv6 time exceeded (3) or destination unreachable (1). It returns nil
// for other packets, and for errors about other than UDP or that quote too
// little to tell.
func NewICMPError(pkt gopacket.Packet) *ICMPError {
	var from net.IP
	var quoted []byte
	reached, unreachable := false, false
	switch nl := pkt.NetworkLayer().(type) {
	case *layers.IPv4:
		icmp, ok := pkt.Layer(layers.LayerTypeICMPv4).(*layers.ICMPv4)
		if !ok {
			return nil
		}
		switch icmp.TypeCode.Type() {
		case layers.ICMPv4TypeTimeExceeded:
		case layers.ICMPv4TypeDestinationUnreachable:
			reached = icmp.TypeCode.Code() == layers.ICMPv4CodePort
			unreachable = !reached
		default:
			return nil
		}
		from, quoted = nl.SrcIP, icmp.Payload
	case *layers.IPv6:
		icmp, ok := pkt.Layer(layers.LayerTypeICMPv6).(*layers.ICMPv6)
		if !ok || len(icmp.Payload) < 4 {
			return nil
		}
		switch icmp.TypeCode.Type() {
		case layers.ICMPv6TypeTimeExceeded:
		case layers.ICMPv6TypeDestinationUnreachable:
			reached = icmp.TypeCode.Code() == layers.ICMPv6CodePortUnreachable
			unreachable = !reached
		default:
			return nil
		}
		from, quoted = nl.SrcIP, icmp.Payload[4:] // after 4 unused bytes
	default:
		return nil
	}
	dst, udp, ok := quotedUDP(quoted)
	if !ok {
		return nil
	}
	return &ICMPError{From: from.String(), Reached: reached, Unreachable: unreachable, Dst: dst.String(),
		SrcPort: binary.BigEndian.Uint16(udp[0:2]), DstPort: binary.BigEndian.Uint16(udp[2:4]),
		UDPLength: binary.BigEndian.Uint16(udp[4:6])}
}

// quotedUDP reads the packet an ICMP error quotes, data: an IPv4 or IPv6
// header and at least the 8 bytes of a UDP header after it. It returns
// the packet's destination and its UDP header, and false if data is too
// short or the packet isn't UDP. IPv6 extension headers aren't followed.
func quotedUDP(data []byte) (net.IP, []byte, bool) {
	if len(data) < 1 {
		return nil, nil, false
	}
	switch data[0] >> 4 {
	case 4:
		ihl := int(data[0]&0x0f) * 4
		if ihl < 20 || len(data) < ihl+8 || layers.IPProtocol(data[9]) != layers.IPProtocolUDP {
			return nil, nil, false
		}
		return net.IP(data[16:20]), data[ihl : ihl+8], true
	case 6:
		if len(data) < 48 || layers.IPProtocol(data[6]) != layers.IPProtocolUDP {
			return nil, nil, false
		}
		return net.IP(data[24:40]), data[40:48], true
	}
	return nil, nil, false
}
