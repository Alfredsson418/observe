package packet

import (
	"fmt"
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Addrs returns pkt's source and destination IP addresses, or nils if it
// has no IP layer.
func Addrs(pkt gopacket.Packet) (src, dst net.IP) {
	switch nl := pkt.NetworkLayer().(type) {
	case *layers.IPv4:
		return nl.SrcIP, nl.DstIP
	case *layers.IPv6:
		return nl.SrcIP, nl.DstIP
	}
	return nil, nil
}

// hostPort formats ip and port as an address, "1.2.3.4:80" for IPv4 or
// "[::1]:80" for IPv6. If ip is nil, the host part is "<nil>".
func hostPort(ip net.IP, port uint16) string {
	return net.JoinHostPort(ip.String(), fmt.Sprint(port))
}
