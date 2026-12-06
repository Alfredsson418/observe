package packet

import (
	"net"

	"github.com/google/gopacket/layers"
)

// ARPInfo is what an ARP message says, for the network map: who asks for
// which address, or who tells which address it has.
type ARPInfo struct {
	Reply     bool   // a reply ("X is at MAC") rather than a request ("who has X?")
	SenderMAC string // the sender's hardware address
	SenderIP  string // the sender's IP address; "0.0.0.0" for a probe
	TargetMAC string // the target's hardware address; all zeros in a request
	TargetIP  string // the address asked for, or replied to
}

// NewARPInfo returns the ARPInfo for ARP message a. Addresses of other
// sizes than Ethernet and IPv4 are written as gopacket formats them.
func NewARPInfo(a *layers.ARP) *ARPInfo {
	return &ARPInfo{
		Reply:     a.Operation == layers.ARPReply,
		SenderMAC: net.HardwareAddr(a.SourceHwAddress).String(),
		SenderIP:  net.IP(a.SourceProtAddress).String(),
		TargetMAC: net.HardwareAddr(a.DstHwAddress).String(),
		TargetIP:  net.IP(a.DstProtAddress).String(),
	}
}
