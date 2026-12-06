// Package analyze follows the traffic as a capture reads it, to add what
// no single packet says: names for addresses (HostTable), TCP problems and
// round trips (TCPTracker), DNS answer times (DNSTracker), and addresses
// claimed by two machines (ARPTable). Each is fed
// every packet in order and is not safe for concurrent use.
package analyze

import (
	"net"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// HostTable names IP addresses from the traffic itself, without sending any
// lookups: DNS answers say which addresses a name has, and a TLS Client
// Hello says which name its destination is serving. It holds at most
// maxHosts addresses, forgetting the oldest first. A capture's Run owns
// it; it is not safe for concurrent use.
type HostTable struct {
	names map[string]string // IP (net.IP.String) → name
	order []string          // IPs, oldest first, for forgetting
}

// NewHostTable returns an empty table.
func NewHostTable() *HostTable { return &HostTable{names: map[string]string{}} }

// learn records that ip is called name. A newer name for an address
// replaces the old one. Empty names and nil addresses are ignored.
func (h *HostTable) learn(ip net.IP, name string) {
	if ip == nil || name == "" {
		return
	}
	k := ip.String()
	if _, known := h.names[k]; !known {
		if len(h.order) >= maxHosts {
			delete(h.names, h.order[0])
			h.order = h.order[1:]
		}
		h.order = append(h.order, k)
	}
	h.names[k] = name
}

// name returns the name learned for ip, or "" if there is none.
func (h *HostTable) name(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return h.names[ip.String()]
}

// Observe learns names from pkt, the decoded form of p (DNS answers and
// p.ServerName), then sets p.SrcHost and p.DstHost to the names known for
// its addresses. It returns nothing.
func (h *HostTable) Observe(p *packet.Packet, pkt gopacket.Packet) {
	src, dst := packet.Addrs(pkt)
	if dns, ok := pkt.Layer(layers.LayerTypeDNS).(*layers.DNS); ok && dns.QR {
		for _, a := range dns.Answers {
			if a.IP == nil || (a.Type != layers.DNSTypeA && a.Type != layers.DNSTypeAAAA) {
				continue
			}
			// Use the name that was asked for, not the end of a CNAME chain:
			// it is the one the program used.
			name := string(a.Name)
			if len(dns.Questions) > 0 {
				name = string(dns.Questions[0].Name)
			}
			h.learn(a.IP, name)
		}
	}
	h.learn(dst, p.ServerName)
	p.SrcHost, p.DstHost = h.name(src), h.name(dst)
}
