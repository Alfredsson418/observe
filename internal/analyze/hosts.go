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
// Hello says which name its destination is serving. Devices on the local
// network also announce their own names (mDNS, LLMNR, NetBIOS, the host
// name in DHCP); those are weaker, and never replace a name from DNS or
// TLS. It holds at most maxHosts addresses, forgetting the oldest first. A
// capture's Run owns it; it is not safe for concurrent use.
type HostTable struct {
	names map[string]string // IP (net.IP.String) → name
	local map[string]bool   // IPs whose name a device announced itself
	order []string          // IPs, oldest first, for forgetting
	dhcp  map[string]string // MAC address → the host name it gave in DHCP
}

// NewHostTable returns an empty table.
func NewHostTable() *HostTable {
	return &HostTable{names: map[string]string{}, local: map[string]bool{}, dhcp: map[string]string{}}
}

// learn records that ip is called name, as a DNS answer or TLS says. A
// newer name for an address replaces the old one. Empty names and nil
// addresses are ignored.
func (h *HostTable) learn(ip net.IP, name string) {
	if ip == nil || name == "" {
		return
	}
	h.set(ip.String(), name)
	delete(h.local, ip.String())
}

// learnLocal records that a device announced ip is called name, unless a
// DNS answer or TLS already named it. Empty names and nil addresses are
// ignored.
func (h *HostTable) learnLocal(ip net.IP, name string) {
	if ip == nil || name == "" {
		return
	}
	k := ip.String()
	if _, named := h.names[k]; named && !h.local[k] {
		return
	}
	h.set(k, name)
	h.local[k] = true
}

// set names address k (as net.IP.String gives it) name, forgetting the
// oldest address when the table is full. It returns nothing.
func (h *HostTable) set(k, name string) {
	if _, known := h.names[k]; !known {
		if len(h.order) >= maxHosts {
			delete(h.names, h.order[0])
			delete(h.local, h.order[0])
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

// Observe learns names from pkt, the decoded form of p (DNS answers,
// p.ServerName, and names devices announce: see packet.LocalNames and
// packet.NewDHCPName), then sets p.SrcHost and p.DstHost to the names
// known for its addresses. It returns nothing.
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
	for _, n := range packet.LocalNames(pkt) {
		h.learnLocal(n.IP, n.Name)
	}
	if d, ok := pkt.Layer(layers.LayerTypeDHCPv4).(*layers.DHCPv4); ok {
		h.observeDHCP(d)
	}
	p.SrcHost, p.DstHost = h.name(src), h.name(dst)
}

// observeDHCP learns from DHCP message d: the host name a client gives is
// remembered by its MAC address, since it often has no address yet, and
// names the address once the client has one or is given one. It returns
// nothing.
func (h *HostTable) observeDHCP(d *layers.DHCPv4) {
	n, ok := packet.NewDHCPName(d)
	if !ok {
		return
	}
	if n.Name != "" {
		if len(h.dhcp) >= maxHosts {
			clear(h.dhcp)
		}
		h.dhcp[n.MAC] = n.Name
	}
	if name := h.dhcp[n.MAC]; n.IP != nil && name != "" {
		h.learnLocal(n.IP, name)
	}
}
