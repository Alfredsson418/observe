package capture

import (
	"encoding/binary"
	"net"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// hostTable names IP addresses from the traffic itself, without sending any
// lookups: DNS answers say which addresses a name has, and a TLS Client
// Hello says which name its destination is serving. It holds at most
// maxHosts addresses, forgetting the oldest first. Run owns it; it is not
// safe for concurrent use.
type hostTable struct {
	names map[string]string // IP (net.IP.String) → name
	order []string          // IPs, oldest first, for forgetting
}

// newHostTable returns an empty table.
func newHostTable() *hostTable { return &hostTable{names: map[string]string{}} }

// learn records that ip is called name. A newer name for an address
// replaces the old one. Empty names and nil addresses are ignored.
func (h *hostTable) learn(ip net.IP, name string) {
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
func (h *hostTable) name(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return h.names[ip.String()]
}

// observe learns names from pkt, the decoded form of p (DNS answers and
// p.ServerName), then sets p.SrcHost and p.DstHost to the names known for
// its addresses. It returns nothing.
func (h *hostTable) observe(p *Packet, pkt gopacket.Packet) {
	src, dst := addrs(pkt)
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

// addrs returns pkt's source and destination IP addresses, or nils if it
// has no IP layer.
func addrs(pkt gopacket.Packet) (src, dst net.IP) {
	switch nl := pkt.NetworkLayer().(type) {
	case *layers.IPv4:
		return nl.SrcIP, nl.DstIP
	case *layers.IPv6:
		return nl.SrcIP, nl.DstIP
	}
	return nil, nil
}

// serverName returns the server name (SNI) in b if b starts with a TLS
// Client Hello, and "" otherwise. It only reads what b holds, so a Client
// Hello split over several segments may yield nothing.
func serverName(b []byte) string {
	// Record header: type 22 (handshake), version 3.x, length.
	if len(b) < 5 || b[0] != 22 || b[1] != 3 {
		return ""
	}
	b = b[5:]
	// Handshake header: type 1 (Client Hello), 3-byte length; then the
	// client version (2) and random (32).
	if len(b) < 4+2+32 || b[0] != 1 {
		return ""
	}
	b = b[4+2+32:]
	// Session id, cipher suites and compression methods, each with its
	// length in front.
	for _, size := range []int{1, 2, 1} {
		if len(b) < size {
			return ""
		}
		n := int(b[0])
		if size == 2 {
			n = int(binary.BigEndian.Uint16(b))
		}
		if len(b) < size+n {
			return ""
		}
		b = b[size+n:]
	}
	if len(b) < 2 {
		return ""
	}
	b = b[2:] // extensions length; read as far as there is data
	for len(b) >= 4 {
		typ, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+n {
			return ""
		}
		ext := b[4 : 4+n]
		b = b[4+n:]
		if typ != 0 { // 0 is server_name
			continue
		}
		// A list (2-byte length) of entries: type (0 is a host name),
		// 2-byte length, name.
		if len(ext) < 5 || ext[2] != 0 {
			return ""
		}
		l := int(binary.BigEndian.Uint16(ext[3:]))
		if len(ext) < 5+l {
			return ""
		}
		return string(ext[5 : 5+l])
	}
	return ""
}
