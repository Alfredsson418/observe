// What the Map tab knows about the network: every host seen, the MAC
// address it was seen with, what ARP said, which hosts are on the local
// link, which machine is the gateway to the rest, and what each host serves
// and uses. Hosts are counted per packet (into totals, so the map follows
// the display filter); services come from the Conversations tab's
// connections when the map is drawn.

package ui

import (
	"cmp"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Alfredsson418/observe/internal/oui"
	"github.com/Alfredsson418/observe/internal/packet"
)

// hostStat is what the capture saw of one IP address.
type hostStat struct {
	ip         string
	name       string          // learned from DNS or TLS; "" if none
	mac        string          // the MAC address packets from it came from, latest; "" if none
	arpMAC     string          // the MAC address it claimed in ARP; "" if it never did
	otherMACs  map[string]bool // other MAC addresses that claimed its IP address in ARP
	self       bool            // this machine: a process of ours sent or received its traffic
	sent, recv int             // bytes
	packets    int
	first      time.Time // when it was first seen
	last       time.Time
	hops       int // the fewest routers its packets crossed (see hopCount); -1 before any IP packet from it

	// For the Alerts tab: TCP problems and resets in its connections, and
	// passwords sent to it in clear text, by protocol, with when the
	// latest of each was.
	trouble     int
	troubleLast time.Time
	cleartext   map[string]int
	clearLast   time.Time
}

// arpAsk is what the capture saw of ARP requests for one address: who
// asked, how often, and whether anyone answered.
type arpAsk struct {
	askers   map[string]bool // IP addresses that asked
	asked    int
	answered bool
	last     time.Time
}

// macIPs remembers, per MAC address, the IP addresses packets from or to it
// carried. A MAC address carrying many addresses that never claimed it in
// ARP is a router: the gateway.
type macIPs map[string]map[string]bool

// isMulticastMAC reports whether mac is a broadcast or multicast Ethernet
// address (the lowest bit of its first byte is set), which belongs to no
// one machine.
func isMulticastMAC(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	b, err := strconv.ParseUint(mac[:2], 16, 8)
	return err == nil && b&1 == 1
}

// machineIP returns the IP address in addr (a "host:port" or bare
// address), and false if there is none or it is no one machine's
// (multicast, broadcast or unspecified).
func machineIP(addr string) (string, bool) {
	ip := net.ParseIP(hostOf(addr))
	if ip == nil || ip.IsMulticast() || ip.IsUnspecified() || ip.Equal(net.IPv4bcast) {
		return "", false
	}
	return ip.String(), true
}

// host returns the stats of IP address ip, starting them, first seen at
// time at (and forgetting the least recently seen host beyond
// maxMapHosts), when needed.
func (t *totals) host(ip string, at time.Time) *hostStat {
	h := t.hosts[ip]
	if h == nil {
		if len(t.hosts) >= maxMapHosts {
			oldest := ""
			for k, s := range t.hosts {
				if oldest == "" || s.last.Before(t.hosts[oldest].last) {
					oldest = k
				}
			}
			delete(t.hosts, oldest)
		}
		h = &hostStat{ip: ip, otherMACs: map[string]bool{}, cleartext: map[string]int{}, first: at, hops: -1}
		t.hosts[ip] = h
	}
	return h
}

// countHosts adds packet p to the hosts it was between: their bytes,
// names, MAC addresses, whether they are this machine, TCP problems and
// resets, and a password sent in clear text (counted for the receiver);
// for ARP, the address claimed and the question asked or answered. It
// returns nothing.
func (t *totals) countHosts(p packet.Packet) {
	if a := p.ARP; a != nil {
		t.countARP(p, a)
		return
	}
	src, okSrc := machineIP(p.Src)
	dst, okDst := machineIP(p.Dst)
	if okSrc {
		h := t.host(src, p.Time)
		h.sent += p.Length
		h.packets++
		h.last = p.Time
		h.name = cmp.Or(p.SrcHost, h.name)
		h.self = h.self || (p.Process != "" && p.Sent)
		if n, ok := hopCount(p.TTL); ok && (h.hops < 0 || n < h.hops) {
			h.hops = n
		}
		if p.SrcMAC != "" && !isMulticastMAC(p.SrcMAC) {
			h.mac = p.SrcMAC
			t.sawMAC(p.SrcMAC, src)
		}
	}
	if okDst {
		h := t.host(dst, p.Time)
		h.recv += p.Length
		h.packets++
		h.last = p.Time
		h.name = cmp.Or(p.DstHost, h.name)
		h.self = h.self || (p.Process != "" && !p.Sent)
		if p.DstMAC != "" && !isMulticastMAC(p.DstMAC) {
			t.sawMAC(p.DstMAC, dst)
		}
		if kind, ok := cleartextKind(p); ok {
			h.cleartext[kind]++
			h.clearLast = p.Time
		}
	}
	if p.Class == packet.ClassTCPProblem || p.Class == packet.ClassTCPReset {
		for _, ip := range []string{src, dst} {
			if h := t.hosts[ip]; h != nil {
				h.trouble++
				h.troubleLast = p.Time
			}
		}
	}
}

// hopCount returns how many routers a packet that arrived with IP TTL (or
// IPv6 hop limit) ttl crossed: senders start at 64, 128 or 255, so it is
// the next of those at or above ttl, less ttl. It returns false for a ttl
// of 0 (not IP).
func hopCount(ttl uint8) (int, bool) {
	if ttl == 0 {
		return 0, false
	}
	for _, start := range []int{64, 128, 255} {
		if int(ttl) <= start {
			return start - int(ttl), true
		}
	}
	return 0, false // not reached: ttl is at most 255
}

// hopsText returns how far away h is for the map's panel and the host
// popup, e.g. "about 12 hops away", or "" if no packet from h said.
func hopsText(h *hostStat) string {
	switch {
	case h.hops < 0:
		return ""
	case h.hops == 1:
		return "about 1 hop away"
	}
	return fmt.Sprintf("about %d hops away", h.hops)
}

// sawMAC records that Ethernet address mac carried IP address ip,
// remembering at most maxMapHosts addresses per MAC. It returns nothing.
func (t *totals) sawMAC(mac, ip string) {
	ips := t.macs[mac]
	if ips == nil {
		ips = map[string]bool{}
		t.macs[mac] = ips
	}
	if len(ips) < maxMapHosts {
		ips[ip] = true
	}
}

// countARP adds ARP packet p, whose details are a, to the hosts: its sender
// is on the link with the MAC address it claims (another machine's claim
// to the same address is remembered as a conflict), a request is a
// question about its target, and a reply answers it. It returns nothing.
func (t *totals) countARP(p packet.Packet, a *packet.ARPInfo) {
	if ip, ok := machineIP(a.SenderIP); ok && a.SenderMAC != "" {
		h := t.host(ip, p.Time)
		h.last = p.Time
		if h.arpMAC != "" && h.arpMAC != a.SenderMAC {
			h.otherMACs[h.arpMAC] = true
		}
		h.arpMAC = a.SenderMAC
		h.mac = cmp.Or(h.mac, a.SenderMAC)
		if q := t.arp[ip]; q != nil {
			q.answered = q.answered || a.Reply
		}
	}
	target, ok := machineIP(a.TargetIP)
	if a.Reply || !ok || target == a.SenderIP { // a gratuitous ARP asks no one
		return
	}
	q := t.arp[target]
	if q == nil {
		if len(t.arp) >= maxMapHosts {
			return
		}
		q = &arpAsk{askers: map[string]bool{}}
		t.arp[target] = q
	}
	q.asked++
	q.last = p.Time
	if a.SenderIP != "0.0.0.0" {
		q.askers[a.SenderIP] = true
	}
}

// netRole is where a host sits in the network map.
type netRole int

const (
	roleRemote  netRole = iota // beyond the gateway
	roleLocal                  // on the local link
	roleGateway                // the local machine that carries traffic to remote hosts
	roleSelf                   // this machine
)

// String names role r for the map's panel.
func (r netRole) String() string {
	return [...]string{"remote host", "on the local network", "gateway", "this machine"}[r]
}

// gatewayMAC returns the MAC address that carries the most IP addresses no
// machine claimed it with in ARP (the gateway's: everything beyond it
// arrives with its address), or "" if none carries at least two.
func (t *totals) gatewayMAC() string {
	best, most := "", 1
	for _, mac := range slices.Sorted(maps.Keys(t.macs)) {
		n := 0
		for ip := range t.macs[mac] {
			if h := t.hosts[ip]; h == nil || (h.arpMAC != mac && !h.self) {
				n++
			}
		}
		if n > most {
			best, most = mac, n
		}
	}
	return best
}

// roles decides each host's place in the map. It is this machine if a
// process of ours used it or it is one of the capture interface's
// addresses (nets, nil for a file). It is the gateway if it claimed gw,
// the gateway's MAC address, in ARP, or is inside nets and came from gw.
// It is on the local link if it claimed an address in ARP, was seen with
// its own MAC address rather than gw's, is inside nets, or, without
// Ethernet, has a private address. Otherwise it is remote. It returns the
// role per host IP.
func (t *totals) roles(gw string, nets []*net.IPNet) map[string]netRole {
	out := make(map[string]netRole, len(t.hosts))
	for ip, h := range t.hosts {
		addr := net.ParseIP(ip)
		mine := slices.ContainsFunc(nets, func(n *net.IPNet) bool { return n.IP.Equal(addr) })
		inside := slices.ContainsFunc(nets, func(n *net.IPNet) bool { return n.Contains(addr) })
		switch {
		case h.self || mine:
			out[ip] = roleSelf
		case gw != "" && (h.arpMAC == gw || inside && h.arpMAC == "" && h.mac == gw):
			out[ip] = roleGateway
		case h.arpMAC != "", h.mac != "" && h.mac != gw, inside:
			out[ip] = roleLocal
		case h.mac == "" && isPrivate(ip):
			out[ip] = roleLocal
		default:
			out[ip] = roleRemote
		}
	}
	return out
}

// macText returns MAC address mac with its maker, if known, e.g.
// "b8:27:eb:12:34:56 (Raspberry Pi Foundation)".
func macText(mac string) string {
	if maker := oui.Maker(mac); maker != "" {
		return mac + " (" + maker + ")"
	}
	return mac
}

// isPrivate reports whether ip is a private, link-local or loopback
// address, which can't be beyond a gateway on the internet.
func isPrivate(ip string) bool {
	a := net.ParseIP(ip)
	return a != nil && (a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLoopback())
}

// service is one port a host accepted connections or datagrams on.
type service struct {
	transport string // "TCP" or "UDP"
	port      uint16
	name      string // the Proto name, e.g. "SSH"; "" if the port has none
	process   string // the program serving it, when the host is this machine
	clients   map[string]bool
	conns     int
	last      time.Time
}

// key returns s's place in a host's services, e.g. "TCP 22".
func (s *service) key() string { return s.transport + " " + strconv.Itoa(int(s.port)) }

// text describes s for the map's panel, e.g. "22/tcp SSH".
func (s *service) text() string {
	return strings.TrimSpace(strconv.Itoa(int(s.port)) + "/" + strings.ToLower(s.transport) + " " + s.name)
}

// serverSide returns which end of connection c accepted it: B if it
// answered a SYN (or, without one seen, if its port is the lower or the
// one with a name), A otherwise. It returns the server's address and port,
// then the client's address.
func serverSide(c *convStat) (server string, port uint16, client string) {
	bServes := true
	switch {
	case c.syn:
		bServes = true // a is the side that sent the SYN
	case c.bPort > c.aPort && c.aPort != 0:
		bServes = false
	}
	if bServes {
		return c.b, c.bPort, c.a
	}
	return c.a, c.aPort, c.b
}

// services returns, per host IP, the services it offered and the remote
// services it used, from the connections in m.convs. A TCP connection only
// counts as a service once the server answered (a SYN nobody answered
// isn't one). self says which hosts are this machine, whose services get
// the connection's process.
func (m *Model) services(self map[string]bool) (offered, used map[string]map[string]*service) {
	offered, used = map[string]map[string]*service{}, map[string]map[string]*service{}
	add := func(to map[string]map[string]*service, ip string, s *service, client string, c *convStat) {
		if to[ip] == nil {
			to[ip] = map[string]*service{}
		}
		have := to[ip][s.key()]
		if have == nil {
			have = s
			to[ip][s.key()] = s
		}
		have.clients[client] = true
		have.conns++
		if c.last.After(have.last) {
			have.last = c.last
		}
	}
	for _, c := range m.convs {
		if c.transport == "TCP" && c.syn && c.bPackets == 0 {
			continue
		}
		server, port, client := serverSide(c)
		sIP, okS := machineIP(server)
		cIP, okC := machineIP(client)
		if !okS || !okC || port == 0 {
			continue
		}
		name := c.proto
		if name == c.transport {
			name = ""
		}
		process := ""
		if self[sIP] {
			process = c.process
		}
		add(offered, sIP, &service{transport: c.transport, port: port, name: name, process: process, clients: map[string]bool{}}, cIP, c)
		add(used, cIP, &service{transport: c.transport, port: port, name: name, clients: map[string]bool{}}, sIP, c)
	}
	return offered, used
}

// sortedServices returns the services in byKey, the most used (by clients,
// then connections) first, then by port.
func sortedServices(byKey map[string]*service) []*service {
	out := make([]*service, 0, len(byKey))
	for _, s := range byKey {
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b *service) int {
		return cmp.Or(cmp.Compare(len(b.clients), len(a.clients)), cmp.Compare(b.conns, a.conns),
			cmp.Compare(a.port, b.port), cmp.Compare(a.transport, b.transport))
	})
	return out
}
