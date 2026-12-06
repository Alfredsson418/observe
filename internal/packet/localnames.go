package packet

import (
	"net"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// The UDP ports of the protocols devices announce their own names with.
const (
	portMDNS    = 5353 // multicast DNS: printer.local
	portLLMNR   = 5355 // link-local multicast name resolution (Windows)
	portNetBIOS = 137  // NetBIOS name service (Windows, Samba)
)

// LocalName is a name a device on the local network gave for an address:
// in an mDNS or LLMNR answer, or a NetBIOS name registration or answer.
type LocalName struct {
	IP   net.IP
	Name string
}

// LocalNames returns the names pkt announces for addresses: the A and AAAA
// answers of an mDNS or LLMNR response, and the addresses in a NetBIOS
// name service message. gopacket decodes DNS only on port 53, so these are
// decoded here from the UDP payload. It returns nil for other packets and
// for messages that don't decode.
func LocalNames(pkt gopacket.Packet) []LocalName {
	udp, ok := pkt.Layer(layers.LayerTypeUDP).(*layers.UDP)
	if !ok || len(udp.Payload) == 0 {
		return nil
	}
	isPort := func(p uint16) bool { return uint16(udp.SrcPort) == p || uint16(udp.DstPort) == p }
	switch {
	case isPort(portMDNS), isPort(portLLMNR):
		var dns layers.DNS
		if dns.DecodeFromBytes(udp.Payload, gopacket.NilDecodeFeedback) != nil || !dns.QR {
			return nil
		}
		var out []LocalName
		for _, a := range append(dns.Answers, dns.Additionals...) {
			if a.IP != nil && (a.Type == layers.DNSTypeA || a.Type == layers.DNSTypeAAAA) && len(a.Name) > 0 {
				out = append(out, LocalName{IP: a.IP, Name: strings.TrimSuffix(string(a.Name), ".")})
			}
		}
		return out
	case isPort(portNetBIOS):
		return netBIOSNames(udp.Payload)
	}
	return nil
}

// netBIOSNames returns the names and addresses in NetBIOS name service
// message data: its answers and additional records of type NB, which a
// device sends when it registers its name or answers a query for it. The
// message has DNS's layout, with names in NetBIOS's encoding. It returns
// nil if data doesn't decode.
func netBIOSNames(data []byte) []LocalName {
	var dns layers.DNS
	if dns.DecodeFromBytes(data, gopacket.NilDecodeFeedback) != nil {
		return nil
	}
	const typeNB = 0x20
	var out []LocalName
	for _, rr := range append(dns.Answers, dns.Additionals...) {
		if rr.Type != typeNB || len(rr.Data) < 6 {
			continue
		}
		name := netBIOSName(rr.Name)
		ip := net.IP(rr.Data[2:6]) // after two bytes of flags
		if name != "" && !ip.IsUnspecified() {
			out = append(out, LocalName{IP: ip, Name: name})
		}
	}
	return out
}

// netBIOSName decodes encoded, a NetBIOS name in its "first level"
// encoding (each byte as two letters from A to P, 16 bytes, the last a
// suffix saying what the name is for), into the name, trimmed and in
// lower case. It returns "" if encoded isn't such a name, or names a
// workgroup or the browser rather than a machine.
func netBIOSName(encoded []byte) string {
	label, _, _ := strings.Cut(string(encoded), ".") // a scope may follow
	if len(label) != 32 {
		return ""
	}
	raw := make([]byte, 16)
	for i := range raw {
		hi, lo := label[2*i]-'A', label[2*i+1]-'A'
		if hi > 15 || lo > 15 {
			return ""
		}
		raw[i] = hi<<4 | lo
	}
	// Suffix 0x00 is the machine's name (0x20 its file server's, the same
	// name); others name workgroups, domains and services.
	if suffix := raw[15]; suffix != 0x00 && suffix != 0x20 {
		return ""
	}
	name := strings.TrimRight(string(raw[:15]), " \x00")
	if name == "" || strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r > '~' }) {
		return ""
	}
	return strings.ToLower(name)
}

// DHCPName is what a DHCP message says about a device's name: the host
// name a client gave (option 12), its hardware address, and the address it
// has, asked for or was given ("" if none yet).
type DHCPName struct {
	MAC  string
	Name string
	IP   net.IP
}

// NewDHCPName returns what DHCP message d says about a client's name, and
// false if it says nothing useful (no host name and no address given).
// The address is the one the server gave (yiaddr), or else the client's
// own (ciaddr), or else the one it asked for (option 50).
func NewDHCPName(d *layers.DHCPv4) (DHCPName, bool) {
	out := DHCPName{MAC: d.ClientHWAddr.String()}
	var asked net.IP
	for _, o := range d.Options {
		switch o.Type {
		case layers.DHCPOptHostname:
			out.Name = strings.ToLower(strings.TrimRight(string(o.Data), "\x00"))
		case layers.DHCPOptRequestIP:
			if len(o.Data) == 4 {
				asked = net.IP(o.Data)
			}
		}
	}
	for _, ip := range []net.IP{d.YourClientIP, d.ClientIP, asked} {
		if ip != nil && !ip.IsUnspecified() {
			out.IP = ip
			break
		}
	}
	return out, out.Name != "" || out.IP != nil
}
