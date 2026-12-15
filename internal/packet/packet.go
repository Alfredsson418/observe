// Package packet holds what observe knows about one captured packet: the
// Packet the list shows, how it is decoded and summarized from raw bytes,
// what kind of traffic it is (Class), and the names ports go by.
package packet

import (
	"time"

	"github.com/google/gopacket/layers"
)

// ProblemCleartext is the problem of a packet that carries a password in
// clear text (see analyze.CleartextTracker).
const ProblemCleartext = "Clear-text password"

// Packet is one captured frame plus the summary fields shown in the list.
type Packet struct {
	No         int
	Time       time.Time
	Length     int // length on the wire
	Src        string
	Dst        string
	SrcMAC     string        // Ethernet source address, e.g. "02:00:00:00:00:01"; "" without Ethernet
	DstMAC     string        // Ethernet destination address; "" without Ethernet
	Proto      string        // most specific protocol name, e.g. "DNS" or "SSH"
	Transport  string        // "TCP", "UDP", or "" for neither
	SrcPort    uint16        // TCP/UDP source port; 0 for other packets
	DstPort    uint16        // TCP/UDP destination port; 0 for other packets
	Process    string        // name of the local process that sent or receives it; "" if unknown
	PID        int           // that process's id; 0 if unknown
	Sent       bool          // true if Process sent the packet, false if it receives it
	SrcHost    string        // name learned for the source address (DNS, TLS); "" if none
	DstHost    string        // name learned for the destination address; "" if none
	ServerName string        // server name a TLS Client Hello asks for; "" otherwise
	TTL        uint8         // IPv4 TTL or IPv6 hop limit; 0 if not IP
	Flags      string        // TCP flags, e.g. "SYN,ACK"; "" if not TCP
	Problem    string        // problem found, e.g. "Retransmission" (see analyze.TCPTracker) or ProblemCleartext; "" if none
	Listed     string        // the blocklist one of its hosts is on (see blocklist.Lists.Check); "" if none
	ListedHost string        // that host, a name or an address; "" if none
	RTT        time.Duration // TCP: time since the data this packet acknowledges was seen; 0 if none
	DNS        *DNSInfo      // DNS: what it asks and answers; nil for other packets
	ARP        *ARPInfo      // ARP: who asks for or tells which address; nil for other packets
	ICMPErr    *ICMPError    // an ICMP error about a UDP packet (for trace route); nil for other packets
	Class      Class         // what kind of traffic this is, for colouring
	Info       string
	Data       []byte // captured bytes (may be shorter than Length)
	LinkType   layers.LinkType
}
