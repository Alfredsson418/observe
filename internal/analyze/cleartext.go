package analyze

import (
	"bytes"
	"fmt"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"github.com/Alfredsson418/observe/internal/packet"
)

// The well-known server ports of the protocols that send passwords in clear
// text.
const (
	portFTP    = 21
	portTelnet = 23
	portPOP3   = 110
	portIMAP   = 143
)

// CleartextTracker notices passwords sent in clear text: an FTP or POP3
// PASS command, an IMAP LOGIN, an HTTP Basic authorization header, and
// Telnet, where everything typed (the password too) goes as it is. It
// says that it happened, never what the password is. A capture's Run owns
// it; it is not safe for concurrent use.
type CleartextTracker struct {
	telnet map[string]bool // Telnet connections already reported
	order  []string        // the same, oldest first, for forgetting
}

// NewCleartextTracker returns a tracker that has seen nothing.
func NewCleartextTracker() *CleartextTracker {
	return &CleartextTracker{telnet: map[string]bool{}}
}

// Check looks at TCP packet p, decoded as pkt, for a password sent in
// clear text. If it finds one, and p has no problem already, it sets
// p.Problem to packet.ProblemCleartext and says which protocol in front of
// p.Info, e.g. "[Clear-text password: FTP] ...". A Telnet connection is
// reported once, at the first data the client sends. Other packets are
// left alone. It returns nothing.
func (c *CleartextTracker) Check(p *packet.Packet, pkt gopacket.Packet) {
	tcp, ok := pkt.Layer(layers.LayerTypeTCP).(*layers.TCP)
	if !ok || len(tcp.Payload) == 0 || p.Problem != "" {
		return
	}
	what := c.kind(p, tcp)
	if what == "" {
		return
	}
	p.Problem = packet.ProblemCleartext
	p.Info = fmt.Sprintf("[%s: %s] %s", packet.ProblemCleartext, what, p.Info)
}

// kind returns the protocol that carried a clear-text password in tcp,
// part of packet p, or "" if it carried none.
func (c *CleartextTracker) kind(p *packet.Packet, tcp *layers.TCP) string {
	data := tcp.Payload
	switch uint16(tcp.DstPort) {
	case portFTP:
		if hasCommand(data, "PASS") {
			return "FTP"
		}
	case portPOP3:
		if hasCommand(data, "PASS") {
			return "POP3"
		}
	case portIMAP:
		// "<tag> LOGIN user password"
		if _, rest, ok := bytes.Cut(data, []byte(" ")); ok && hasCommand(rest, "LOGIN") {
			return "IMAP"
		}
	case portTelnet:
		key := fmt.Sprintf("%s:%d %s:%d", p.Src, p.SrcPort, p.Dst, p.DstPort)
		if c.telnet[key] {
			return ""
		}
		if len(c.order) >= maxTelnetSessions {
			delete(c.telnet, c.order[0])
			c.order = c.order[1:]
		}
		c.telnet[key] = true
		c.order = append(c.order, key)
		return "Telnet"
	}
	head := data[:min(len(data), maxCleartextScan)]
	if bytes.Contains(bytes.ToLower(head), []byte("\nauthorization: basic ")) {
		return "HTTP Basic"
	}
	return ""
}

// hasCommand reports whether data starts with command cmd (any case)
// followed by a space and an argument.
func hasCommand(data []byte, cmd string) bool {
	n := len(cmd)
	return len(data) > n+1 && bytes.EqualFold(data[:n], []byte(cmd)) && data[n] == ' '
}
