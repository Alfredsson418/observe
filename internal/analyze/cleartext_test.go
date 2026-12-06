package analyze

import (
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/packet/packettest"
)

// clientData returns a TCP packet carrying payload from packettest.IPA
// port sport to packettest.IPB port dport, as a capture decodes it, and
// its decoded form.
func clientData(t *testing.T, sport, dport uint16, payload string) (packet.Packet, gopacket.Packet) {
	t.Helper()
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: packettest.IPA, DstIP: packettest.IPB}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(sport), DstPort: layers.TCPPort(dport), PSH: true, ACK: true, Window: 1000}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	data := packettest.Build(t, &layers.Ethernet{SrcMAC: packettest.MACA, DstMAC: packettest.MACB, EthernetType: layers.EthernetTypeIPv4},
		ip, tcp, gopacket.Payload(payload))
	return packettest.Decode(data), gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.Default)
}

// TestCleartext checks the logins that send a password in clear text are
// found, that the password itself is never shown, that a Telnet session is
// reported once, and that other traffic is left alone.
func TestCleartext(t *testing.T) {
	c := NewCleartextTracker()
	for _, tc := range []struct {
		dport   uint16
		payload string
		want    string // the protocol named, "" for none
	}{
		{21, "USER alice\r\n", ""},
		{21, "PASS hunter2\r\n", "FTP"},
		{110, "pass hunter2\r\n", "POP3"},
		{143, "a1 LOGIN alice hunter2\r\n", "IMAP"},
		{143, "a2 SELECT INBOX\r\n", ""},
		{8080, "GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Basic YWxpY2U6aHVudGVyMg==\r\n\r\n", "HTTP Basic"},
		{80, "GET / HTTP/1.1\r\nHost: x\r\n\r\n", ""},
		{23, "\xff\xfb\x18", "Telnet"},
		{23, "hunter2\r\n", ""}, // the same session: reported once
		{443, "PASS hunter2", ""},
	} {
		p, pkt := clientData(t, 51000, tc.dport, tc.payload)
		c.Check(&p, pkt)
		got := ""
		if p.Problem != "" {
			tag, _, _ := strings.Cut(p.Info, "] ")
			got = strings.TrimPrefix(tag, "["+packet.ProblemCleartext+": ")
		}
		if got != tc.want || (tc.want != "" && p.Problem != packet.ProblemCleartext) {
			t.Errorf("port %d %q: got %q (problem %q), want %q", tc.dport, tc.payload, got, p.Problem, tc.want)
		}
		if strings.Contains(p.Info, "hunter2") {
			t.Errorf("the password must never be shown: %q", p.Info)
		}
	}
}
