package packet_test

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/packet/packettest"
)

// udpPacket returns a decoded UDP packet from IPA to IPB between ports sp
// and dp, carrying payload.
func udpPacket(t *testing.T, sp, dp uint16, payload ...gopacket.SerializableLayer) gopacket.Packet {
	t.Helper()
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: packettest.IPA, DstIP: packettest.IPB}
	udp := &layers.UDP{SrcPort: layers.UDPPort(sp), DstPort: layers.UDPPort(dp)}
	_ = udp.SetNetworkLayerForChecksum(ip)
	data := packettest.Build(t, append([]gopacket.SerializableLayer{
		&layers.Ethernet{SrcMAC: packettest.MACA, DstMAC: packettest.MACB, EthernetType: layers.EthernetTypeIPv4},
		ip, udp}, payload...)...)
	return gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.Default)
}

// TestLocalNamesMDNS checks an mDNS and an LLMNR answer name their
// addresses, and that a query names nothing.
func TestLocalNamesMDNS(t *testing.T) {
	printer := net.IPv4(192, 168, 1, 20).To4()
	answer := &layers.DNS{QR: true, AA: true, Answers: []layers.DNSResourceRecord{
		{Name: []byte("printer.local"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 120, IP: printer},
	}}
	for _, port := range []uint16{5353, 5355} {
		got := packet.LocalNames(udpPacket(t, port, port, answer))
		if len(got) != 1 || got[0].Name != "printer.local" || !got[0].IP.Equal(printer) {
			t.Errorf("port %d: got %+v", port, got)
		}
	}
	query := &layers.DNS{Questions: []layers.DNSQuestion{{Name: []byte("printer.local"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	if got := packet.LocalNames(udpPacket(t, 5353, 5353, query)); got != nil {
		t.Errorf("a query should name nothing, got %+v", got)
	}
}

// netBIOSEncode returns name in NetBIOS's first-level encoding, padded to
// 15 characters with suffix as the 16th byte.
func netBIOSEncode(name string, suffix byte) []byte {
	raw := []byte(strings.ToUpper(name) + strings.Repeat(" ", 15-len(name)) + string(suffix))
	out := make([]byte, 0, 32)
	for _, b := range raw {
		out = append(out, 'A'+b>>4, 'A'+b&0x0f)
	}
	return out
}

// netBIOSRegistration returns a NetBIOS name service message registering
// name (with suffix) at ip, as a machine sends when it joins the network.
func netBIOSRegistration(name string, suffix byte, ip net.IP) []byte {
	msg := []byte{0x12, 0x34, 0x29, 0x10, 0, 1, 0, 0, 0, 0, 0, 1} // registration: 1 question, 1 additional
	encoded := netBIOSEncode(name, suffix)
	label := append(append([]byte{32}, encoded...), 0)
	msg = append(msg, label...)
	msg = append(msg, 0, 0x20, 0, 1) // question: type NB, class IN
	msg = append(msg, 0xc0, 12)      // additional: the same name, as a pointer
	msg = append(msg, 0, 0x20, 0, 1) // type NB, class IN
	msg = binary.BigEndian.AppendUint32(msg, 300000)
	msg = append(msg, 0, 6, 0, 0)   // 6 bytes of data: flags,
	return append(msg, ip.To4()...) // then the address
}

// TestLocalNamesNetBIOS checks a NetBIOS registration names its machine,
// and that a workgroup's name is left out.
func TestLocalNamesNetBIOS(t *testing.T) {
	ip := net.IPv4(192, 168, 1, 30).To4()
	got := packet.LocalNames(udpPacket(t, 137, 137, gopacket.Payload(netBIOSRegistration("DESKTOP-42", 0x00, ip))))
	if len(got) != 1 || got[0].Name != "desktop-42" || !got[0].IP.Equal(ip) {
		t.Fatalf("got %+v", got)
	}
	if got := packet.LocalNames(udpPacket(t, 137, 137, gopacket.Payload(netBIOSRegistration("WORKGROUP", 0x1e, ip)))); got != nil {
		t.Errorf("a workgroup is no machine, got %+v", got)
	}
	if got := packet.LocalNames(udpPacket(t, 137, 137, gopacket.Payload([]byte{1, 2, 3}))); got != nil {
		t.Errorf("garbage should name nothing, got %+v", got)
	}
}

// TestDHCPName checks a DHCP request's host name and requested address,
// and an ACK's given address.
func TestDHCPName(t *testing.T) {
	asked := net.IPv4(192, 168, 1, 40).To4()
	req := &layers.DHCPv4{Operation: layers.DHCPOpRequest, ClientHWAddr: packettest.MACA, Options: []layers.DHCPOption{
		layers.NewDHCPOption(layers.DHCPOptHostname, []byte("Pixel-7")),
		layers.NewDHCPOption(layers.DHCPOptRequestIP, asked),
	}}
	got, ok := packet.NewDHCPName(req)
	if !ok || got.Name != "pixel-7" || !got.IP.Equal(asked) || got.MAC != packettest.MACA.String() {
		t.Fatalf("request: %+v %v", got, ok)
	}
	ack := &layers.DHCPv4{Operation: layers.DHCPOpReply, ClientHWAddr: packettest.MACA, YourClientIP: asked}
	if got, ok := packet.NewDHCPName(ack); !ok || got.Name != "" || !got.IP.Equal(asked) {
		t.Errorf("ack: %+v %v", got, ok)
	}
}
