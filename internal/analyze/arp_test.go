package analyze

import (
	"strings"
	"testing"

	"github.com/Alfredsson418/observe/internal/packet"
)

// TestARPTable checks that an IP address claimed by a second MAC address
// is reported once, on that packet, and that probes and other packets are
// left alone.
func TestARPTable(t *testing.T) {
	arp := func(ip, mac string) packet.Packet {
		return packet.Packet{Proto: "ARP", Info: "who has", ARP: &packet.ARPInfo{SenderIP: ip, SenderMAC: mac}}
	}
	tbl := NewARPTable()
	var got []string
	for _, p := range []packet.Packet{
		arp("192.168.1.1", "aa:aa:aa:aa:aa:aa"),
		arp("192.168.1.1", "aa:aa:aa:aa:aa:aa"), // the same again: fine
		arp("192.168.1.2", "bb:bb:bb:bb:bb:bb"),
		arp("192.168.1.1", "cc:cc:cc:cc:cc:cc"), // a second machine: reported
		arp("192.168.1.1", "cc:cc:cc:cc:cc:cc"), // once
		arp("0.0.0.0", "dd:dd:dd:dd:dd:dd"),     // a probe
		{Proto: "TCP"},
	} {
		tbl.Check(&p)
		got = append(got, p.Problem)
		if p.Problem != "" && !strings.Contains(p.Info, "192.168.1.1 was at aa:aa:aa:aa:aa:aa") {
			t.Errorf("info should name the old address: %q", p.Info)
		}
	}
	want := []string{"", "", "", ProblemDuplicateAddress, "", "", ""}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("problems %q, want %q", got, want)
	}
}
