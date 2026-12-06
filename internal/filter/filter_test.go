package filter

import (
	"testing"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/packet/packettest"
	"github.com/google/gopacket/layers"
)

// TestDisplayFilterMatch checks that expressions match the right packets.
func TestDisplayFilterMatch(t *testing.T) {
	tcp, dns := packettest.Sample(t)
	tests := []struct {
		expr             string
		wantTCP, wantDNS bool
	}{
		{"udp port 53", false, true},
		{"tcp port 443", true, false},
		{"host 93.184.216.34", true, true},
		{"icmp", false, false},
	}
	for _, tt := range tests {
		f, err := New(tt.expr, layers.LinkTypeEthernet)
		if err != nil {
			t.Fatalf("%q: %v", tt.expr, err)
		}
		if f.String() != tt.expr {
			t.Errorf("String() = %q, want %q", f.String(), tt.expr)
		}
		if got := f.Match(tcp); got != tt.wantTCP {
			t.Errorf("%q matched TCP = %v, want %v", tt.expr, got, tt.wantTCP)
		}
		if got := f.Match(dns); got != tt.wantDNS {
			t.Errorf("%q matched DNS = %v, want %v", tt.expr, got, tt.wantDNS)
		}
	}
}

// TestDisplayFilterEmptyAndInvalid checks that an empty expression means no
// filter, that a nil filter matches everything, that packets without bytes
// don't crash the matcher, and that bad syntax is an error.
func TestDisplayFilterEmptyAndInvalid(t *testing.T) {
	f, err := New("   ", layers.LinkTypeEthernet)
	if f != nil || err != nil {
		t.Fatalf("empty expression: got %v, %v; want nil, nil", f, err)
	}
	if !f.Match(packet.Packet{}) || f.String() != "" {
		t.Fatal("nil filter should match everything and print as empty")
	}

	f, err = New("udp", layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	if f.Match(packet.Packet{}) {
		t.Fatal("a packet with no bytes should not match a real filter")
	}

	if _, err := New("tcp port", layers.LinkTypeEthernet); err == nil {
		t.Fatal("expected an error for incomplete syntax")
	}
}
