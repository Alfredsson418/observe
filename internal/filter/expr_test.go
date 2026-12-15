package filter

import (
	"strings"
	"testing"

	"github.com/Alfredsson418/observe/internal/analyze"
	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/packet/packettest"
	"github.com/google/gopacket/layers"
)

// TestProcessFilters checks process and pid terms on their own and mixed
// with BPF, any case, quoted, by part of the name, and negated.
func TestProcessFilters(t *testing.T) {
	tcp, dns := packettest.Tagged(t)
	tests := []struct {
		expr             string
		wantTCP, wantDNS bool
	}{
		{"process chrome", true, false},
		{"PROCESS Google Chrome", true, false},
		{`process "chrome helper"`, true, false},
		{"process mdns or process chrome", true, true},
		{"process chrome and udp", false, false},
		{"udp and not process chrome", false, true},
		{"!process chrome", false, true},
		{"(tcp port 443 || udp port 53) && process mdns", false, true},
		{"pid 53000", false, true},
		{"process firefox", false, false},
	}
	for _, tt := range tests {
		f, err := New(tt.expr, layers.LinkTypeEthernet)
		if err != nil {
			t.Errorf("%q: %v", tt.expr, err)
			continue
		}
		if f.Match(tcp) != tt.wantTCP || f.Match(dns) != tt.wantDNS {
			t.Errorf("%q: tcp=%v dns=%v, want %v %v", tt.expr, f.Match(tcp), f.Match(dns), tt.wantTCP, tt.wantDNS)
		}
		if !f.NeedsProcesses() {
			t.Errorf("%q should need processes", tt.expr)
		}
	}
}

// TestProcessFilterErrors checks that broken filters say what's wrong.
func TestProcessFilterErrors(t *testing.T) {
	for expr, want := range map[string]string{
		"process":                      `"process" needs a name`,
		"pid chrome":                   `"pid" needs a process number`,
		"process x and":                "ends too early",
		"(process x":                   "missing )",
		"process x or tcp port":        `invalid filter "tcp port"`,
		"process x ) and tcp":          `unexpected ")"`,
		"tcp port 80 or 443 and pid 1": `invalid filter "443"`,
	} {
		_, err := New(expr, layers.LinkTypeEthernet)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want an error containing %q", expr, err, want)
		}
	}
}

// TestKernelPart checks which part of a process filter the kernel can do:
// plain BPF anded with the rest, never anything under or/not with a process.
func TestKernelPart(t *testing.T) {
	for expr, want := range map[string]string{
		"tcp port 443":                        "tcp port 443",
		"process chrome":                      "",
		"tcp and process chrome":              "(tcp)",
		"tcp and process chrome and port 443": "((tcp)) and (port 443)",
		"tcp or process chrome":               "",
		"(udp or tcp) and not process chrome": "((udp) or (tcp))",
	} {
		f, err := New(expr, layers.LinkTypeEthernet)
		if err != nil {
			t.Fatalf("%q: %v", expr, err)
		}
		if got := f.root.kernel(); got != want {
			t.Errorf("%q: kernel part %q, want %q", expr, got, want)
		}
	}
}

// TestPlainBPFUnchanged checks that filters without process terms are
// still handed to libpcap whole, so BPF shorthand keeps working.
func TestPlainBPFUnchanged(t *testing.T) {
	f, err := New("tcp port 80 or 443", layers.LinkTypeEthernet)
	if err != nil || f.NeedsProcesses() || f.root.op != "bpf" {
		t.Fatalf("plain BPF should compile as one piece: %v", err)
	}
}

// TestProblemFilter checks the "problem" filter term, alone and with words,
// and that it keeps its plain BPF part for the kernel.
func TestProblemFilter(t *testing.T) {
	retrans := packet.Packet{Problem: analyze.ProblemRetransmission, Data: []byte{0}}
	dup := packet.Packet{Problem: analyze.ProblemDupAck + " #1", Data: []byte{0}}
	none := packet.Packet{Data: []byte{0}}
	for expr, want := range map[string][3]bool{
		"problem":                {true, true, false},
		"problem retrans":        {true, false, false},
		"problem dup ack":        {false, true, false},
		"not problem":            {false, false, true},
		"(problem zero window)":  {false, false, false},
		"problem or problem dup": {true, true, false},
	} {
		f, err := New(expr, layers.LinkTypeEthernet)
		if err != nil {
			t.Fatalf("%q: %v", expr, err)
		}
		if got := [3]bool{f.Match(retrans), f.Match(dup), f.Match(none)}; got != want {
			t.Errorf("%q matched %v, want %v", expr, got, want)
		}
		if f.NeedsProcesses() {
			t.Errorf("%q should not need processes", expr)
		}
	}
	f, err := New("tcp port 443 and problem", layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	if k := f.root.kernel(); k != "(tcp port 443)" {
		t.Errorf("kernel part %q, want (tcp port 443)", k)
	}
}

// TestProtocolFilter checks the "protocol" term: it matches the Proto
// column exactly, in any case, mixes with BPF (which keeps its own
// "proto"), and keeps its plain BPF part for the kernel.
func TestProtocolFilter(t *testing.T) {
	tcp, dns := packettest.Sample(t) // Proto TLS and DNS
	mdns := dns
	mdns.Proto = "MDNS"
	for expr, want := range map[string][3]bool{
		"protocol dns":                {false, true, false},
		"PROTOCOL Tls":                {true, false, false},
		`protocol "dns"`:              {false, true, false},
		"not protocol dns":            {true, false, true},
		"udp and protocol dns":        {false, true, false},
		"protocol tls or ip proto 17": {true, true, true},
	} {
		f, err := New(expr, layers.LinkTypeEthernet)
		if err != nil {
			t.Fatalf("%q: %v", expr, err)
		}
		if got := [3]bool{f.Match(tcp), f.Match(dns), f.Match(mdns)}; got != want {
			t.Errorf("%q matched %v, want %v", expr, got, want)
		}
	}
	if _, err := New("protocol", layers.LinkTypeEthernet); err == nil || !strings.Contains(err.Error(), "needs a name") {
		t.Errorf("a bare protocol should say what it needs, got %v", err)
	}
	f, err := New("tcp port 443 and protocol tls", layers.LinkTypeEthernet)
	if err != nil || f.Kernel() != "(tcp port 443)" || !f.Userspace() {
		t.Errorf("kernel part %q (%v)", f.Kernel(), err)
	}
	if f, err := New("ip proto 17", layers.LinkTypeEthernet); err != nil || f.Userspace() {
		t.Errorf("BPF's proto should stay plain BPF (%v)", err)
	}
}

// TestListedFilter checks "listed" alone, by list name and by listed
// host, any case, and that it runs in userspace only.
func TestListedFilter(t *testing.T) {
	tcp, dns := packettest.Sample(t)
	tcp.Listed, tcp.ListedHost = "malware", "93.184.216.34"
	for expr, want := range map[string][2]bool{
		"listed":                  {true, false},
		"listed Malware":          {true, false},
		"listed 93.184.216.34":    {true, false},
		"listed ads":              {false, false},
		"not listed":              {false, true},
		"listed and tcp port 443": {true, false},
	} {
		f, err := New(expr, layers.LinkTypeEthernet)
		if err != nil {
			t.Errorf("%q: %v", expr, err)
			continue
		}
		if got := [2]bool{f.Match(tcp), f.Match(dns)}; got != want || !f.Userspace() {
			t.Errorf("%q: got %v, want %v (userspace %v)", expr, got, want, f.Userspace())
		}
	}
	if _, err := New("listed a b", layers.LinkTypeEthernet); err == nil {
		t.Error(`"listed a b" should not compile`)
	}
}
