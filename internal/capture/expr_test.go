package capture

import (
	"net"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// fakeFinder is a ProcessFinder that knows one local IP and which process
// owns each of its ports.
type fakeFinder struct {
	local net.IP
	ports map[uint16]string
}

// Process returns the owner of the local end, as ProcessFinder describes,
// with the port number as a made-up pid.
func (f fakeFinder) Process(_ string, src net.IP, srcPort uint16, dst net.IP, dstPort uint16) (string, int, bool) {
	switch {
	case src.Equal(f.local) && f.ports[srcPort] != "":
		return f.ports[srcPort], int(srcPort), true
	case dst.Equal(f.local) && f.ports[dstPort] != "":
		return f.ports[dstPort], int(dstPort), false
	}
	return "", 0, false
}

// taggedPackets returns samplePackets with the TCP packet from "Google
// Chrome Helper" and the DNS query from "mDNSResponder", tagged the way Run
// does it.
func taggedPackets(t *testing.T) (tcp, dns Packet) {
	t.Helper()
	tcp, dns = samplePackets(t)
	f := fakeFinder{local: ipA, ports: map[uint16]string{51000: "Google Chrome Helper", 53000: "mDNSResponder"}}
	for _, p := range []*Packet{&tcp, &dns} {
		tagProcess(p, gopacket.NewPacket(p.Data, p.LinkType, gopacket.Default), f)
	}
	return tcp, dns
}

// TestTagProcess checks that packets get the process and pid of their local
// end, and nothing without a finder.
func TestTagProcess(t *testing.T) {
	tcp, dns := taggedPackets(t)
	if tcp.Process != "Google Chrome Helper" || tcp.PID != 51000 || !tcp.Sent || dns.Process != "mDNSResponder" {
		t.Fatalf("got %q/%d and %q", tcp.Process, tcp.PID, dns.Process)
	}
	plain, _ := samplePackets(t)
	tagProcess(&plain, gopacket.NewPacket(plain.Data, plain.LinkType, gopacket.Default), nil)
	if plain.Process != "" {
		t.Fatal("no finder should tag nothing")
	}
	if !strings.Contains(tcp.Details(), "Process: Google Chrome Helper (pid 51000)") {
		t.Errorf("details should name the process:\n%s", tcp.Details())
	}
}

// TestProcessFilters checks process and pid terms on their own and mixed
// with BPF, any case, quoted, by part of the name, and negated.
func TestProcessFilters(t *testing.T) {
	tcp, dns := taggedPackets(t)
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
		f, err := NewDisplayFilter(tt.expr, layers.LinkTypeEthernet)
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
		_, err := NewDisplayFilter(expr, layers.LinkTypeEthernet)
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
		f, err := NewDisplayFilter(expr, layers.LinkTypeEthernet)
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
	f, err := NewDisplayFilter("tcp port 80 or 443", layers.LinkTypeEthernet)
	if err != nil || f.NeedsProcesses() || f.root.op != "bpf" {
		t.Fatalf("plain BPF should compile as one piece: %v", err)
	}
}
