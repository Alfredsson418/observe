// Package packettest builds packets for tests, the way gopacket would
// decode them from a capture, so tests need no capture, root access or
// pcap file. Only tests import it.
package packettest

import (
	"net"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"github.com/Alfredsson418/observe/internal/config"
	"github.com/Alfredsson418/observe/internal/packet"
)

// Addresses for test packets: A is a machine on the local network, B a
// server on the internet.
var (
	MACA = net.HardwareAddr{0x02, 0, 0, 0, 0, 1}
	MACB = net.HardwareAddr{0x02, 0, 0, 0, 0, 2}
	IPA  = net.IPv4(192, 168, 1, 10).To4()
	IPB  = net.IPv4(93, 184, 216, 34).To4()
)

// Names returns port names for tests: the shipped default overrides and a
// services database parsed from services, in services(5) format, never
// the machine's own /etc/services.
func Names(services string) *packet.PortNames {
	return packet.NewPortNames(config.Default().PortNames, strings.NewReader(services))
}

// Build serializes the layers ls, outermost first, into packet bytes, with
// lengths and checksums filled in. It fails test t if serialization fails.
func Build(t *testing.T, ls ...gopacket.SerializableLayer) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, ls...); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Decode returns the Packet that a capture would produce for the Ethernet
// frame data, with its list columns filled in by packet.Summarize, naming
// ports with the default overrides only.
func Decode(data []byte) packet.Packet { return DecodeWith(data, Names("")) }

// DecodeWith is Decode with the port names names.
func DecodeWith(data []byte, names *packet.PortNames) packet.Packet {
	p := packet.Packet{Data: data, Length: len(data), LinkType: layers.LinkTypeEthernet}
	packet.Summarize(&p, gopacket.NewPacket(data, p.LinkType, gopacket.Default), names)
	return p
}

// Sample returns a TCP packet from A port 51000 to B port 443 and a DNS
// query over UDP from A port 53000 to B port 53, both as Ethernet frames,
// in that order. It fails test t if they can't be built.
func Sample(t *testing.T) (tcp, dns packet.Packet) {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: MACA, DstMAC: MACB, EthernetType: layers.EthernetTypeIPv4}

	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: IPA, DstIP: IPB}
	seg := &layers.TCP{SrcPort: 51000, DstPort: 443, ACK: true}
	_ = seg.SetNetworkLayerForChecksum(ip)
	tcp = Decode(Build(t, eth, ip, seg))

	ip2 := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: IPA, DstIP: IPB}
	udp := &layers.UDP{SrcPort: 53000, DstPort: 53}
	_ = udp.SetNetworkLayerForChecksum(ip2)
	q := &layers.DNS{ID: 1, Questions: []layers.DNSQuestion{{Name: []byte("example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}}
	dns = Decode(Build(t, eth, ip2, udp, q))
	return tcp, dns
}

// Tagged returns Sample's packets tagged with the process that sent them,
// as a live capture on A would: the TCP packet from "Google Chrome Helper"
// and the DNS query from "mDNSResponder", each with its port as the pid.
func Tagged(t *testing.T) (tcp, dns packet.Packet) {
	t.Helper()
	tcp, dns = Sample(t)
	tcp.Process, tcp.PID, tcp.Sent = "Google Chrome Helper", 51000, true
	dns.Process, dns.PID, dns.Sent = "mDNSResponder", 53000, true
	return tcp, dns
}
