package capture

import (
	"encoding/hex"
	"fmt"
	"net"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// summarize fills in p's list columns (Src, Dst, Proto, Transport and Info)
// from pkt, the decoded form of p.Data. Each layer it recognizes overrides
// the less specific one before it, so a DNS packet ends up as "DNS" rather
// than "UDP" or "IPv4". It changes p in place and returns nothing.
func summarize(p *Packet, pkt gopacket.Packet) {
	var srcIP, dstIP net.IP

	if eth, ok := pkt.LinkLayer().(*layers.Ethernet); ok {
		p.Src, p.Dst = eth.SrcMAC.String(), eth.DstMAC.String()
		p.Proto = eth.EthernetType.String()
	}

	switch nl := pkt.NetworkLayer().(type) {
	case *layers.IPv4:
		srcIP, dstIP = nl.SrcIP, nl.DstIP
		p.Proto = "IPv4"
		p.Info = nl.Protocol.String()
	case *layers.IPv6:
		srcIP, dstIP = nl.SrcIP, nl.DstIP
		p.Proto = "IPv6"
		p.Info = nl.NextHeader.String()
	}
	if srcIP != nil {
		p.Src, p.Dst = srcIP.String(), dstIP.String()
	}

	if arp, ok := pkt.Layer(layers.LayerTypeARP).(*layers.ARP); ok {
		p.Proto = "ARP"
		sip, tip := net.IP(arp.SourceProtAddress), net.IP(arp.DstProtAddress)
		p.Src, p.Dst = sip.String(), tip.String()
		if arp.Operation == layers.ARPRequest {
			p.Info = fmt.Sprintf("Who has %s? Tell %s", tip, sip)
		} else {
			p.Info = fmt.Sprintf("%s is at %s", sip, net.HardwareAddr(arp.SourceHwAddress))
		}
	}

	switch tl := pkt.TransportLayer().(type) {
	case *layers.TCP:
		p.Proto, p.Transport = "TCP", "TCP"
		if n := portName(uint16(tl.SrcPort), uint16(tl.DstPort), "tcp"); n != "" {
			p.Proto = n
		}
		p.Src, p.Dst = hostPort(srcIP, uint16(tl.SrcPort)), hostPort(dstIP, uint16(tl.DstPort))
		p.Info = fmt.Sprintf("%d → %d [%s] Seq=%d Ack=%d Win=%d Len=%d",
			tl.SrcPort, tl.DstPort, tcpFlags(tl), tl.Seq, tl.Ack, tl.Window, len(tl.Payload))
	case *layers.UDP:
		p.Proto, p.Transport = "UDP", "UDP"
		if n := portName(uint16(tl.SrcPort), uint16(tl.DstPort), "udp"); n != "" {
			p.Proto = n
		}
		p.Src, p.Dst = hostPort(srcIP, uint16(tl.SrcPort)), hostPort(dstIP, uint16(tl.DstPort))
		p.Info = fmt.Sprintf("%d → %d Len=%d", tl.SrcPort, tl.DstPort, len(tl.Payload))
	}

	if icmp, ok := pkt.Layer(layers.LayerTypeICMPv4).(*layers.ICMPv4); ok {
		p.Proto = "ICMP"
		p.Info = fmt.Sprintf("%s id=%d seq=%d", icmp.TypeCode, icmp.Id, icmp.Seq)
	}
	if icmp, ok := pkt.Layer(layers.LayerTypeICMPv6).(*layers.ICMPv6); ok {
		p.Proto = "ICMPv6"
		p.Info = icmp.TypeCode.String()
	}

	if dns, ok := pkt.Layer(layers.LayerTypeDNS).(*layers.DNS); ok {
		if p.Proto != "mDNS" {
			p.Proto = "DNS"
		}
		p.Info = dnsInfo(dns)
	}

	if p.Proto == "" {
		if ls := pkt.Layers(); len(ls) > 0 {
			p.Proto = ls[len(ls)-1].LayerType().String()
		}
	}
	if err := pkt.ErrorLayer(); err != nil && p.Info == "" {
		p.Info = "malformed: " + err.Error().Error()
	}
}

// tcpFlags returns the flags set on segment t as a comma-separated list such
// as "SYN,ACK", or "" if none are set.
func tcpFlags(t *layers.TCP) string {
	var f []string
	for _, x := range []struct {
		on   bool
		name string
	}{{t.SYN, "SYN"}, {t.FIN, "FIN"}, {t.RST, "RST"}, {t.PSH, "PSH"}, {t.ACK, "ACK"}, {t.URG, "URG"}} {
		if x.on {
			f = append(f, x.name)
		}
	}
	return strings.Join(f, ",")
}

// dnsInfo returns a one-line summary of DNS message d for the Info column:
// query or response, transaction ID, the questions, address and CNAME
// answers, and the response code when it isn't NoError. For example
// "Response 0x1a2b A example.com A 93.184.216.34".
func dnsInfo(d *layers.DNS) string {
	var b strings.Builder
	if d.QR {
		b.WriteString("Response")
	} else {
		b.WriteString("Query")
	}
	fmt.Fprintf(&b, " 0x%04x", d.ID)
	for _, q := range d.Questions {
		fmt.Fprintf(&b, " %s %s", q.Type, q.Name)
	}
	for _, a := range d.Answers {
		switch {
		case a.IP != nil:
			fmt.Fprintf(&b, " %s %s", a.Type, a.IP)
		case len(a.CNAME) > 0:
			fmt.Fprintf(&b, " CNAME %s", a.CNAME)
		}
	}
	if d.ResponseCode != layers.DNSResponseCodeNoErr {
		fmt.Fprintf(&b, " (%s)", d.ResponseCode)
	}
	return b.String()
}

// Details decodes p.Data again and returns a multi-line description for the
// detail pane: a frame header line, then each protocol layer with its main
// fields, then any decode error. It never fails; bytes it can't decode are
// reported in the text.
func (p Packet) Details() string {
	pkt := gopacket.NewPacket(p.Data, p.LinkType, gopacket.Default)
	var b strings.Builder
	fmt.Fprintf(&b, "Frame %d: %d bytes on wire, %d captured, %s\n",
		p.No, p.Length, len(p.Data), p.Time.Format("2006-01-02 15:04:05.000000"))

	for _, l := range pkt.Layers() {
		fmt.Fprintf(&b, "\n▸ %s\n", l.LayerType())
		for _, line := range layerFields(l) {
			b.WriteString("    " + line + "\n")
		}
	}
	if e := pkt.ErrorLayer(); e != nil {
		fmt.Fprintf(&b, "\n▸ decode error: %v\n", e.Error())
	}
	return b.String()
}

// Hex returns p.Data as a classic hex dump: one line per 16 bytes with the
// offset, the bytes in hex, and their printable ASCII. It returns "" if no
// bytes were captured.
func (p Packet) Hex() string { return hex.Dump(p.Data) }

// layerFields returns the lines Details shows under layer l, one field or
// group of related fields per line, without indentation. For a layer type it
// has no case for, it returns a single line giving the layer's size.
func layerFields(l gopacket.Layer) []string {
	f := func(format string, a ...any) string { return fmt.Sprintf(format, a...) }
	switch v := l.(type) {
	case *layers.Ethernet:
		return []string{f("Src: %s", v.SrcMAC), f("Dst: %s", v.DstMAC), f("Type: %s", v.EthernetType)}
	case *layers.Loopback:
		return []string{f("Family: %s", v.Family)}
	case *layers.IPv4:
		return []string{
			f("Src: %s  Dst: %s", v.SrcIP, v.DstIP),
			f("Version: %d  IHL: %d  TOS: 0x%02x  Total length: %d", v.Version, v.IHL, v.TOS, v.Length),
			f("ID: 0x%04x  Flags: %s  Frag offset: %d", v.Id, v.Flags, v.FragOffset),
			f("TTL: %d  Protocol: %s  Checksum: 0x%04x", v.TTL, v.Protocol, v.Checksum),
		}
	case *layers.IPv6:
		return []string{
			f("Src: %s", v.SrcIP), f("Dst: %s", v.DstIP),
			f("Traffic class: 0x%02x  Flow label: 0x%05x", v.TrafficClass, v.FlowLabel),
			f("Payload length: %d  Next header: %s  Hop limit: %d", v.Length, v.NextHeader, v.HopLimit),
		}
	case *layers.TCP:
		return []string{
			f("Src port: %d  Dst port: %d", v.SrcPort, v.DstPort),
			f("Seq: %d  Ack: %d", v.Seq, v.Ack),
			f("Flags: [%s]  Window: %d  Checksum: 0x%04x", tcpFlags(v), v.Window, v.Checksum),
			f("Header length: %d  Payload: %d bytes", int(v.DataOffset)*4, len(v.Payload)),
		}
	case *layers.UDP:
		return []string{
			f("Src port: %d  Dst port: %d", v.SrcPort, v.DstPort),
			f("Length: %d  Checksum: 0x%04x", v.Length, v.Checksum),
		}
	case *layers.ICMPv4:
		return []string{f("Type/Code: %s", v.TypeCode), f("ID: %d  Seq: %d", v.Id, v.Seq)}
	case *layers.ICMPv6:
		return []string{f("Type/Code: %s", v.TypeCode)}
	case *layers.ARP:
		return []string{
			f("Operation: %d", v.Operation),
			f("Sender: %s (%s)", net.IP(v.SourceProtAddress), net.HardwareAddr(v.SourceHwAddress)),
			f("Target: %s (%s)", net.IP(v.DstProtAddress), net.HardwareAddr(v.DstHwAddress)),
		}
	case *layers.DNS:
		out := []string{f("ID: 0x%04x  Response: %t  Opcode: %s  Rcode: %s", v.ID, v.QR, v.OpCode, v.ResponseCode)}
		for _, q := range v.Questions {
			out = append(out, f("Question: %s %s %s", q.Name, q.Type, q.Class))
		}
		for _, a := range v.Answers {
			val := ""
			switch {
			case a.IP != nil:
				val = a.IP.String()
			case len(a.CNAME) > 0:
				val = string(a.CNAME)
			case len(a.PTR) > 0:
				val = string(a.PTR)
			}
			out = append(out, f("Answer: %s %s TTL=%d %s", a.Name, a.Type, a.TTL, val))
		}
		return out
	default:
		return []string{f("%d bytes", len(l.LayerContents())+len(l.LayerPayload()))}
	}
}
