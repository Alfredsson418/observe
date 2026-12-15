// Package capture reads packets from a live interface or a file with
// libpcap, summarizes them (package packet), adds what following the
// traffic tells (package analyze), the process each belongs to and the
// blocklists its hosts are on (package blocklist), and
// keeps those that pass the capture filter (package filter).
package capture

import (
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"

	"github.com/Alfredsson418/observe/internal/analyze"
	"github.com/Alfredsson418/observe/internal/blocklist"
	"github.com/Alfredsson418/observe/internal/filter"
	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/pcapfile"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// ProcessFinder finds the process on this machine at either end of a TCP
// or UDP packet: the sender if src is local, otherwise the receiver; sent
// says which. It returns "", 0 and false if there is none. procs.Watcher is
// one.
type ProcessFinder interface {
	Process(transport string, src net.IP, srcPort uint16, dst net.IP, dstPort uint16) (name string, pid int, sent bool)
}

// Options are the settings for opening a capture. The zero value works.
type Options struct {
	Snaplen   int               // live captures: most bytes kept per packet; 0 means packet.DefaultSnaplen
	Names     *packet.PortNames // names ports in the Proto column; nil names none
	Processes ProcessFinder     // tags packets with their process; nil tags none
	Lists     *blocklist.Lists  // tags packets to or from a listed host; nil tags none
}

// Source is an open capture on one interface, or a pcap file being read.
type Source struct {
	name   string // interface name, or file path when file is set
	filter string
	file   bool
	names  *packet.PortNames
	procs  ProcessFinder
	keep   *filter.Filter            // the part of the filter the kernel can't apply; nil keeps all
	hosts  *analyze.HostTable        // names learned from the traffic, for SrcHost and DstHost
	tcp    *analyze.TCPTracker       // follows TCP connections to find problems
	dns    *analyze.DNSTracker       // matches DNS answers to queries to time them
	arp    *analyze.ARPTable         // notices an IP address claimed by two MAC addresses
	clear  *analyze.CleartextTracker // notices passwords sent in clear text
	lists  *blocklist.Lists          // known-bad hosts, shared with other captures; nil for none
	stored map[int]pcapfile.ProcInfo // a file's packet processes, by packet number from 0; nil if none
	nets   []*net.IPNet              // live: the interface's addresses with their netmasks
	mac    net.HardwareAddr          // live: the interface's MAC address; nil if it has none

	handle *pcap.Handle
	link   layers.LinkType
	done   chan struct{}
	err    error
}

// Name returns the interface name, or the file path for a file capture.
func (s *Source) Name() string { return s.name }

// Filter returns the BPF capture filter, or "" if there is none.
func (s *Source) Filter() string { return s.filter }

// IsFile reports whether s reads a pcap file rather than an interface.
func (s *Source) IsFile() bool { return s.file }

// HasProcesses reports whether s tags packets with their process: a live
// capture with a ProcessFinder, or a file observe saved with processes.
func (s *Source) HasProcesses() bool { return s.procs != nil || s.stored != nil }

// LinkType returns the link-layer type of the packets this source produces,
// such as Ethernet, which display filters must be compiled for.
func (s *Source) LinkType() layers.LinkType { return s.link }

// Networks returns the capture interface's addresses with their netmasks,
// which say which hosts share its link, or nil for a file or an interface
// libpcap gave none for.
func (s *Source) Networks() []*net.IPNet { return s.nets }

// HardwareAddr returns the capture interface's MAC address, or nil for a
// file or an interface without one (loopback, tunnels).
func (s *Source) HardwareAddr() net.HardwareAddr { return s.mac }

// WritePacket sends frame data, a whole link-layer frame, out of the
// capture interface. It returns an error for a file, or if the interface
// refuses (sending needs the same rights as capturing).
func (s *Source) WritePacket(data []byte) error {
	if s.file {
		return errors.New("can't send packets while reading a file")
	}
	if err := s.handle.WritePacketData(data); err != nil {
		return fmt.Errorf("send on %s: %w", s.name, err)
	}
	return nil
}

// ARPRequest returns an Ethernet frame asking, from MAC address srcMAC and
// address srcIP, which machine has IPv4 address target, sent to every
// machine on the link. It returns an error if an address is not the right
// kind.
func ARPRequest(srcMAC net.HardwareAddr, srcIP, target net.IP) ([]byte, error) {
	src, dst := srcIP.To4(), target.To4()
	if len(srcMAC) != 6 || src == nil || dst == nil {
		return nil, errors.New("ARP needs an Ethernet address and two IPv4 addresses")
	}
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: layers.EthernetBroadcast, EthernetType: layers.EthernetTypeARP}
	arp := &layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize: 6, ProtAddressSize: 4,
		Operation: layers.ARPRequest, SourceHwAddress: srcMAC, SourceProtAddress: src,
		DstHwAddress: make([]byte, 6), DstProtAddress: dst}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true}, eth, arp); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// OpenFile opens the pcap or pcapng file at path for reading. If filter is
// not empty, it is applied so only matching packets are read. opt names
// ports; its Snaplen is not used. Packets get the processes stored in the
// file if observe saved it as pcapng; opt.Processes, normally nil for a
// file, is only asked about packets without one. It returns a Source ready
// for Run, or an error if the file can't be opened or the filter doesn't
// compile.
func OpenFile(path, filter string, opt Options) (*Source, error) {
	h, err := pcap.OpenOffline(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	// A damaged comment section only costs the processes, not the file.
	stored, _ := pcapfile.ReadProcesses(path)
	s := &Source{name: path, filter: filter, file: true, names: opt.Names, procs: opt.Processes, lists: opt.Lists, stored: stored, hosts: analyze.NewHostTable(), tcp: analyze.NewTCPTracker(), dns: analyze.NewDNSTracker(), arp: analyze.NewARPTable(), clear: analyze.NewCleartextTracker(), handle: h, link: h.LinkType(), done: make(chan struct{})}
	if err := s.setFilter(filter); err != nil {
		h.Close()
		return nil, err
	}
	return s, nil
}

// Open starts a live, promiscuous capture on the interface named iface.
// filter is an optional BPF expression ("" captures everything), and snaplen
// is set by opt, along with how ports are named and whether packets are
// tagged with their process. It returns a Source ready for Run, or an error
// if the interface can't be opened (with a hint when the cause is missing
// permissions) or the filter doesn't compile.
func Open(iface, filter string, opt Options) (*Source, error) {
	snaplen := opt.Snaplen
	if snaplen <= 0 {
		snaplen = packet.DefaultSnaplen
	}
	h, err := pcap.OpenLive(iface, int32(snaplen), true, readTimeout)
	if err != nil {
		msg := fmt.Sprintf("open %s: %v", iface, err)
		if strings.Contains(strings.ToLower(err.Error()), "permission") {
			if runtime.GOOS == "darwin" {
				msg += "\nhint: run with sudo, or install Wireshark's ChmodBPF to capture without root"
			} else {
				msg += "\nhint: run with sudo, or grant the binary cap_net_raw,cap_net_admin"
			}
		}
		return nil, errors.New(msg)
	}
	s := &Source{name: iface, filter: filter, names: opt.Names, procs: opt.Processes, lists: opt.Lists, hosts: analyze.NewHostTable(), tcp: analyze.NewTCPTracker(), dns: analyze.NewDNSTracker(), arp: analyze.NewARPTable(), clear: analyze.NewCleartextTracker(), nets: deviceNetworks(iface), mac: interfaceMAC(iface), handle: h, link: h.LinkType(), done: make(chan struct{})}
	if err := s.setFilter(filter); err != nil {
		h.Close()
		return nil, err
	}
	return s, nil
}

// setFilter applies the capture filter expr ("" for none). Plain BPF goes
// to the kernel as it is. A filter with process, pid or problem terms is
// checked by Run on each packet, after the kernel has dropped what the filter's plain
// BPF parts rule out. It returns an error, for showing to the user, if the
// filter doesn't compile, or filters by process when s can't tell
// processes.
func (s *Source) setFilter(expr string) error {
	f, err := filter.New(expr, s.link)
	if err != nil || f == nil {
		return err
	}
	if s.stored != nil {
		// Stored processes are matched to packets by their place in the
		// file, so libpcap must not skip any: filter everything here.
		s.keep = f
		return nil
	}
	if f.NeedsProcesses() && !s.HasProcesses() {
		return errors.New("can't filter by process here: only live captures and files saved with processes know them")
	}
	kernel := expr
	if f.Userspace() {
		s.keep, kernel = f, f.Kernel()
	}
	if kernel == "" {
		return nil
	}
	if err := s.handle.SetBPFFilter(kernel); err != nil {
		return fmt.Errorf("invalid filter %q: %w", expr, err)
	}
	return nil
}

// Run reads packets and sends each one, summarized, to out. It blocks until
// Stop is called, the file ends, or reading fails, so call it in its own
// goroutine. When it returns it closes out and the pcap handle; if reading
// failed, Err reports why. It returns nothing.
func (s *Source) Run(out chan<- packet.Packet) {
	defer close(out)
	defer s.handle.Close()

	link := s.link
	n := 0    // packets kept, which numbers them
	read := 0 // packets read, which finds their stored process
	for {
		select {
		case <-s.done:
			return
		default:
		}

		data, ci, err := s.handle.ReadPacketData() // returns a copy we may keep
		switch {
		case err == nil:
		case errors.Is(err, pcap.NextErrorTimeoutExpired):
			continue
		case errors.Is(err, io.EOF), errors.Is(err, pcap.NextErrorNoMorePackets):
			return
		default:
			s.err = err
			return
		}

		p := packet.Packet{
			Time:     ci.Timestamp,
			Length:   ci.Length,
			Data:     data,
			LinkType: link,
		}
		pkt := gopacket.NewPacket(data, link, gopacket.Default)
		packet.Summarize(&p, pkt, s.names)
		if info, ok := s.stored[read]; ok {
			p.Process, p.PID, p.Sent = info.Name, info.PID, info.Sent
		} else {
			tagProcess(&p, pkt, s.procs)
		}
		read++
		s.hosts.Observe(&p, pkt) // also from packets the filter drops
		s.tcp.Check(&p, pkt)     // likewise, to follow whole connections
		s.dns.Check(&p)          // and to see every query
		s.arp.Check(&p)          // and every address claimed
		s.clear.Check(&p, pkt)   // and every login
		src, dst := packet.Addrs(pkt)
		s.lists.Check(&p, src, dst) // after the names are learned
		if !s.keep.Match(p) {
			continue
		}
		n++
		p.No = n

		select {
		case out <- p:
		case <-s.done:
			return
		}
	}
}

// tagProcess sets p's Process, PID and Sent from the local process at either end
// of pkt, the decoded form of p, as procs finds it. It does nothing if procs
// is nil or p is not TCP or UDP over IP.
func tagProcess(p *packet.Packet, pkt gopacket.Packet, procs ProcessFinder) {
	if procs == nil || p.Transport == "" {
		return
	}
	src, dst := packet.Addrs(pkt)
	if src == nil {
		return
	}
	p.Process, p.PID, p.Sent = procs.Process(p.Transport, src, p.SrcPort, dst, p.DstPort)
}

// Stop tells Run to finish; Run notices within the 250 ms read timeout. It
// takes no arguments, returns nothing, and is safe to call more than once.
func (s *Source) Stop() {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
}

// Err returns the read error that made Run stop, or nil if Run stopped
// normally (Stop was called or the file ended). The result is only reliable
// after the channel passed to Run has been closed.
func (s *Source) Err() error { return s.err }
