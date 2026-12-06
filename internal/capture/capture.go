// Package capture reads packets from a live interface with libpcap and turns
// them into compact summaries the UI can display.
package capture

import (
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// Packet is one captured frame plus the summary fields shown in the list.
type Packet struct {
	No        int
	Time      time.Time
	Length    int // length on the wire
	Src       string
	Dst       string
	Proto     string // most specific protocol name, e.g. "DNS" or "SSH"
	Transport string // "TCP", "UDP", or "" for neither
	SrcPort   uint16 // TCP/UDP source port; 0 for other packets
	DstPort   uint16 // TCP/UDP destination port; 0 for other packets
	Process   string // name of the local process that sent or receives it; "" if unknown
	PID       int    // that process's id; 0 if unknown
	Class     Class  // what kind of traffic this is, for colouring
	Info      string
	Data      []byte // captured bytes (may be shorter than Length)
	LinkType  layers.LinkType
}

// ProcessFinder finds the process on this machine at either end of a TCP
// or UDP packet: the sender if src is local, otherwise the receiver. It
// returns "" and 0 if there is none. procs.Watcher is one.
type ProcessFinder interface {
	Process(transport string, src net.IP, srcPort uint16, dst net.IP, dstPort uint16) (name string, pid int)
}

// Options are the settings for opening a capture. The zero value works.
type Options struct {
	Snaplen   int           // live captures: most bytes kept per packet; 0 means DefaultSnaplen
	Names     *PortNames    // names ports in the Proto column; nil names none
	Processes ProcessFinder // tags packets with their process; nil tags none
}

// Source is an open capture on one interface, or a pcap file being read.
type Source struct {
	name   string // interface name, or file path when file is set
	filter string
	file   bool
	names  *PortNames
	procs  ProcessFinder
	keep   *DisplayFilter // the part of the filter the kernel can't apply; nil keeps all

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

// HasProcesses reports whether s tags packets with their process.
func (s *Source) HasProcesses() bool { return s.procs != nil }

// LinkType returns the link-layer type of the packets this source produces,
// such as Ethernet, which display filters must be compiled for.
func (s *Source) LinkType() layers.LinkType { return s.link }

// OpenFile opens the pcap or pcapng file at path for reading. If filter is
// not empty, it is applied so only matching packets are read. opt names
// ports; its Snaplen is not used, and since a file doesn't say which process
// sent a packet, opt.Processes is normally nil. It returns a Source ready
// for Run, or an error if the file can't be opened or the filter doesn't
// compile.
func OpenFile(path, filter string, opt Options) (*Source, error) {
	h, err := pcap.OpenOffline(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	s := &Source{name: path, filter: filter, file: true, names: opt.Names, procs: opt.Processes, handle: h, link: h.LinkType(), done: make(chan struct{})}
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
		snaplen = DefaultSnaplen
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
	s := &Source{name: iface, filter: filter, names: opt.Names, procs: opt.Processes, handle: h, link: h.LinkType(), done: make(chan struct{})}
	if err := s.setFilter(filter); err != nil {
		h.Close()
		return nil, err
	}
	return s, nil
}

// setFilter applies the capture filter filter ("" for none). Plain BPF goes
// to the kernel as it is. A filter with process or pid terms is checked by
// Run on each packet, after the kernel has dropped what the filter's plain
// BPF parts rule out. It returns an error, for showing to the user, if the
// filter doesn't compile, or filters by process when s can't tell
// processes.
func (s *Source) setFilter(filter string) error {
	f, err := NewDisplayFilter(filter, s.link)
	if err != nil || f == nil {
		return err
	}
	kernel := filter
	if f.NeedsProcesses() {
		if s.procs == nil {
			return errors.New("can't filter by process here: only live captures know which process sent a packet")
		}
		s.keep, kernel = f, f.root.kernel()
	}
	if kernel == "" {
		return nil
	}
	if err := s.handle.SetBPFFilter(kernel); err != nil {
		return fmt.Errorf("invalid filter %q: %w", filter, err)
	}
	return nil
}

// Run reads packets and sends each one, summarized, to out. It blocks until
// Stop is called, the file ends, or reading fails, so call it in its own
// goroutine. When it returns it closes out and the pcap handle; if reading
// failed, Err reports why. It returns nothing.
func (s *Source) Run(out chan<- Packet) {
	defer close(out)
	defer s.handle.Close()

	link := s.link
	n := 0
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

		p := Packet{
			Time:     ci.Timestamp,
			Length:   ci.Length,
			Data:     data,
			LinkType: link,
		}
		pkt := gopacket.NewPacket(data, link, gopacket.Default)
		summarize(&p, pkt, s.names)
		tagProcess(&p, pkt, s.procs)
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

// tagProcess sets p's Process and PID to the local process at either end
// of pkt, the decoded form of p, as procs finds it. It does nothing if procs
// is nil or p is not TCP or UDP over IP.
func tagProcess(p *Packet, pkt gopacket.Packet, procs ProcessFinder) {
	if procs == nil || p.Transport == "" {
		return
	}
	var src, dst net.IP
	switch nl := pkt.NetworkLayer().(type) {
	case *layers.IPv4:
		src, dst = nl.SrcIP, nl.DstIP
	case *layers.IPv6:
		src, dst = nl.SrcIP, nl.DstIP
	default:
		return
	}
	p.Process, p.PID = procs.Process(p.Transport, src, p.SrcPort, dst, p.DstPort)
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

// Device is a capturable interface.
type Device struct {
	Name        string
	Description string
	Addresses   []string
	Loopback    bool
}

// Devices returns every interface libpcap can capture on, with its addresses
// and whether it is a loopback interface. It returns an error if libpcap
// can't list the interfaces.
func Devices() ([]Device, error) {
	ifs, err := pcap.FindAllDevs()
	if err != nil {
		return nil, err
	}
	devs := make([]Device, 0, len(ifs))
	for _, i := range ifs {
		d := Device{Name: i.Name, Description: i.Description}
		for _, a := range i.Addresses {
			d.Addresses = append(d.Addresses, a.IP.String())
			if a.IP.IsLoopback() {
				d.Loopback = true
			}
		}
		if strings.HasPrefix(i.Name, "lo") {
			d.Loopback = true
		}
		devs = append(devs, d)
	}
	return devs, nil
}

// DefaultDevice returns the name of the interface most likely to carry real
// traffic, as chosen by DefaultIndex. It returns an error if libpcap can't
// list interfaces or there are none.
func DefaultDevice() (string, error) {
	devs, err := Devices()
	if err != nil {
		return "", err
	}
	if len(devs) == 0 {
		return "", errors.New("no capture devices found")
	}
	return devs[DefaultIndex(devs)].Name, nil
}

// DefaultIndex returns the index in devs of the device most likely to carry
// real traffic: the first one with a routable IPv4 address (not loopback,
// link-local or unspecified), then the first with any routable address, then
// 0. It returns -1 if devs is empty.
func DefaultIndex(devs []Device) int {
	if len(devs) == 0 {
		return -1
	}
	fallback := -1
	for i, d := range devs {
		for _, s := range d.Addresses {
			ip := net.ParseIP(s)
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
				continue
			}
			if ip.To4() != nil {
				return i
			}
			if fallback < 0 {
				fallback = i
			}
		}
	}
	return max(fallback, 0)
}

// hostPort formats ip and port as an address, "1.2.3.4:80" for IPv4 or
// "[::1]:80" for IPv6. If ip is nil, the host part is "<nil>".
func hostPort(ip net.IP, port uint16) string {
	return net.JoinHostPort(ip.String(), fmt.Sprint(port))
}
