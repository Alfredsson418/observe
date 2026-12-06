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
	Info      string
	Data      []byte // captured bytes (may be shorter than Length)
	LinkType  layers.LinkType
}

// Source is an open capture on one interface, or a pcap file being read.
type Source struct {
	Interface string // interface name, or file path when File is set
	Filter    string
	File      bool

	handle *pcap.Handle
	done   chan struct{}
	err    error
}

// OpenFile reads packets from a pcap/pcapng file instead of a live interface.
func OpenFile(path, filter string) (*Source, error) {
	h, err := pcap.OpenOffline(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	if filter != "" {
		if err := h.SetBPFFilter(filter); err != nil {
			h.Close()
			return nil, fmt.Errorf("invalid filter %q: %w", filter, err)
		}
	}
	return &Source{Interface: path, Filter: filter, File: true, handle: h, done: make(chan struct{})}, nil
}

// Open starts a live capture on iface, optionally restricted by a BPF filter.
func Open(iface, filter string, snaplen int) (*Source, error) {
	// A short read timeout lets the read loop notice Stop() promptly.
	h, err := pcap.OpenLive(iface, int32(snaplen), true, 250*time.Millisecond)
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
	if filter != "" {
		if err := h.SetBPFFilter(filter); err != nil {
			h.Close()
			return nil, fmt.Errorf("invalid filter %q: %w", filter, err)
		}
	}
	return &Source{Interface: iface, Filter: filter, handle: h, done: make(chan struct{})}, nil
}

// Run reads packets until Stop is called or the capture fails, sending each
// summary to out. It closes out and the pcap handle when it returns.
func (s *Source) Run(out chan<- Packet) {
	defer close(out)
	defer s.handle.Close()

	link := s.handle.LinkType()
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

		n++
		p := Packet{
			No:       n,
			Time:     ci.Timestamp,
			Length:   ci.Length,
			Data:     data,
			LinkType: link,
		}
		summarize(&p, gopacket.NewPacket(data, link, gopacket.Default))

		select {
		case out <- p:
		case <-s.done:
			return
		}
	}
}

// Stop ends the capture. Safe to call more than once.
func (s *Source) Stop() {
	select {
	case <-s.done:
	default:
		close(s.done)
	}
}

// Err reports why Run stopped, if it stopped because of an error.
// Only valid after the channel passed to Run has been closed.
func (s *Source) Err() error { return s.err }

// Device is a capturable interface.
type Device struct {
	Name        string
	Description string
	Addresses   []string
	Loopback    bool
}

// Devices lists the interfaces libpcap can capture on.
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

// DefaultDevice picks the interface most likely to carry real traffic: the
// first non-loopback one with a routable IPv4 address, then any with a
// routable address, then the first device listed.
func DefaultDevice() (string, error) {
	ifs, err := pcap.FindAllDevs()
	if err != nil {
		return "", err
	}
	if len(ifs) == 0 {
		return "", errors.New("no capture devices found")
	}
	fallback := ""
	for _, i := range ifs {
		for _, a := range i.Addresses {
			ip := a.IP
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
				continue
			}
			if ip.To4() != nil {
				return i.Name, nil
			}
			if fallback == "" {
				fallback = i.Name
			}
		}
	}
	if fallback != "" {
		return fallback, nil
	}
	return ifs[0].Name, nil
}

func hostPort(ip net.IP, port uint16) string {
	return net.JoinHostPort(ip.String(), fmt.Sprint(port))
}
