package ui

import (
	"net"

	"github.com/google/gopacket/layers"

	"github.com/Alfredsson418/observe/internal/capture"
	"github.com/Alfredsson418/observe/internal/packet"
)

// Source is what the packet view needs from a capture: something that
// produces packets until stopped, and describes itself for the title bar.
// *capture.Source satisfies it; tests use a fake. Opening a source is not
// part of it: that is the caller's job (see Opener).
type Source interface {
	// Run sends packets to out until the source ends or Stop is called,
	// then closes out. The UI calls it in its own goroutine.
	Run(out chan<- packet.Packet)
	// Stop asks Run to finish. It must be safe to call more than once.
	Stop()
	// Err returns why Run stopped early, or nil; it is read after out is
	// closed.
	Err() error
	// LinkType returns the link layer of the packets, which display
	// filters are compiled for.
	LinkType() layers.LinkType
	// Name returns the interface name, or the file path for a file.
	Name() string
	// Filter returns the capture filter, or "" if there is none.
	Filter() string
	// IsFile reports whether packets come from a file, which ends, rather
	// than a live interface.
	IsFile() bool
	// HasProcesses reports whether packets are tagged with the process on
	// this machine that sent or receives them.
	HasProcesses() bool
	// Networks returns the capture interface's addresses with their
	// netmasks, or nil for a file: hosts inside them are on the local
	// link, and the addresses themselves are this machine's.
	Networks() []*net.IPNet
	// HardwareAddr returns the capture interface's MAC address, or nil for
	// a file or an interface without one.
	HardwareAddr() net.HardwareAddr
	// WritePacket sends a whole link-layer frame out of the capture
	// interface, or returns why it can't (a file can't send).
	WritePacket(data []byte) error
}

// Make sure the real capture keeps satisfying Source.
var _ Source = (*capture.Source)(nil)
