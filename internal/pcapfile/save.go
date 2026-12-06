// Package pcapfile writes captures to files and reads back what observe
// adds to them: Save writes packets as pcap or pcapng (keeping each
// packet's process as a comment), ReadProcesses reads those comments, and
// Cache keeps a capture on disk as it runs.
package pcapfile

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"
)

// Save saves packets, in order, to a new file at path. A name ending in
// .pcap or .cap gets a classic pcap file; any other name gets pcapng, which
// keeps each packet's process as a packet comment that Wireshark shows and
// observe -r reads back. Wireshark, tcpdump and observe -r read both. It
// never overwrites: if path already exists it returns an error saying so.
// It also returns an error if packets is empty or writing fails, and
// removes the partly written file in that case.
func Save(path string, packets []packet.Packet) (err error) {
	if len(packets) == 0 {
		return errors.New("no packets to save")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if errors.Is(err, fs.ErrExist) {
		// Reason first: the UI may cut a long path off at the screen edge.
		return fmt.Errorf("file already exists, choose another name: %s", path)
	}
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(path)
		}
	}()

	bw := bufio.NewWriter(f)
	switch strings.ToLower(filepath.Ext(path)) {
	case ".pcap", ".cap":
		err = writePcap(bw, packets)
	default:
		err = writePcapng(bw, packets)
	}
	if err != nil {
		return err
	}
	return bw.Flush()
}

// writePcap writes packets, in order, to w as a classic pcap file, with
// the link type of the first packet. Processes are not kept. It returns the
// first write error.
func writePcap(w io.Writer, packets []packet.Packet) error {
	snaplen := packet.DefaultSnaplen
	for _, p := range packets {
		snaplen = max(snaplen, len(p.Data))
	}
	pw := pcapgo.NewWriter(w)
	if err := pw.WriteFileHeader(uint32(snaplen), packets[0].LinkType); err != nil {
		return err
	}
	for _, p := range packets {
		ci := gopacket.CaptureInfo{
			Timestamp:     p.Time,
			CaptureLength: len(p.Data),
			Length:        max(p.Length, len(p.Data)),
		}
		if err := pw.WritePacket(ci, p.Data); err != nil {
			return fmt.Errorf("write packet %d: %w", p.No, err)
		}
	}
	return nil
}
