package capture

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"
)

// WritePcap saves packets, in order, to a new pcap file at path, which
// Wireshark, tcpdump and observe -r can all read. It never overwrites: if
// path already exists it returns an error saying so. It also returns an
// error if packets is empty or writing fails, and removes the partly written
// file in that case.
func WritePcap(path string, packets []Packet) (err error) {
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

	snaplen := DefaultSnaplen
	for _, p := range packets {
		snaplen = max(snaplen, len(p.Data))
	}
	bw := bufio.NewWriter(f)
	w := pcapgo.NewWriter(bw)
	if err := w.WriteFileHeader(uint32(snaplen), packets[0].LinkType); err != nil {
		return err
	}
	for _, p := range packets {
		ci := gopacket.CaptureInfo{
			Timestamp:     p.Time,
			CaptureLength: len(p.Data),
			Length:        max(p.Length, len(p.Data)),
		}
		if err := w.WritePacket(ci, p.Data); err != nil {
			return fmt.Errorf("write packet %d: %w", p.No, err)
		}
	}
	return bw.Flush()
}
