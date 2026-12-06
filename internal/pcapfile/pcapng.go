package pcapfile

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/google/gopacket/layers"
)

// pcapng (https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-02.html)
// is written and read here directly, because gopacket's pcapng support
// can't write or read per-packet comments, which is where observe keeps
// each packet's process. libpcap still does the real reading of files; this
// reader only collects the comments.

// pcapng block types and option codes used here.
const (
	blockSection   = 0x0A0D0D0A
	blockInterface = 1
	blockPacketOld = 2 // obsolete packet.Packet Block
	blockSimple    = 3
	blockEnhanced  = 6
	byteOrderMagic = 0x1A2B3C4D
	optEnd         = 0
	optComment     = 1
	optUserAppl    = 4 // section header: the program that wrote the file
	optTSResol     = 9 // interface: timestamp resolution
)

// processComment is how a packet's process is written as a pcapng comment,
// e.g. "process: curl (pid 7, sent)".
var processComment = regexp.MustCompile(`^process: (.+) \(pid (\d+), (sent|received)\)$`)

// ProcInfo is a packet's process as read back from a file comment.
type ProcInfo struct {
	Name string
	PID  int
	Sent bool // the process sent the packet, rather than received it
}

// pad4 returns b padded with zero bytes to a multiple of 4 bytes.
func pad4(b []byte) []byte {
	return append(b, make([]byte, (4-len(b)%4)%4)...)
}

// option returns one pcapng option: code, length, and value padded to 4
// bytes.
func option(code uint16, value []byte) []byte {
	b := binary.LittleEndian.AppendUint16(nil, code)
	b = binary.LittleEndian.AppendUint16(b, uint16(len(value)))
	return pad4(append(b, value...))
}

// block returns a whole pcapng block of type typ around body, which must be
// padded to 4 bytes: type, total length, body, total length again.
func block(typ uint32, body []byte) []byte {
	n := uint32(12 + len(body))
	b := binary.LittleEndian.AppendUint32(nil, typ)
	b = binary.LittleEndian.AppendUint32(b, n)
	b = append(b, body...)
	return binary.LittleEndian.AppendUint32(b, n)
}

// writePcapng writes packets, in order, to w as a pcapng file with
// nanosecond timestamps, one interface per link type, and each packet's
// process (if known) as a comment. It returns the first write error.
func writePcapng(w io.Writer, packets []packet.Packet) error {
	snaplen := packet.DefaultSnaplen
	for _, p := range packets {
		snaplen = max(snaplen, len(p.Data))
	}
	nw, err := newNgWriter(w, snaplen)
	if err != nil {
		return err
	}
	for _, p := range packets {
		if err := nw.write(p); err != nil {
			return err
		}
	}
	return nil
}

// ngWriter writes packets one at a time as a pcapng file, adding an
// interface block the first time it meets each link type.
type ngWriter struct {
	w       io.Writer
	snaplen int
	ifaces  map[layers.LinkType]uint32
}

// newNgWriter writes the section header of a pcapng file to w and returns
// a writer for its packets, which must be at most snaplen bytes each. It
// returns an error if the header can't be written.
func newNgWriter(w io.Writer, snaplen int) (*ngWriter, error) {
	shb := binary.LittleEndian.AppendUint32(nil, byteOrderMagic)
	shb = binary.LittleEndian.AppendUint16(shb, 1) // version 1.0
	shb = binary.LittleEndian.AppendUint16(shb, 0)
	shb = binary.LittleEndian.AppendUint64(shb, ^uint64(0)) // section length unknown
	shb = append(shb, option(optUserAppl, []byte("observe"))...)
	shb = append(shb, option(optEnd, nil)...)
	if _, err := w.Write(block(blockSection, shb)); err != nil {
		return nil, err
	}
	return &ngWriter{w: w, snaplen: snaplen, ifaces: map[layers.LinkType]uint32{}}, nil
}

// write writes packet p, with its process (if known) as a comment. It
// returns the first write error.
func (n *ngWriter) write(p packet.Packet) error {
	id, ok := n.ifaces[p.LinkType]
	if !ok {
		id = uint32(len(n.ifaces))
		n.ifaces[p.LinkType] = id
		idb := binary.LittleEndian.AppendUint16(nil, uint16(p.LinkType))
		idb = binary.LittleEndian.AppendUint16(idb, 0) // reserved
		idb = binary.LittleEndian.AppendUint32(idb, uint32(n.snaplen))
		idb = append(idb, option(optTSResol, []byte{9})...) // 10^-9 s
		idb = append(idb, option(optEnd, nil)...)
		if _, err := n.w.Write(block(blockInterface, idb)); err != nil {
			return err
		}
	}

	ts := uint64(p.Time.UnixNano())
	epb := binary.LittleEndian.AppendUint32(nil, id)
	epb = binary.LittleEndian.AppendUint32(epb, uint32(ts>>32))
	epb = binary.LittleEndian.AppendUint32(epb, uint32(ts))
	epb = binary.LittleEndian.AppendUint32(epb, uint32(len(p.Data)))
	epb = binary.LittleEndian.AppendUint32(epb, uint32(max(p.Length, len(p.Data))))
	epb = append(epb, pad4(append([]byte(nil), p.Data...))...)
	if p.Process != "" {
		dir := "received"
		if p.Sent {
			dir = "sent"
		}
		c := fmt.Sprintf("process: %s (pid %d, %s)", p.Process, p.PID, dir)
		epb = append(epb, option(optComment, []byte(c))...)
	}
	epb = append(epb, option(optEnd, nil)...)
	if _, err := n.w.Write(block(blockEnhanced, epb)); err != nil {
		return fmt.Errorf("write packet %d: %w", p.No, err)
	}
	return nil
}

// ReadProcesses reads the pcapng file at path and returns the process
// comments observe wrote, by packet number in the file counted from 0 (the
// order libpcap returns packets in). It returns nil if the file isn't
// pcapng or has no process comments, and an error only if the file can't be
// opened or is cut off mid-block.
func ReadProcesses(path string) (map[int]ProcInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := bufio.NewReader(f)

	var order binary.ByteOrder = binary.LittleEndian
	found := map[int]ProcInfo{}
	n := 0 // packets seen
	head := make([]byte, 8)
	for first := true; ; first = false {
		if _, err := io.ReadFull(r, head); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		typ := binary.LittleEndian.Uint32(head) // the same either way for blockSection
		if first && typ != blockSection {
			return nil, nil // classic pcap: no comments
		}
		if typ == blockSection {
			// The byte order magic says how this section's numbers are stored.
			magic := make([]byte, 4)
			if _, err := io.ReadFull(r, magic); err != nil {
				return nil, err
			}
			if binary.BigEndian.Uint32(magic) == byteOrderMagic {
				order = binary.BigEndian
			} else {
				order = binary.LittleEndian
			}
			body := make([]byte, int(order.Uint32(head[4:]))-12)
			if _, err := io.ReadFull(r, body); err != nil {
				return nil, err
			}
			continue
		}
		size := int(order.Uint32(head[4:]))
		if size < 12 || size%4 != 0 {
			return nil, fmt.Errorf("%s: bad pcapng block length %d", path, size)
		}
		body := make([]byte, size-8)
		if _, err := io.ReadFull(r, body); err != nil {
			return nil, err
		}
		switch order.Uint32(head) {
		case blockEnhanced:
			if info, ok := epbProcess(body[:len(body)-4], order); ok {
				found[n] = info
			}
			n++
		case blockSimple, blockPacketOld:
			n++
		}
	}
	if len(found) == 0 {
		return nil, nil
	}
	return found, nil
}

// epbProcess returns the process in the comments of an Enhanced packet.Packet
// Block whose body (after the type and length, before the trailing length)
// is b, with numbers in order. It returns false if there is none.
func epbProcess(b []byte, order binary.ByteOrder) (ProcInfo, bool) {
	if len(b) < 20 {
		return ProcInfo{}, false
	}
	captured := int(order.Uint32(b[12:]))
	opts := 20 + captured + (4-captured%4)%4
	for opts+4 <= len(b) {
		code, n := order.Uint16(b[opts:]), int(order.Uint16(b[opts+2:]))
		if code == optEnd || opts+4+n > len(b) {
			break
		}
		if code == optComment {
			if m := processComment.FindStringSubmatch(string(b[opts+4 : opts+4+n])); m != nil {
				pid, _ := strconv.Atoi(m[2])
				return ProcInfo{Name: m[1], PID: pid, Sent: m[3] == "sent"}, true
			}
		}
		opts += 4 + n + (4-n%4)%4
	}
	return ProcInfo{}, false
}
