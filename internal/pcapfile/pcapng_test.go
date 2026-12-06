package pcapfile

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestReadProcessesBigEndian checks that comments are found in a pcapng
// section stored big-endian, as other tools may write it.
func TestReadProcessesBigEndian(t *testing.T) {
	be := binary.BigEndian
	blk := func(typ uint32, body []byte) []byte {
		n := uint32(12 + len(body))
		b := be.AppendUint32(nil, typ)
		b = be.AppendUint32(b, n)
		return be.AppendUint32(append(b, body...), n)
	}
	opt := func(code uint16, v string) []byte {
		b := be.AppendUint16(nil, code)
		b = be.AppendUint16(b, uint16(len(v)))
		return pad4(append(b, v...))
	}
	shb := be.AppendUint32(nil, byteOrderMagic)
	shb = be.AppendUint16(shb, 1)
	shb = be.AppendUint16(shb, 0)
	shb = be.AppendUint64(shb, ^uint64(0))
	idb := be.AppendUint16(nil, 1)
	idb = be.AppendUint16(idb, 0)
	idb = be.AppendUint32(idb, 65535)
	epb := make([]byte, 12)       // interface 0, timestamp 0
	epb = be.AppendUint32(epb, 3) // captured length
	epb = be.AppendUint32(epb, 3) // original length
	epb = append(epb, 1, 2, 3, 0)
	epb = append(epb, opt(optComment, "process: sshd (pid 9, received)")...)
	epb = append(epb, opt(optEnd, "")...)
	file := slices.Concat(blk(blockSection, shb), blk(blockInterface, idb), blk(blockSimple, []byte{0, 0, 0, 1, 9, 9, 9, 9}), blk(blockEnhanced, epb))

	path := filepath.Join(t.TempDir(), "be.pcapng")
	if err := os.WriteFile(path, file, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ReadProcesses(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := (ProcInfo{Name: "sshd", PID: 9}); len(got) != 1 || got[1] != want {
		t.Fatalf("got %+v, want packet 1 (after the simple block) to be %+v", got, want)
	}
}
