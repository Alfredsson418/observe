package capture

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// TestSavePcapRoundTrip checks that saved packets read back with the same
// bytes, lengths and timestamps.
func TestSavePcapRoundTrip(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 123_000)
	pkts := []Packet{
		{No: 1, Time: t0, Length: 3, Data: []byte{1, 2, 3}, LinkType: layers.LinkTypeEthernet},
		{No: 2, Time: t0.Add(time.Second), Length: 100, Data: []byte{4, 5}, LinkType: layers.LinkTypeEthernet},
	}
	path := filepath.Join(t.TempDir(), "out.pcap")
	if err := Save(path, pkts); err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	if r.LinkType() != layers.LinkTypeEthernet {
		t.Fatalf("link type %v", r.LinkType())
	}
	for _, want := range pkts {
		data, ci, err := r.ReadPacketData()
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != string(want.Data) || ci.Length != want.Length || !ci.Timestamp.Equal(want.Time) {
			t.Fatalf("packet %d: got data=%v len=%d time=%v", want.No, data, ci.Length, ci.Timestamp)
		}
	}
}

// TestSavePcapRefusesOverwrite checks that an existing file is left alone.
func TestSavePcapRefusesOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exists.pcap")
	if err := os.WriteFile(path, []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := Save(path, []Packet{{Data: []byte{1}, Length: 1}})
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("got %v, want an already-exists error", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "keep me" {
		t.Fatal("existing file was changed")
	}
}

// TestSavePcapEmpty checks that saving nothing is an error and creates no file.
func TestSavePcapEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.pcap")
	if err := Save(path, nil); err == nil {
		t.Fatal("expected an error")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("file should not exist")
	}
}

// readAll runs src to the end and returns its packets.
func readAll(t *testing.T, src *Source) []Packet {
	t.Helper()
	ch := make(chan Packet, 100)
	go src.Run(ch)
	var out []Packet
	for p := range ch {
		out = append(out, p)
	}
	if err := src.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestSavePcapngKeepsProcesses checks that a .pcapng file keeps each
// packet's process, that libpcap reads it, and that reading it back (with
// a BPF or process filter, which must not mix up which packet is which)
// restores the processes, while a .pcap file keeps none.
func TestSavePcapngKeepsProcesses(t *testing.T) {
	tcp, dns := taggedPackets(t) // Google Chrome Helper sent, mDNSResponder sent
	plain, _ := samplePackets(t)
	pkts := []Packet{tcp, plain, dns}
	for i := range pkts {
		pkts[i].No, pkts[i].Time = i+1, time.Unix(1_700_000_000, int64(i)*1_000_001)
	}
	dir := t.TempDir()
	ng := filepath.Join(dir, "out.pcapng")
	if err := Save(ng, pkts); err != nil {
		t.Fatal(err)
	}

	src, err := OpenFile(ng, "", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !src.HasProcesses() {
		t.Fatal("a file saved with processes should have them")
	}
	got := readAll(t, src)
	if len(got) != 3 || got[0].Process != "Google Chrome Helper" || got[0].PID != 51000 || !got[0].Sent ||
		got[1].Process != "" || got[2].Process != "mDNSResponder" {
		t.Fatalf("processes not restored: %+v", got)
	}
	if !got[2].Time.Equal(pkts[2].Time) || string(got[2].Data) != string(pkts[2].Data) {
		t.Fatal("time or data changed")
	}

	for filter, want := range map[string]string{"udp": "mDNSResponder", "process chrome": "Google Chrome Helper"} {
		src, err := OpenFile(ng, filter, Options{})
		if err != nil {
			t.Fatalf("%q: %v", filter, err)
		}
		if got := readAll(t, src); len(got) != 1 || got[0].Process != want {
			t.Errorf("%q: got %+v, want only %s's packet", filter, got, want)
		}
	}

	classic := filepath.Join(dir, "out.pcap")
	if err := Save(classic, pkts); err != nil {
		t.Fatal(err)
	}
	src, err = OpenFile(classic, "", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if src.HasProcesses() || readAll(t, src)[0].Process != "" {
		t.Error("a .pcap file can't keep processes")
	}
	if _, err := OpenFile(classic, "process chrome", Options{}); err == nil {
		t.Error("a process filter on a file without processes should be refused")
	}
}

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
	got, err := readProcesses(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := (procInfo{name: "sshd", pid: 9}); len(got) != 1 || got[1] != want {
		t.Fatalf("got %+v, want packet 1 (after the simple block) to be %+v", got, want)
	}
}
