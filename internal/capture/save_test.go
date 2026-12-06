package capture

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// TestWritePcapRoundTrip checks that saved packets read back with the same
// bytes, lengths and timestamps.
func TestWritePcapRoundTrip(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 123_000)
	pkts := []Packet{
		{No: 1, Time: t0, Length: 3, Data: []byte{1, 2, 3}, LinkType: layers.LinkTypeEthernet},
		{No: 2, Time: t0.Add(time.Second), Length: 100, Data: []byte{4, 5}, LinkType: layers.LinkTypeEthernet},
	}
	path := filepath.Join(t.TempDir(), "out.pcap")
	if err := WritePcap(path, pkts); err != nil {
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

// TestWritePcapRefusesOverwrite checks that an existing file is left alone.
func TestWritePcapRefusesOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exists.pcap")
	if err := os.WriteFile(path, []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := WritePcap(path, []Packet{{Data: []byte{1}, Length: 1}})
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("got %v, want an already-exists error", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "keep me" {
		t.Fatal("existing file was changed")
	}
}

// TestWritePcapEmpty checks that saving nothing is an error and creates no file.
func TestWritePcapEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.pcap")
	if err := WritePcap(path, nil); err == nil {
		t.Fatal("expected an error")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("file should not exist")
	}
}
