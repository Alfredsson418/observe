package pcapfile_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alfredsson418/observe/internal/capture"
	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/packet/packettest"
	"github.com/Alfredsson418/observe/internal/pcapfile"
)

// TestCache checks that cached packets are written in the background, that
// SaveTo saves them all as pcapng (processes kept) or pcap, never
// overwrites, and that Remove deletes the file and makes later use safe.
func TestCache(t *testing.T) {
	dir := t.TempDir()
	c, err := pcapfile.NewCache(filepath.Join(dir, "cache"))
	if err != nil {
		t.Fatal(err)
	}
	tcp, dns := packettest.Tagged(t)
	plain, _ := packettest.Sample(t)
	batch := []packet.Packet{tcp, plain, dns}
	for i := range batch {
		batch[i].Time = time.Unix(1_700_000_000, int64(i)*1_000_000)
	}
	c.Add(batch[:2])
	c.Add(batch[2:])
	c.Add(nil)
	if n, size, err := c.Sync(); err != nil || n != 3 || size == 0 || c.Count() != 3 {
		t.Fatalf("after sync: %d packets, %d bytes, %v", n, size, err)
	}

	ng := filepath.Join(dir, "all.pcapng")
	if n, err := c.SaveTo(ng); err != nil || n != 3 {
		t.Fatalf("SaveTo: %d, %v", n, err)
	}
	src, err := capture.OpenFile(ng, "", capture.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, src); len(got) != 3 || got[0].Process != "Google Chrome Helper" || got[2].Process != "mDNSResponder" {
		t.Fatalf("saved pcapng: %+v", got)
	}

	classic := filepath.Join(dir, "all.pcap")
	if n, err := c.SaveTo(classic); err != nil || n != 3 {
		t.Fatalf("SaveTo pcap: %d, %v", n, err)
	}
	src, err = capture.OpenFile(classic, "", capture.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, src); len(got) != 3 || !got[1].Time.Equal(batch[1].Time) {
		t.Fatalf("saved pcap: %d packets", len(got))
	}
	if _, err := c.SaveTo(classic); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("SaveTo should not overwrite: %v", err)
	}

	path := c.Path()
	if err := c.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("Remove should delete the cache file")
	}
	c.Add(batch) // must not panic
	if _, _, err := c.Sync(); err == nil {
		t.Error("Sync on a removed cache should fail")
	}
	if err := c.Remove(); err != nil {
		t.Errorf("a second Remove should do nothing: %v", err)
	}
}

// TestCacheEmpty checks that an empty cache has nothing to save.
func TestCacheEmpty(t *testing.T) {
	c, err := pcapfile.NewCache(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Remove()
	if _, err := c.SaveTo(filepath.Join(t.TempDir(), "x.pcapng")); err == nil {
		t.Fatal("saving an empty cache should fail")
	}
	if !strings.HasPrefix(filepath.Base(c.Path()), "observe-") || pcapfile.DefaultCacheDir() == "" {
		t.Errorf("unexpected cache path %s", c.Path())
	}
}
