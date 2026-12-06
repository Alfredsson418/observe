package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/capture"
	"github.com/Alfredsson418/observe/internal/config"
	"github.com/Alfredsson418/observe/internal/packet"
)

// memoryModel returns a packet view with settings cfg and disk caches in a
// temporary folder, sized 120×40, holding n packets (TCP and UDP in turn).
func memoryModel(t *testing.T, cfg config.Config, n int) Model {
	t.Helper()
	ch := make(chan packet.Packet, n)
	m := New(newFakeSource("test0", ""), ch, &Prefs{Config: cfg, CacheDir: t.TempDir()})
	t.Cleanup(func() { m.stopCache() })
	for i := 1; i <= n; i++ {
		ch <- makePacket(t, i, i%2 == 0)
	}
	return send(m, tea.WindowSizeMsg{Width: 120, Height: 40}, tickMsg{})
}

// TestMaxPackets checks that the max_packets setting limits the packets
// held, that the popup row steps it, dropping packets over a lower limit at
// once without upsetting the display filter, and that the change is saved.
func TestMaxPackets(t *testing.T) {
	cfg := config.Default()
	cfg.MaxPackets = 5000
	m := memoryModel(t, cfg, 3000)
	if len(m.packets) != 3000 {
		t.Fatalf("held %d, want 3000", len(m.packets))
	}
	m = setFilter(t, m, "udp")

	m = toRow(t, send(m, key("o")), optMaxPackets)
	if !strings.Contains(stripANSI(m.optionsView()), "Keep in memory: 5,000 packets") {
		t.Fatalf("popup should show the limit:\n%s", stripANSI(m.optionsView()))
	}
	m = send(m, key("left"))
	if m.maxPackets != 1000 || len(m.packets) != 1000 || m.packets[0].No != 2001 {
		t.Fatalf("← should lower the limit to 1000 and drop the oldest: limit %d, held %d", m.maxPackets, len(m.packets))
	}
	if len(m.shown) != 500 || m.packets[m.shown[0]].Transport != "UDP" {
		t.Fatalf("the filter should still show the UDP half: %d shown", len(m.shown))
	}
	if m = send(m, key("left")); m.maxPackets != 1000 {
		t.Error("the limit should stop at the smallest step")
	}
	m = send(m, key("right"), key("right"))
	if m.maxPackets != 10000 {
		t.Errorf("→ twice from 1000 should reach 10000, got %d", m.maxPackets)
	}
	if m = send(m, esc); m.prefs.Config.MaxPackets != 10000 {
		t.Errorf("the limit should be kept in the settings, got %d", m.prefs.Config.MaxPackets)
	}

	cfg.MaxPackets = 7000 // between steps
	m = memoryModel(t, cfg, 0)
	m.stepMaxPackets(1)
	if m.maxPackets != 10000 {
		t.Errorf("→ from 7000 should go to the next step, 10000, got %d", m.maxPackets)
	}
}

// TestDiskCache checks that the disk cache keeps packets dropped from
// memory, that saving writes all of them, that quitting deletes the cache,
// and that the popup switch turns it off (deleting it) and on again.
func TestDiskCache(t *testing.T) {
	cfg := config.Default()
	cfg.MaxPackets, cfg.DiskCache = 1000, true
	m := memoryModel(t, cfg, 1500)
	if m.cache == nil || len(m.packets) != 1000 || m.saveCount() != 1500 {
		t.Fatalf("cache %v, held %d, to save %d", m.cache != nil, len(m.packets), m.saveCount())
	}
	if !strings.Contains(stripANSI(m.statusLine()), "disk ") {
		t.Errorf("the status line should mention the cache: %q", stripANSI(m.statusLine()))
	}

	path := filepath.Join(t.TempDir(), "all.pcapng")
	m = send(m, key("w"))
	m.input.SetValue(path)
	next, cmd := m.Update(key("enter"))
	m = send(next.(Model), cmd())
	if !strings.Contains(lastLine(m), "saved 1500 packets") {
		t.Fatalf("saving should write every cached packet: %q", lastLine(m))
	}
	src, err := capture.OpenFile(path, "", capture.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan packet.Packet, 2000)
	src.Run(ch)
	if len(ch) != 1500 {
		t.Fatalf("the saved file holds %d packets, want 1500", len(ch))
	}

	m = toRow(t, send(m, key("o")), optDiskCache)
	cache := m.cache.Path()
	m = send(m, key(" "))
	if m.cache != nil || m.diskCache || !strings.Contains(stripANSI(m.optionsView()), "deleted, it held 1500 packets") {
		t.Fatalf("switching the cache off should delete it and say so:\n%s", stripANSI(m.optionsView()))
	}
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatal("the cache file should be gone")
	}
	m = send(m, key(" "))
	if m.cache == nil || m.saveCount() != 1000 {
		t.Fatalf("switching it on should start a cache of the 1000 held packets, got %d", m.saveCount())
	}
	cache = m.cache.Path()
	if m = send(m, esc); !m.prefs.Config.DiskCache {
		t.Error("the switch should be kept in the settings")
	}

	m = send(m, key("q"), key("d"))
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatal("quitting should delete the cache file")
	}
}

// TestThousands checks the number formatting the popup uses.
func TestThousands(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 20000: "20,000", 10_000_000: "10,000,000"} {
		if got := thousands(n); got != want {
			t.Errorf("thousands(%d) = %q, want %q", n, got, want)
		}
	}
}
