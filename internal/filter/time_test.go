package filter

import (
	"strings"
	"testing"
	"time"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/packet/packettest"
	"github.com/google/gopacket/layers"
)

// TestParseTime checks each way of writing a time, measured from a
// capture that started at 23:59:30 local time.
func TestParseTime(t *testing.T) {
	start := time.Date(2024, 5, 1, 23, 59, 30, 0, time.Local)
	for in, want := range map[string]time.Time{
		"14:03":               time.Date(2024, 5, 1, 14, 3, 0, 0, time.Local),
		"14:03:20":            time.Date(2024, 5, 1, 14, 3, 20, 0, time.Local),
		"14:03:20.25":         time.Date(2024, 5, 1, 14, 3, 20, 250_000_000, time.Local),
		"+90s":                start.Add(90 * time.Second),
		"+1h30m":              start.Add(90 * time.Minute),
		"2024-05-02 00:00:10": time.Date(2024, 5, 2, 0, 0, 10, 0, time.Local),
		"2024-05-02T00:01":    time.Date(2024, 5, 2, 0, 1, 0, 0, time.Local),
		"2024-05-02":          time.Date(2024, 5, 2, 0, 0, 0, 0, time.Local),
	} {
		got, err := ParseTime(in, start)
		if err != nil || !got.Equal(want) {
			t.Errorf("%q: got %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "noon", "+-5s", "+5", "25:00", "2024-13-01"} {
		if _, err := ParseTime(bad, start); err == nil || !strings.Contains(err.Error(), "14:03:20") {
			t.Errorf("%q: got %v, want an error saying which times work", bad, err)
		}
	}
}

// TestTimeFilters checks after and before, alone, mixed with BPF and with
// times measured from the start that SetStart gives or, without it, from
// the first packet matched; and that they run in userspace only.
func TestTimeFilters(t *testing.T) {
	tcp, _ := packettest.Sample(t)
	start := time.Date(2024, 5, 1, 14, 0, 0, 0, time.Local)
	at := func(d time.Duration) packet.Packet {
		p := tcp
		p.Time = start.Add(d)
		return p
	}
	f, err := New("after 14:03 and before +5m and tcp", layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	if !f.Userspace() || f.Kernel() != "(tcp)" {
		t.Errorf("userspace %v, kernel %q", f.Userspace(), f.Kernel())
	}
	f.SetStart(start)
	for d, want := range map[time.Duration]bool{
		2 * time.Minute: false, 3 * time.Minute: true, 4 * time.Minute: true, 5 * time.Minute: false,
	} {
		if f.Match(at(d)) != want {
			t.Errorf("at +%v: got %v", d, !want)
		}
	}

	lazy, _ := New("before +1m", layers.LinkTypeEthernet)
	if !lazy.Match(at(time.Hour)) || !lazy.Match(at(time.Hour+59*time.Second)) || lazy.Match(at(time.Hour+time.Minute)) {
		t.Error("without SetStart, the first packet should be the start")
	}

	for _, bad := range []string{"after", "before tomorrow", "after 14:03 and"} {
		if _, err := New(bad, layers.LinkTypeEthernet); err == nil {
			t.Errorf("%q should not compile", bad)
		}
	}
}
