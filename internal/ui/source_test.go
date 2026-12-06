package ui

import (
	"net"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Alfredsson418/observe/internal/packet"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/google/gopacket/layers"
)

// fakeSource is a Source for tests: it produces no packets of its own
// (tests feed the channel directly) and records Stop calls.
type fakeSource struct {
	name, filter string
	file         bool
	procs        bool
	nets         []*net.IPNet
	mac          net.HardwareAddr
	written      [][]byte // frames WritePacket was given
	mu           sync.Mutex
	err          error

	once  sync.Once
	done  chan struct{}
	stops int
}

// newFakeSource returns a fake live capture on the interface named name
// with capture filter filter.
func newFakeSource(name, filter string) *fakeSource {
	return &fakeSource{name: name, filter: filter, done: make(chan struct{})}
}

// Run waits until Stop is called, then closes out.
func (f *fakeSource) Run(out chan<- packet.Packet) {
	<-f.done
	close(out)
}

// Stop counts the call and lets Run finish; it is safe to call repeatedly.
func (f *fakeSource) Stop() {
	f.stops++
	f.once.Do(func() { close(f.done) })
}

// Err returns the error the test set, or nil.
func (f *fakeSource) Err() error { return f.err }

// LinkType returns Ethernet, which the test packets use.
func (f *fakeSource) LinkType() layers.LinkType { return layers.LinkTypeEthernet }

// Name returns the interface name or file path the test set.
func (f *fakeSource) Name() string { return f.name }

// Filter returns the capture filter the test set.
func (f *fakeSource) Filter() string { return f.filter }

// IsFile reports whether the test made it a file source.
func (f *fakeSource) IsFile() bool { return f.file }

// HasProcesses reports whether the test said packets carry processes.
func (f *fakeSource) HasProcesses() bool { return f.procs }

// Networks returns the interface address ranges the test set, nil if none.
func (f *fakeSource) Networks() []*net.IPNet { return f.nets }

// HardwareAddr returns the MAC address the test set, nil if none.
func (f *fakeSource) HardwareAddr() net.HardwareAddr { return f.mac }

// WritePacket records frame data instead of sending it.
func (f *fakeSource) WritePacket(data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.written = append(f.written, data)
	return nil
}

// sent returns the frames WritePacket was given so far.
func (f *fakeSource) sent() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.written)
}

// fakeOpener returns an Opener that opens fake live captures, recording each
// one in *opened.
func fakeOpener(opened *[]*fakeSource) Opener {
	return func(iface, filter string) (Source, error) {
		src := newFakeSource(iface, filter)
		*opened = append(*opened, src)
		return src, nil
	}
}

// TestLeavingStopsTheSource checks that quitting and going back both stop
// the capture, and that the title shows what the source says about itself.
func TestLeavingStopsTheSource(t *testing.T) {
	src := newFakeSource("en7", "tcp port 22")
	m := send(New(src, make(chan packet.Packet), nil), tea.WindowSizeMsg{Width: 120, Height: 30})
	if title := m.View(); !containsAll(title, "interface en7", "tcp port 22") {
		t.Fatalf("title should describe the source:\n%s", title)
	}
	if _, cmd := m.Update(key("q")); !isQuit(cmd) || src.stops == 0 {
		t.Fatalf("q should quit and stop the source (stops=%d)", src.stops)
	}

	src = newFakeSource("en7", "")
	m = New(src, make(chan packet.Packet), nil)
	m.back = func() tea.Model { return NewSetup(testDevices, nil, nil) }
	if next, _ := m.Update(key("b")); src.stops == 0 {
		t.Fatalf("b should stop the source, got %T with stops=%d", next, src.stops)
	}
}

// containsAll reports whether s contains every one of parts.
func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}
