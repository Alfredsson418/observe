package ui

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"

	"github.com/Alfredsson418/observe/internal/capture"
)

// testDevices is a small interface list where en0, the only one with a
// routable IPv4 address, should be picked by default.
var testDevices = []capture.Device{
	{Name: "utun0", Addresses: []string{"fe80::1"}},
	{Name: "en0", Addresses: []string{"192.168.1.2"}},
	{Name: "lo0", Addresses: []string{"127.0.0.1"}, Loopback: true},
}

// press passes key presses for each of keys to model m in order, as the
// running program would, and returns the resulting model and the command
// from the last key.
func press(m tea.Model, keys ...string) (tea.Model, tea.Cmd) {
	var cmd tea.Cmd
	for _, k := range keys {
		m, cmd = m.Update(key(k))
	}
	return m, cmd
}

// typeText returns one key press per character of s, for press.
func typeText(s string) []string {
	return strings.Split(s, "")
}

// emptyPcap writes a pcap file with a header and no packets into test t's
// temporary directory and returns its path.
func emptyPcap(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "empty.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := pcapgo.NewWriter(f).WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestSetupNavigation checks the default selection and that moving through
// the list stops at both ends.
func TestSetupNavigation(t *testing.T) {
	var m tea.Model = NewSetup(testDevices, nil, nil)
	m, _ = m.Update(tea.WindowSizeMsg{Width: 80, Height: 20})
	if c := m.(Setup).cursor; c != 1 {
		t.Fatalf("default cursor = %d, want 1 (en0)", c)
	}
	m, _ = press(m, "j", "j", "j")
	if c := m.(Setup).cursor; c != 2 {
		t.Fatalf("cursor after moving down = %d, want 2", c)
	}
	m, _ = press(m, "k", "k", "k")
	if c := m.(Setup).cursor; c != 0 {
		t.Fatalf("cursor after moving up = %d, want 0", c)
	}
	if v := m.View(); !strings.Contains(v, "(1/3)") || !strings.Contains(v, "utun0") {
		t.Fatalf("view missing position or devices:\n%s", v)
	}
}

// TestSetupScrollsLongList checks that a list taller than the screen scrolls
// to keep the highlighted device visible.
func TestSetupScrollsLongList(t *testing.T) {
	var devs []capture.Device
	for _, n := range typeText("abcdefghijklmnopqrst") {
		devs = append(devs, capture.Device{Name: "if-" + n})
	}
	var m tea.Model = NewSetup(devs, nil, nil)
	m, _ = m.Update(tea.WindowSizeMsg{Width: 80, Height: 10})
	m, _ = press(m, "G")
	v := m.View()
	if !strings.Contains(v, "if-t") || strings.Contains(v, "if-a ") {
		t.Fatalf("expected the end of the list on screen:\n%s", v)
	}
}

// TestSetupFilterEditing checks that typing in the filter field doesn't
// trigger list keys, and that the opener gets the chosen device and the
// trimmed filter. A failing opener leaves the setup screen showing the error.
func TestSetupFilterEditing(t *testing.T) {
	var gotIface, gotFilter string
	open := func(iface, filter string) (*capture.Source, error) {
		gotIface, gotFilter = iface, filter
		return nil, errors.New("permission denied")
	}
	var m tea.Model = NewSetup(testDevices, open, nil)
	m, _ = m.Update(tea.WindowSizeMsg{Width: 80, Height: 20})

	m, _ = press(m, "/")
	m, cmd := press(m, typeText(" tcp port 443 or q ")...)
	if cmd != nil {
		if _, quit := cmd().(tea.QuitMsg); quit {
			t.Fatal("typing q in the filter quit the app")
		}
	}
	m, _ = press(m, "enter")

	s, ok := m.(Setup)
	if !ok {
		t.Fatalf("after a failed open, model is %T, want Setup", m)
	}
	if gotIface != "en0" || gotFilter != "tcp port 443 or q" {
		t.Fatalf("opener got (%q, %q)", gotIface, gotFilter)
	}
	if !strings.Contains(s.View(), "permission denied") {
		t.Fatalf("error not shown:\n%s", s.View())
	}
	m, _ = press(m, "tab", "j")
	if m.(Setup).err != "" || m.(Setup).cursor != 2 {
		t.Fatal("tab should return to the list, and a key should clear the error")
	}
}

// TestSetupStartsCapture checks that a successful open switches to the
// packet view, already sized to the terminal.
func TestSetupStartsCapture(t *testing.T) {
	path := emptyPcap(t)
	open := func(_, filter string) (*capture.Source, error) { return capture.OpenFile(path, filter) }

	var m tea.Model = NewSetup(testDevices, open, nil)
	m, _ = m.Update(tea.WindowSizeMsg{Width: 100, Height: 24})
	m, cmd := press(m, "enter")

	pv, ok := m.(Model)
	if !ok {
		t.Fatalf("after starting, model is %T, want Model", m)
	}
	if cmd == nil {
		t.Fatal("packet view should return its tick command")
	}
	if pv.width != 100 || pv.src.Interface != path || !strings.Contains(pv.View(), "file empty.pcap") {
		t.Fatalf("packet view not sized or not showing the source:\n%s", pv.View())
	}
	pv.src.Stop()
}

// TestSetupQuit checks that q quits from the list.
func TestSetupQuit(t *testing.T) {
	_, cmd := press(NewSetup(testDevices, nil, nil), "q")
	if cmd == nil {
		t.Fatal("q returned no command")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatal("q should quit")
	}
}
