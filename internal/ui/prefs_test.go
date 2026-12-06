package ui

import (
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/config"
	"github.com/Alfredsson418/observe/internal/packet"
)

// withPrefs returns a packet view like stoppable's, holding two packets, but
// set up with prefs instead of the defaults.
func withPrefs(t *testing.T, prefs *Prefs) Model {
	t.Helper()
	ch := make(chan packet.Packet, 10)
	m := New(newFakeSource("test0", ""), ch, prefs)
	m = send(m, tea.WindowSizeMsg{Width: 120, Height: 30})
	feed(ch, 1, 2)
	return send(m, tickMsg{})
}

// closeAndSave presses esc to close the open options popup, runs the save
// command that returns, if any, and passes its result back to the model. It
// returns the model and whether a save happened.
func closeAndSave(t *testing.T, m Model) (Model, bool) {
	t.Helper()
	next, cmd := m.Update(esc)
	m = next.(Model)
	if m.mode != modeNormal {
		t.Fatal("esc should close the options popup")
	}
	if cmd == nil {
		return m, false
	}
	return send(m, cmd()), true
}

// TestSettingsLoadedFromConfig checks that a packet view starts with the
// colours switch, class switches and colour rules from its settings.
func TestSettingsLoadedFromConfig(t *testing.T) {
	cfg := config.Default()
	cfg.Colours = false
	dns := cfg.Classes["dns"]
	dns.Enabled = false
	cfg.Classes["dns"] = dns
	cfg.Rules = []config.Rule{{Port: 22, Colour: "blue"}}

	m := withPrefs(t, &Prefs{Config: cfg})
	if !m.list.Plain || !m.list.Off[packet.ClassDNS] || m.list.Off[packet.ClassTCP] {
		t.Errorf("switches not loaded: plain=%v off=%v", m.list.Plain, m.list.Off)
	}
	if len(m.list.Rules) != 1 || m.list.Rules[0].Port != 22 || m.list.Palette[m.list.Rules[0].Colour].Name != "blue" {
		t.Errorf("colour rules not loaded: %v", m.list.Rules)
	}
}

// TestSettingsSavedOnClose checks that closing the popup after a change
// writes the settings file and says so, and that closing it without a
// change writes nothing.
func TestSettingsSavedOnClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.jsonc")
	m := withPrefs(t, &Prefs{Config: config.Default(), Path: path})

	m, saved := closeAndSave(t, send(m, key("o")))
	if saved {
		t.Fatal("closing without a change should not save")
	}

	m = typeRule(toAddRuleRow(t, send(m, key("o"))), "8080")
	m, saved = closeAndSave(t, m)
	if !saved || !strings.Contains(lastLine(m), "settings saved to") {
		t.Fatalf("closing after a change should save and say so: %q", lastLine(m))
	}
	cfg, created, err := config.Load(path, KnownIDs())
	if err != nil || created {
		t.Fatalf("created=%v err=%v", created, err)
	}
	if len(cfg.Rules) != 1 || cfg.Rules[0] != (config.Rule{Port: 8080, Colour: "red"}) {
		t.Fatalf("saved colour rules = %v", cfg.Rules)
	}

	// A new view, as after going back to setup, starts with the change.
	if again := withPrefs(t, m.prefs); len(again.list.Rules) != 1 {
		t.Fatal("a new view sharing the prefs should have the colour rule")
	}
}

// TestSettingsSaveFailure checks that a failed save is reported and the
// settings still apply for the rest of the session.
func TestSettingsSaveFailure(t *testing.T) {
	// A path below a regular file can never be created.
	path := filepath.Join(emptyPcap(t), "config.jsonc")
	prefs := &Prefs{Config: config.Default(), Path: path}
	m := withPrefs(t, prefs)

	m = send(toRow(t, send(m, key("o")), optColours), key(" ")) // switch colours off
	m, saved := closeAndSave(t, m)
	if !saved || !strings.Contains(lastLine(m), "settings not saved") {
		t.Fatalf("a failed save should be reported: %q", lastLine(m))
	}
	if prefs.Config.Colours {
		t.Fatal("the change should still be kept in the shared prefs")
	}
}

// TestSetupPassesPrefs checks that a capture started from the setup screen
// uses the setup screen's settings.
func TestSetupPassesPrefs(t *testing.T) {
	cfg := config.Default()
	cfg.Colours = false
	var opened []*fakeSource
	next, _ := press(NewSetup(testDevices, fakeOpener(&opened), &Prefs{Config: cfg}), "enter")
	m, ok := next.(Model)
	if !ok {
		t.Fatalf("enter should start a capture, got %T", next)
	}
	t.Cleanup(m.src.Stop)
	if !m.list.Plain {
		t.Fatal("the packet view should use the setup screen's settings")
	}
}
