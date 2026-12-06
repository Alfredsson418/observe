package oui

import "testing"

// TestMaker checks known makers, any case, a made-up address, multicast
// and addresses that aren't.
func TestMaker(t *testing.T) {
	for mac, want := range map[string]string{
		"b8:27:eb:12:34:56": "Raspberry Pi Foundation",
		"F0:18:98:AA:BB:CC": "Apple",
		"02:00:00:00:00:01": Private, // locally administered
		"ff:ff:ff:ff:ff:ff": "",      // broadcast
		"01:00:5e:00:00:fb": "",      // multicast
		"nonsense":          "",
		"b8:27:eb":          "",
	} {
		if got := Maker(mac); got != want {
			t.Errorf("Maker(%q) = %q, want %q", mac, got, want)
		}
	}
	if len(makers) < 30000 {
		t.Errorf("only %d makers loaded", len(makers))
	}
}
