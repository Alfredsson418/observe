package widget

import "testing"

// TestFitHelp checks that FitHelp drops the least important hints first,
// keeps the order of the rest, and never drops priority-0 hints.
func TestFitHelp(t *testing.T) {
	items := []HelpItem{{"q quit", 0}, {"aaa", 2}, {"bbb", 1}, {"ccc", 2}}
	if got := FitHelp(items, 0); got != "q quit · aaa · bbb · ccc" {
		t.Errorf("no limit: %q", got)
	}
	if got := FitHelp(items, 18); got != "q quit · aaa · bbb" {
		t.Errorf("width 18: %q", got)
	}
	if got := FitHelp(items, 3); got != "q quit" {
		t.Errorf("width 3: %q", got)
	}
}
