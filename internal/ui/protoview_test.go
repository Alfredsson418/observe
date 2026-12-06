package ui

import (
	"strings"
	"testing"
)

// TestProtocolsView checks the totals per protocol (busiest first, with
// transports, packets, bytes and shares), that enter filters the list to
// the highlighted protocol, and that the tab then counts only what passes.
func TestProtocolsView(t *testing.T) {
	m := toTab(t, conversationView(t, 160), modeProtocols)
	if len(m.protoNames) != 3 || m.protoNames[0] != "TLS" {
		t.Fatalf("want TLS (busiest), then DNS and ARP, got %v", m.protoNames)
	}
	tls, arp := m.protos["TLS"], m.protos["ARP"]
	if tls.packets != 5 || tls.bytes != 2180 || tls.transportText() != "TCP" || arp.transportText() != "–" {
		t.Errorf("TLS %+v, ARP transports %q", tls, arp.transportText())
	}
	view := stripANSI(m.View())
	if !containsAll(view, "[Protocols]", "Protocol", "Share", "TLS", "DNS", "ARP", "%") {
		t.Fatalf("the tab should list the protocols:\n%s", view)
	}

	m = send(m, key("enter"))
	if m.mode != modeNormal || m.filter.String() != `protocol "TLS"` || len(m.shown) != 5 {
		t.Fatalf("enter should show the 5 TLS packets, got filter %q and %d shown", m.filter.String(), len(m.shown))
	}
	if m = toTab(t, m, modeProtocols); len(m.protoNames) != 1 {
		t.Errorf("with the filter set, only TLS should be counted, got %v", m.protoNames)
	}
}

// TestShareText checks the share bar: full cells, a partial last cell and
// the percentage, and nothing when there is no traffic at all.
func TestShareText(t *testing.T) {
	if got := shareText(1, 1); got != strings.Repeat("█", shareBarCells)+" 100.0%" {
		t.Errorf("all: %q", got)
	}
	if got := shareText(35, 100); !strings.HasPrefix(got, "███▌") || !strings.HasSuffix(got, " 35.0%") {
		t.Errorf("35%%: %q", got)
	}
	if shareText(0, 0) != "" {
		t.Error("no traffic should give no share")
	}
}
