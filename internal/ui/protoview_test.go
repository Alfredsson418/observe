package ui

import (
	"strings"
	"testing"
)

// TestProtocolsTable checks the Traffic tab's table: the All row, then the
// totals per protocol (busiest first, with transports, packets, bytes and
// shares); that picking a protocol draws its chart; that enter filters the
// list to it; and that the tab then counts only what passes.
func TestProtocolsTable(t *testing.T) {
	m := toTab(t, conversationView(t, 160), modeTraffic)
	if len(m.protoNames) != 4 || m.protoNames[0] != "" || m.protoNames[1] != "TLS" {
		t.Fatalf("want All, then TLS (busiest), DNS and ARP, got %v", m.protoNames)
	}
	tls, arp := m.protos["TLS"], m.protos["ARP"]
	if tls.packets != 5 || tls.bytes != 2180 || tls.transportText() != "TCP" || arp.transportText() != "–" {
		t.Errorf("TLS %+v, ARP transports %q", tls, arp.transportText())
	}
	view := stripANSI(m.View())
	if !containsAll(view, "[Traffic]", "all traffic: bytes per second", "Protocol", "Share", "All", "TLS", "DNS", "ARP", "%") {
		t.Fatalf("the tab should list the protocols under the chart:\n%s", view)
	}

	m = send(m, key("down"))
	if tl, what := m.trafficTimeline(); what != "TLS" || tl != m.protos["TLS"].timeline || tl == nil {
		t.Fatalf("picking TLS should chart it, got %q", what)
	}
	if view := stripANSI(m.View()); !strings.Contains(view, "TLS: bytes per second") {
		t.Errorf("the summary line should say the chart is of TLS:\n%s", view)
	}
	m = send(m, key("enter"))
	if m.mode != modeNormal || m.filter.String() != `protocol "TLS"` || len(m.shown) != 5 {
		t.Fatalf("enter should show the 5 TLS packets, got filter %q and %d shown", m.filter.String(), len(m.shown))
	}
	if m = toTab(t, m, modeTraffic); len(m.protoNames) != 2 {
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

// TestClickProtocolRow checks a click on a row of the Traffic tab's table,
// which is drawn under the chart, picks that row.
func TestClickProtocolRow(t *testing.T) {
	m := toTab(t, conversationView(t, 160), modeTraffic)
	x, y := findText(t, m.View(), "DNS  ")
	if m = send(m, clickOn(x+1, y)); m.pickedProtocol() != "DNS" {
		t.Errorf("a click on DNS should pick it, got %q", m.pickedProtocol())
	}
}
