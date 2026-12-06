package capture

import (
	"strings"
	"testing"
)

const sampleServices = `
# comment line
ssh          22/tcp                 # The Secure Shell
ssh          22/udp
domain       53/udp     nameserver  # overridden
http         80/tcp     www www-http
www-alt      80/tcp                 # duplicate: first entry wins
bootps       67/udp
snmp         161/udp
garbage      notaport/tcp
short
`

// useServices replaces the services database with one parsed from text, in
// services(5) format, until test t ends. The machine's own /etc/services is
// never loaded over it.
func useServices(t *testing.T, text string) {
	t.Helper()
	servicesOnce.Do(func() {}) // make sure the real file is never loaded over ours
	old := services
	services = parseServices(strings.NewReader(text))
	t.Cleanup(func() { services = old })
}

// TestServiceName checks lookups per transport, first-entry-wins, and that
// Overrides beat the database for both TCP and UDP.
func TestServiceName(t *testing.T) {
	useServices(t, sampleServices)

	tests := []struct {
		port  uint16
		proto string
		want  string
	}{
		{22, "tcp", "SSH"},
		{80, "tcp", "HTTP"},  // first entry wins over www-alt
		{80, "udp", ""},      // only listed for tcp
		{161, "udp", "SNMP"}, //
		{161, "tcp", ""},
		{53, "udp", "DNS"},  // override beats "domain"
		{53, "tcp", "DNS"},  // overrides apply to both transports
		{67, "udp", "DHCP"}, // override beats "bootps"
		{443, "tcp", "TLS"}, // override only, not in the file
		{9999, "tcp", ""},
	}
	for _, tt := range tests {
		if got := serviceName(tt.port, tt.proto); got != tt.want {
			t.Errorf("serviceName(%d, %s) = %q, want %q", tt.port, tt.proto, got, tt.want)
		}
	}
}

// TestPortNamePrefersLowerPort checks that portName tries the lower port
// first and falls back to the higher one.
func TestPortNamePrefersLowerPort(t *testing.T) {
	useServices(t, sampleServices+"pretend   51000/tcp\n")

	if got := portName(51000, 22, "tcp"); got != "SSH" {
		t.Errorf("got %q, want SSH (lower port first)", got)
	}
	if got := portName(9999, 51000, "tcp"); got != "PRETEND" {
		t.Errorf("got %q, want PRETEND (falls back to higher port)", got)
	}
}

// TestMissingServicesFile checks that a missing services file leaves an
// empty database and that Overrides still apply.
func TestMissingServicesFile(t *testing.T) {
	old, oldPath := services, ServicesPath
	t.Cleanup(func() { services, ServicesPath = old, oldPath })

	ServicesPath = t.TempDir() + "/does-not-exist"
	loadServices()
	if len(services) != 0 {
		t.Fatalf("expected empty database, got %d entries", len(services))
	}
	if got := serviceName(53, "udp"); got != "DNS" {
		t.Errorf("overrides should still apply without a services file, got %q", got)
	}
}
