package capture

import (
	"strings"
	"testing"

	"github.com/Alfredsson418/observe/internal/config"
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

// testNames returns port names for tests: the shipped default overrides
// and a services database parsed from services, in services(5) format,
// never the machine's own /etc/services.
func testNames(services string) *PortNames {
	return NewPortNames(config.Default().PortNames, strings.NewReader(services))
}

// TestServiceName checks lookups per transport, first-entry-wins, and that
// overrides beat the database for both TCP and UDP.
func TestServiceName(t *testing.T) {
	names := testNames(sampleServices)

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
		if got := names.Service(tt.port, tt.proto); got != tt.want {
			t.Errorf("Service(%d, %s) = %q, want %q", tt.port, tt.proto, got, tt.want)
		}
	}
}

// TestConversationPrefersLowerPort checks that Conversation tries the lower
// port first and falls back to the higher one.
func TestConversationPrefersLowerPort(t *testing.T) {
	names := testNames(sampleServices + "pretend   51000/tcp\n")

	if got := names.Conversation(51000, 22, "tcp"); got != "SSH" {
		t.Errorf("got %q, want SSH (lower port first)", got)
	}
	if got := names.Conversation(9999, 51000, "tcp"); got != "PRETEND" {
		t.Errorf("got %q, want PRETEND (falls back to higher port)", got)
	}
}

// TestMissingServicesFile checks that a missing services file leaves only
// the overrides, and that nil port names name nothing.
func TestMissingServicesFile(t *testing.T) {
	names := LoadPortNames(map[uint16]string{53: "DNS"}, t.TempDir()+"/does-not-exist")
	if len(names.db) != 0 {
		t.Fatalf("expected empty database, got %d entries", len(names.db))
	}
	if got := names.Service(53, "udp"); got != "DNS" {
		t.Errorf("overrides should still apply without a services file, got %q", got)
	}
	var none *PortNames
	if got := none.Conversation(53, 22, "tcp"); got != "" {
		t.Errorf("nil port names should name nothing, got %q", got)
	}
}
