package blocklist

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alfredsson418/observe/internal/packet"
)

// sample is a list in every format Add reads, with two lines it doesn't.
const sample = `# a comment
! an adblock comment
203.0.113.7
198.51.100.0/24 ; SBL123 (Spamhaus DROP)
; a Spamhaus comment
2001:db8::/32
192.0.2.55	7
bad.example
*.wild.example
0.0.0.0 ads.example tracker.example  # hosts format
127.0.0.1 localhost
255.255.255.255 broadcasthost
||adblock.example^
||adblock-opts.example^$important
||nocaret.example
||blocked.example^
@@||good.blocked.example^|
||example.com/path^
||ads*.example^
not a line
`

// sampleLists returns sample loaded as list "test".
func sampleLists(t *testing.T) *Lists {
	t.Helper()
	l := New()
	bad, first, err := l.Add("test", strings.NewReader(sample))
	if err != nil || bad != 3 || first != `line 18: "||example.com/path^"` {
		t.Fatalf("bad %d, first %q, err %v", bad, first, err)
	}
	return l
}

// TestLookups checks names (subdomains too, any case, a trailing dot),
// addresses and networks of both families, and what isn't listed.
func TestLookups(t *testing.T) {
	l := sampleLists(t)
	for _, name := range []string{"bad.example", "x.y.BAD.example.", "wild.example", "a.wild.example",
		"ads.example", "tracker.example", "adblock.example", "adblock-opts.example", "nocaret.example",
		"blocked.example", "other.blocked.example"} {
		if list, ok := l.Domain(name); !ok || list != "test" {
			t.Errorf("%q not found", name)
		}
	}
	for _, name := range []string{"example", "good.example", "localhost", "notbad.example", "",
		"good.blocked.example", "x.good.blocked.example"} {
		if _, ok := l.Domain(name); ok {
			t.Errorf("%q found", name)
		}
	}
	for addr, want := range map[string]bool{
		"203.0.113.7": true, "::ffff:203.0.113.7": true, "198.51.100.200": true, "2001:db8:1::5": true,
		"192.0.2.55": true, "203.0.113.8": false, "255.255.255.255": false, "198.51.101.1": false, "2001:db9::1": false, "0.0.0.0": false,
	} {
		if _, ok := l.Addr(netip.MustParseAddr(addr)); ok != want {
			t.Errorf("%s: listed %v", addr, ok)
		}
	}
	var none *Lists
	if _, ok := none.Domain("bad.example"); ok || none.Len() != 0 {
		t.Error("nil lists should list nothing")
	}
}

// TestExceptionsStayInTheirList checks that an adblock exception only
// stops matches of its own list.
func TestExceptionsStayInTheirList(t *testing.T) {
	l := New()
	l.Add("ads", strings.NewReader("||cdn.example^\n@@||ok.cdn.example^\n"))
	l.Add("malware", strings.NewReader("ok.cdn.example\n"))
	if list, _ := l.Domain("ok.cdn.example"); list != "malware" {
		t.Errorf("ok.cdn.example on %q, want malware", list)
	}
	if list, _ := l.Domain("x.cdn.example"); list != "ads" {
		t.Errorf("x.cdn.example on %q, want ads", list)
	}
}

// TestFirstListWins checks that a host on two lists belongs to the first.
func TestFirstListWins(t *testing.T) {
	l := New()
	l.Add("one", strings.NewReader("bad.example\n10.0.0.1\n"))
	l.Add("two", strings.NewReader("bad.example\n10.0.0.1\n"))
	if list, _ := l.Domain("bad.example"); list != "one" {
		t.Errorf("domain on %q", list)
	}
	if list, _ := l.Addr(netip.MustParseAddr("10.0.0.1")); list != "one" {
		t.Errorf("address on %q", list)
	}
}

// TestCheck checks what Check looks at: the name a DNS query asks for,
// TLS SNI, the addresses, learned names and DNS answers; and that it tags
// the packet and its Info, or leaves it alone.
func TestCheck(t *testing.T) {
	l := sampleLists(t)
	good, bad := net.ParseIP("192.0.2.1"), net.ParseIP("203.0.113.7")
	tests := []struct {
		what     string
		p        packet.Packet
		src, dst net.IP
		host     string
	}{
		{"query", packet.Packet{DNS: &packet.DNSInfo{Name: "www.bad.example"}}, good, good, "www.bad.example"},
		{"sni", packet.Packet{ServerName: "ads.example"}, good, good, "ads.example"},
		{"address", packet.Packet{}, good, bad, "203.0.113.7"},
		{"learned name", packet.Packet{DstHost: "cdn.wild.example"}, good, good, "cdn.wild.example"},
		{"answer", packet.Packet{DNS: &packet.DNSInfo{Name: "fine.example", Addrs: []string{"198.51.100.9"}}}, good, good, "198.51.100.9"},
		{"alias", packet.Packet{DNS: &packet.DNSInfo{Name: "fine.example", CNAMEs: []string{"bad.example."}}}, good, good, "bad.example"},
		{"query before address", packet.Packet{DNS: &packet.DNSInfo{Name: "ads.example"}}, bad, good, "ads.example"},
		{"nothing", packet.Packet{SrcHost: "fine.example"}, good, good, ""},
		{"no addresses", packet.Packet{}, nil, nil, ""},
	}
	for _, tt := range tests {
		p := tt.p
		p.Info = "info"
		l.Check(&p, tt.src, tt.dst)
		switch {
		case tt.host == "" && (p.Listed != "" || p.Info != "info"):
			t.Errorf("%s: tagged %q %q", tt.what, p.Listed, p.Info)
		case tt.host != "" && (p.Listed != "test" || p.ListedHost != tt.host || p.Info != "[Blocklist test: "+tt.host+"] info"):
			t.Errorf("%s: got %q %q %q, want host %q", tt.what, p.Listed, p.ListedHost, p.Info, tt.host)
		}
	}
}

// TestLoad checks loading files: the warning for skipped lines names the
// list, and a missing file is an error naming it.
func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "malware.txt")
	if err := os.WriteFile(path, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	l, stats, err := Load([]File{{Name: "malware", Path: path}, {Name: "again", Path: path}})
	if err != nil || l.Len() == 0 {
		t.Fatalf("len %d, err %v", l.Len(), err)
	}
	if len(stats) != 2 || stats[0].Entries != l.Len() || stats[1].Entries != 0 ||
		!strings.Contains(stats[0].Warning(), "blocklist malware: skipped 3 lines") {
		t.Errorf("stats %+v", stats)
	}
	if (Stat{Name: "clean"}).Warning() != "" {
		t.Error("a list with nothing skipped needs no warning")
	}
	_, _, err = Load([]File{{Name: "gone", Path: filepath.Join(dir, "gone.txt")}})
	if err == nil || !strings.Contains(err.Error(), "blocklist gone") {
		t.Errorf("missing file: %v", err)
	}
}
