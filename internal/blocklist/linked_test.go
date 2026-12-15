//go:build livelists

// This test downloads the blocklists docs/analysis.md links, so it needs
// the network and only runs with the livelists build tag:
//
//	go test -tags livelists -run TestLinkedLists ./internal/blocklist
//
// CI runs it every week (.github/workflows/blocklists.yml).

package blocklist

import (
	"bytes"
	"io"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// linkedDoc is the document whose Blocklists table the test checks.
const linkedDoc = "../../docs/analysis.md"

// maxListSize is the most bytes the test downloads of one list.
const maxListSize = 64 << 20

// maxSkippedShare is the largest share of a list's lines that may be
// skipped as not understood before the test calls its format unsupported.
const maxSkippedShare = 0.01

// localAddrs are addresses on every local network; a list that has them
// would match ordinary local traffic.
var localAddrs = []string{"10.0.0.1", "172.16.0.1", "192.168.1.1", "127.0.0.1", "169.254.1.1",
	"255.255.255.255", "224.0.0.251", "::1", "fe80::1", "fd00::1"}

// tableLink matches a row of the Blocklists table: "| [Name](https://...) |".
var tableLink = regexp.MustCompile(`^\| \[([^\]]+)\]\((https://[^)]+)\) \|`)

// linkedLists returns the name and URL of every list in the Blocklists
// section's table of doc, in order. It fails test t if doc can't be read
// or links none.
func linkedLists(t *testing.T, doc string) [][2]string {
	t.Helper()
	data, err := os.ReadFile(doc)
	if err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(data), "\n## Blocklists\n")
	section, _, _ = strings.Cut(section, "\n## ")
	var lists [][2]string
	for _, line := range strings.Split(section, "\n") {
		if m := tableLink.FindStringSubmatch(line); m != nil {
			lists = append(lists, [2]string{m[1], m[2]})
		}
	}
	if len(lists) == 0 {
		t.Fatalf("%s links no blocklists in its Blocklists table", doc)
	}
	return lists
}

// TestLinkedLists downloads every list docs/analysis.md links and checks
// that it loads: it answers 200, adds entries, skips at most
// maxSkippedShare of its lines, and lists no local addresses.
func TestLinkedLists(t *testing.T) {
	client := &http.Client{Timeout: 2 * time.Minute}
	for _, l := range linkedLists(t, linkedDoc) {
		name, url := l[0], l[1]
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			resp, err := client.Get(url)
			if err != nil {
				t.Fatalf("download %s: %v", url, err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s answered %s: update or remove the link in docs/analysis.md", url, resp.Status)
			}
			data, err := io.ReadAll(io.LimitReader(resp.Body, maxListSize))
			if err != nil {
				t.Fatalf("read %s: %v", url, err)
			}
			lines := bytes.Count(data, []byte("\n")) + 1
			lists := New()
			bad, first, err := lists.Add(name, bytes.NewReader(data))
			switch {
			case err != nil:
				t.Fatalf("parse: %v", err)
			case lists.Len() == 0:
				t.Fatalf("no entries in %d lines; first skipped %s", lines, first)
			case float64(bad) > maxSkippedShare*float64(lines):
				t.Errorf("skipped %d of %d lines, first %s: has the format changed?", bad, lines, first)
			}
			for _, a := range localAddrs {
				if _, ok := lists.Addr(netip.MustParseAddr(a)); ok {
					t.Errorf("lists local address %s: every local packet would match", a)
				}
			}
			t.Logf("%d entries from %d lines, %d skipped", lists.Len(), lines, bad)
		})
	}
}
