package analyze

import (
	"fmt"
	"time"

	"github.com/Alfredsson418/observe/internal/packet"
)

// DNSTracker matches DNS responses to their queries, by client, server and
// transaction id, to time the answers. It remembers at most maxDNSQueries
// unanswered queries, forgetting the oldest first. A capture's Run owns
// it; it is not safe for concurrent use.
type DNSTracker struct {
	asked map[string]time.Time // query key → when it was first sent
	order []string             // keys, oldest first, for forgetting
}

// NewDNSTracker returns a tracker that has seen no queries.
func NewDNSTracker() *DNSTracker { return &DNSTracker{asked: map[string]time.Time{}} }

// Check records p if it is a DNS query, or times it if it is the response
// to one seen earlier: it sets p.DNS.Delay and Answered and adds the time
// to p.Info, as "(12.3 ms)". A query sent again keeps the time of the
// first, so the delay is what the program waited. Other packets, and
// responses to queries not seen, are left alone. It returns nothing.
func (t *DNSTracker) Check(p *packet.Packet) {
	if p.DNS == nil {
		return
	}
	if !p.DNS.Response {
		k := fmt.Sprintf("%s %s %d", p.Src, p.Dst, p.DNS.ID)
		if _, seen := t.asked[k]; seen {
			return
		}
		if len(t.order) >= maxDNSQueries {
			delete(t.asked, t.order[0])
			t.order = t.order[1:]
		}
		t.asked[k] = p.Time
		t.order = append(t.order, k)
		return
	}
	k := fmt.Sprintf("%s %s %d", p.Dst, p.Src, p.DNS.ID)
	sent, ok := t.asked[k]
	if !ok {
		return
	}
	delete(t.asked, k) // its key stays in order until it ages out; that's harmless
	p.DNS.Delay, p.DNS.Answered = max(p.Time.Sub(sent), 0), true
	p.Info += fmt.Sprintf(" (%s)", packet.Millis(p.DNS.Delay))
}
