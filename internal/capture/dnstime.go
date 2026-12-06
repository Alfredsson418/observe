package capture

import (
	"fmt"
	"time"

	"github.com/google/gopacket/layers"
)

// DNSInfo is what a DNS message asks and answers, for the DNS view.
type DNSInfo struct {
	ID       uint16
	Response bool
	Name     string        // the first question's name; "" if there is none
	Type     string        // its record type, e.g. "A" or "AAAA"
	Addrs    []string      // the addresses answered (A and AAAA records)
	CNAMEs   []string      // the aliases answered (CNAME targets)
	Rcode    string        // the response code, e.g. "NOERROR" or "NXDOMAIN"; "" for queries
	Delay    time.Duration // responses: time since the query was seen; 0 if it wasn't
	Answered bool          // responses: Delay is known
}

// newDNSInfo returns the DNSInfo for DNS message d, without Delay, which
// dnsTracker fills in.
func newDNSInfo(d *layers.DNS) *DNSInfo {
	info := &DNSInfo{ID: d.ID, Response: d.QR}
	if len(d.Questions) > 0 {
		info.Name, info.Type = string(d.Questions[0].Name), d.Questions[0].Type.String()
	}
	for _, a := range d.Answers {
		switch {
		case a.IP != nil && (a.Type == layers.DNSTypeA || a.Type == layers.DNSTypeAAAA):
			info.Addrs = append(info.Addrs, a.IP.String())
		case len(a.CNAME) > 0:
			info.CNAMEs = append(info.CNAMEs, string(a.CNAME))
		}
	}
	if d.QR {
		info.Rcode = rcodeName(d.ResponseCode)
	}
	return info
}

// rcodeName returns the usual short name of DNS response code c, as dig
// shows it, e.g. "NXDOMAIN", or "RCODE" and its number for rare ones.
func rcodeName(c layers.DNSResponseCode) string {
	switch c {
	case layers.DNSResponseCodeNoErr:
		return "NOERROR"
	case layers.DNSResponseCodeFormErr:
		return "FORMERR"
	case layers.DNSResponseCodeServFail:
		return "SERVFAIL"
	case layers.DNSResponseCodeNXDomain:
		return "NXDOMAIN"
	case layers.DNSResponseCodeNotImp:
		return "NOTIMP"
	case layers.DNSResponseCodeRefused:
		return "REFUSED"
	}
	return fmt.Sprintf("RCODE%d", c)
}

// dnsTracker matches DNS responses to their queries, by client, server and
// transaction id, to time the answers. It remembers at most maxDNSQueries
// unanswered queries, forgetting the oldest first. Run owns it; it is not
// safe for concurrent use.
type dnsTracker struct {
	asked map[string]time.Time // query key → when it was first sent
	order []string             // keys, oldest first, for forgetting
}

// newDNSTracker returns a tracker that has seen no queries.
func newDNSTracker() *dnsTracker { return &dnsTracker{asked: map[string]time.Time{}} }

// check records p if it is a DNS query, or times it if it is the response
// to one seen earlier: it sets p.DNS.Delay and Answered and adds the time
// to p.Info, as "(12.3 ms)". A query sent again keeps the time of the
// first, so the delay is what the program waited. Other packets, and
// responses to queries not seen, are left alone. It returns nothing.
func (t *dnsTracker) check(p *Packet) {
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
	p.Info += fmt.Sprintf(" (%s)", millis(p.DNS.Delay))
}

// millis formats d in milliseconds with one decimal, e.g. "12.3 ms".
func millis(d time.Duration) string {
	return fmt.Sprintf("%.1f ms", float64(d)/float64(time.Millisecond))
}
