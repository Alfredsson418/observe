package packet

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

// NewDNSInfo returns the DNSInfo for DNS message d, without Delay, which
// analyze.DNSTracker fills in.
func NewDNSInfo(d *layers.DNS) *DNSInfo {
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

// Millis formats d in milliseconds with one decimal, e.g. "12.3 ms".
func Millis(d time.Duration) string {
	return fmt.Sprintf("%.1f ms", float64(d)/float64(time.Millisecond))
}
