package capture

import (
	"fmt"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// filterSnaplen is the largest packet a display filter is compiled to look
// into; it only needs to cover every snapshot length observe captures with.
const filterSnaplen = 262144

// DisplayFilter decides which captured packets are shown. It uses BPF syntax,
// like the capture filter, but runs on packets already held in memory, so
// changing it hides and reveals packets without discarding any. A nil
// *DisplayFilter matches everything. It is not safe for concurrent use.
type DisplayFilter struct {
	expr string
	bpf  *pcap.BPF
}

// NewDisplayFilter compiles the BPF expression expr for packets of link type
// link. It returns nil and no error when expr is empty or only spaces, which
// means "show everything", and an error if expr is not valid BPF.
func NewDisplayFilter(expr string, link layers.LinkType) (*DisplayFilter, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, nil
	}
	b, err := pcap.NewBPF(link, filterSnaplen, expr)
	if err != nil {
		return nil, fmt.Errorf("invalid filter: %w", err)
	}
	return &DisplayFilter{expr: expr, bpf: b}, nil
}

// String returns the expression f was compiled from, or "" if f is nil.
func (f *DisplayFilter) String() string {
	if f == nil {
		return ""
	}
	return f.expr
}

// Match reports whether packet p passes f. A nil f matches every packet; a
// packet with no captured bytes matches only a nil f.
func (f *DisplayFilter) Match(p Packet) bool {
	if f == nil {
		return true
	}
	if len(p.Data) == 0 {
		return false // gopacket's matcher would index an empty slice
	}
	ci := gopacket.CaptureInfo{Timestamp: p.Time, CaptureLength: len(p.Data), Length: max(p.Length, len(p.Data))}
	return f.bpf.Matches(ci, p.Data)
}
