package capture

import (
	"strings"

	"github.com/google/gopacket/layers"
)

// DisplayFilter decides which captured packets are shown. It uses the same
// syntax as the capture filter, BPF plus "process NAME" and "pid N" (see
// expr.go), but runs on packets already held in memory, so changing it hides
// and reveals packets without discarding any. A nil *DisplayFilter matches
// everything. It is not safe for concurrent use.
type DisplayFilter struct {
	expr string
	root *expr
}

// NewDisplayFilter compiles the filter expr for packets of link type link.
// It returns nil and no error when expr is empty or only spaces, which means
// "show everything", and an error if expr doesn't parse or is not valid
// BPF.
func NewDisplayFilter(expr string, link layers.LinkType) (*DisplayFilter, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, nil
	}
	root, err := compileExpr(expr, link)
	if err != nil {
		return nil, err
	}
	return &DisplayFilter{expr: expr, root: root}, nil
}

// NeedsProcesses reports whether f filters by process, which only works on
// packets from a live capture.
func (f *DisplayFilter) NeedsProcesses() bool { return f != nil && f.root.needsProcesses() }

// String returns the expression f was compiled from, or "" if f is nil.
func (f *DisplayFilter) String() string {
	if f == nil {
		return ""
	}
	return f.expr
}

// Match reports whether packet p passes f. A nil f matches every packet; a
// packet with no captured bytes never passes a BPF term.
func (f *DisplayFilter) Match(p Packet) bool {
	return f == nil || f.root.match(p)
}
