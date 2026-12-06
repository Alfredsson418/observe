// Package filter compiles observe's filters: BPF plus "process NAME",
// "pid N" and "problem [WORDS]" (see expr.go), terms BPF can't express
// because packets don't carry them. A Filter matches packets in memory,
// and gives the plain BPF part to hand to the kernel.
package filter

import (
	"strings"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/google/gopacket/layers"
)

// Filter decides which packets pass: as a display filter, which captured
// packets are shown; as a capture filter, which are kept. It runs on
// packets already held in memory, so changing a display filter hides and
// reveals packets without discarding any. A nil *Filter matches everything. It is not safe for concurrent use.
type Filter struct {
	expr string
	root *expr
}

// New compiles the filter expr for packets of link type link.
// It returns nil and no error when expr is empty or only spaces, which means
// "show everything", and an error if expr doesn't parse or is not valid
// BPF.
func New(expr string, link layers.LinkType) (*Filter, error) {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return nil, nil
	}
	root, err := compileExpr(expr, link)
	if err != nil {
		return nil, err
	}
	return &Filter{expr: expr, root: root}, nil
}

// NeedsProcesses reports whether f filters by process, which only works on
// packets from a live capture.
func (f *Filter) NeedsProcesses() bool { return f != nil && f.root.needsProcesses() }

// String returns the expression f was compiled from, or "" if f is nil.
func (f *Filter) String() string {
	if f == nil {
		return ""
	}
	return f.expr
}

// Match reports whether packet p passes f. A nil f matches every packet; a
// packet with no captured bytes never passes a BPF term.
func (f *Filter) Match(p packet.Packet) bool {
	return f == nil || f.root.match(p)
}

// Userspace reports whether f has terms the kernel can't check, so packets
// must be matched with Match after the kernel has applied Kernel. It is
// false for a nil f.
func (f *Filter) Userspace() bool { return f != nil && f.root.userspace() }

// Kernel returns the part of f a kernel BPF filter can apply before
// Match: the plain BPF terms that every passing packet must meet, or ""
// if there are none (or f is nil).
func (f *Filter) Kernel() string {
	if f == nil {
		return ""
	}
	return f.root.kernel()
}
