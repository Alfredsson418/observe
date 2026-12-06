// Fixed values for scanning, kept in one place.

package scan

// maxBanner is how many bytes a scan reads of what an open port sends
// first; the first line of them is its banner.
const maxBanner = 512

// How a trace route probes: the UDP port its probes go to (the one
// traceroute has always used, which no service listens on), the smallest
// data a probe carries and how many sizes it steps through (the size tells
// a probe from the one before it), and how many answers wait to be matched.
const (
	tracePort       = 33434
	traceMinPayload = 32
	traceSizes      = 32
	traceReplies    = 64
)
