// Fixed values for following the traffic, kept in one place: how much the
// trackers remember, and when a segment counts as out of order.

package analyze

import "time"

// maxHosts is how many address names a capture remembers from DNS answers
// and TLS Client Hellos; beyond it the oldest are forgotten.
const maxHosts = 50000

// maxFlows is how many TCP connection directions a capture follows to find
// problems; beyond it the oldest are forgotten.
const maxFlows = 50000

// maxUnacked is how many unacknowledged segments per connection direction
// a capture remembers to time their ACKs.
const maxUnacked = 64

// maxDNSQueries is how many unanswered DNS queries a capture remembers to
// time their answers; beyond it the oldest are forgotten.
const maxDNSQueries = 10000

// outOfOrderTime is how soon after newer data a segment with older data
// must come to count as out of order rather than a retransmission. A
// retransmission waits at least a round trip; reordering in the network
// takes much less.
const outOfOrderTime = 3 * time.Millisecond

// maxARPEntries is how many IP addresses a capture remembers the MAC
// address of from ARP; beyond it the oldest are forgotten.
const maxARPEntries = 10000

// maxTelnetSessions is how many Telnet connections a capture remembers
// having reported a clear-text login on; beyond it the oldest are
// forgotten.
const maxTelnetSessions = 1000

// maxCleartextScan is how many bytes at the start of a TCP payload are
// searched for an HTTP Basic authorization header.
const maxCleartextScan = 4096
