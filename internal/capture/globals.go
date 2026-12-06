// Fixed values for capturing and decoding, kept in one place. User settings
// live in the config file instead; these are limits and system paths that
// users don't need to change.

package capture

import "time"

// DefaultSnaplen is the most bytes kept per packet unless the user asks
// otherwise (-s): enough for any normal frame.
const DefaultSnaplen = 65535

// readTimeout is how long one read from a live interface waits for a
// packet. It is short so that Run notices Stop promptly on a quiet network.
const readTimeout = 250 * time.Millisecond

// filterSnaplen is the largest packet a display filter is compiled to look
// into; it only needs to cover every snapshot length observe captures with.
const filterSnaplen = 262144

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

// cacheDirName is the folder in the system's temporary directory where
// disk caches go (see DefaultCacheDir).
const cacheDirName = "observe"

// cacheQueue is how many batches of packets a disk cache queues for
// writing; if the disk falls this far behind, the cache stops (see
// Cache.Add) rather than hold up the screen.
const cacheQueue = 256

// cacheBuffer is the size of a disk cache's write buffer in bytes.
const cacheBuffer = 1 << 20

// outOfOrderTime is how soon after newer data a segment with older data
// must come to count as out of order rather than a retransmission. A
// retransmission waits at least a round trip; reordering in the network
// takes much less.
const outOfOrderTime = 3 * time.Millisecond

// ServicesPath is the usual place of the services database, services(5),
// which names ports.
const ServicesPath = "/etc/services"
