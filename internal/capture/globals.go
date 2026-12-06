// Fixed values for capturing, kept in one place. User settings live in the
// config file instead.

package capture

import "time"

// readTimeout is how long one read from a live interface waits for a
// packet. It is short so that Run notices Stop promptly on a quiet network.
const readTimeout = 250 * time.Millisecond
