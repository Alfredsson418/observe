// Fixed values for finding processes, kept in one place.

package procs

import "time"

// RefreshInterval is how often a Watcher asks lsof for the open sockets.
// Shorter catches more short-lived connections but costs more CPU.
const RefreshInterval = time.Second
