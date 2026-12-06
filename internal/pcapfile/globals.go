// Fixed values for writing capture files, kept in one place.

package pcapfile

// cacheDirName is the folder in the system's temporary directory where
// disk caches go (see DefaultCacheDir).
const cacheDirName = "observe"

// cacheQueue is how many batches of packets a disk cache queues for
// writing; if the disk falls this far behind, the cache stops (see
// Cache.Add) rather than hold up the screen.
const cacheQueue = 256

// cacheBuffer is the size of a disk cache's write buffer in bytes.
const cacheBuffer = 1 << 20
