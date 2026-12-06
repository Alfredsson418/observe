// Fixed values for scanning, kept in one place.

package scan

// maxBanner is how many bytes a scan reads of what an open port sends
// first; the first line of them is its banner.
const maxBanner = 512
