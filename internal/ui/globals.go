// Fixed values for the terminal UI, kept in one place: limits and timing for
// taking in packets and for the views of totals. The UI's own colours and
// styles are in package style.

package ui

import (
	"time"
)

// Limits and timing for taking in packets.
const (
	// tickInterval is how often the packet view takes in new packets.
	tickInterval = 100 * time.Millisecond
	// maxPerTick is the most packets taken in per tick, so a flood can't
	// freeze the screen.
	maxPerTick = 5000
	// packetBuffer is how many packets the capture goroutine can queue
	// between ticks before it waits.
	packetBuffer = 4096
	// wheelLines is how many rows one tick of the mouse wheel moves.
	wheelLines = 3
	// rateWindow is how many seconds the process view's rates average over.
	rateWindow = 5
	// sparkSeconds is how many seconds the process view's activity graph
	// covers, and sparkCells how many bars it draws them as (each bar is
	// sparkSeconds/sparkCells seconds; keep it whole).
	sparkSeconds = 60
	sparkCells   = 20
	// maxNames is how many names the DNS view keeps; beyond it the least
	// recently seen is forgotten.
	maxNames = 10000
	// shortCommitLen is how many characters of the commit hash the title
	// line shows, as git's short hashes do.
	shortCommitLen = 7
	// minTitleRoom is the fewest cells the title line keeps for itself
	// before it leaves out the commit hash.
	minTitleRoom = 50
	// maxFilterHosts is the most addresses the DNS view's enter puts in a
	// display filter.
	maxFilterHosts = 8
	// maxConversations is how many connections the conversations view
	// keeps; beyond it the least recently active is forgotten.
	maxConversations = 10000
	// maxGraphNodes is the most hosts the conversations graph draws; the
	// quietest are left out beyond it, and sooner on small screens.
	maxGraphNodes = 40
	// minGraphLabel and maxGraphLabel bound how wide a host's label in the
	// graph gets (the minimum fits an IPv4 address), and graphLabelRoom
	// is how many label-sized areas of the screen each host gets, which
	// caps the hosts drawn on small screens.
	minGraphLabel  = 15
	maxGraphLabel  = 24
	graphLabelRoom = 8
)

// maxPacketSteps are the memory limits ←/→ step through in the options
// popup, smallest first; the settings file allows any value between
// config.MinPackets and config.MaxPackets.
var maxPacketSteps = []int{1000, 5000, 10000, 20000, 50000, 100000, 200000, 500000, 1_000_000, 2_000_000, 5_000_000, 10_000_000}
