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
	// shareBarCells is how wide the Traffic tab's share bar is.
	shareBarCells = 10
	// timelineSeconds is how far back the Traffic tab can show, in
	// seconds; trafficLabelWidth is how wide its scale is, and
	// trafficTickCells how many cells apart its time labels are.
	timelineSeconds   = 3600
	trafficLabelWidth = 12
	trafficTickCells  = 12
	// trafficMinChart is the fewest lines the Traffic tab's chart gets.
	trafficMinChart = 6
	// maxProtoTimelines is how many protocols get a timeline of their own
	// for the Traffic tab's chart (each takes about 100 KB): the first
	// seen do.
	maxProtoTimelines = 24
	// minGraphLabel and maxGraphLabel bound how wide a host's label in the
	// graph gets (the minimum fits an IPv4 address), and graphLabelRoom
	// is how many label-sized areas of the screen each host gets, which
	// caps the hosts drawn on small screens.
	minGraphLabel  = 15
	maxGraphLabel  = 24
	graphLabelRoom = 8
	// maxMapHosts is how many hosts (and ARP questions, and addresses per
	// MAC address) the Map tab remembers; beyond it the least recently
	// seen are forgotten.
	maxMapHosts = 5000
	// The Map tab's panel goes at the right of the map, at most
	// mapPanelMax cells wide, when the screen is at least mapSidePanelMin
	// wide, and otherwise under it, mapPanelLines lines tall.
	mapSidePanelMin = 100
	mapPanelMax     = 46
	mapPanelLines   = 8
	// maxScanPerTick is how many port scan results a tick takes in at most.
	maxScanPerTick = 5000
	// hostPopupRemote is how many of the busiest remote hosts the host
	// popup lists for the internet.
	hostPopupRemote = 10
	// hostPortAbout is how wide a port's name and banner get in the host
	// popup.
	hostPortAbout = 40
	// maxSweepAddrs is the most addresses finding quiet hosts asks: a /20.
	maxSweepAddrs = 4096
	// mapRemoteNodes is how many of the busiest remote hosts the map draws
	// as their own nodes; the rest share the "internet" node.
	mapRemoteNodes = 5
	// mapRouteHops is the most routers of a trace route the map draws on
	// their own: half from each end, with the ones between folded into
	// one "… N hops" node.
	mapRouteHops = 4
	// The map splits into the local network (mapLocalShare percent of
	// the width) and the internet on screens at least mapSplitMin wide.
	mapLocalShare = 60
	mapSplitMin   = 60
)

// The steps ←/→ go through in the scan popup, smallest first: probes at
// once, and milliseconds a probe waits and between probes. The settings
// file allows any value in config's ranges.
var (
	scanParallelSteps = []int{1, 5, 10, 25, 50, 100, 250, 500, 1000}
	scanTimeoutSteps  = []int{100, 250, 500, 1000, 2000, 5000, 10000}
	scanDelaySteps    = []int{0, 1, 5, 10, 25, 50, 100, 250, 500, 1000}
)

// maxPacketSteps are the memory limits ←/→ step through in the options
// popup, smallest first; the settings file allows any value between
// config.MinPackets and config.MaxPackets.
var maxPacketSteps = []int{1000, 5000, 10000, 20000, 50000, 100000, 200000, 500000, 1_000_000, 2_000_000, 5_000_000, 10_000_000}

// scanWarning is shown wherever observe is about to send probes to other
// hosts (the port scan popup, finding quiet hosts): scanning hosts or
// networks without permission may be illegal.
const scanWarning = "Scanning without permission may be illegal. You do it at your own risk."

// When the Alerts tab raises an alert, and how often the tab bar's count
// of them is brought up to date.
const (
	// alertTCPTrouble is how many TCP problems and resets a host's
	// connections need for an alert.
	alertTCPTrouble = 10
	// alertARPAsks is how many unanswered ARP requests for an address
	// make an alert.
	alertARPAsks = 3
	// alertNewDevice is how long after the capture's first packet a
	// local device must first show up to count as new.
	alertNewDevice = time.Minute
	// alertDNSWait is how long a DNS query may go unanswered before it
	// counts as getting no answer.
	alertDNSWait = 3 * time.Second
	// alertCountInterval is how often the tab bar's count of alerts is
	// brought up to date.
	alertCountInterval = time.Second
)

// blocklistPathWidth is the most cells the options popup's Blocklists tab
// gives the blocklist folder's path, so the popup stays narrow.
const blocklistPathWidth = 44
