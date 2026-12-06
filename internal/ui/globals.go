// Fixed values for the terminal UI, kept in one place: limits and timing for
// taking in packets, and the colours and styles of the screens themselves.
// The colours of packet rows are user settings and live in the config file
// instead.

package ui

import (
	"time"

	"github.com/charmbracelet/lipgloss"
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
	// minFlexWidth is the narrowest a view of totals lets its widest
	// columns (names, addresses) get before it drops other columns.
	minFlexWidth = 16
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
)

// maxPacketSteps are the memory limits ←/→ step through in the options
// popup, smallest first; the settings file allows any value between
// config.MinPackets and config.MaxPackets.
var maxPacketSteps = []int{1000, 5000, 10000, 20000, 50000, 100000, 200000, 500000, 1_000_000, 2_000_000, 5_000_000, 10_000_000}

// The UI's own colours, as ANSI 256-colour numbers. Each is used by several
// styles below, so change a colour here rather than in a style.
var (
	accent     = lipgloss.Color("62")  // title bars, selection, focus
	onAccent   = lipgloss.Color("230") // text on accent or a selection
	blurred    = lipgloss.Color("238") // selection in a pane without focus
	faint      = lipgloss.Color("240") // borders and rules
	muted      = lipgloss.Color("244") // help and hints
	goodColour = lipgloss.Color("42")  // capturing, success notices
	warnColour = lipgloss.Color("214") // paused, questions
	badColour  = lipgloss.Color("196") // errors
)

// Text styles shared by every screen.
var (
	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(onAccent).Background(accent).Padding(0, 1)
	dim        = lipgloss.NewStyle().Foreground(muted)
	live       = lipgloss.NewStyle().Bold(true).Foreground(goodColour)
	warn       = lipgloss.NewStyle().Bold(true).Foreground(warnColour)
	bad        = lipgloss.NewStyle().Bold(true).Foreground(badColour)
)

// Boxes around the packet view's panes.
var (
	boxStyle = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(faint)
	boxFocus = boxStyle.BorderForeground(accent)
)

// The packet list and the setup screen's interface list.
var (
	listHeader      = lipgloss.NewStyle().Bold(true)
	listRule        = lipgloss.NewStyle().Foreground(faint)
	selectedFocused = lipgloss.NewStyle().Foreground(onAccent).Background(accent)
	selectedBlurred = lipgloss.NewStyle().Foreground(onAccent).Background(blurred)
	selectedRow     = selectedFocused
)

// The tab bar in the title line.
var (
	tabActive = lipgloss.NewStyle().Bold(true).Foreground(onAccent).Background(blurred)
	tabIdle   = lipgloss.NewStyle().Foreground(muted).Padding(0, 1)
)

// The analysis options popup.
var (
	popupBox    = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(accent).Padding(0, 1)
	popupTitle  = titleStyle
	popupHeader = lipgloss.NewStyle().Bold(true)
	popupCursor = lipgloss.NewStyle().Foreground(accent).Bold(true)
)
