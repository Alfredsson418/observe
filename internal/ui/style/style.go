// Package style holds the terminal UI's own colours and the text styles
// every screen shares, kept in one place. The colours of packet rows are
// user settings and live in the config file instead (see
// widget.Colours).
package style

import "github.com/charmbracelet/lipgloss"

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
	outColour  = lipgloss.Color("39")  // the map's links out of the local network
	outFaint   = lipgloss.Color("24")  // the same, dimmed
	sideA      = lipgloss.Color("209") // what side A of a stream sent
	sideB      = lipgloss.Color("75")  // what side B of a stream sent
)

// Text styles shared by every screen.
var (
	Title = lipgloss.NewStyle().Bold(true).Foreground(onAccent).Background(accent).Padding(0, 1)
	Dim   = lipgloss.NewStyle().Foreground(muted)
	Live  = lipgloss.NewStyle().Bold(true).Foreground(goodColour)
	Warn  = lipgloss.NewStyle().Bold(true).Foreground(warnColour)
	Bad   = lipgloss.NewStyle().Bold(true).Foreground(badColour)
)

// Boxes around the packet view's panes.
var (
	Box      = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(faint)
	BoxFocus = Box.BorderForeground(accent)
)

// The packet list and the setup screen's interface list.
var (
	ListHeader      = lipgloss.NewStyle().Bold(true)
	ListRule        = lipgloss.NewStyle().Foreground(faint)
	SelectedFocused = lipgloss.NewStyle().Foreground(onAccent).Background(accent)
	SelectedBlurred = lipgloss.NewStyle().Foreground(onAccent).Background(blurred)
	SelectedRow     = SelectedFocused
)

// The tab bar in the title line.
var (
	TabActive = lipgloss.NewStyle().Bold(true).Foreground(onAccent).Background(blurred)
	TabIdle   = lipgloss.NewStyle().Foreground(muted).Padding(0, 1)
)

// The analysis options popup.
var (
	PopupBox    = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(accent).Padding(0, 1)
	PopupTitle  = Title
	PopupHeader = lipgloss.NewStyle().Bold(true)
	PopupCursor = lipgloss.NewStyle().Foreground(accent).Bold(true)
)

// The Alerts tab's rows: serious alerts and warnings.
var (
	AlertHigh = lipgloss.NewStyle().Foreground(badColour)
	AlertWarn = lipgloss.NewStyle().Foreground(warnColour)
)

// The stream view: what each side of a connection sent.
var (
	StreamA = lipgloss.NewStyle().Foreground(sideA)
	StreamB = lipgloss.NewStyle().Foreground(sideB)
)

// The network map: links that leave the local network, bright (the picked
// host's) and dimmed, and the frames around its zones.
var (
	MapOut      = lipgloss.NewStyle().Foreground(outColour)
	MapOutFaint = lipgloss.NewStyle().Foreground(outFaint)
	MapFrame    = lipgloss.NewStyle().Foreground(faint)
)
