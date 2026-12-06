package ui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/Alfredsson418/observe/internal/capture"
	"github.com/Alfredsson418/observe/internal/ui/style"
)

// Opener opens a capture on the interface named iface with the BPF filter
// filter ("" for everything), the way capture.Open does. It returns the open
// source, or an error to show on the setup screen.
type Opener func(iface, filter string) (Source, error)

// setupFixedLines is how many lines the setup screen uses besides the
// interface list: title, blank, blank, filter, blank and help.
const setupFixedLines = 6

// setupListTop is the line the setup screen's first interface is on,
// under the title and a blank line.
const setupListTop = 2

// Setup is the screen shown when observe starts without arguments. The user
// picks an interface and optionally types a filter; Enter opens the capture
// and switches to the packet view. It implements tea.Model.
type Setup struct {
	devices []capture.Device
	cursor  int // index of the highlighted device
	offset  int // index of the first device on screen
	filter  textinput.Model
	editing bool // true while the filter field has focus
	open    Opener
	prefs   *Prefs // settings handed to the packet view
	err     string

	width, height int
}

// NewSetup returns the setup screen listing devices, with the device chosen
// by capture.DefaultIndex highlighted. When the user presses Enter, open is
// called with the highlighted device's name and the typed filter. prefs
// holds the settings for the packet views started from here; nil means the
// defaults, not saved.
func NewSetup(devices []capture.Device, open Opener, prefs *Prefs) Setup {
	ti := textinput.New()
	ti.Prompt = ""
	ti.Placeholder = "BPF, e.g. tcp port 443 or process chrome (empty captures everything)"
	ti.CharLimit = 512
	return Setup{
		devices: devices,
		cursor:  max(capture.DefaultIndex(devices), 0),
		filter:  ti,
		open:    open,
		prefs:   orDefault(prefs),
	}
}

// Init implements tea.Model. The setup screen needs no startup command, so it
// returns nil.
func (s Setup) Init() tea.Cmd { return nil }

// Update implements tea.Model. It handles msg, a window resize or a key
// press, and passes anything else (such as cursor blinks) to the filter
// field. It returns the next model, which is the packet view once a capture
// has started, and the command to run, if any.
func (s Setup) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		s.width, s.height = msg.Width, msg.Height
		s.filter.Width = max(msg.Width-12, 10)
		s.scroll()
		return s, nil
	case tea.KeyMsg:
		return s.handleKey(msg)
	case tea.MouseMsg:
		if x, y, ok := clickAt(msg); ok {
			return s.click(x, y)
		}
		return scrollWheel(s, msg)
	}
	var cmd tea.Cmd
	s.filter, cmd = s.filter.Update(msg)
	return s, cmd
}

// handleKey applies key press msg. Enter starts the capture and Tab moves
// focus between the list and the filter field from either one. While the
// filter has focus, Esc returns to the list and other keys edit the filter;
// otherwise the keys move through the list, / jumps to the filter, and q or
// Esc quits. Any key clears the last error. It returns the next model and
// command, as Update does.
func (s Setup) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c":
		return s, tea.Quit
	case "enter":
		return s.start()
	case "tab", "shift+tab":
		return s.setEditing(!s.editing)
	}
	s.err = ""

	if s.editing {
		if msg.String() == "esc" {
			return s.setEditing(false)
		}
		var cmd tea.Cmd
		s.filter, cmd = s.filter.Update(msg)
		return s, cmd
	}

	switch msg.String() {
	case "q", "esc":
		return s, tea.Quit
	case "/":
		return s.setEditing(true)
	case "up", "k":
		s.cursor = max(s.cursor-1, 0)
	case "down", "j":
		s.cursor = max(min(s.cursor+1, len(s.devices)-1), 0)
	case "home", "g":
		s.cursor = 0
	case "end", "G":
		s.cursor = max(len(s.devices)-1, 0)
	}
	s.scroll()
	return s, nil
}

// setEditing gives the filter field focus when on is true, and gives it back
// to the list when false. It returns the updated screen and, when focusing
// the field, the command that starts its cursor blinking.
func (s Setup) setEditing(on bool) (tea.Model, tea.Cmd) {
	s.editing = on
	if on {
		return s, s.filter.Focus()
	}
	s.filter.Blur()
	return s, nil
}

// start opens a capture on the highlighted device with the typed filter. On
// success it returns the packet view, already sized to the terminal, and its
// first command; going back from that view returns to this screen with the
// same device and filter chosen. On failure it returns the setup screen with
// the error shown and no command.
func (s Setup) start() (tea.Model, tea.Cmd) {
	if len(s.devices) == 0 {
		s.err = "no capture interfaces found"
		return s, nil
	}
	src, err := s.open(s.devices[s.cursor].Name, strings.TrimSpace(s.filter.Value()))
	if err != nil {
		s.err = err.Error()
		return s, nil
	}
	again := s
	again.err = ""
	again.editing = false
	again.filter.Blur()
	var next tea.Model = Start(src, s.prefs, func() tea.Model { return again })
	if s.width > 0 {
		next, _ = next.Update(tea.WindowSizeMsg{Width: s.width, Height: s.height})
	}
	return next, next.Init()
}

// listHeight returns how many devices fit on screen at once: all of them
// before the terminal size is known, otherwise what the fixed lines and any
// error message leave over, but at least 3.
func (s Setup) listHeight() int {
	if s.height == 0 {
		return len(s.devices)
	}
	used := setupFixedLines
	if s.err != "" {
		used += lipgloss.Height(s.errView()) + 1
	}
	return max(s.height-used, 3)
}

// errView returns the last error, styled and wrapped to the terminal width
// so its line count is known, or "" if there is no error.
func (s Setup) errView() string {
	if s.err == "" {
		return ""
	}
	box := style.Bad
	if s.width > 4 {
		box = box.Width(s.width - 2)
	}
	return box.Render(s.err)
}

// scroll moves offset so the highlighted device is on screen. It returns
// nothing.
func (s *Setup) scroll() {
	h := s.listHeight()
	if s.cursor < s.offset {
		s.offset = s.cursor
	}
	if s.cursor >= s.offset+h {
		s.offset = s.cursor - h + 1
	}
}

// View implements tea.Model. It returns the setup screen: a title with the
// list position, the visible part of the interface list (each with its
// description and addresses, and dimmed if it has no address), the filter
// field, any error from the last attempt to start, and the key help.
func (s Setup) View() string {
	var b strings.Builder

	pos := ""
	if len(s.devices) > 0 {
		pos = fmt.Sprintf(" (%d/%d)", s.cursor+1, len(s.devices))
	}
	title := style.Title.Render("observe") + " " + style.Dim.Render("choose an interface to capture on"+pos)
	b.WriteString(titleLine(title, buildCommit(), s.width) + "\n\n")

	if len(s.devices) == 0 {
		b.WriteString(style.Bad.Render("  no capture interfaces found") + "\n")
	}
	nameWidth := 0
	for _, d := range s.devices {
		nameWidth = max(nameWidth, len(d.Name))
	}
	row := lipgloss.NewStyle()
	if s.width > 4 {
		row = row.MaxWidth(s.width - 2)
	}
	end := min(s.offset+s.listHeight(), len(s.devices))
	for i := s.offset; i < end; i++ {
		d := s.devices[i]
		about := strings.Join(d.Addresses, ", ")
		if about == "" {
			about = "no addresses"
		}
		if d.Description != "" {
			about = d.Description + " · " + about
		}
		line := row.Render(fmt.Sprintf("%-*s  %s", nameWidth, d.Name, about))
		switch {
		case i == s.cursor && !s.editing:
			b.WriteString("▸ " + style.SelectedRow.Render(line))
		case i == s.cursor:
			b.WriteString("▸ " + line)
		case len(d.Addresses) == 0:
			b.WriteString("  " + style.Dim.Render(line))
		default:
			b.WriteString("  " + line)
		}
		b.WriteString("\n")
	}

	label := style.Dim.Render("Filter ")
	if s.editing {
		label = style.Live.Render("Filter ")
	}
	b.WriteString("\n" + label + s.filter.View() + "\n\n")

	if s.err != "" {
		b.WriteString(s.errView() + "\n\n")
	}
	b.WriteString(style.Dim.Render(s.helpLine()))
	return b.String()
}

// helpLine returns the key help for whichever part of the setup screen has
// focus, unstyled.
func (s Setup) helpLine() string {
	if s.editing {
		return "type a filter · enter start · tab/esc back to list · ctrl+c quit"
	}
	return "↑/↓ choose · enter start · / or tab edit filter · q quit"
}
