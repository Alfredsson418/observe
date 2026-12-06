// Leaving the packet view: quitting, going back to setup, and the save
// prompt and unsaved-packets question that can come first.

package ui

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/pcapfile"
	tea "github.com/charmbracelet/bubbletea"
)

// savedMsg reports the result of saving n packets to path; err is nil on
// success. received is the Model's received count when the save started.
type savedMsg struct {
	path     string
	n        int
	received int
	err      error
}

// leaveAction is what to do once the user has dealt with unsaved packets.
type leaveAction int

const (
	stay   leaveAction = iota // nothing: keep showing the packet view
	quit                      // exit observe
	goBack                    // return to the setup screen
)

// unsaved returns how many packets have arrived since the last save or
// clear. Packets dropped from the list for being over m.maxPackets count too.
func (m Model) unsaved() int {
	return m.received - m.savedReceived
}

// leave does action (quit or goBack) once unsaved packets are dealt with. If
// there are any, it asks first and returns the model in confirm mode;
// otherwise it acts at once, as finish does.
func (m Model) leave(action leaveAction) (tea.Model, tea.Cmd) {
	if m.unsaved() > 0 && m.saveCount() > 0 {
		m.mode, m.after = modeConfirm, action
		return m, nil
	}
	return m.finish(action)
}

// finish carries out action without asking. For quit it stops the capture,
// deletes the disk cache and returns tea.Quit. For goBack it does the same
// but returns the
// screen built by m.back, sized to the terminal, with its first command. For
// stay it returns m unchanged and no command.
func (m Model) finish(action leaveAction) (tea.Model, tea.Cmd) {
	switch action {
	case quit:
		m.src.Stop()
		m.stopCache()
		m.stopScan()
		m.stopSweep()
		m.stopTrace()
		return m, tea.Quit
	case goBack:
		m.src.Stop()
		m.stopCache()
		m.stopScan()
		m.stopSweep()
		m.stopTrace()
		next := m.back()
		if m.width > 0 {
			next, _ = next.Update(tea.WindowSizeMsg{Width: m.width, Height: m.height})
		}
		return next, next.Init()
	}
	return m, nil
}

// handleConfirmKey answers the unsaved-packets question with key press msg:
// s saves first (then carries out the pending action), d discards and
// carries it out now, and esc or n cancels. Other keys are ignored. It
// returns the next model and command.
func (m Model) handleConfirmKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "s", "w", "y":
		return m.promptSave(m.after)
	case "d":
		m.mode = modeNormal
		return m.finish(m.after)
	case "esc", "n":
		m.mode, m.after = modeNormal, stay
	}
	return m, nil
}

// promptSave opens the file name field, filled in with a timestamped default
// name, and remembers action to carry out once the save succeeds. If there
// is nothing to save it shows a notice instead. It returns the updated model
// and the command that starts the field's cursor blinking.
func (m Model) promptSave(action leaveAction) (tea.Model, tea.Cmd) {
	if m.saveCount() == 0 {
		m.mode, m.after = modeNormal, stay
		m.notice, m.noticeErr = "nothing to save", true
		return m, nil
	}
	m.mode, m.after = modeSave, action
	m.input.SetValue(time.Now().Format("observe-20060102-150405.pcapng"))
	m.input.CursorEnd()
	return m, m.input.Focus()
}

// handleSaveKey edits the file name with key press msg. Enter starts saving
// in the background (from the disk cache when it is on, so every packet is
// saved) and returns the command that does it; esc cancels the
// save and any pending action. It returns the next model and command.
func (m Model) handleSaveKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "enter":
		path := strings.TrimSpace(m.input.Value())
		if path == "" {
			return m, nil
		}
		m.mode = modeNormal
		m.input.Blur()
		m.notice, m.noticeErr = "saving to "+path+"…", false
		if m.cache != nil {
			return m, saveCacheCmd(path, m.cache, m.received)
		}
		return m, saveCmd(path, slices.Concat(m.packets, m.pending), m.received)
	case "esc":
		m.mode, m.after = modeNormal, stay
		m.input.Blur()
		return m, nil
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	return m, cmd
}

// saveCmd returns a command that writes packets to a new pcap file at path
// and reports the outcome as a savedMsg carrying received, the Model's
// received count when the save started.
func saveCmd(path string, packets []packet.Packet, received int) tea.Cmd {
	return func() tea.Msg {
		err := pcapfile.Save(path, packets)
		return savedMsg{path: path, n: len(packets), received: received, err: err}
	}
}

// saved handles the outcome of a save, msg. On failure it shows the error and
// drops any pending action. On success it marks the saved packets as saved,
// says where they went, and carries out the pending action. It returns the
// next model and command.
func (m Model) saved(msg savedMsg) (tea.Model, tea.Cmd) {
	action := m.after
	m.after = stay
	if msg.err != nil {
		m.notice, m.noticeErr = "save failed: "+msg.err.Error(), true
		return m, nil
	}
	m.savedReceived = max(m.savedReceived, msg.received)
	m.notice, m.noticeErr = fmt.Sprintf("saved %d packets to %s", msg.n, msg.path), false
	return m.finish(action)
}
