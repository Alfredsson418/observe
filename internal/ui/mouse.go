// The mouse wheel. Terminals differ in what they do with the wheel when a
// program fills the screen (some send arrow keys, some scroll their own
// window, some do nothing), so observe asks for mouse events itself and
// turns each wheel tick into arrow-key presses. That way the wheel works the
// same everywhere and goes through the same code as the keys.

package ui

import tea "github.com/charmbracelet/bubbletea"

// wheelKey returns the key a wheel event msg stands for, "up" or "down",
// and false for any other mouse event, which observe ignores.
func wheelKey(msg tea.MouseMsg) (tea.KeyMsg, bool) {
	if msg.Action != tea.MouseActionPress {
		return tea.KeyMsg{}, false
	}
	switch msg.Button {
	case tea.MouseButtonWheelUp:
		return tea.KeyMsg{Type: tea.KeyUp}, true
	case tea.MouseButtonWheelDown:
		return tea.KeyMsg{Type: tea.KeyDown}, true
	}
	return tea.KeyMsg{}, false
}

// scrollWheel applies wheel event msg to model m as wheelLines presses of
// the arrow key it stands for. It returns the resulting model and the
// commands those presses returned, batched; for other mouse events it
// returns m unchanged and nil.
func scrollWheel(m tea.Model, msg tea.MouseMsg) (tea.Model, tea.Cmd) {
	key, ok := wheelKey(msg)
	if !ok {
		return m, nil
	}
	var cmds []tea.Cmd
	for range wheelLines {
		var cmd tea.Cmd
		m, cmd = m.Update(key)
		cmds = append(cmds, cmd)
	}
	return m, tea.Batch(cmds...)
}
