// How many packets the packet view holds and where else they go: the
// memory limit (max_packets), trimming the oldest packets to it, and the
// disk cache (disk_cache) that keeps every packet on disk so saving can
// write them all.

package ui

import (
	"fmt"
	"slices"

	"github.com/Alfredsson418/observe/internal/pcapfile"
	"github.com/Alfredsson418/observe/internal/ui/style"
	tea "github.com/charmbracelet/bubbletea"
)

// trim drops the oldest held packets beyond m.maxPackets, with their rows
// and display filter entries, and limits the packets held back while
// paused too. cursor is the list cursor (an index into shownRows) before
// trimming; it returns where that row is afterwards (0 if it was dropped).
// It doesn't update the list widget: the caller does.
func (m *Model) trim(cursor int) int {
	m.trimPending()
	over := len(m.packets) - m.maxPackets
	if over <= 0 {
		return cursor
	}
	// Reslice rather than copy, so trimming costs no more than the packets
	// dropped; clearing them first lets their memory be freed now.
	clear(m.packets[:over])
	m.packets = m.packets[over:]
	clear(m.rows[:over])
	m.rows = m.rows[over:]
	gone, _ := slices.BinarySearch(m.shown, over)
	m.shown = m.shown[gone:]
	for i := range m.shown {
		m.shown[i] -= over
	}
	clear(m.shownRows[:gone])
	m.shownRows = m.shownRows[gone:]
	return max(cursor-gone, 0)
}

// trimPending drops the oldest packets held back while paused beyond
// m.maxPackets. It returns nothing.
func (m *Model) trimPending() {
	if over := len(m.pending) - m.maxPackets; over > 0 {
		clear(m.pending[:over])
		m.pending = m.pending[over:]
	}
}

// stepMaxPackets changes the memory limit to the next step of
// maxPacketSteps up (delta 1) or down (delta −1) from the current value,
// stopping at the ends, and drops packets over a lower limit at once
// (they stay in the disk cache if it is on). It returns nothing.
func (m *Model) stepMaxPackets(delta int) {
	i, _ := slices.BinarySearch(maxPacketSteps, m.maxPackets)
	switch {
	case delta > 0 && i < len(maxPacketSteps) && maxPacketSteps[i] == m.maxPackets:
		i++ // already on a step: go to the next one
	case delta < 0:
		i--
	}
	m.maxPackets = maxPacketSteps[clamp(i, 0, len(maxPacketSteps)-1)]
	cursor := m.trim(m.list.Cursor())
	m.list.SetRows(m.shownRows)
	if m.follow {
		m.list.GotoBottom()
	} else {
		m.list.SetCursor(cursor)
	}
	m.refreshDetail(false)
}

// setDiskCache switches the disk cache on or off. Switching it on starts a
// cache holding the packets in memory (and those held back while paused),
// which gets every packet from then on; switching it off deletes the
// cache. The result goes in the popup's memory note. It returns nothing.
func (m *Model) setDiskCache(on bool) {
	m.diskCache = on
	if !on {
		n := m.stopCache()
		m.options.memErr, m.options.memStatus = "", "disk cache off"
		if n > 0 {
			m.options.memStatus = fmt.Sprintf("disk cache off · deleted, it held %d packets", n)
		}
		return
	}
	m.startCache()
	if m.cache != nil {
		m.options.memErr, m.options.memStatus = "", "writing every packet to "+m.cache.Path()
	}
}

// startCache starts a new disk cache with the packets held now, if the
// setting is on and none is running. If the cache can't be created it
// switches the setting off and says why in the popup's memory note and the
// notice line. It returns nothing.
func (m *Model) startCache() {
	if !m.diskCache || m.cache != nil {
		return
	}
	c, err := pcapfile.NewCache(m.prefs.CacheDir)
	if err != nil {
		m.diskCache = false
		m.options.memErr = err.Error()
		m.notice, m.noticeErr = "disk cache off: "+err.Error(), true
		return
	}
	m.cache = c
	held := slices.Concat(m.packets, m.pending)
	c.Add(held)
	m.cacheAdded = len(held)
}

// stopCache stops and deletes the disk cache, if there is one, and returns
// how many packets it held.
func (m *Model) stopCache() int64 {
	if m.cache == nil {
		return 0
	}
	n := m.cache.Count()
	_ = m.cache.Remove() // a temporary file: nothing to do if it is already gone
	m.cache = nil
	return n
}

// saveCount returns how many packets saving would write: everything given
// to the disk cache when it is on, otherwise the packets held.
func (m Model) saveCount() int {
	if m.cache != nil {
		return m.cacheAdded
	}
	return len(m.packets) + len(m.pending)
}

// saveCacheCmd returns a command that saves everything in cache to a new
// file at path and reports the outcome as a savedMsg carrying received,
// the Model's received count when the save started.
func saveCacheCmd(path string, cache *pcapfile.Cache, received int) tea.Cmd {
	return func() tea.Msg {
		n, err := cache.SaveTo(path)
		return savedMsg{path: path, n: n, received: received, err: err}
	}
}

// cacheStatus returns the status line's note on the disk cache: how many
// packets and bytes it holds, or why it stopped. It returns "" when the
// cache is off.
func (m Model) cacheStatus() string {
	if m.cache == nil {
		return ""
	}
	if err := m.cache.Err(); err != nil {
		return style.Bad.Render(err.Error())
	}
	return style.Dim.Render(fmt.Sprintf("disk %d · %s", m.cache.Count(), humanBytes(int(m.cache.Size()))))
}
