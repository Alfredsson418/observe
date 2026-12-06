// Finding quiet hosts on the Map tab: f asks every address of the local
// network who has it, over ARP, so devices that haven't sent anything show
// up on the map. It sends packets, so it never starts by itself: the first
// f says what it would do, a second f starts it, and f while it runs stops
// it. The answers arrive as captured ARP replies, which place the hosts
// on the map like any other traffic.

package ui

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/Alfredsson418/observe/internal/capture"
	"github.com/Alfredsson418/observe/internal/scan"
	"github.com/Alfredsson418/observe/internal/ui/style"
)

// sweepPlan returns the addresses a sweep would ask, and an error saying
// why there can be none: a file, an interface without Ethernet or IPv4,
// or a network bigger than maxSweepAddrs.
func (m Model) sweepPlan() ([]net.IP, error) {
	switch {
	case m.src.IsFile():
		return nil, errors.New("only a live capture can look for hosts")
	case m.src.HardwareAddr() == nil:
		return nil, errors.New("this interface has no Ethernet address to ask with")
	}
	targets, ok := scan.SweepTargets(m.src.Networks(), maxSweepAddrs)
	switch {
	case !ok:
		return nil, fmt.Errorf("the network has more than %d addresses; too many to ask", maxSweepAddrs)
	case len(targets) == 0:
		return nil, errors.New("this interface has no IPv4 network to look in")
	}
	return targets, nil
}

// sweepKey handles f on the Map tab: it stops a running sweep; the first
// f otherwise says what a sweep would send (or why there can be none), and
// a second f in a row starts it. It returns the updated model.
func (m Model) sweepKey() Model {
	if m.sweep != nil && !m.sweep.Done() {
		m.sweep.Stop()
		m.notice, m.noticeErr = "stopped looking for hosts", false
		return m
	}
	targets, err := m.sweepPlan()
	if err != nil {
		m.notice, m.noticeErr = err.Error()+" · esc packets", true
		return m
	}
	if !m.sweepArmed {
		m.sweepArmed = true
		m.notice, m.noticeErr = fmt.Sprintf("%s Sends ARP to %d addresses · f again to start", scanWarning, len(targets)), false
		return m
	}
	m.sweepArmed = false
	nets, mac, src := m.src.Networks(), m.src.HardwareAddr(), m.src
	m.sweep = scan.StartSweep(targets, time.Duration(m.scanForm.set.SweepDelayMS)*time.Millisecond, func(ip net.IP) error {
		i := slices.IndexFunc(nets, func(n *net.IPNet) bool { return n.IP.To4() != nil && n.Contains(ip) })
		if i < 0 {
			return nil // not on a network of ours after all
		}
		frame, err := capture.ARPRequest(mac, nets[i].IP, ip)
		if err != nil {
			return err
		}
		return src.WritePacket(frame)
	})
	m.notice, m.noticeErr = fmt.Sprintf("looking for hosts: asking %d addresses · f stop", len(targets)), false
	return m
}

// stopSweep stops the sweep running, if any. It returns nothing.
func (m *Model) stopSweep() {
	if m.sweep != nil {
		m.sweep.Stop()
	}
}

// sweepLine returns the map panel's line about the last sweep, styled:
// how far it got, or why it failed; "" if there was none.
func (m Model) sweepLine() string {
	if m.sweep == nil {
		return ""
	}
	sent, total := m.sweep.Progress()
	switch {
	case !m.sweep.Done():
		return style.Live.Render(fmt.Sprintf(" Asking %d/%d addresses · f stop", sent, total))
	case m.sweep.Err() != nil:
		return style.Bad.Render(" Looking for hosts failed: " + m.sweep.Err().Error())
	}
	return style.Dim.Render(fmt.Sprintf(" Asked %d of %d addresses over ARP", sent, total))
}
