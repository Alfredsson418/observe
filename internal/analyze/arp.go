package analyze

import (
	"fmt"

	"github.com/Alfredsson418/observe/internal/packet"
)

// ProblemDuplicateAddress is the problem ARPTable gives an ARP packet that
// claims an IP address another MAC address claimed before: two machines
// configured with one address, a machine replaced or given a new address,
// or someone answering for an address that isn't theirs (ARP spoofing).
const ProblemDuplicateAddress = "Duplicate IP address"

// ARPTable remembers which MAC address each IP address was last claimed by
// in ARP, to notice when another one claims it. It remembers at most
// maxARPEntries addresses, forgetting the oldest first. A capture's Run
// owns it; it is not safe for concurrent use.
type ARPTable struct {
	macs  map[string]string // IP → MAC
	order []string          // IPs, oldest first, for forgetting
}

// NewARPTable returns a table that has seen no ARP.
func NewARPTable() *ARPTable { return &ARPTable{macs: map[string]string{}} }

// Check learns the sender of p, if p is ARP. If the sender's IP address
// was claimed by another MAC address before, it sets p.Problem to
// ProblemDuplicateAddress and says both addresses in front of p.Info, then
// remembers the new MAC, so a change is reported once. Probes (sender
// 0.0.0.0) and other packets are left alone. It returns nothing.
func (t *ARPTable) Check(p *packet.Packet) {
	a := p.ARP
	if a == nil || a.SenderIP == "0.0.0.0" || a.SenderMAC == "" {
		return
	}
	old, known := t.macs[a.SenderIP]
	if !known {
		if len(t.order) >= maxARPEntries {
			delete(t.macs, t.order[0])
			t.order = t.order[1:]
		}
		t.order = append(t.order, a.SenderIP)
	}
	t.macs[a.SenderIP] = a.SenderMAC
	if known && old != a.SenderMAC {
		p.Problem = ProblemDuplicateAddress
		p.Info = fmt.Sprintf("[%s: %s was at %s] %s", ProblemDuplicateAddress, a.SenderIP, old, p.Info)
	}
}
