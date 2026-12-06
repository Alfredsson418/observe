package widget

import (
	"cmp"
	"fmt"
	"maps"
	"strings"

	"github.com/Alfredsson418/observe/internal/config"
	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/charmbracelet/lipgloss"
)

// Colours decide the colour of a list's rows: by colour rule (first match
// wins), then by the row's packet class, unless they are switched off. They
// come from the config file, via ApplyConfig, and the options popup changes
// them.
type Colours struct {
	Styles  map[packet.Class]lipgloss.Style // row style per class
	Palette []PaletteColour                 // colours rules can use
	Plain   bool                            // true turns all row colours off
	Off     map[packet.Class]bool           // classes whose rows are not coloured
	Rules   []Rule                          // first match wins, before classes
}

// Rule colours rows with the Colours' Palette[Colour]. Exactly
// one of its matchers is set: port matches rows with that source or
// destination port; protocol matches the Proto name, compared without case;
// process matches rows whose process name contains it, without case.
type Rule struct {
	Port     uint16
	Protocol string
	Process  string
	Colour   int
}

// Matches reports whether rule r applies to row.
func (r Rule) Matches(row Row) bool {
	switch {
	case r.Port != 0:
		return row.Ports[0] == r.Port || row.Ports[1] == r.Port
	case r.Protocol != "":
		return strings.EqualFold(row.Proto, r.Protocol)
	}
	return row.Process != "" && strings.Contains(strings.ToLower(row.Process), strings.ToLower(r.Process))
}

// String names what r matches, e.g. "port 8080", "proto SSH" or "process
// chrome", for the popup.
func (r Rule) String() string {
	switch {
	case r.Port != 0:
		return fmt.Sprintf("port %d", r.Port)
	case r.Protocol != "":
		return "proto " + r.Protocol
	}
	return "process " + r.Process
}

// PaletteColour is one named colour from the config's palette.
type PaletteColour struct {
	Name  string
	Style lipgloss.Style
}

// ClassInfo lists every coloured class, in the order the options popup
// shows them, with its id in the config file and the name the popup uses.
var ClassInfo = []struct {
	Class packet.Class
	ID    string
	Name  string
}{
	{packet.ClassTCP, "tcp", "TCP"},
	{packet.ClassTLS, "tls", "TLS / HTTPS"},
	{packet.ClassHTTP, "http", "HTTP"},
	{packet.ClassTCPControl, "tcp_control", "TCP setup/teardown (SYN, FIN)"},
	{packet.ClassTCPReset, "tcp_reset", "TCP reset (RST)"},
	{packet.ClassTCPProblem, "tcp_problem", "TCP problems (retransmission, dup ACK…)"},
	{packet.ClassUDP, "udp", "UDP"},
	{packet.ClassDNS, "dns", "DNS, mDNS"},
	{packet.ClassICMP, "icmp", "ICMP, e.g. ping"},
	{packet.ClassICMPError, "icmp_error", "ICMP errors"},
	{packet.ClassARP, "arp", "ARP"},
	{packet.ClassMalformed, "malformed", "Malformed packets"},
}

// ClassIDs returns the config file ids of every coloured class, for
// validating the "classes" setting.
func ClassIDs() []string {
	ids := make([]string, len(ClassInfo))
	for i, c := range ClassInfo {
		ids[i] = c.ID
	}
	return ids
}

// StyleFor returns the lipgloss style for a colour from the config: an
// adaptive foreground (Light on light terminals, Dark on dark ones; if only
// one is set it is used for both) and an optional background.
func StyleFor(c config.Colour) lipgloss.Style {
	s := lipgloss.NewStyle()
	light, dark := cmp.Or(c.Light, c.Dark), cmp.Or(c.Dark, c.Light)
	if light != "" {
		s = s.Foreground(lipgloss.AdaptiveColor{Light: light, Dark: dark})
	}
	if c.Background != "" {
		s = s.Background(lipgloss.Color(c.Background))
	}
	return s
}

// ApplyConfig sets the list's colours, switches and colour rules from cfg,
// which should have passed cfg.Validate(KnownIDs()). Classes cfg doesn't
// mention are left uncoloured, and colour rules naming a colour not in the
// palette are skipped. It returns nothing.
func (cs *Colours) ApplyConfig(cfg config.Config) {
	cs.Plain = !cfg.Colours
	cs.Styles = map[packet.Class]lipgloss.Style{}
	cs.Off = map[packet.Class]bool{}
	for _, c := range ClassInfo {
		cl, ok := cfg.Classes[c.ID]
		if !ok {
			continue
		}
		cs.Styles[c.Class] = StyleFor(cl.Colour)
		cs.Off[c.Class] = !cl.Enabled
	}

	cs.Palette = nil
	index := map[string]int{}
	for i, p := range cfg.Palette {
		cs.Palette = append(cs.Palette, PaletteColour{p.Name, StyleFor(p.Colour)})
		index[p.Name] = i
	}
	cs.Rules = nil
	for _, pc := range cfg.Rules {
		if i, ok := index[pc.Colour]; ok {
			cs.Rules = append(cs.Rules, Rule{Port: uint16(pc.Port), Protocol: pc.Protocol, Process: pc.Process, Colour: i})
		}
	}
}

// ToConfig returns base with the settings the options popup can change
// (colours on/off, each class on/off, the colour rules) replaced by the
// current ones. Colour values, the palette and port names are kept
// from base, since the popup doesn't edit them.
func (cs *Colours) ToConfig(base config.Config) config.Config {
	out := base
	out.Colours = !cs.Plain
	out.Classes = maps.Clone(base.Classes)
	for _, c := range ClassInfo {
		if cl, ok := out.Classes[c.ID]; ok {
			cl.Enabled = !cs.Off[c.Class]
			out.Classes[c.ID] = cl
		}
	}
	out.Rules = []config.Rule{}
	for _, r := range cs.Rules {
		out.Rules = append(out.Rules, config.Rule{Port: int(r.Port), Protocol: r.Protocol, Process: r.Process, Colour: cs.Palette[r.Colour].Name})
	}
	return out
}

// ClassStyle returns the style for rows of class, and false when they should
// use the terminal's normal colour: colours are off, the class is switched
// off, or it has no colour (ClassOther). Colour rules are not considered.
func (cs *Colours) ClassStyle(class packet.Class) (lipgloss.Style, bool) {
	if cs.Plain || cs.Off[class] {
		return lipgloss.Style{}, false
	}
	style, ok := cs.Styles[class]
	return style, ok
}

// RowStyle returns the style for row r, and false when it should use the
// terminal's normal colour. With colours on, r's own Style wins if it has
// one; then the first colour rule matching r (by either of its ports, or
// its Proto name); otherwise r is coloured by its class, as ClassStyle
// decides.
func (cs *Colours) RowStyle(r Row) (lipgloss.Style, bool) {
	if cs.Plain {
		return lipgloss.Style{}, false
	}
	if r.Style != nil {
		return *r.Style, true
	}
	for _, rule := range cs.Rules {
		if rule.Matches(r) && rule.Colour < len(cs.Palette) {
			return cs.Palette[rule.Colour].Style, true
		}
	}
	return cs.ClassStyle(r.Class)
}
