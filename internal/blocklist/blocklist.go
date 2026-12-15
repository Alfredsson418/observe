// Package blocklist reads lists of known-bad hosts (malware, trackers,
// phishing) that the user downloads, and finds packets to or from them by
// address, network, or name. observe never downloads the lists itself.
// Lists are read once and only read after that, so one Lists can be shared
// by every capture.
package blocklist

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/Alfredsson418/observe/internal/packet"
)

// File is one list to load: the name alerts and filters call it, and where
// it is.
type File struct {
	Name string
	Path string
}

// Lists holds every loaded list's entries, each pointing to the name of
// the list it came from (the first list wins when two list one host):
// domains (which match their subdomains too), single addresses, and
// networks by prefix length, with the lengths in use for each family; and
// the domains each list makes an exception for (adblock "@@" rules), with
// their subdomains.
type Lists struct {
	domains  map[string]string
	allowed  map[string][]string
	addrs    map[netip.Addr]string
	networks map[netip.Prefix]string
	bits4    []int
	bits6    []int
}

// New returns lists with no entries.
func New() *Lists {
	return &Lists{domains: map[string]string{}, allowed: map[string][]string{}, addrs: map[netip.Addr]string{}, networks: map[netip.Prefix]string{}}
}

// Stat says how loading one list went: its name, how many entries it
// added (hosts an earlier list already has don't count), and how many
// lines it skipped, with the first of them (see Add).
type Stat struct {
	Name         string
	Entries      int
	Skipped      int
	FirstSkipped string
}

// Warning returns what to tell the user about s: how many lines were
// skipped and the first of them, or "" if none were.
func (s Stat) Warning() string {
	if s.Skipped == 0 {
		return ""
	}
	return fmt.Sprintf("blocklist %s: skipped %d lines it doesn't understand, first %s", s.Name, s.Skipped, s.FirstSkipped)
}

// Load reads files in order. It returns the lists and how loading each
// file went, in the same order. It returns an error, naming the list, if a
// file can't be read.
func Load(files []File) (*Lists, []Stat, error) {
	l := New()
	stats := make([]Stat, len(files))
	for i, f := range files {
		r, err := os.Open(f.Path)
		if err != nil {
			return nil, nil, fmt.Errorf("blocklist %s: %w", f.Name, err)
		}
		before := l.Len()
		bad, first, err := l.Add(f.Name, r)
		r.Close()
		if err != nil {
			return nil, nil, fmt.Errorf("blocklist %s: reading %s: %w", f.Name, f.Path, err)
		}
		stats[i] = Stat{Name: f.Name, Entries: l.Len() - before, Skipped: bad, FirstSkipped: first}
	}
	return l, stats, nil
}

// Add reads the list called name from r, one entry per line: an IP
// address or a network ("10.0.0.0/8"), alone or followed by numbers
// (IPsum's "203.0.113.7	5"); a domain ("bad.example", or
// "*.bad.example"); a hosts-file line, an address and names, of which
// only the names are listed ("0.0.0.0 bad.example"; names without a dot,
// such as localhost, are skipped); or an adblock domain rule ("||bad.example^",
// "||bad.example", with $important at most), or an exception to the
// list's other rules ("@@||good.bad.example^|"). Blank lines and comments
// (from # or ;, as in Spamhaus's DROP list, or lines starting with !) are
// skipped. Other lines, such as adblock rules with wildcards or regular
// expressions, are not understood: it returns how many it skipped and the
// first of them as `line N: "text"`, and an error if r fails.
func (l *Lists) Add(name string, r io.Reader) (bad int, first string, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if !l.addLine(name, line) {
			if bad == 0 {
				first = fmt.Sprintf("line %d: %q", n, strings.TrimSpace(line))
			}
			bad++
		}
	}
	return bad, first, sc.Err()
}

// addLine adds the entries on line, one line of list name (see Add). It
// returns false if the line has something it doesn't understand.
func (l *Lists) addLine(name, line string) bool {
	if strings.HasPrefix(strings.TrimSpace(line), "!") {
		return true // an adblock comment
	}
	line, _, _ = strings.Cut(line, "#")
	line, _, _ = strings.Cut(line, ";")
	fields := strings.Fields(line)
	switch {
	case len(fields) == 0:
		return true
	case len(fields) == 1:
		return l.addEntry(name, fields[0])
	}
	_, err := netip.ParseAddr(fields[0])
	numbers := !strings.ContainsFunc(strings.Join(fields[1:], ""), func(r rune) bool { return r < '0' || r > '9' })
	switch {
	case err == nil && !numbers:
		// A hosts file: the names point at a sink, and only they are listed.
		for _, host := range fields[1:] {
			if !strings.Contains(host, ".") {
				continue // localhost, broadcasthost and the like
			}
			if !l.addDomain(name, host) {
				return false
			}
		}
		return true
	case err == nil || strings.Contains(fields[0], "/"):
		// An address or a network, then numbers such as IPsum's count.
		return l.addEntry(name, fields[0])
	}
	return false
}

// addEntry adds s, a lone entry of list name: a network, an address, an
// adblock domain rule or a domain. It returns false if s is none of them.
func (l *Lists) addEntry(name, s string) bool {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return false
		}
		p = p.Masked()
		if _, ok := l.networks[p]; !ok {
			l.networks[p] = name
			if p.Addr().Is4() {
				l.bits4 = insertBits(l.bits4, p.Bits())
			} else {
				l.bits6 = insertBits(l.bits6, p.Bits())
			}
		}
		return true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		if a = a.Unmap(); !a.IsUnspecified() {
			setOnce(l.addrs, a, name)
		}
		return true
	}
	if rule, ok := strings.CutPrefix(s, "@@"); ok {
		d, ok := adblockDomain(rule)
		if !ok || !validDomain(d) {
			return false
		}
		if !slices.Contains(l.allowed[d], name) {
			l.allowed[d] = append(l.allowed[d], name)
		}
		return true
	}
	if d, ok := adblockDomain(s); ok {
		return l.addDomain(name, d)
	}
	if strings.HasPrefix(s, "|") {
		return false
	}
	return l.addDomain(name, strings.TrimPrefix(s, "*."))
}

// adblockDomain returns the domain of s, an adblock rule for a domain and
// its subdomains: "||bad.example^", maybe followed by "|" or the option
// "$important", or "||bad.example" alone. It returns false if s isn't one,
// such as a rule with other options, which change what it means.
func adblockDomain(s string) (string, bool) {
	rule, ok := strings.CutPrefix(s, "||")
	if !ok {
		return "", false
	}
	d, rest, _ := strings.Cut(rule, "^")
	switch strings.TrimSuffix(rest, "|") {
	case "", "$important":
		return d, true
	}
	return "", false
}

// addDomain adds domain d to list name, in lower case without a trailing
// dot. It returns false if d isn't a domain name: letters, digits, -, _
// and dots, with no empty label.
func (l *Lists) addDomain(name, d string) bool {
	d = strings.TrimSuffix(strings.ToLower(d), ".")
	if !validDomain(d) {
		return false
	}
	setOnce(l.domains, d, name)
	return true
}

// validDomain reports whether d, in lower case without a trailing dot, is
// a domain name: letters, digits, -, _ and dots, with no empty label.
func validDomain(d string) bool {
	if d == "" {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return false
		}
	}
	return true
}

// setOnce sets m[k] to v unless k is already there, so the first list
// that names a host keeps it.
func setOnce[K comparable](m map[K]string, k K, v string) {
	if _, ok := m[k]; !ok {
		m[k] = v
	}
}

// insertBits returns sorted list bits with b added, if it isn't there.
func insertBits(bits []int, b int) []int {
	i, found := slices.BinarySearch(bits, b)
	if found {
		return bits
	}
	return slices.Insert(bits, i, b)
}

// Len returns how many entries the lists hold.
func (l *Lists) Len() int {
	if l == nil {
		return 0
	}
	return len(l.domains) + len(l.addrs) + len(l.networks)
}

// Domain returns the list that names host, a DNS name, or one of the
// domains above it (so "x.bad.example" is on a list of "bad.example"), and
// false if none does or l is nil. A list's exception for host or a domain
// between it and the listed one (adblock "@@") keeps that list from
// matching. Case and a trailing dot don't matter.
func (l *Lists) Domain(host string) (string, bool) {
	if l == nil || len(l.domains) == 0 {
		return "", false
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	var excepted []string // lists with an exception at or below this level
	for host != "" {
		excepted = append(excepted, l.allowed[host]...)
		if list, ok := l.domains[host]; ok && !slices.Contains(excepted, list) {
			return list, true
		}
		_, host, _ = strings.Cut(host, ".")
	}
	return "", false
}

// Addr returns the list that has address a, or a network holding it, and
// false if none does or l is nil.
func (l *Lists) Addr(a netip.Addr) (string, bool) {
	if l == nil || !a.IsValid() {
		return "", false
	}
	a = a.Unmap()
	if list, ok := l.addrs[a]; ok {
		return list, true
	}
	bits := l.bits6
	if a.Is4() {
		bits = l.bits4
	}
	for _, b := range bits {
		p, err := a.Prefix(b)
		if err != nil {
			continue
		}
		if list, ok := l.networks[p]; ok {
			return list, true
		}
	}
	return "", false
}

// Check looks for a listed host in p, whose IP addresses are src and dst
// (nil if it has none): the name a DNS query asks for or a TLS Client
// Hello names, its addresses, the names learned for them, and the
// addresses and aliases a DNS answer gives. On the first match it sets
// p.Listed and p.ListedHost and puts "[Blocklist NAME: host]" in front of
// p.Info. A nil l, or a p with no listed host, is left alone. It returns
// nothing.
func (l *Lists) Check(p *packet.Packet, src, dst net.IP) {
	if l.Len() == 0 {
		return
	}
	list, host := l.find(p, src, dst)
	if list == "" {
		return
	}
	p.Listed, p.ListedHost = list, host
	p.Info = fmt.Sprintf("[Blocklist %s: %s] %s", list, host, p.Info)
}

// find returns the list and the host of p's first listed host (see
// Check), or two empty strings if it has none. Names asked for come first,
// as they say most about what p is for.
func (l *Lists) find(p *packet.Packet, src, dst net.IP) (list, host string) {
	var asked, answered []string
	if p.DNS != nil {
		asked, answered = append(asked, p.DNS.Name), p.DNS.CNAMEs
	}
	if list, host := l.firstDomain(append(asked, p.ServerName)); list != "" {
		return list, host
	}
	addrs := []netip.Addr{}
	for _, ip := range []net.IP{src, dst} {
		if a, ok := netip.AddrFromSlice(ip); ok {
			addrs = append(addrs, a)
		}
	}
	if p.DNS != nil {
		for _, s := range p.DNS.Addrs {
			if a, err := netip.ParseAddr(s); err == nil {
				addrs = append(addrs, a)
			}
		}
	}
	for _, a := range addrs {
		if list, ok := l.Addr(a); ok {
			return list, a.Unmap().String()
		}
	}
	return l.firstDomain(append([]string{p.SrcHost, p.DstHost}, answered...))
}

// firstDomain returns the list and the name (in lower case, without a
// trailing dot) of the first of names on a list, or two empty strings if
// none is.
func (l *Lists) firstDomain(names []string) (list, host string) {
	for _, n := range names {
		if n == "" {
			continue
		}
		if list, ok := l.Domain(n); ok {
			return list, strings.TrimSuffix(strings.ToLower(n), ".")
		}
	}
	return "", ""
}
