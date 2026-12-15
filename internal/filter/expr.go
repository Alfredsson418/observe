package filter

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

// Filters are BPF with extra primitives that BPF can't express because
// packets don't carry them: "process NAME" (packets whose local process
// name contains NAME, any case; NAME may be several words or "quoted"),
// "pid N", "problem" (packets with a TCP problem) or "problem WORDS"
// (whose problem contains WORDS, any case, e.g. "problem retrans"), and
// "protocol NAME" (packets whose Proto column is NAME, any case, e.g.
// "protocol dns"; BPF's own "proto" is left alone), "listed" (packets to
// or from a host on a blocklist) or "listed NAME" (on the list NAME, or
// with the listed host NAME, any case), and "after TIME" and
// "before TIME" (packets at or after, or before, a time; see
// parseTimeSpec). A filter without them is handed to libpcap whole, exactly as
// typed. A filter with them is split at and/or/not and parentheses; each
// remaining piece must then be a complete BPF expression on its own
// ("port 80 or port 443", not "port 80 or 443").

// usesExtras matches filters that need the expression parser.
var usesExtras = regexp.MustCompile(`(?i)(^|[\s(!])(process|pid|problem|protocol|listed|after|before)(\s|\)|$)`)

// expr is one node of a parsed filter.
type expr struct {
	op   string  // "or", "and", "not", "bpf", "process", "pid", "problem", "protocol", "listed", "after" or "before"
	kids []*expr // operands of or, and, not
	text string  // the BPF text of a "bpf" leaf
	bpf  *pcap.BPF
	name string // lowercased, for "process", "problem" ("" for any problem), "protocol" and "listed" ("" for any list)
	pid  int
	when timeSpec  // the time of "after" and "before", as typed
	at   time.Time // that time, once the capture's start is known (see resolve)
}

// compileExpr parses the filter s, compiling its BPF pieces for link type
// link. It returns an error, for showing to the user, if s doesn't parse or
// a piece isn't valid BPF.
func compileExpr(s string, link layers.LinkType) (*expr, error) {
	if !usesExtras.MatchString(s) {
		return bpfLeaf(s, link)
	}
	p := &parser{toks: tokenize(s), link: link}
	e, err := p.or()
	if err == nil && p.pos < len(p.toks) {
		err = fmt.Errorf("unexpected %q in filter", p.toks[p.pos].text)
	}
	return e, err
}

// bpfLeaf compiles the BPF expression text for link type link into a leaf.
// It returns an error if text isn't valid BPF.
func bpfLeaf(text string, link layers.LinkType) (*expr, error) {
	b, err := pcap.NewBPF(link, packet.MaxSnaplen, text)
	if err != nil {
		return nil, fmt.Errorf("invalid filter %q: %w", text, err)
	}
	return &expr{op: "bpf", text: text, bpf: b}, nil
}

// token is one word of a filter; quoted is true for "quoted text".
type token struct {
	text   string
	quoted bool
}

// tokenize splits filter s into words, parentheses, && || and !, and
// "quoted strings" (without their quotes). An unclosed quote runs to the
// end.
func tokenize(s string) []token {
	var toks []token
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case c == ' ' || c == '\t' || c == '\n':
			i++
		case c == '(' || c == ')':
			toks = append(toks, token{text: string(c)})
			i++
		case strings.HasPrefix(s[i:], "&&") || strings.HasPrefix(s[i:], "||"):
			toks = append(toks, token{text: s[i : i+2]})
			i += 2
		case c == '!' && !strings.HasPrefix(s[i:], "!="):
			toks = append(toks, token{text: "!"})
			i++
		case c == '"':
			end := strings.IndexByte(s[i+1:], '"')
			if end < 0 {
				end = len(s) - i - 1
			}
			toks = append(toks, token{text: s[i+1 : i+1+end], quoted: true})
			i += end + 2
		default:
			j := i
			for j < len(s) && !strings.ContainsRune(" \t\n()\"", rune(s[j])) &&
				!strings.HasPrefix(s[j:], "&&") && !strings.HasPrefix(s[j:], "||") {
				j++
			}
			toks = append(toks, token{text: s[i:j]})
			i = j
		}
	}
	return toks
}

// parser reads a token list into an expr tree: or binds loosest, then and,
// then not, as in BPF.
type parser struct {
	toks []token
	pos  int
	link layers.LinkType
}

// peek returns the next token's text in lower case if it is an operator or
// parenthesis, and "" otherwise.
func (p *parser) peek() string {
	if p.pos >= len(p.toks) || p.toks[p.pos].quoted {
		return ""
	}
	switch t := strings.ToLower(p.toks[p.pos].text); t {
	case "or", "||", "and", "&&", "not", "!", "(", ")":
		return t
	}
	return ""
}

// or parses "a or b or ...". It returns the tree, or the first error.
func (p *parser) or() (*expr, error) {
	return p.binary("or", "||", p.and)
}

// and parses "a and b and ...". It returns the tree, or the first error.
func (p *parser) and() (*expr, error) {
	return p.binary("and", "&&", p.not)
}

// binary parses operands with next, joined by the operator word or its
// symbol sym, into one node of kind word. It returns the tree, or the
// first error.
func (p *parser) binary(word, sym string, next func() (*expr, error)) (*expr, error) {
	e, err := next()
	if err != nil {
		return nil, err
	}
	for t := p.peek(); t == word || t == sym; t = p.peek() {
		p.pos++
		r, err := next()
		if err != nil {
			return nil, err
		}
		e = &expr{op: word, kids: []*expr{e, r}}
	}
	return e, nil
}

// not parses "not x", "(x)" or a primitive. It returns the tree, or the
// first error.
func (p *parser) not() (*expr, error) {
	switch p.peek() {
	case "not", "!":
		p.pos++
		e, err := p.not()
		if err != nil {
			return nil, err
		}
		return &expr{op: "not", kids: []*expr{e}}, nil
	case "(":
		p.pos++
		e, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.peek() != ")" {
			return nil, fmt.Errorf("missing ) in filter")
		}
		p.pos++
		return e, nil
	}
	return p.primitive()
}

// primitive parses the words up to the next operator or parenthesis: a
// process, pid, problem or protocol term, or a piece of BPF. It returns the leaf, or an error
// if there are no words or they don't make a valid term.
func (p *parser) primitive() (*expr, error) {
	var words []string
	for p.pos < len(p.toks) && p.peek() == "" {
		words = append(words, p.toks[p.pos].text)
		p.pos++
	}
	if len(words) == 0 {
		if p.pos < len(p.toks) {
			return nil, fmt.Errorf("expected a filter before %q", p.toks[p.pos].text)
		}
		return nil, fmt.Errorf("the filter ends too early")
	}
	switch strings.ToLower(words[0]) {
	case "process":
		name := strings.TrimSpace(strings.Join(words[1:], " "))
		if name == "" {
			return nil, fmt.Errorf(`"process" needs a name, e.g. process chrome`)
		}
		return &expr{op: "process", name: strings.ToLower(name)}, nil
	case "pid":
		pid, err := strconv.Atoi(strings.Join(words[1:], ""))
		if len(words) != 2 || err != nil || pid <= 0 {
			return nil, fmt.Errorf(`"pid" needs a process number, e.g. pid 4242`)
		}
		return &expr{op: "pid", pid: pid}, nil
	case "problem":
		return &expr{op: "problem", name: strings.ToLower(strings.Join(words[1:], " "))}, nil
	case "protocol":
		name := strings.Trim(strings.TrimSpace(strings.Join(words[1:], " ")), `"`)
		if name == "" {
			return nil, fmt.Errorf(`"protocol" needs a name from the Proto column, e.g. protocol dns`)
		}
		return &expr{op: "protocol", name: strings.ToLower(name)}, nil
	case "listed":
		if len(words) > 2 {
			return nil, fmt.Errorf(`"listed" takes one list or host name, e.g. listed malware`)
		}
		return &expr{op: "listed", name: strings.ToLower(strings.Join(words[1:], ""))}, nil
	case "after", "before":
		op := strings.ToLower(words[0])
		ts, err := parseTimeSpec(strings.Join(words[1:], " "))
		if len(words) < 2 || err != nil {
			return nil, fmt.Errorf(`"%s" needs a time: %v`, op, errTimeFormat)
		}
		return &expr{op: op, when: ts}, nil
	}
	return bpfLeaf(strings.Join(words, " "), p.link)
}

// match reports whether packet p passes e.
func (e *expr) match(p packet.Packet) bool {
	switch e.op {
	case "or":
		return e.kids[0].match(p) || e.kids[1].match(p)
	case "and":
		return e.kids[0].match(p) && e.kids[1].match(p)
	case "not":
		return !e.kids[0].match(p)
	case "process":
		return p.Process != "" && strings.Contains(strings.ToLower(p.Process), e.name)
	case "pid":
		return p.PID == e.pid
	case "problem":
		return p.Problem != "" && strings.Contains(strings.ToLower(p.Problem), e.name)
	case "protocol":
		return strings.EqualFold(p.Proto, e.name)
	case "listed":
		return p.Listed != "" && (e.name == "" || strings.EqualFold(p.Listed, e.name) || strings.EqualFold(p.ListedHost, e.name))
	case "after":
		return !p.Time.Before(e.at)
	case "before":
		return p.Time.Before(e.at)
	}
	if len(p.Data) == 0 {
		return false // gopacket's matcher would index an empty slice
	}
	ci := gopacket.CaptureInfo{Timestamp: p.Time, CaptureLength: len(p.Data), Length: max(p.Length, len(p.Data))}
	return e.bpf.Matches(ci, p.Data)
}

// needsProcesses reports whether e has a process or pid term anywhere.
func (e *expr) needsProcesses() bool {
	if e.op == "process" || e.op == "pid" {
		return true
	}
	for _, k := range e.kids {
		if k.needsProcesses() {
			return true
		}
	}
	return false
}

// resolve sets the moment of every "after" and "before" term in e from
// start, the time of the capture's first packet. It returns nothing.
func (e *expr) resolve(start time.Time) {
	if e.op == "after" || e.op == "before" {
		e.at = e.when.resolve(start)
	}
	for _, k := range e.kids {
		k.resolve(start)
	}
}

// userspace reports whether e has a term only observe can check (process,
// pid, problem, protocol or a time), so libpcap can't run it whole.
func (e *expr) userspace() bool {
	switch e.op {
	case "process", "pid", "problem", "protocol", "listed", "after", "before":
		return true
	}
	for _, k := range e.kids {
		if k.userspace() {
			return true
		}
	}
	return false
}

// kernel returns BPF that lets through at least every packet e passes, for
// the kernel to drop the rest early, or "" if every packet must be checked
// by match. Parts of an "and" that are plain BPF qualify; anything that
// depends on a process, a TCP problem, a protocol name, a blocklist or a
// time doesn't.
func (e *expr) kernel() string {
	if !e.userspace() {
		return e.bpfText()
	}
	if e.op != "and" {
		return ""
	}
	var parts []string
	for _, k := range e.kids {
		if t := k.kernel(); t != "" {
			parts = append(parts, "("+t+")")
		}
	}
	return strings.Join(parts, " and ")
}

// bpfText returns e, which must have no process, pid, problem or protocol terms, as
// BPF.
func (e *expr) bpfText() string {
	switch e.op {
	case "not":
		return "not (" + e.kids[0].bpfText() + ")"
	case "and", "or":
		return "(" + e.kids[0].bpfText() + ") " + e.op + " (" + e.kids[1].bpfText() + ")"
	}
	return e.text
}
