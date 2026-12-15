// Package config loads and saves observe's settings file. The default
// settings live in default.jsonc, which is compiled into the binary and
// written out, comments and all, as the user's config file the first time
// observe runs, so the file always shows every setting and its value. The
// file is JSON with comments and trailing commas allowed (see jsonc.go).
package config

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

//go:embed default.jsonc
var defaultJSON []byte

// Colour is how text is drawn: Light is the foreground on light terminal
// backgrounds and Dark on dark ones; Background, if set, is the same on
// both. Each is a hex colour ("#ff5f5f") or an ANSI 256-colour number
// ("203"); empty means the terminal's normal colour.
type Colour struct {
	Light      string `json:"light,omitempty"`
	Dark       string `json:"dark,omitempty"`
	Background string `json:"background,omitempty"`
}

// Class is the setting for one kind of traffic: whether its rows are
// coloured, and with what.
type Class struct {
	Enabled bool `json:"enabled"`
	Colour
}

// PaletteColour is one named colour that colour rules can use.
type PaletteColour struct {
	Name string `json:"name"`
	Colour
}

// Rule colours every packet that matches it with the palette colour named
// Colour. Exactly one of its matchers is set:
//
//   - Port, a TCP/UDP port in either direction;
//   - Protocol, the name in the Proto column (any case), such as SSH;
//   - Process, the program on this machine that sent or receives the packet,
//     matching when its name contains Process (any case), such as chrome.
type Rule struct {
	Port     int    `json:"port,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Process  string `json:"process,omitempty"`
	Colour   string `json:"colour"`
}

// What names what r matches, e.g. "port 8080", "protocol SSH" or "process
// chrome", for messages.
func (r Rule) What() string {
	switch {
	case r.Protocol != "":
		return "protocol " + r.Protocol
	case r.Process != "":
		return "process " + r.Process
	}
	return fmt.Sprintf("port %d", r.Port)
}

// Known lists the ids the settings file may use that the UI defines, for
// Validate: the classes of traffic and the packet list's columns, and how
// to check a list of ports to scan (nil checks nothing).
type Known struct {
	Classes []string
	Columns []string
	Ports   func(string) error
}

// Scan is how the Map tab scans a host for open ports.
type Scan struct {
	Ports     string `json:"ports"`      // e.g. "1-1024" or "22,80,443"
	TCP       bool   `json:"tcp"`        // try TCP ports
	UDP       bool   `json:"udp"`        // try UDP ports
	Random    bool   `json:"random"`     // in random order rather than in order
	Parallel  int    `json:"parallel"`   // probes at once
	TimeoutMS int    `json:"timeout_ms"` // how long a probe waits for an answer
	DelayMS   int    `json:"delay_ms"`   // the least time between starting two probes
	Banners   bool   `json:"banners"`    // read what open TCP ports send first

	SweepDelayMS int `json:"sweep_delay_ms"` // finding quiet hosts: the least time between two ARP requests

	TraceMaxHops int `json:"trace_max_hops"` // trace route: the most hops tried
	TraceWaitMS  int `json:"trace_wait_ms"`  // trace route: how long a probe waits for an answer
	TraceProbes  int `json:"trace_probes"`   // trace route: probes per hop
}

// Config is the whole settings file.
type Config struct {
	Colours    bool              `json:"colours"`      // colour rows at all
	Hostnames  bool              `json:"hostnames"`    // show learned names instead of addresses
	Columns    []string          `json:"columns"`      // the packet list's columns, by id, in order
	MaxPackets int               `json:"max_packets"`  // packets kept in memory before the oldest go
	DiskCache  bool              `json:"disk_cache"`   // also write every packet to a cache file
	Classes    map[string]Class  `json:"classes"`      // by class id, e.g. "tcp_reset"
	Palette    []PaletteColour   `json:"palette"`      // colours rules can use
	Rules      []Rule            `json:"colour_rules"` // first match wins
	PortNames  map[uint16]string `json:"port_names"`   // names that beat /etc/services
	Scan       Scan              `json:"scan"`         // port scans from the Map tab
	Blocklists []Blocklist       `json:"blocklists"`   // files of known-bad hosts, checked in order
}

// Blocklist is one file of known-bad hosts the user downloaded: where it
// is, what alerts and the "listed" filter call it, and how serious a
// match is.
type Blocklist struct {
	Path  string `json:"path"`  // the file; a leading ~/ is the home directory
	Name  string `json:"name"`  // "" for the file's name without its extension
	Level string `json:"level"` // "info", "warn" or "high"; "" for high
}

// ListName returns what b is called: its name, or else its file's name
// without the extension.
func (b Blocklist) ListName() string {
	if b.Name != "" {
		return b.Name
	}
	base := filepath.Base(b.Path)
	return strings.TrimSuffix(base, filepath.Ext(base))
}

// File returns b's path with a leading ~/ replaced by the home directory
// of the user who ran observe (the one behind sudo, as for Path). It
// returns the path as it is if there is no ~/ or no home is found.
func (b Blocklist) File() string {
	rest, ok := strings.CutPrefix(b.Path, "~/")
	if !ok {
		return b.Path
	}
	if u := sudoUser(); u != nil {
		return filepath.Join(u.HomeDir, rest)
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, rest)
	}
	return b.Path
}

// BlocklistLevels are the alert levels a blocklist may have.
var BlocklistLevels = []string{"info", "warn", "high"}

// Default returns the default settings from default.jsonc. It panics if
// that file is broken, which the tests rule out.
func Default() Config {
	var c Config
	if err := json.Unmarshal(strip(defaultJSON), &c); err != nil {
		panic("config: default.jsonc is invalid: " + err.Error())
	}
	return c
}

// DefaultJSON returns the default settings file exactly as shipped, with
// its comments.
func DefaultJSON() []byte { return bytes.Clone(defaultJSON) }

// Path returns where the config file lives: $XDG_CONFIG_HOME/observe/
// config.jsonc if that variable is set, otherwise ~/.config/observe/
// config.jsonc. Under sudo it uses the invoking user's home rather than
// root's, so the settings are the same with and without sudo. It returns an
// error if no home directory can be found.
func Path() (string, error) {
	if u := sudoUser(); u != nil {
		return filepath.Join(u.HomeDir, ".config", "observe", "config.jsonc"), nil
	}
	if dir := os.Getenv("XDG_CONFIG_HOME"); dir != "" {
		return filepath.Join(dir, "observe", "config.jsonc"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("can't find your home directory for the config file: %w", err)
	}
	return filepath.Join(home, ".config", "observe", "config.jsonc"), nil
}

// sudoUser returns the user who ran observe through sudo, or nil when not
// running as root under sudo (or when that user can't be looked up).
func sudoUser() *user.User {
	name := os.Getenv("SUDO_USER")
	if os.Geteuid() != 0 || name == "" || name == "root" {
		return nil
	}
	u, err := user.Lookup(name)
	if err != nil {
		return nil
	}
	return u
}

// Load reads the config file at path. Settings missing from the file keep
// their default values, so files from older versions still work; each entry
// in "classes" is replaced as a whole, and "port_names", if present,
// replaces the default list. Comments and trailing commas are allowed. If
// the file doesn't exist it writes the defaults there, with their comments,
// and reports created as true; if that write fails it
// still returns the defaults, along with the error. It returns an error,
// naming the file and line where possible, if the file can't be read, isn't
// valid JSON, has unknown settings, or fails Validate with known.
func Load(path string, known Known) (cfg Config, created bool, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Default(), true, Save(path, Default())
	}
	if err != nil {
		return Config{}, false, err
	}

	plain := strip(data) // same offsets as data, so lineOf still works
	cfg = Default()
	var keys map[string]json.RawMessage
	if json.Unmarshal(plain, &keys) == nil && keys["port_names"] != nil {
		cfg.PortNames = nil // the file's list is the whole list
	}
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, false, fmt.Errorf("%s%s: %w", path, lineOf(plain, err), err)
	}
	if err := cfg.Validate(known); err != nil {
		return Config{}, false, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, false, nil
}

// lineOf returns ":N", the line in data where the JSON error err, from a
// json.Decoder reading data, happened, or "" if err doesn't say where.
func lineOf(data []byte, err error) string {
	var offset int64 = -1
	var syntax *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syntax):
		offset = syntax.Offset
	case errors.As(err, &typ):
		offset = typ.Offset
	}
	if offset >= 0 {
		// A Decoder counts from the first non-space byte, and the blanked
		// comments at the top of a file are spaces.
		offset += int64(skipSpace(data, 0))
	}
	if offset < 0 || offset > int64(len(data)) {
		return ""
	}
	return ":" + strconv.Itoa(1+bytes.Count(data[:offset], []byte("\n")))
}

// ProtocolPattern matches the protocol names colour rules accept: what the
// Proto column can show, such as SSH, HTTP-ALT or mDNS.
var ProtocolPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)

// colourPattern matches the colour values lipgloss understands: an ANSI
// colour number or a #rrggbb hex colour.
var colourPattern = regexp.MustCompile(`^(\d{1,3}|#[0-9a-fA-F]{6})$`)

// check returns an error if any of c's values is neither empty nor a colour
// lipgloss understands, naming where with what.
func (c Colour) check(what string) error {
	for field, v := range map[string]string{"light": c.Light, "dark": c.Dark, "background": c.Background} {
		if v == "" {
			continue
		}
		n, err := strconv.Atoi(v)
		if !colourPattern.MatchString(v) || (err == nil && n > 255) {
			return fmt.Errorf("%s: %s colour %q should be a number from 0 to 255 or #rrggbb", what, field, v)
		}
	}
	return nil
}

// MinPackets and MaxPackets are the smallest and largest max_packets
// allowed: fewer makes the list useless, more risks running out of memory
// (each packet takes about its size plus 500 bytes).
const (
	MinPackets = 1000
	MaxPackets = 10_000_000
)

// The ranges a scan's settings must be in: probes at once (more could run
// out of open files), milliseconds a probe waits and between probes, and a
// trace route's hops and probes per hop.
const (
	MaxScanParallel = 1000
	MinScanTimeout  = 50
	MaxScanTimeout  = 60_000
	MaxScanDelay    = 60_000
	MaxTraceHops    = 64
	MaxTraceProbes  = 5
)

// check returns what is wrong with scan settings s, or nil: a number out
// of range, or ports that checkPorts (if not nil) rejects.
func (s Scan) check(checkPorts func(string) error) error {
	switch {
	case s.Parallel < 1 || s.Parallel > MaxScanParallel:
		return fmt.Errorf("scan: parallel %d is out of range; use 1 to %d", s.Parallel, MaxScanParallel)
	case s.TimeoutMS < MinScanTimeout || s.TimeoutMS > MaxScanTimeout:
		return fmt.Errorf("scan: timeout_ms %d is out of range; use %d to %d", s.TimeoutMS, MinScanTimeout, MaxScanTimeout)
	case s.DelayMS < 0 || s.DelayMS > MaxScanDelay:
		return fmt.Errorf("scan: delay_ms %d is out of range; use 0 to %d", s.DelayMS, MaxScanDelay)
	case s.SweepDelayMS < 0 || s.SweepDelayMS > MaxScanDelay:
		return fmt.Errorf("scan: sweep_delay_ms %d is out of range; use 0 to %d", s.SweepDelayMS, MaxScanDelay)
	case s.TraceMaxHops < 1 || s.TraceMaxHops > MaxTraceHops:
		return fmt.Errorf("scan: trace_max_hops %d is out of range; use 1 to %d", s.TraceMaxHops, MaxTraceHops)
	case s.TraceWaitMS < MinScanTimeout || s.TraceWaitMS > MaxScanTimeout:
		return fmt.Errorf("scan: trace_wait_ms %d is out of range; use %d to %d", s.TraceWaitMS, MinScanTimeout, MaxScanTimeout)
	case s.TraceProbes < 1 || s.TraceProbes > MaxTraceProbes:
		return fmt.Errorf("scan: trace_probes %d is out of range; use 1 to %d", s.TraceProbes, MaxTraceProbes)
	}
	if checkPorts != nil {
		if err := checkPorts(s.Ports); err != nil {
			return fmt.Errorf("scan: %w", err)
		}
	}
	return nil
}

// Validate checks c for mistakes a user could make when editing the file:
// max_packets out of range, scan settings out of range or with ports
// known.Ports rejects,
// classes not in known.Classes, columns not in known.Columns (or none, or
// one twice), bad colour values, an empty or ambiguous palette,
// and colour rules that don't have exactly one of port, protocol and
// process, have a bad port or protocol name, repeat an earlier rule, or use
// a colour name not in the palette. It returns the first problem found, or nil.
func (c Config) Validate(known Known) error {
	isClass := map[string]bool{}
	for _, id := range known.Classes {
		isClass[id] = true
	}
	for id, cl := range c.Classes {
		if !isClass[id] {
			return fmt.Errorf("unknown class %q in classes; known classes are %v", id, known.Classes)
		}
		if err := cl.check("class " + id); err != nil {
			return err
		}
	}

	if len(c.Columns) == 0 {
		return fmt.Errorf("columns: list at least one column; known columns are %v", known.Columns)
	}
	for i, id := range c.Columns {
		switch {
		case !slices.Contains(known.Columns, id):
			return fmt.Errorf("columns: unknown column %q; known columns are %v", id, known.Columns)
		case slices.Contains(c.Columns[:i], id):
			return fmt.Errorf("columns: %q is listed twice", id)
		}
	}

	if c.MaxPackets < MinPackets || c.MaxPackets > MaxPackets {
		return fmt.Errorf("max_packets: %d is out of range; use %d to %d", c.MaxPackets, MinPackets, MaxPackets)
	}
	if err := c.Scan.check(known.Ports); err != nil {
		return err
	}

	lists := map[string]bool{}
	for _, b := range c.Blocklists {
		name := b.ListName()
		switch {
		case b.Path == "":
			return errors.New(`blocklists: each list needs a "path" to its file`)
		case lists[strings.ToLower(name)]:
			return fmt.Errorf("blocklists: two lists are called %q; give one a different \"name\"", name)
		case strings.ContainsAny(name, " \t()\""):
			return fmt.Errorf("blocklists: list name %q can't have spaces, quotes or parentheses (filters use it)", name)
		case b.Level != "" && !slices.Contains(BlocklistLevels, b.Level):
			return fmt.Errorf("blocklists: %s has level %q; use %s", name, b.Level, strings.Join(BlocklistLevels, ", "))
		}
		lists[strings.ToLower(name)] = true
	}

	if len(c.Palette) == 0 {
		return errors.New("palette needs at least one colour")
	}
	names := map[string]bool{}
	for _, p := range c.Palette {
		if p.Name == "" || names[p.Name] {
			return fmt.Errorf("palette: every colour needs a different, non-empty name (problem: %q)", p.Name)
		}
		names[p.Name] = true
		if err := p.check("palette " + p.Name); err != nil {
			return err
		}
	}

	seen := map[string]bool{}
	for _, r := range c.Rules {
		set := 0
		for _, on := range []bool{r.Port != 0, r.Protocol != "", r.Process != ""} {
			if on {
				set++
			}
		}
		what := r.What()
		switch {
		case set != 1:
			return fmt.Errorf("colour_rules: each rule needs one of port, protocol or process (problem: %+v)", r)
		case r.Port != 0 && (r.Port < 1 || r.Port > 65535):
			return fmt.Errorf("colour_rules: %d is not a port; use 1 to 65535", r.Port)
		case r.Protocol != "" && !ProtocolPattern.MatchString(r.Protocol):
			return fmt.Errorf("colour_rules: %q is not a protocol name; use letters, digits, - _ . and +", r.Protocol)
		case r.Process != "" && strings.TrimSpace(r.Process) != r.Process:
			return fmt.Errorf("colour_rules: process %q starts or ends with spaces", r.Process)
		case seen[strings.ToLower(what)]:
			return fmt.Errorf("colour_rules: %s is listed twice", what)
		case !names[r.Colour]:
			return fmt.Errorf("colour_rules: %s uses colour %q, which is not in palette", what, r.Colour)
		}
		seen[strings.ToLower(what)] = true
	}
	return nil
}

// Save writes c to path, creating missing directories. If the file exists,
// only the values that differ from c are rewritten, so the user's comments
// and layout survive; otherwise it starts from default.jsonc, with its
// comments. It writes to a temporary file first and renames it into place,
// so a failed write never leaves a half-written config. Under sudo, the
// directories it creates and the file are given to the invoking user, so
// they stay editable without sudo. It returns an error if any step fails,
// including when the existing file isn't valid.
func Save(path string, c Config) error {
	base, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		base, err = defaultJSON, nil
	}
	if err != nil {
		return err
	}
	want, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tree, err := decodeOrdered(want)
	if err != nil {
		return err
	}
	data, err := patch(base, tree)
	if err != nil {
		return fmt.Errorf("can't update %s: %w", path, err)
	}

	created, err := mkdirAll(filepath.Dir(path))
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-*.jsonc")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	giveToSudoUser(append(created, path)...)
	return nil
}

// mkdirAll creates dir and any missing parents, like os.MkdirAll, and
// returns the directories it created, outermost first.
func mkdirAll(dir string) ([]string, error) {
	var missing []string
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(d); err == nil || d == filepath.Dir(d) {
			break
		}
		missing = append([]string{d}, missing...)
	}
	return missing, os.MkdirAll(dir, 0o755)
}

// giveToSudoUser changes the owner of each of paths to the user who ran
// observe through sudo. It does nothing when not running as root under
// sudo, and ignores failures: the files still work, just owned by root.
func giveToSudoUser(paths ...string) {
	uid, err1 := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, err2 := strconv.Atoi(os.Getenv("SUDO_GID"))
	if os.Geteuid() != 0 || err1 != nil || err2 != nil {
		return
	}
	for _, p := range paths {
		_ = os.Chown(p, uid, gid)
	}
}
