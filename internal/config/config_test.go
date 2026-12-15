package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// ids are the class and column ids the tests validate against; they match
// the ui package's.
var ids = Known{
	Classes: []string{"tcp", "tls", "http", "tcp_control", "tcp_reset", "tcp_problem", "udp", "dns", "icmp", "icmp_error", "arp", "malformed"},
	Columns: []string{"no", "time", "source", "destination", "proto", "process", "length", "captured", "ttl", "flags", "problem", "info"},
	Ports: func(s string) error {
		if strings.ContainsAny(s, "abcdefghijklmnopqrstuvwxyz") || strings.TrimSpace(s) == "" {
			return errors.New("ports are numbers")
		}
		return nil
	},
}

// TestDefaultIsValid checks that default.jsonc parses, passes validation and
// has an entry for every class.
func TestDefaultIsValid(t *testing.T) {
	d := Default()
	if err := d.Validate(ids); err != nil {
		t.Fatal(err)
	}
	for _, id := range ids.Classes {
		if _, ok := d.Classes[id]; !ok {
			t.Errorf("default.jsonc has no entry for class %q", id)
		}
	}
	if s := d.Scan; s.Ports != "1-1024" || !s.TCP || s.UDP || !s.Random || s.Parallel != 100 {
		t.Errorf("unexpected scan defaults: %+v", s)
	}
	if !d.Colours || d.PortNames[53] != "DNS" || len(d.Rules) != 0 {
		t.Errorf("unexpected defaults: %+v", d)
	}
}

// TestLoadCreatesDefaults checks that a missing file is created, in missing
// directories, holding exactly the defaults.
func TestLoadCreatesDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new", "dir", "config.jsonc")
	cfg, created, err := Load(path, ids)
	if err != nil || !created {
		t.Fatalf("created=%v err=%v", created, err)
	}
	if !reflect.DeepEqual(cfg, Default()) {
		t.Fatal("a new config should hold the defaults")
	}
	if data, _ := os.ReadFile(path); string(data) != string(DefaultJSON()) {
		t.Fatal("a new config should be default.jsonc exactly, comments included")
	}
	again, created, err := Load(path, ids)
	if err != nil || created || !reflect.DeepEqual(again, Default()) {
		t.Fatalf("reading the written file back: created=%v err=%v", created, err)
	}
}

// TestLoadKeepsDefaultsForMissingSettings checks that a partial file only
// overrides what it sets.
func TestLoadKeepsDefaultsForMissingSettings(t *testing.T) {
	path := writeFile(t, `{
		"colours": false,
		"classes": { "dns": { "enabled": false, "light": "1", "dark": "2" } },
		"colour_rules": [ { "port": 8080, "colour": "green" } ],
		"scan": { "udp": true }
	}`)
	cfg, created, err := Load(path, ids)
	if err != nil || created {
		t.Fatalf("created=%v err=%v", created, err)
	}
	if cfg.Colours || cfg.Classes["dns"].Enabled || cfg.Classes["dns"].Dark != "2" {
		t.Errorf("file settings not applied: %+v", cfg)
	}
	if cfg.Classes["tcp"] != Default().Classes["tcp"] || len(cfg.Palette) != len(Default().Palette) {
		t.Error("settings missing from the file should keep their defaults")
	}
	if !cfg.Scan.UDP || cfg.Scan.Ports != Default().Scan.Ports || !cfg.Scan.TCP {
		t.Errorf("scan settings missing from the file should keep their defaults: %+v", cfg.Scan)
	}
	if len(cfg.Rules) != 1 || cfg.Rules[0].Port != 8080 {
		t.Errorf("colour rules: %+v", cfg.Rules)
	}
	if len(cfg.PortNames) != len(Default().PortNames) {
		t.Error("without port_names in the file, the default names should stay")
	}
}

// TestLoadComments checks that comments and trailing commas are allowed,
// that "//" inside strings is kept, and that port_names in the file replaces
// the default list.
func TestLoadComments(t *testing.T) {
	path := writeFile(t, `// my settings
	{
		/* off for now */ "colours": false, // trailing comment
		"port_names": { "8080": "http://proxy", },
		"colour_rules": [
			{ "protocol": "ssh", "colour": "blue", },
		],
	}`)
	cfg, _, err := Load(path, ids)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Colours || cfg.PortNames[8080] != "http://proxy" || len(cfg.Rules) != 1 || cfg.Rules[0].Protocol != "ssh" {
		t.Errorf("settings not read: %+v", cfg)
	}
	if _, ok := cfg.PortNames[53]; ok {
		t.Error("port_names in the file should replace the defaults, not add to them")
	}
}

// TestLoadErrors checks that broken files are reported with the file, the
// line where possible and the problem, and are never overwritten.
func TestLoadErrors(t *testing.T) {
	tests := []struct{ name, body, want string }{
		{"syntax", "{\n  \"colours\": true,\n  oops\n}", "config.json:3:"},
		{"wrong type", "{\n\n  \"colours\": \"yes\"\n}", "config.json:3:"},
		{"unknown setting", `{"colors": true}`, `unknown field "colors"`},
		{"unknown class", `{"classes": {"ftp": {"enabled": true}}}`, `unknown class "ftp"`},
		{"bad colour", `{"classes": {"tcp": {"enabled": true, "dark": "300"}}}`, "0 to 255 or #rrggbb"},
		{"bad hex", `{"classes": {"tcp": {"enabled": true, "dark": "#12345"}}}`, "0 to 255 or #rrggbb"},
		{"line after comments", "// note\n// note\n{\n  \"colours\": 1\n}", "config.json:4:"},
		{"empty palette", `{"palette": []}`, "at least one colour"},
		{"duplicate palette name", `{"palette": [{"name": "a"}, {"name": "a"}]}`, "different, non-empty name"},
		{"nothing to match", `{"colour_rules": [{"colour": "red"}]}`, "one of port, protocol or process"},
		{"port and protocol", `{"colour_rules": [{"port": 22, "protocol": "SSH", "colour": "red"}]}`, "one of port, protocol or process"},
		{"protocol and process", `{"colour_rules": [{"protocol": "SSH", "process": "ssh", "colour": "red"}]}`, "one of port, protocol or process"},
		{"old service key", `{"colour_rules": [{"service": "SSH", "colour": "red"}]}`, `unknown field "service"`},
		{"spaced process", `{"colour_rules": [{"process": " chrome", "colour": "red"}]}`, "starts or ends with spaces"},
		{"repeated process", `{"colour_rules": [{"process": "Chrome", "colour": "red"}, {"process": "chrome", "colour": "blue"}]}`, "listed twice"},
		{"bad port", `{"colour_rules": [{"port": 70000, "colour": "red"}]}`, "70000 is not a port"},
		{"bad protocol", `{"colour_rules": [{"protocol": "my proto", "colour": "red"}]}`, "not a protocol name"},
		{"repeated port", `{"colour_rules": [{"port": 80, "colour": "red"}, {"port": 80, "colour": "blue"}]}`, "listed twice"},
		{"repeated protocol", `{"colour_rules": [{"protocol": "SSH", "colour": "red"}, {"protocol": "ssh", "colour": "blue"}]}`, "listed twice"},
		{"unknown colour", `{"colour_rules": [{"port": 80, "colour": "mauve"}]}`, `"mauve", which is not in palette`},
		{"no columns", `{"columns": []}`, "at least one column"},
		{"too few packets", `{"max_packets": 10}`, "max_packets: 10 is out of range"},
		{"too many packets", `{"max_packets": 100000000}`, "out of range"},
		{"unknown column", `{"columns": ["no", "size"]}`, `unknown column "size"`},
		{"repeated column", `{"columns": ["info", "no", "info"]}`, `"info" is listed twice`},
		{"no parallel probes", `{"scan": {"parallel": 0}}`, "scan: parallel 0 is out of range"},
		{"short timeout", `{"scan": {"timeout_ms": 1}}`, "scan: timeout_ms 1 is out of range"},
		{"negative delay", `{"scan": {"delay_ms": -5}}`, "scan: delay_ms -5 is out of range"},
		{"bad scan ports", `{"scan": {"ports": "http"}}`, "scan: ports are numbers"},
		{"negative sweep delay", `{"scan": {"sweep_delay_ms": -1}}`, "scan: sweep_delay_ms -1 is out of range"},
		{"too many trace hops", `{"scan": {"trace_max_hops": 100}}`, "scan: trace_max_hops 100 is out of range"},
		{"short trace wait", `{"scan": {"trace_wait_ms": 1}}`, "scan: trace_wait_ms 1 is out of range"},
		{"no trace probes", `{"scan": {"trace_probes": 0}}`, "scan: trace_probes 0 is out of range"},
		{"blocklist without path", `{"blocklists": [{"name": "x"}]}`, `each list needs a "path"`},
		{"blocklist level", `{"blocklists": [{"path": "a.txt", "level": "critical"}]}`, `a has level "critical"; use info, warn, high`},
		{"blocklist twice", `{"blocklists": [{"path": "x/a.txt"}, {"path": "y/A.hosts"}]}`, `two lists are called "A"`},
		{"blocklist spaced name", `{"blocklists": [{"path": "a.txt", "name": "my list"}]}`, "can't have spaces"},
	}
	for _, tt := range tests {
		path := writeFile(t, tt.body)
		_, _, err := Load(path, ids)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: got %v, want an error containing %q", tt.name, err, tt.want)
		}
		if b, _ := os.ReadFile(path); string(b) != tt.body {
			t.Errorf("%s: the broken file was changed", tt.name)
		}
	}
}

// TestSaveRoundTrip checks that saved settings load back unchanged, that
// a new file has every setting and the default comments, and that no
// temporary files are left behind.
func TestSaveRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.jsonc")
	cfg := Default()
	cfg.Colours = false
	cfg.Columns = []string{"info", "ttl", "no"}
	cfg.MaxPackets, cfg.DiskCache = 50000, true
	cfg.Rules = []Rule{{Port: 5432, Colour: "blue"}, {Protocol: "SSH", Colour: "red"}, {Process: "Google Chrome", Colour: "green"}}
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	got, _, err := Load(path, ids)
	if err != nil || !reflect.DeepEqual(got, cfg) {
		t.Fatalf("round trip: err=%v\n got %+v\nwant %+v", err, got, cfg)
	}
	data, _ := os.ReadFile(path)
	for _, want := range []string{`"palette"`, `"malformed"`, `"5353": "mDNS"`, "// observe settings.", `{ "protocol": "SSH", "colour": "red" }`, `{ "process": "Google Chrome", "colour": "green" }`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("saved file should spell out every setting; missing %s", want)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("temporary files left behind: %v", entries)
	}
}

// TestSaveKeepsComments checks that saving changes only the values that
// changed: comments, alignment and untouched values stay as the user wrote
// them, and settings the file lacks are added.
func TestSaveKeepsComments(t *testing.T) {
	body := `// mine
{
  "colours": true, // keep this comment
  "classes": {
    // DNS is noisy
    "dns":  { "enabled": true,  "light": "#af5f00", "dark": "#ffd787" },
    "arp":  { "enabled": true,  "dark": "#d7d7af" },
  },
  "colour_rules": [
    { "port": 22, "colour": "green" } // ssh
  ]
}
`
	path := writeFile(t, body)
	cfg, _, err := Load(path, ids)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Colours = false
	dns := cfg.Classes["dns"]
	dns.Enabled = false
	cfg.Classes["dns"] = dns
	cfg.Rules = append(cfg.Rules, Rule{Process: "node", Colour: "purple"})
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}

	data, _ := os.ReadFile(path)
	got := string(data)
	for _, want := range []string{
		"// mine\n",
		`"colours": false, // keep this comment`,
		"// DNS is noisy",
		`"dns":  { "enabled": false,  "light": "#af5f00", "dark": "#ffd787" },`,
		`"arp":  { "enabled": true,  "dark": "#d7d7af" },`,
		`{ "process": "node", "colour": "purple" }`,
		`"palette": [`, // missing from the file, so added
	} {
		if !strings.Contains(got, want) {
			t.Errorf("saved file should contain %q:\n%s", want, got)
		}
	}
	again, _, err := Load(path, ids)
	if err != nil || !reflect.DeepEqual(again, cfg) {
		t.Fatalf("reading it back: err=%v\n got %+v\nwant %+v", err, again, cfg)
	}
}

// TestPathUsesXDG checks that XDG_CONFIG_HOME is respected.
func TestPathUsesXDG(t *testing.T) {
	if os.Geteuid() == 0 && os.Getenv("SUDO_USER") != "" {
		t.Skip("under sudo the invoking user's home wins")
	}
	t.Setenv("XDG_CONFIG_HOME", "/tmp/xdg")
	if p, err := Path(); err != nil || p != "/tmp/xdg/observe/config.jsonc" {
		t.Fatalf("Path() = %q, %v", p, err)
	}
}

// writeFile writes body to a config.json in a new temporary directory and
// returns its path.
func writeFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestBlocklists checks a valid blocklists setting: a list is called by
// its name or else its file's name, and ~/ is the home directory.
func TestBlocklists(t *testing.T) {
	path := writeFile(t, `{"blocklists": [{"path": "~/lists/malware.txt", "level": "warn"}, {"path": "/x/ads.txt", "name": "ads"}]}`)
	cfg, _, err := Load(path, ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Blocklists) != 2 || cfg.Blocklists[0].ListName() != "malware" || cfg.Blocklists[1].ListName() != "ads" {
		t.Fatalf("blocklists %+v", cfg.Blocklists)
	}
	t.Setenv("HOME", "/home/me")
	if got := cfg.Blocklists[0].File(); os.Geteuid() != 0 && got != filepath.Join("/home/me", "lists", "malware.txt") {
		t.Errorf("File() = %q", got)
	}
	if got := cfg.Blocklists[1].File(); got != "/x/ads.txt" {
		t.Errorf("File() = %q", got)
	}
}

// TestBlocklistFolder checks the blocklist folder: by default next to the
// settings file; its files load after the listed ones, by name, without
// hidden files and folders; a file the settings list keeps their name and
// level; a name already taken is skipped with a warning; and a missing or
// turned-off folder adds nothing.
func TestBlocklistFolder(t *testing.T) {
	dir := t.TempDir()
	settings := filepath.Join(dir, "config.jsonc")
	folder := filepath.Join(dir, "blocklists")
	for _, name := range []string{"b-ads.txt", "a-malware.hosts", ".DS_Store", "listed.txt", "ads.txt"} {
		if err := os.MkdirAll(folder, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	os.Mkdir(filepath.Join(folder, "old"), 0o755)

	cfg := Default()
	if got := cfg.BlocklistDir(settings); got != folder {
		t.Errorf("default folder %q, want %q", got, folder)
	}
	cfg.Blocklists = []Blocklist{{Path: filepath.Join(folder, "listed.txt"), Level: "info"}, {Path: "/elsewhere/ads.txt"}}
	lists, warnings, err := cfg.BlocklistFiles(settings)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, b := range lists {
		names = append(names, fmt.Sprintf("%s:%s:%v", b.ListName(), b.Level, b.Folder))
	}
	want := "listed:info:false ads::false a-malware::true b-ads::true"
	if strings.Join(names, " ") != want {
		t.Errorf("lists %q, want %q", strings.Join(names, " "), want)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "skipped ads.txt, another list is called ads") {
		t.Errorf("warnings %q", warnings)
	}

	cfg.BlocklistFolder = ""
	if lists, _, _ := cfg.BlocklistFiles(settings); len(lists) != 2 {
		t.Errorf("folder off: %d lists", len(lists))
	}
	cfg.BlocklistFolder = "nowhere"
	if lists, _, err := cfg.BlocklistFiles(settings); len(lists) != 2 || err != nil {
		t.Errorf("missing folder: %d lists, %v", len(lists), err)
	}
}
