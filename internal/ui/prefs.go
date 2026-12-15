package ui

import (
	"maps"
	"slices"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/config"
	"github.com/Alfredsson418/observe/internal/scan"
	"github.com/Alfredsson418/observe/internal/ui/widget"
)

// Prefs are the user's settings and where they are saved. One Prefs is
// shared, by pointer, between the setup screen and every packet view started
// from it, so changes made in the options popup are still there after going
// back to setup and starting again.
type Prefs struct {
	Config config.Config
	Path   string // the config file to save changes to; "" means don't save
	// CacheDir is where disk caches go; "" means pcapfile.DefaultCacheDir.
	CacheDir string
	// Warning is a problem found while loading, such as blocklist lines
	// that were skipped, for the first packet view to show once; "" if none.
	Warning string
	// Blocklists are the blocklists loaded, for the options popup to show,
	// and BlocklistDir the folder searched for more ("" if turned off).
	Blocklists   []ListInfo
	BlocklistDir string
}

// ListInfo is what the options popup shows about one loaded blocklist: its
// name, file, alert level ("" for high), whether it came from the
// blocklist folder, the entries it added and the lines it skipped.
type ListInfo struct {
	Name, Path, Level string
	Folder            bool
	Entries, Skipped  int
}

// KnownIDs returns the ids the settings file may use for classes of
// traffic and for columns, and how to check ports to scan, for config.Load
// to check the file against.
func KnownIDs() config.Known {
	return config.Known{Classes: widget.ClassIDs(), Columns: ColumnIDs(), Ports: func(s string) error {
		_, err := scan.ParsePorts(s)
		return err
	}}
}

// orDefault returns p, or new Prefs holding the default settings and no
// path (so nothing is saved) if p is nil.
func orDefault(p *Prefs) *Prefs {
	if p == nil {
		return &Prefs{Config: config.Default()}
	}
	return p
}

// configSavedMsg reports the end of a config save started by saveConfigCmd:
// err is nil on success, and path is the file written.
type configSavedMsg struct {
	path string
	err  error
}

// saveConfigCmd returns a command that writes cfg to path and reports the
// result with a configSavedMsg.
func saveConfigCmd(path string, cfg config.Config) tea.Cmd {
	return func() tea.Msg {
		return configSavedMsg{path: path, err: config.Save(path, cfg)}
	}
}

// sameSettings reports whether a and b agree on the settings the options
// popup can change: host names and colours on/off, the columns, the
// memory limit and disk cache, the classes and the colour rules. An empty and a missing list of colour rules
// count as the same.
func sameSettings(a, b config.Config) bool {
	return a.Colours == b.Colours && a.Hostnames == b.Hostnames &&
		slices.Equal(a.Columns, b.Columns) &&
		a.MaxPackets == b.MaxPackets && a.DiskCache == b.DiskCache &&
		maps.Equal(a.Classes, b.Classes) &&
		slices.Equal(a.Rules, b.Rules) && a.Scan == b.Scan
}

// storeSettings copies the options popup's settings from the packet list
// into the shared prefs. If they changed and prefs has a path, it returns a
// command that saves them; otherwise it returns nil.
func (m *Model) storeSettings() tea.Cmd {
	cfg := m.list.ToConfig(m.prefs.Config)
	cfg.Hostnames = m.hostnames
	cfg.Columns = columnSetting(m.columns)
	cfg.MaxPackets, cfg.DiskCache = m.maxPackets, m.diskCache
	cfg.Scan = m.scanForm.settings()
	if sameSettings(cfg, m.prefs.Config) {
		return nil
	}
	m.prefs.Config = cfg
	if m.prefs.Path == "" {
		return nil
	}
	return saveConfigCmd(m.prefs.Path, cfg)
}
