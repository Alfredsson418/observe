package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Blocklist is one file of known-bad hosts the user downloaded: where it
// is, what alerts and the "listed" filter call it, and how serious a
// match is. Folder is true for a file found in the blocklist folder
// rather than listed in the settings.
type Blocklist struct {
	Path   string `json:"path"`  // the file; a leading ~/ is the home directory
	Name   string `json:"name"`  // "" for the file's name without its extension
	Level  string `json:"level"` // "info", "warn" or "high"; "" for high
	Folder bool   `json:"-"`
}

// BlocklistLevels are the alert levels a blocklist may have.
var BlocklistLevels = []string{"info", "warn", "high"}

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
// (see expandHome).
func (b Blocklist) File() string { return expandHome(b.Path) }

// expandHome returns path with a leading ~/ replaced by the home directory
// of the user who ran observe (the one behind sudo, as for Path). It
// returns path as it is if there is no ~/ or no home is found.
func expandHome(path string) string {
	rest, ok := strings.CutPrefix(path, "~/")
	if !ok {
		return path
	}
	if u := sudoUser(); u != nil {
		return filepath.Join(u.HomeDir, rest)
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, rest)
	}
	return path
}

// BlocklistDir returns the folder the blocklist_folder setting names, for
// settings, the path of the settings file: a relative folder is in the
// settings file's folder, and a leading ~/ is the home directory. It
// returns "" when the setting is empty, which turns the folder off.
func (c Config) BlocklistDir(settings string) string {
	dir := expandHome(c.BlocklistFolder)
	if dir == "" || filepath.IsAbs(dir) {
		return dir
	}
	return filepath.Join(filepath.Dir(settings), dir)
}

// BlocklistFiles returns the blocklists to load, in order: those the
// blocklists setting lists, then every file in the blocklist folder (see
// BlocklistDir; settings is the settings file's path), by name, leaving
// out hidden files, folders and files the setting already lists, which
// keep its name and level. A missing folder adds nothing. It also returns
// a warning for each folder file skipped because a list before it has the
// same name, and an error if the folder can't be read.
func (c Config) BlocklistFiles(settings string) ([]Blocklist, []string, error) {
	lists := slices.Clone(c.Blocklists)
	dir := c.BlocklistDir(settings)
	if dir == "" {
		return lists, nil, nil
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return lists, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("blocklist folder: %w", err)
	}
	var warnings []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") || e.IsDir() {
			continue
		}
		b := Blocklist{Path: filepath.Join(dir, e.Name()), Folder: true}
		switch {
		case slices.ContainsFunc(lists, func(o Blocklist) bool { return samePath(o.File(), b.Path) }):
			continue // listed in the settings, with their name and level
		case slices.ContainsFunc(lists, func(o Blocklist) bool { return strings.EqualFold(o.ListName(), b.ListName()) }):
			warnings = append(warnings, fmt.Sprintf("blocklist folder: skipped %s, another list is called %s", e.Name(), b.ListName()))
			continue
		}
		lists = append(lists, b)
	}
	return lists, warnings, nil
}

// samePath reports whether paths a and b name the same file, once made
// absolute.
func samePath(a, b string) bool {
	a, errA := filepath.Abs(a)
	b, errB := filepath.Abs(b)
	return errA == nil && errB == nil && a == b
}
