// observe is a terminal UI for live packet capture.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/Alfredsson418/observe/internal/blocklist"
	"github.com/Alfredsson418/observe/internal/capture"
	"github.com/Alfredsson418/observe/internal/config"
	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/Alfredsson418/observe/internal/procs"
	"github.com/Alfredsson418/observe/internal/ui"
)

// main starts observe in one of two ways. With no arguments it opens the
// setup screen, where the user picks an interface and filter. Otherwise it
// parses the flags, opens a pcap file (-r) or a live capture, and shows the
// packets; with -l it lists the interfaces instead, and with -defaults it
// prints the default settings. Before showing packets it loads the settings
// file (see loadPrefs). Either way it runs until the user quits. Any setup
// error is printed and exits with status 1.
func main() {
	iface := flag.String("i", "", "interface to capture on (default: first non-loopback interface)")
	filter := flag.String("f", "", `capture filter, e.g. "tcp port 443" or "process chrome" (may also be given as trailing arguments)`)
	file := flag.String("r", "", "read packets from a pcap/pcapng file instead of capturing live")
	list := flag.Bool("l", false, "list available interfaces and exit")
	snaplen := flag.Int("s", packet.DefaultSnaplen, "snapshot length: max bytes captured per packet")
	configPath := flag.String("config", "", "settings file (default: ~/.config/observe/config.jsonc)")
	defaults := flag.Bool("defaults", false, "print the default settings and exit")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: observe [options] [filter expression]\n\n"+
			"Run without arguments to choose the interface and filter interactively.\n\n"+
			"Examples:\n  observe\n  observe -i en0\n  observe -i lo0 tcp port 8080\n\nOptions:\n")
		flag.PrintDefaults()
	}

	if len(os.Args) == 1 {
		runSetup(loadPrefs(""))
		return
	}
	flag.Parse()

	if *defaults {
		os.Stdout.Write(config.DefaultJSON())
		return
	}
	if *list {
		if err := listDevices(); err != nil {
			fail(err)
		}
		return
	}

	prefs := loadPrefs(*configPath)
	if *filter == "" && flag.NArg() > 0 {
		*filter = strings.Join(flag.Args(), " ")
	}
	lists := loadLists(prefs)
	live := func() capture.Options { return liveOptions(prefs, lists, *snaplen) }
	var src *capture.Source
	var err error
	if *file != "" {
		// A file doesn't say which process sent a packet: no watcher.
		src, err = capture.OpenFile(*file, *filter, capture.Options{Names: portNames(prefs), Lists: lists})
	} else {
		if *iface == "" {
			if *iface, err = capture.DefaultDevice(); err != nil {
				fail(err)
			}
		}
		src, err = capture.Open(*iface, *filter, live())
	}
	if err != nil {
		fail(err)
	}
	run(ui.Start(src, prefs, func() tea.Model {
		// Going back from a capture started with flags: offer the full
		// setup screen. If listing fails, it shows "no interfaces found".
		devs, _ := capture.Devices()
		return ui.NewSetup(devs, liveOpener(live()), prefs)
	}))
}

// loadPrefs loads the settings file at path, or at config.Path() if path is
// "". The first time, it writes the default settings there and says so. It returns the settings for the
// UI. If the file is broken it exits with status 1, saying how to fix it; if
// the defaults can't be written it warns and goes on with them.
func loadPrefs(path string) *ui.Prefs {
	if path == "" {
		var err error
		if path, err = config.Path(); err != nil {
			fail(err)
		}
	}
	cfg, created, err := config.Load(path, ui.KnownIDs())
	switch {
	case created && err != nil:
		fmt.Fprintln(os.Stderr, "observe: using the default settings; couldn't save them:", err)
	case created:
		fmt.Fprintln(os.Stderr, "observe: wrote the default settings to", path)
	case err != nil:
		fail(fmt.Errorf("bad settings file; fix it, or delete it to get the defaults back: %w", err))
	}
	return &ui.Prefs{Config: cfg, Path: path}
}

// loadLists reads the blocklists the settings in prefs list and those in
// the blocklist folder, for every capture to share, and records in prefs
// what was loaded (for the options popup) and any warnings (for the packet
// view to show). It returns nil when there are no lists, and exits with
// status 1, saying how to fix it, if a list or the folder can't be read.
func loadLists(prefs *ui.Prefs) *blocklist.Lists {
	prefs.BlocklistDir = prefs.Config.BlocklistDir(prefs.Path)
	found, warnings, err := prefs.Config.BlocklistFiles(prefs.Path)
	if err != nil {
		fail(fmt.Errorf("%w\nfix it, or change blocklist_folder in %s", err, prefs.Path))
	}
	if len(found) == 0 {
		return nil
	}
	files := make([]blocklist.File, len(found))
	for i, b := range found {
		files[i] = blocklist.File{Name: b.ListName(), Path: b.File()}
	}
	lists, stats, err := blocklist.Load(files)
	if err != nil {
		fail(fmt.Errorf("%w\nfix or remove it (blocklists and blocklist_folder in %s)", err, prefs.Path))
	}
	prefs.Blocklists = make([]ui.ListInfo, len(found))
	for i, b := range found {
		prefs.Blocklists[i] = ui.ListInfo{Name: b.ListName(), Path: b.File(), Level: b.Level, Folder: b.Folder,
			Entries: stats[i].Entries, Skipped: stats[i].Skipped}
		if w := stats[i].Warning(); w != "" {
			warnings = append(warnings, w)
		}
	}
	prefs.Warning = strings.Join(warnings, "; ")
	return lists
}

// portNames returns the port names captures use: the port_names setting in
// prefs, which wins, and the system's services database.
func portNames(prefs *ui.Prefs) *packet.PortNames {
	return packet.LoadPortNames(prefs.Config.PortNames, packet.ServicesPath)
}

// watcher is the process watcher every live capture shares, started by
// processes on first use; nil if it couldn't start.
var (
	watcher     *procs.Watcher
	watcherOnce sync.Once
)

// processes returns the process watcher for tagging packets with their
// process, starting it the first time. If it can't start (no lsof), it
// warns once on stderr and returns nil, and captures go on without process
// names.
func processes() capture.ProcessFinder {
	watcherOnce.Do(func() {
		w, err := procs.Start()
		if err != nil {
			fmt.Fprintln(os.Stderr, "observe:", err)
			return
		}
		watcher = w
	})
	if watcher == nil {
		return nil // a nil *procs.Watcher in the interface would not be nil
	}
	return watcher
}

// liveOptions returns the options for a live capture: up to snaplen bytes
// per packet, port names from prefs, and packets tagged with their process
// and with the blocklists lists their hosts are on.
func liveOptions(prefs *ui.Prefs, lists *blocklist.Lists, snaplen int) capture.Options {
	return capture.Options{Snaplen: snaplen, Names: portNames(prefs), Processes: processes(), Lists: lists}
}

// liveOpener returns the setup screen's way of starting a capture: a live
// capture on the chosen interface with the typed filter, using opt.
func liveOpener(opt capture.Options) ui.Opener {
	return func(iface, filter string) (ui.Source, error) {
		src, err := capture.Open(iface, filter, opt)
		if err != nil {
			return nil, err // not a nil *capture.Source in a non-nil interface
		}
		return src, nil
	}
}

// runSetup lists the capture interfaces and runs the setup screen, which
// opens a live capture on the chosen one when the user presses Enter, using
// the settings prefs. It exits with status 1 if the interfaces can't be
// listed.
func runSetup(prefs *ui.Prefs) {
	devs, err := capture.Devices()
	if err != nil {
		fail(err)
	}
	run(ui.NewSetup(devs, liveOpener(liveOptions(prefs, loadLists(prefs), packet.DefaultSnaplen)), prefs))
}

// run shows model m full-screen, with mouse wheel events, until the user
// quits. It exits with status 1 if the terminal UI fails.
func run(m tea.Model) {
	// Ask the terminal for its background colour now, for the light/dark
	// row colours. Asked later, on first use, the question races Bubble Tea
	// for the terminal's input: the answer can arrive as key presses and
	// keys can be swallowed, which slower terminals such as macOS Terminal
	// show as arrow keys that misbehave.
	lipgloss.HasDarkBackground()
	if _, err := tea.NewProgram(m, tea.WithAltScreen(), tea.WithMouseCellMotion()).Run(); err != nil {
		fail(err)
	}
}

// listDevices prints one line per capture interface to stdout: its name,
// its description if it has one, and its addresses. It returns an error if
// the interfaces can't be listed.
func listDevices() error {
	devs, err := capture.Devices()
	if err != nil {
		return err
	}
	for _, d := range devs {
		line := d.Name
		if d.Description != "" {
			line += " (" + d.Description + ")"
		}
		if len(d.Addresses) > 0 {
			line += "  " + strings.Join(d.Addresses, ", ")
		}
		fmt.Println(line)
	}
	return nil
}

// fail prints err to stderr, prefixed with "observe:", and exits with status
// 1. It never returns.
func fail(err error) {
	fmt.Fprintln(os.Stderr, "observe:", err)
	os.Exit(1)
}
