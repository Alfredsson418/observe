// observe is a terminal UI for live packet capture.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/capture"
	"github.com/Alfredsson418/observe/internal/config"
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
	filter := flag.String("f", "", `BPF filter, e.g. "tcp port 443" (may also be given as trailing arguments)`)
	file := flag.String("r", "", "read packets from a pcap/pcapng file instead of capturing live")
	list := flag.Bool("l", false, "list available interfaces and exit")
	snaplen := flag.Int("s", capture.DefaultSnaplen, "snapshot length: max bytes captured per packet")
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
	names := portNames(prefs)
	if *filter == "" && flag.NArg() > 0 {
		*filter = strings.Join(flag.Args(), " ")
	}
	var src *capture.Source
	var err error
	if *file != "" {
		src, err = capture.OpenFile(*file, *filter, names)
	} else {
		if *iface == "" {
			if *iface, err = capture.DefaultDevice(); err != nil {
				fail(err)
			}
		}
		src, err = capture.Open(*iface, *filter, *snaplen, names)
	}
	if err != nil {
		fail(err)
	}
	run(ui.Start(src, prefs, func() tea.Model {
		// Going back from a capture started with flags: offer the full
		// setup screen. If listing fails, it shows "no interfaces found".
		devs, _ := capture.Devices()
		return ui.NewSetup(devs, liveOpener(names), prefs)
	}))
}

// loadPrefs loads the settings file at path, or at config.Path() if path is
// "". The first time, it writes
// the default settings there and says so. It returns the settings for the
// UI. If the file is broken it exits with status 1, saying how to fix it; if
// the defaults can't be written it warns and goes on with them.
func loadPrefs(path string) *ui.Prefs {
	if path == "" {
		var err error
		if path, err = config.Path(); err != nil {
			fail(err)
		}
	}
	cfg, created, err := config.Load(path, ui.ClassIDs())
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

// portNames returns the port names captures use: the port_names setting in
// prefs, which wins, and the system's services database.
func portNames(prefs *ui.Prefs) *capture.PortNames {
	return capture.LoadPortNames(prefs.Config.PortNames, capture.ServicesPath)
}

// liveOpener returns the setup screen's way of starting a capture: a live
// capture on the chosen interface with the typed BPF filter, keeping up to
// capture.DefaultSnaplen bytes per packet and naming ports with names.
func liveOpener(names *capture.PortNames) ui.Opener {
	return func(iface, filter string) (ui.Source, error) {
		src, err := capture.Open(iface, filter, capture.DefaultSnaplen, names)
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
	run(ui.NewSetup(devs, liveOpener(portNames(prefs)), prefs))
}

// run shows model m full-screen until the user quits. It exits with status 1
// if the terminal UI fails.
func run(m tea.Model) {
	if _, err := tea.NewProgram(m, tea.WithAltScreen()).Run(); err != nil {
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
