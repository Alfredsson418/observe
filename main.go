// observe is a terminal UI for live packet capture.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Alfredsson418/observe/internal/capture"
	"github.com/Alfredsson418/observe/internal/ui"
)

// defaultSnaplen is the most bytes kept per packet unless -s says otherwise:
// enough for any normal frame.
const defaultSnaplen = 65535

// main starts observe in one of two ways. With no arguments it opens the
// setup screen, where the user picks an interface and filter. Otherwise it
// parses the flags, opens a pcap file (-r) or a live capture, and shows the
// packets; with -l it lists the interfaces instead. Either way it runs until
// the user quits. Any setup error is printed and exits with status 1.
func main() {
	iface := flag.String("i", "", "interface to capture on (default: first non-loopback interface)")
	filter := flag.String("f", "", `BPF filter, e.g. "tcp port 443" (may also be given as trailing arguments)`)
	file := flag.String("r", "", "read packets from a pcap/pcapng file instead of capturing live")
	list := flag.Bool("l", false, "list available interfaces and exit")
	snaplen := flag.Int("s", defaultSnaplen, "snapshot length: max bytes captured per packet")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: observe [options] [filter expression]\n\n"+
			"Run without arguments to choose the interface and filter interactively.\n\n"+
			"Examples:\n  observe\n  observe -i en0\n  observe -i lo0 tcp port 8080\n\nOptions:\n")
		flag.PrintDefaults()
	}

	if len(os.Args) == 1 {
		runSetup()
		return
	}
	flag.Parse()

	if *list {
		if err := listDevices(); err != nil {
			fail(err)
		}
		return
	}

	if *filter == "" && flag.NArg() > 0 {
		*filter = strings.Join(flag.Args(), " ")
	}
	var src *capture.Source
	var err error
	if *file != "" {
		src, err = capture.OpenFile(*file, *filter)
	} else {
		if *iface == "" {
			if *iface, err = capture.DefaultDevice(); err != nil {
				fail(err)
			}
		}
		src, err = capture.Open(*iface, *filter, *snaplen)
	}
	if err != nil {
		fail(err)
	}
	run(ui.Start(src, func() tea.Model {
		// Going back from a capture started with flags: offer the full
		// setup screen. If listing fails, it shows "no interfaces found".
		devs, _ := capture.Devices()
		return ui.NewSetup(devs, openLive)
	}))
}

// openLive opens a live capture on the interface named iface with the BPF
// filter filter, keeping up to defaultSnaplen bytes per packet. It returns
// the source or the error from capture.Open. The setup screen uses it.
func openLive(iface, filter string) (*capture.Source, error) {
	return capture.Open(iface, filter, defaultSnaplen)
}

// runSetup lists the capture interfaces and runs the setup screen, which
// opens a live capture on the chosen one when the user presses Enter. It
// exits with status 1 if the interfaces can't be listed.
func runSetup() {
	devs, err := capture.Devices()
	if err != nil {
		fail(err)
	}
	run(ui.NewSetup(devs, openLive))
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
