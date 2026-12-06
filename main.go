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

// main parses the command-line flags, opens a pcap file (-r) or a live
// capture, and runs the TUI until the user quits. With -l it lists the
// interfaces instead. Any setup error is printed and exits with status 1.
func main() {
	iface := flag.String("i", "", "interface to capture on (default: first non-loopback interface)")
	filter := flag.String("f", "", `BPF filter, e.g. "tcp port 443" (may also be given as trailing arguments)`)
	file := flag.String("r", "", "read packets from a pcap/pcapng file instead of capturing live")
	list := flag.Bool("l", false, "list available interfaces and exit")
	snaplen := flag.Int("s", 65535, "snapshot length: max bytes captured per packet")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: observe [options] [filter expression]\n\nExamples:\n  observe -i en0\n  observe -i lo0 tcp port 8080\n\nOptions:\n")
		flag.PrintDefaults()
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
	packets := make(chan capture.Packet, 4096)
	go src.Run(packets)

	if _, err := tea.NewProgram(ui.New(src, packets), tea.WithAltScreen()).Run(); err != nil {
		src.Stop()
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
