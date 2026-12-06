# AGENTS.md

observe is a terminal UI for packet capture, written in Go. It captures live
traffic with libpcap (via gopacket) or reads pcap files, and shows packets in a
Bubble Tea interface.

## Commands

```sh
go build -o observe .     # build (binary is gitignored)
go test ./...             # run all tests
go vet ./...              # static checks
gofmt -l .                # must print nothing
go mod tidy               # after adding or removing imports
```

Run all of `gofmt -l .`, `go vet ./...` and `go test ./...` before calling a
change done.

## Layout

```
main.go                     flags, picks a source, starts the TUI
internal/capture/
  capture.go                Source: open live/file capture, read loop, device listing
  decode.go                 summarize() fills list columns; Details()/Hex() for the detail pane
  services.go               port → name via /etc/services, with Overrides taking priority
internal/ui/
  model.go                  Bubble Tea model: table, detail viewport, status bar, keys
```

`internal/capture` must not import `internal/ui`. The UI only depends on
`capture.Packet` and `capture.Source`.

## How data flows

1. `Source.Run` runs in its own goroutine, reads packets, calls `summarize`, and
   sends `capture.Packet` values on a buffered channel. It closes the channel
   when it stops.
2. The UI never blocks on that channel. A `tickMsg` every 100 ms drains up to
   `maxPerTick` packets and appends them in one batch. Keep it that way: sending
   a tea message per packet freezes the UI on busy interfaces.
3. The UI keeps at most `maxPackets` packets. `Packet.Data` keeps the raw bytes,
   so `Details()` and `Hex()` decode on demand, only for the selected packet.

## Conventions

- **Doc comments:** every function and method, exported or not, gets a doc
  comment that says what it does, what each parameter means, and what it
  returns, including when it returns an error or a zero value. Follow Go style:
  start with the function's name and write prose. Go has no `@param`/`@return`
  tags, so name the parameters in the sentences:

  ```go
  // portName names a connection from its two ports a and b, for transport
  // proto ("tcp" or "udp"). It tries the lower port first, since that is
  // usually the server, then the higher one. It returns "" if neither port
  // has a name.
  func portName(a, b uint16, proto string) string
  ```

  For a trivial function, one sentence that covers the input and output is
  enough. Don't repeat the types; say what the values mean.
- **Protocol naming:** `Packet.Proto` is the most specific name for display
  (`DNS`, `SSH`, `TLS`). `Packet.Transport` is `TCP`, `UDP` or empty, and is what
  the status-bar counters use. Never derive TCP/UDP from `Proto`.
- **Port names:** come from `/etc/services` (uppercased; the first entry per
  port/protocol wins). To rename a port, add it to `Overrides` in `services.go`.
  Don't add hard-coded port tables anywhere else.
- **New protocols:** add a case to `summarize` (list columns) and to
  `layerFields` (detail pane) in `decode.go`, plus a test in `decode_test.go`.
- **New keys:** handle them in `handleKey`, add them to `helpLine()`, the README
  key table and `model_test.go`.
- **Errors for users:** say what failed and how to fix it, like the permission
  hint in `capture.Open`.
- Keep dependencies to gopacket and the Charm libraries (bubbletea, bubbles,
  lipgloss) unless there is a clear reason to add one.

## Testing

- Decoder tests build packets with `gopacket.SerializeLayers`. No capture or
  root access needed.
- Tests that touch port names must call `useServices(t, ...)` so they don't
  depend on the machine's `/etc/services`.
- UI tests drive `Model.Update` directly with `tea.KeyMsg`, `tickMsg` and
  `tea.WindowSizeMsg`, and check `View()`. Don't try to drive the real binary
  through a pseudo-terminal: on macOS, `script` doesn't pass piped keystrokes
  through, and the run hangs.
- Live capture needs root (or Wireshark's ChmodBPF on macOS), so automated
  checks can't exercise it. To see the real UI without root, use
  `./observe -r file.pcap`. You can write a sample file with `pcapgo.NewWriter`.

## Platform notes

- cgo is required: gopacket/pcap links against libpcap. macOS ships it with the
  SDK; on Debian/Ubuntu install `libpcap-dev`.
- macOS loopback is `lo0` and uses the BSD null link type; Linux uses `lo`.
  Decode with the handle's `LinkType()`, never assume Ethernet.
