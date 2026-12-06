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
main.go                     no args → setup screen; otherwise flags pick the source
internal/capture/
  capture.go                Source: open live/file capture, read loop, device listing, DefaultIndex
  decode.go                 summarize() fills list columns; Details()/Hex() for the detail pane
  services.go               port → name via /etc/services, with Overrides taking priority
  save.go                   WritePcap: save packets to a new pcap file (never overwrites)
  filter.go                 DisplayFilter: BPF matched against held packets (nil matches all)
internal/config/
  default.jsonc              every default setting; embedded, and written out as the user's file
  config.go                 Config: Load (merges the file over the defaults), Validate, Save, Path
  jsonc.go                  comments/trailing commas (strip) and in-place updates (patch) for Save
internal/ui/
  model.go                  packet view: list, detail viewport, status bar, keys, stop/save/back; Start()
  packetlist.go             the scrolling packet list, with rows coloured by capture.Class
  options.go                the analysis options popup (o) and overlay() for drawing it on top
  prefs.go                  Prefs (settings + file path, shared by pointer); saves popup changes
  setup.go                  setup screen: pick interface + filter, then hands over to the packet view
```

There are two entry points and both must keep working: running with no
arguments shows `ui.Setup`, and any argument skips it and uses the flags. Both
start a capture through `ui.Start`, and both choose the default interface with
`capture.DefaultIndex`. Both load the settings with `loadPrefs` in `main.go`
and pass the same `*ui.Prefs` to `Start` and `NewSetup`.

`internal/capture` must not import `internal/ui`. The UI only depends on
`capture.Packet` and `capture.Source`.

## How data flows

1. `Source.Run` runs in its own goroutine, reads packets, calls `summarize`, and
   sends `capture.Packet` values on a buffered channel. It closes the channel
   when it stops.
2. The UI never blocks on that channel. A `tickMsg` every 100 ms drains up to
   `maxPerTick` packets and appends them in one batch. Keep it that way: sending
   a tea message per packet freezes the UI on busy interfaces.
3. The display filter never discards anything. `packets` and `rows` hold
   everything; `shown` (indexes into `packets`) and `shownRows` hold what passes
   the filter, and are what the table displays. The table cursor indexes
   `shownRows`, so always go through `selected()` to get a packet. Any code that
   adds, drops or clears packets must update `shown`/`shownRows` too.
4. The UI keeps at most `maxPackets` packets. `Packet.Data` keeps the raw bytes,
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
  port/protocol wins). To rename a port, add it to `port_names` in
  `internal/config/default.jsonc`; main copies it into `capture.Overrides`.
  Don't add hard-coded port tables anywhere else.
- **Settings and defaults:** default values live in
  `internal/config/default.jsonc`, never in Go code, so the file written for
  the user shows every one of them, with a comment explaining it. The file is
  JSON with comments: decode `strip(data)`, which keeps offsets so error
  line numbers stay right, and never rewrite the file wholesale; `Save`
  patches only changed values so the user's comments survive. Colours in
  `default.jsonc` are hex. A new setting needs a field in
  `config.Config`, its default and a comment in `default.jsonc`, a check in `Validate` if a
  user could get it wrong, a test in `config_test.go`, and a row in the
  README settings table. Settings the options popup changes are copied back
  by `packetList.toConfig` and saved when the popup closes (`storeSettings`);
  keep `sameSettings` in step so unchanged settings aren't rewritten.
  `config` must not import `ui` or `capture`; the UI passes `ClassIDs()` in.
- **New protocols:** add a case to `summarize` (list columns) and to
  `layerFields` (detail pane) in `decode.go`, plus a test in `decode_test.go`.
- **Colours:** `capture.Class` says what kind of traffic a packet is
  (`classify` in `decode.go`); its colour comes from the settings
  (`packetList.applyConfig`). Keep colours out of the capture package. A new
  `Class` needs an entry in `classInfo` (its settings id and its name in the
  options popup), an entry under `classes` in `default.jsonc` with light and
  dark hex shades and a line in the comment above it (`TestEveryClassHasAStyle` fails otherwise), the id in the
  README settings table, and a line in the README colour table. Don't put ANSI codes in
  cell text: `packetList` cuts cells to width before colouring, and escape
  codes would break the cutting. Go through `packetList.rowStyle` to colour a
  row: it applies, in order, the colours switch, the user's port rules (first
  match wins; a rule matches a port or, by name, the packet's `Proto`) and
  then the class colour with its on/off switch. Rows carry their packet's
  ports and Proto for this, so `appendPackets` must fill `row.ports` and
  `row.proto`.
- **Options popup:** settings that change how packets are analysed or shown
  belong in the options popup (`options.go`): add a row constant, handle it
  in `toggleOption` or `handleOptionsKey`, draw it in `optionsView`, and test
  it in `options_test.go`. Changes apply at once. The popup is drawn over the
  screen by `overlay`, so it must never change the screen's height, and it is
  kept at most `height-2` lines tall (scrolling its body via `scrollLines`) so
  the bottom line with the way out stays visible. Rows after the class
  toggles move as colour rules are added: use `firstRuleRow`, `ruleAt` and
  `addRuleRow`, not fixed numbers. Rows with a text field (the filter and
  add-rule rows) take letters as text, so only arrows, tab and esc move or
  close there.
- **New keys:** handle them in that screen's `handleKey`, add them to its
  `helpLine()`, the README key table, and `model_test.go` or `setup_test.go`.
- **The way out must always be visible.** The packet view's help line is
  fitted to the screen width by `fitHelp`, which drops low-priority hints. Give
  the ways out (`q`, `b`) priority 0 so they are never dropped, and give a new
  key a priority that reflects how much users need it. Notices that replace
  the help line must also be short and name the way out with the same words
  (`q quit`, `b setup`). `TestWayOutAlwaysShown` checks this at several
  widths; add the new state to it if you add a mode.
- **Errors for users:** say what failed and how to fix it, like the permission
  hint in `capture.Open`. Put the reason before long values such as paths:
  one-line notices are cut off at the screen edge.
- **Never lose captured packets silently.** Anything that discards them (`q`,
  `b`) goes through `leave`, which asks when `unsaved()` is non-zero. Only
  `ctrl+c` and an explicit clear (`c`) skip the question. Slow work such as
  saving runs as a `tea.Cmd` and reports back with a message, never inside
  `Update`.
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
