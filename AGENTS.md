# AGENTS.md

observe is a terminal network analyzer, written in Go. It captures live
traffic with libpcap (via gopacket) or reads pcap files, and shows it in a
Bubble Tea interface: the packets, the programs and hosts talking, and a map
of the network. Everything is passive except what the user starts on the
Map tab (port scans, finding quiet hosts), which sends packets.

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
CI (`.github/workflows/ci.yml`) runs the same checks, the tests with
`-race`, the build and a `go mod tidy` check on Linux and macOS for pushes
to `main` and `dev` and pull requests into them. `security.yml` adds
`govulncheck`, CodeQL and dependency review, and `blocklists.yml` checks
that the blocklists `docs/analysis.md` links still parse (the network test
behind the `livelists` build tag). CONTRIBUTING.md lists every workflow.

## Branches and pull requests

Follow [CONTRIBUTING.md](CONTRIBUTING.md). In short: never commit to
`main` or `dev` directly. Start each feature on its own
`feature/<name>` branch from an up-to-date `dev` (a bug fix on
`fix/<name>`), one feature per branch, and commit there. When it is done
and the checks pass, it goes to `dev` by pull request. Ask before pushing
a branch or opening a pull request, as with any outward-facing step.
Before starting new work, check which branch you are on; if it is `main`
or `dev`, branch first.

Planned work (new tabs, with how they fit the code) is in `ROADMAP.md`.
User documentation: `README.md` is the short overview; the details are in
`docs/` (keys, tabs, filters, settings, analysis). Keep both brief.

## Layout

```
main.go                     no args → setup screen; otherwise flags pick the source
internal/packet/            what one packet is; imports nothing of ours (but packettest)
  packet.go                 Packet: the list columns, process, names, problem, raw bytes
  decode.go                 Class, classify; Summarize fills list columns; Details()/Hex() for the detail pane
  dns.go                    DNSInfo (Packet.DNS), NewDNSInfo; Millis
  icmperror.go              ICMPError (Packet.ICMPErr): an ICMP error about a UDP packet, for trace route
  tls.go                    ServerName: the SNI in a TLS Client Hello
  localnames.go             LocalNames (mDNS, LLMNR, NetBIOS) and NewDHCPName: names devices announce
  arp.go                    ARPInfo (Packet.ARP), NewARPInfo
  addr.go                   Addrs: a decoded packet's IP addresses
  services.go               PortNames: port → name from overrides, then /etc/services
  globals.go                DefaultSnaplen, MaxSnaplen, ServicesPath
  packettest/               test helpers: Build, Decode, Sample, Tagged, Names (only tests import it)
internal/filter/
  filter.go                 Filter: matched against held packets (nil matches all); Kernel/Userspace split it
  expr.go                   filter syntax: BPF plus "process NAME", "pid N", "problem [WORDS]", "protocol NAME", "listed [NAME]", "after/before TIME"
  time.go                   times in filters and for t: ParseTime (clock, +since start, date); Filter.SetStart resolves them
internal/analyze/           follows the traffic in order; each tracker is owned by one Run
  hosts.go                  HostTable: names IPs from DNS answers and TLS SNI
  tcp.go                    TCPTracker: TCP problems into Packet.Problem, ACK round trips into Packet.RTT
  dns.go                    DNSTracker: times DNS answers against their queries
  arp.go                    ARPTable: an IP address claimed by a second MAC address (Duplicate IP address)
  cleartext.go              CleartextTracker: passwords sent in clear text (packet.ProblemCleartext); never shows them
  stream.go                 Reassemble: a TCP connection's data in order (Stream, Chunk), for the stream view
  globals.go                how much the trackers remember; outOfOrderTime
internal/blocklist/
  blocklist.go              Lists: known-bad addresses, networks, domains from the user's files (Load, Add); Check tags Packet.Listed
internal/pcapfile/
  save.go                   Save: packets to a new file (never overwrites); .pcap/.cap classic, else pcapng
  pcapng.go                 ngWriter: streaming pcapng with process comments; ReadProcesses reads them back
  cache.go                  Cache: pcapng file written in the background (disk_cache); SaveTo, Remove
  globals.go                the disk cache's folder, queue and buffer
internal/capture/
  capture.go                Source: open live/file capture, the read loop (Run), process tagging; WritePacket, ARPRequest
  devices.go                Devices, DefaultDevice, DefaultIndex; the interface's MAC (HardwareAddr)
  globals.go                read timeout
internal/procs/
  procs.go                  Watcher: polls lsof, maps local ports to processes (Table)
  globals.go                RefreshInterval
internal/scan/
  scan.go                   Start: probes a host's TCP/UDP ports in the background (Results, Stop, banners); ParsePorts
  sweep.go                  StartSweep: asks a list of addresses one by one (the ARP sweep); SweepTargets
  trace.go                  StartTrace: UDP probes with a rising TTL, one at a time; Answer takes the ICMP errors
  globals.go                maxBanner
internal/oui/
  oui.go                    Maker: a MAC address's maker from the embedded IEEE list (oui.txt.gz)
  gen.go                    go generate: downloads the list and writes oui.txt.gz
internal/config/
  default.jsonc             every default setting; embedded, and written out as the user's file
  config.go                 Config: Load (merges the file over the defaults), Validate, Save, Path
  blocklists.go             Blocklist, BlocklistDir and BlocklistFiles: the listed blocklists, then the folder's files
  jsonc.go                  comments/trailing commas (strip) and in-place updates (patch) for Save
internal/ui/
  globals.go                fixed values: packet limits and timing, limits of the views of totals
  source.go                 Source: the interface the packet view needs from a capture
  model.go                  packet view: state, Start/New, Update, key handling, taking in packets
  view.go                   packet view drawing: title, list, detail pane, status and help lines
  leave.go                  quitting, going back, the save prompt and unsaved-packets question
  memory.go                 max_packets (trim, stepMaxPackets) and the disk cache (start/stop, saving from it)
  filter.go                 the display filter typed with /
  timejump.go               going to a time (t, a click on the Traffic chart): jumpToTime, chartSecond
  search.go                 packet search (F): parseSearch, searchCmd over a snapshot, n/N by packet No
  procview.go               the Processes tab: traffic per program, enter filters to it
  convview.go               the Conversations tab: traffic per TCP/UDP connection, enter filters to it
  convgraph.go              the Conversations tab as a graph of hosts (v): refreshGraph, graphView, graphInfo
  dnsview.go                the DNS tab: names looked up, addresses, answer times; enter filters to them
  protoview.go              the Traffic tab's table: traffic per Proto name (and All), share and rate; enter filters to it
  activity.go               activity: bytes per second over the last minute (rate, sparkline) for the tabs
  traffic.go                the Traffic tab: timeline (per-second rings: all and per protocol), the chart of the picked row, zoom and scroll
  netmap.go                 what the Map tab knows: hosts, MACs and ARP in totals, gatewayMAC, roles, hop counts, services
  mapview.go                the Map tab: refreshMap (nodes, links, steady layout), the drawing and panel, keys
  alertview.go              the Alerts tab: alerts (from totals: hosts, ARP, DNS names), levels and colours; enter shows them
  scanview.go               the scan popup (p on the Map tab), running a scan (drainScan, stopScan), its panel lines
  hostview.go               the host popup (enter on the Map tab): open ports and actions; showFilter
  sweep.go                  finding quiet hosts (f on the Map tab): sweepPlan, sweepKey, stopSweep
  streamview.go             the stream view (r): a TCP connection's data from analyze.Reassemble, text or hex
  traceview.go              trace route from the host popup: startTrace, feedTrace (drain hands it ICMP errors), drainTrace, its lines
  tables.go                 the tabs (tabs, switchTab, tabBar) and what the views of totals share: totals, tableList, tableKey
  columns.go                the packet list's columns: columnInfo, the user's choice and order, widths, cells
  mouse.go                  scrollWheel (the wheel as arrow keys) and click: tabs, rows, graph hosts, the detail pane
  version.go                buildCommit (from the binary's build info) and titleLine, which puts it top right
  options.go                the analysis options popup (o)
  prefs.go                  Prefs (settings + file path, shared by pointer; the blocklists main loaded, ListInfo); saves popup changes
  setup.go                  setup screen: pick interface + filter, then hands over to the packet view
  style/style.go            the UI's own colours and the text styles every screen shares
  widget/                   pieces that know no screen:
    list.go                 List: the scrolling list, rows coloured by Colours; Reshow
    colours.go              Colours (embedded in List): class colours, palette, rules; ClassInfo, ApplyConfig, ToConfig, RowStyle
    table.go                TableColumn, FitTable (drops columns on narrow screens), Pick
    help.go                 HelpItem, FitHelp: a help line fitted to the width
    overlay.go              Overlay (a popup over the screen), ScrollLines
    canvas.go               Canvas: braille-dot lines, text and titled frames on a block of cells
    layout.go               Layout: force-directed node placement, steady from earlier positions
    graph.go                Graph (steady places, the picked node, ↑/↓ picking; PlaceIn zones), DrawGraph: both graphs use them
    globals.go              header lines, minFlexWidth, how Layout settles
```

There are two entry points and both must keep working: running with no
arguments shows `ui.Setup`, and any argument skips it and uses the flags. Both
start a capture through `ui.Start`, and both choose the default interface with
`capture.DefaultIndex`. Both load the settings with `loadPrefs` in `main.go`
and pass the same `*ui.Prefs` to `Start` and `NewSetup`.

Packages depend one way only. `packet` is at the bottom and imports
nothing of ours; `filter`, `analyze`, `pcapfile` and `blocklist` import
only `packet`; `capture` imports those five. `ui/style` imports nothing of ours,
`ui/widget` imports `style`, `packet` and `config`, and `ui` imports
those and `capture`, `filter`, `pcapfile`, `analyze` (for
`Reassemble`), `scan` and `oui`. `main` imports `ui`, `capture`,
`packet`, `config`, `procs` and `blocklist` (it loads the lists once and
passes them in `capture.Options`, shared by every capture). `config`, `procs`, `scan` and `oui` import nothing of ours, and the capture side (`packet` up to
`capture`) never imports `ui`, `config` or `procs`; tests aside: a
package's external tests (`package x_test`) may import packages above it,
as `pcapfile`'s tests read files back with `capture.OpenFile`, and
`packettest` uses `config` for the default port names. `capture` gets
processes through its `ProcessFinder` interface, which `*procs.Watcher`
satisfies; `main` starts the one watcher and passes it in
`capture.Options`. The UI gets packets as `packet.Packet` values and
reaches the capture only through the `ui.Source` interface, which
`*capture.Source` satisfies; how a capture is opened stays in `main`
(`liveOpener`, `ui.Opener`). Keep it that way: no package-level state that
`main` has to set up. Pass values in instead, as `packet.PortNames` is
passed to `capture.Open`. Define an interface where it is used, and only
for a real seam (a second implementation or a test fake), not for every
type. Fixed values (limits, timeouts, paths) go in that package's
`globals.go`, and the UI's own colours and styles in `ui/style`, not next
to the code that uses them; values users may want to change go in the
config file instead. Keep
each file to one topic; a new part of the packet view gets its
own file, like `filter.go` or `leave.go`, and a piece of the UI that knows
no screen goes in `ui/widget`.

## How data flows

1. `Source.Run` runs in its own goroutine, reads packets, calls
   `packet.Summarize`, and sends `packet.Packet` values on a buffered channel. It closes the channel
   when it stops.
2. The UI never blocks on that channel. A `tickMsg` every 100 ms drains up to
   `maxPerTick` packets and appends them in one batch. Keep it that way: sending
   a tea message per packet freezes the UI on busy interfaces.
3. The display filter never discards anything. `packets` and `rows` hold
   everything; `shown` (indexes into `packets`) and `shownRows` hold what passes
   the filter, and are what the table displays. The table cursor indexes
   `shownRows`, so always go through `selected()` to get a packet. Any code that
   adds, drops or clears packets must update `shown`/`shownRows` too.
4. The UI keeps at most `m.maxPackets` packets (the `max_packets` setting);
   `trim` drops the oldest by reslicing, so it costs only what it drops.
   With the disk cache on, `drain` also hands every batch to `m.cache`
   (never blocking), saving writes from the cache, and every way out
   (`finish`, `ctrl+c`, `c`) must call `stopCache` so the file is deleted. `Packet.Data` keeps the raw bytes,
   so `Details()` and `Hex()` decode on demand, only for the selected packet.
5. `Run` also tags each packet with its process (live: `ProcessFinder`; file:
   the pcapng comments `pcapfile.ReadProcesses` found, by packet index in
   the file), its host names (`analyze.HostTable.Observe`), its TCP problem
   and round trip (`TCPTracker.Check`), its DNS answer time
   (`DNSTracker.Check`), a duplicate IP address (`ARPTable.Check`), a
   clear-text password (`CleartextTracker.Check`) and a blocklisted host
   (`blocklist.Lists.Check`, last, so learned names count). They
   run before the userspace filter, so packets it
   drops still teach names and keep connections whole. File processes are
   matched by index, so when a file has them the whole filter runs in
   userspace: a kernel BPF filter would skip packets and shift the indexes.
6. The tabs other than Packets count packets as `drain`
   receives them, paused or not, into `totals` (embedded in `Model`), and
   rebuild their rows from those (`refreshTables`); they don't read
   `packets`, so `c` must clear their totals too. With a display filter set,
   `totals` counts only matching packets and `everything` counts all;
   `applyFilter` calls `retally` to swap or recount them, so any other code
   that changes `m.filter` must go through `applyFilter`. Their columns come from `widget.FitTable`, which
   drops low-priority columns on narrow screens: build each row's cells in
   the full column order and pass them through `widget.Pick`. Keys they share
   (←/→ to switch tabs, esc, q, b, s, o, /) go through `tableKey`. The
   options popup and the filter field open over a tab and return to it:
   `m.under` remembers it, `tab()` says which tab is on screen (draw and
   refresh by it, not by `m.mode`), and `leaveOverlay` goes back. A new tab
   needs a mode, an entry in `tabs` and `tabNames`, a case in `switchTab`,
   `refreshTables`, `View` and `bottomLine`, a test in its own
   `_test.go`, a row in the README's tab table and a section in
   `docs/tabs.md`. In
   a live capture their clock (`procsNow`) runs on wall time between packets
   (`advanceClock`); files keep packet time.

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
  `internal/config/default.jsonc`; main builds a `packet.PortNames` from it
  and passes it to every capture it opens.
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
  settings table in `docs/settings.md`. Settings the options popup changes are copied back
  by `widget.Colours.ToConfig` and saved when the popup closes (`storeSettings`);
  keep `sameSettings` in step so unchanged settings aren't rewritten.
  `config` must not import `ui`, `capture` or `packet`; the UI passes `KnownIDs()`
  (class and column ids) in.
- **New protocols:** add a case to `Summarize` (list columns) and to
  `layerFields` (detail pane) in `packet/decode.go`, plus a test in
  `packet/decode_test.go`.
- **New columns:** add an entry to `columnInfo` in `columns.go` (and bump
  `numColumns`) and a case in `cell`, a line for its id in the `columns`
  comment in `default.jsonc`, the id in the `docs/settings.md` settings table, and a check
  in `columns_test.go`. The list only ever shows `m.visible`; build rows with
  `makeRow` so cells and columns stay in step.
- **Colours:** `packet.Class` says what kind of traffic a packet is
  (`classify` in `packet/decode.go`); its colour comes from the settings
  (`widget.Colours.ApplyConfig`). Keep colours out of the capture side. A new
  `Class` needs an entry in `widget.ClassInfo` (its settings id and its name in the
  options popup), an entry under `classes` in `default.jsonc` with light and
  dark hex shades and a line in the comment above it (`TestEveryClassHasAStyle` fails otherwise), the id in the
  `docs/settings.md` settings table, and a line in its colour table. Don't put ANSI codes in
  cell text: `widget.List` cuts cells to width before colouring, and escape
  codes would break the cutting. Go through `Colours.RowStyle` to colour a
  row: it applies, in order, the colours switch, the user's port rules (first
  match wins; a rule matches a port or, by name, the packet's `Proto`) and
  then the class colour with its on/off switch. Rows carry their packet's
  ports and Proto for this, so `appendPackets` must fill `Row.Ports` and
  `Row.Proto`.
- **Options popup:** settings that change how packets are analysed or shown
  belong in the options popup (`options.go`): add a row constant, put it on a
  tab (`optionTab`, `tabRows`; a new tab also needs an entry in
  `optTabNames`), handle it in `toggleOption` or `handleOptionsKey`, draw it
  in that tab's case of `optionsBody`, give it help in `optionsHelpFor`, and
  test it in `options_test.go` (reach it with `toRow`, which switches tabs).
  The box is as wide as its widest tab, so switching tabs never resizes it. Changes apply at once. The popup is drawn over the
  screen by `widget.Overlay`, so it must never change the screen's height, and it is
  kept at most `height-2` lines tall (scrolling its body via `widget.ScrollLines`) so
  the bottom line with the way out stays visible. Rows after the class
  toggles move as colour rules are added: use `firstRuleRow`, `ruleAt` and
  `addRuleRow`, not fixed numbers. Rows with a text field (the filter and
  add-rule rows) take letters as text, so only arrows, tab and esc move,
  switch tabs or close there.
- **Terminals differ; don't depend on them.** observe asks the terminal for
  its background colour in `run` (main.go) before Bubble Tea starts, because
  asked later the answer races the key reader (macOS Terminal is slow enough
  to show it). The mouse wheel is read by observe and turned into arrow keys
  by `scrollWheel` (mouse.go), and a left click goes to that screen's
  `click`: every screen's `Update` must pass `tea.MouseMsg` to them. A
  click finds what is under it from the same code that draws it
  (`tabAt`, `List.RowAt`, the boxes `DrawGraph` returns), so a new
  clickable part needs that, not separately computed positions. macOS Terminal never sends PgUp/PgDn/Home/End, so
  every action on those keys needs a letter key too.
- **New keys:** handle them in that screen's `handleKey`, add them to its
  `helpLine()`, `docs/keys.md`, and `model_test.go` or `setup_test.go`.
- **The way out must always be visible.** The packet view's help line is
  fitted to the screen width by `widget.FitHelp`, which drops low-priority hints. Give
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
- Tests outside `packet` build packets with `packettest` (`Build`,
  `Decode`, `Sample`, `Tagged`) and name ports with
  `packettest.Names(services)`, never the machine's `/etc/services`, so
  results don't depend on the machine. `packet`'s own internal tests use
  `testNames`, since `packettest` imports `packet`.
- UI tests use `fakeSource` (`source_test.go`) instead of opening a pcap, and
  `fakeOpener` for the setup screen. A real file is only needed to check a
  saved capture can be read back.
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
