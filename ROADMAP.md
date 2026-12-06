# Roadmap

Planned work, agreed but not started. Each entry says what it is for and how
it fits the code. Follow AGENTS.md as usual.

## 1. Host popup on the Map tab

**What for:** a quick look at one host, and what to do with it, without
leaving the map.

**Shows:** clicking a host (or `enter` on the picked one) opens a popup over
the map instead of filtering the packet list. The side panel stays for now.
The popup has:
- the host: address, name, MAC address and role
- **open ports**: the ports the host listens on, not the ones it sent to.
  These come mainly from the last port scan (`m.scans[ip]`, with its state
  and when it ran). Ports seen accepting connections in the traffic (the
  panel's Services) can be added and marked as seen rather than scanned.
  With no scan yet, say so and offer to scan.
- **actions**, picked with ↑/↓ and `enter`:
  - filter the packet list to the host (what `enter` does now)
  - filter to the host and one open port
  - scan the host (opens the scan popup), or stop the running scan
  - open the host in the conversations graph, or its names in the DNS tab

**How:**
- A new overlay mode, like `modeScan`: `m.under` is `modeMap`, `tab()`
  returns it, `View` draws it with `widget.Overlay`, and esc goes back
  through `leaveOverlay`. Put it in its own file (`hostview.go`).
- A second click on the picked host and `enter` open the popup. Clicks
  inside it pick an action, so `click` needs a case for the popup.
- Add the new state to `TestWayOutAlwaysShown`, and update
  `docs/tabs.md` and `docs/keys.md`.

## 2. A segmented map

**What for:** to see at a glance what is inside the local network and what
goes out of it.

**Shows:**
- **Zones drawn as regions:** this machine, the local network (one region
  per subnet when the interface has several), the gateway on the edge, and
  the internet outside it. Each region is a frame with its name.
- **Internal and external connections styled differently:** local-to-local
  links in one style, and links that leave through the gateway in another,
  with a legend line.
- **The internet as more than one node:** the busiest remote hosts as their
  own nodes (a few, set in `globals.go`), the rest folded into "internet",
  so the external connections are visible.

**How:**
- Give each node a zone in `refreshMap` (from `roles` and
  `Source.Networks`).
- Keep zones apart in the layout. Either give `widget.Layout` an anchor
  per node, so each zone is pulled to its own area, or lay out each zone in
  a fixed part of the screen (internet to one side, local network in the
  middle). Keep layouts steady as `widget.Graph` does now.
- Add a frame (rounded box with a title) to `widget.Canvas`, drawn under
  the links and labels.
- Mark each link internal or external in `netMap.links`, and give
  `widget.GraphLook` a style per link (it already has one for the picked
  node's links).

## 3. Merge the Protocols and Traffic tabs

**What for:** one place for "what is the traffic, and when".

**Shows:** the traffic chart on top and the protocol table under it.
Selecting a protocol row draws the chart for that protocol only (all
traffic when no row, or an "All" row, is picked). `enter` still filters the
packet list to the protocol.

**How:**
- The chart needs a timeline per protocol. A full hour ring per protocol is
  about 100 KB, so keep rings for the busiest few protocols only (a cap in
  `globals.go`), or keep a shorter ring per protocol.
- Keys clash. The table uses ↑/↓, `g`/`G` and `enter`, and the chart uses
  `G` for "latest". Give the chart's "latest" another key, and keep `u`,
  `+`/`-` and `[`/`]` for the chart.
- One tab fewer: drop `modeProtocols` from `tabs`, `tabNames`, `switchTab`
  and `View`, and update the tab-order tests (`TestConversationViewWayOut`,
  `TestDNSViewWayOut`, `TestSettingsOnEveryTab`) and the docs.

## 4. Follow stream

**What for:** to read what a TCP connection actually carried.

**Shows:** from a conversation (Conversations tab, or a packet's
connection in the packet list), a full-screen view of its data in order:
each side in its own colour, as text with unprintable bytes as dots, or as
hex (`x`). The header line gives the two ends, the bytes each way, and gaps
where data wasn't captured.

**How:**
- Reassemble from the held packets (`m.packets`, filtered to the
  connection) when the view opens, using `Packet.Data`. Don't keep streams
  while capturing. Put the reassembly in `analyze` and leave the drawing to
  the UI. Order segments by sequence number and drop retransmitted bytes.
- With the disk cache on, older packets can be read back from the cache
  file.
- UDP "streams" can come later, as datagrams in order.

## 5. Packet search

**What for:** to find packets by what they contain, which filters can't
do.

**Shows:** `ctrl+f` (and a letter key, for macOS Terminal) opens a search
field in the packet list. It takes text (`password`), hex (`0x16 03 01`) or a
regular expression. `n`/`N` jump to the next and previous match, and the
status line says "match 3 of 41".

**How:**
- Search `Packet.Data` (and Info) of the shown packets as a `tea.Cmd`, so
  a big capture never blocks `Update`, and report the matches with a
  message.
- Matches are packet indexes. Clearing, trimming and filtering change the
  indexes, so redo or drop the search when they happen.

## 6. Time search

**What for:** to get to the moment something happened, e.g. a spike in the
Traffic chart.

**Shows:**
- `t` in the packet list asks for a time and jumps to the first packet at
  or after it. It takes clock time (`14:03:20`), time since the start
  (`+90s`, `+2m`), or a date and time for older files.
- Filter terms for a range, `after TIME` and `before TIME`, in the same
  formats, so `after 14:03 and before 14:05 and tcp` works as a display or
  capture filter.
- On the Traffic tab, `enter` (or a click) on the chart jumps to the packet
  list at that second.

**How:**
- Parse times in one place (`filter`, beside the other userspace terms),
  and match against `Packet.Time`. Clock times are on the capture's first
  day; say which day in the status line when a capture spans midnight.
- Packets are held in time order, so jumping is a binary search over
  `shown`.

## 7. Alerts tab

**What for:** one list of everything that looks wrong, so problems don't
have to be found tab by tab.

**Shows:** one row per alert, newest first, with when, which host, what, and
how many times. Alerts are:
- a host with many retransmissions or resets
- DNS lookups that fail, or get no answer
- a duplicate IP address (from `analyze.ARPTable`)
- a new device on the local network (after the first minute of a capture)
- a password sent in clear text: FTP `USER`/`PASS`, Telnet, HTTP Basic
  authentication, POP3/IMAP login. Show that it happened, never the
  password.
- ARP requests nobody answers

`enter` filters the packet list to the packets behind the alert.

**How:**
- Find alerts in `totals` (so they follow the display filter) or in
  `analyze`, where they can mark packets the way TCP problems do. Prefer
  `analyze` for per-packet findings such as clear-text passwords, and
  `totals` for counts over time. Thresholds go in `globals.go`, or in the
  settings file if users will want to tune them.
- Rows coloured by how serious the alert is.

## 8. Better local names

**What for:** to name the hosts on the map without any lookups.

**Shows:** the names devices announce: the host name in DHCP requests
(option 12), mDNS answers (`printer.local`), NetBIOS name service and
LLMNR. They show on the map, in the host panel and popup, and in the packet
list like the other learned names.

**How:** decode these in `packet` (a case in `Summarize`, with tests) and
feed the names to `analyze.HostTable`, which already names addresses from
DNS and TLS. A name learned this way is weaker than a DNS answer for the
same address; decide the order in `HostTable`.

## 9. Device maker from the MAC address

**What for:** to tell what a local device is (Apple, Raspberry Pi, a
printer brand, a router).

**Shows:** the maker beside the MAC address in the map's panel and host
popup, and as an optional column.

**How:** the first three bytes of a MAC address name its maker (the IEEE
OUI list). Ship the list as an embedded data file in its own package,
compressed and loaded once on first use, with a way to update it (a
`go generate` step). It is a data file, not a hard-coded table in Go.
Randomised (locally administered) addresses have no maker; say "private
address" for those.

## 10. Find quiet hosts (on request)

**What for:** to find devices on the local network that haven't sent
anything yet.

**Shows:** an action in the Map tab (and the host popup's actions) that
asks every address in the interface's subnet "who has this address?" over
ARP. Hosts that answer appear on the map like any other. Nothing is sent
until the user asks; the action says it sends packets, as the scan popup
does.

**How:**
- ARP needs raw packets: write them with the capture's pcap handle
  (`WritePacketData`), which needs root, as capturing does. Add a method to
  `capture.Source` and to `ui.Source` (the test fake records what it would
  send). Without a live capture on Ethernet, offer nothing.
- The answers come back as captured packets, so `countHosts` places the
  hosts with no extra code.
- Send at a modest rate (a setting, like the scan delay), and cap the
  subnet size (a /16 is 65,536 addresses).

## 11. Service banners

**What for:** to see what is running on an open port, and which version.

**Shows:** after a scan, the first line an open TCP port sends by itself
(SSH, SMTP, FTP, POP3 and IMAP announce their software, e.g.
`SSH-2.0-OpenSSH_9.6`) beside the port in the host popup and panel.

**How:**
- In `scan`, an option to keep the connection open briefly after it is
  accepted and read what arrives within a short timeout (a setting).
  Store it in `scan.Result`, cut to one line and stripped of control
  characters.
- Only read; never send a request. Ports that wait for the client to speak
  first (HTTP) show nothing.
- A switch in the scan popup, off by default.
