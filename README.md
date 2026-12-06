<h3 align="center">observe is a lightweight terminal UI packet capturing tool written in Go.</h3>

<br>

<p align="center">
  <img alt="GitHub Repo stars" src="https://img.shields.io/github/stars/Alfredsson418/observe?style=for-the-badge">
  <img alt="GitHub top language" src="https://img.shields.io/github/languages/top/Alfredsson418/observe?style=for-the-badge&color=mediumaquamarine">
  <img alt="GitHub repo size" src="https://img.shields.io/github/repo-size/Alfredsson418/observe?style=for-the-badge&color=darkorange">
  <img alt="GitHub code size in bytes" src="https://img.shields.io/github/languages/code-size/Alfredsson418/observe?style=for-the-badge&color=slateblue">
  <!-- https://shields.io/badges/ -->
</p>


<h1>Getting started</h1>
<h2>Compiling from source</h2>

Requires Go 1.22+ and libpcap (bundled with macOS; `libpcap-dev` on Debian/Ubuntu).

```
go build -o observe .
```

<h2>Usage</h2>

There are two ways to start observe:

- **Interactively:** run `sudo observe` with no arguments. A setup screen lists
  your interfaces, with the most likely one already selected, and lets you type
  a filter. Press `enter` to start capturing. If the capture can't start, the
  error is shown there so you can fix it and try again.
- **With options:** give everything on the command line, as below.

```
Usage: observe [options] [filter expression]

  -i string   interface to capture on (default: first non-loopback interface)
  -f string   capture filter, e.g. "tcp port 443" or "process chrome" (may also be given as trailing arguments)
  -r string   read packets from a pcap/pcapng file instead of capturing live
  -l          list available interfaces and exit
  -s int      snapshot length: max bytes captured per packet (default 65535)
  -config string
              settings file (default: ~/.config/observe/config.jsonc)
  -defaults   print the default settings and exit

Examples:
  sudo observe
  sudo observe -i en0
  sudo observe -i lo0 tcp port 8080
  sudo observe process chrome
  observe -r capture.pcap
```

Live capture needs root, or on macOS Wireshark's ChmodBPF helper.

<h2>Keys</h2>

Setup screen:

| Key | Action |
| --- | --- |
| `↑`/`↓`, `j`/`k`, `g`/`G`, mouse wheel | choose an interface |
| `/`, `tab` | edit the filter (`tab` or `esc` goes back to the list) |
| `enter` | start capturing |
| `q`, `esc` | quit (`ctrl+c` while editing the filter) |

The right end of the title line shows the commit observe was built from
(e.g. `100dbb4`, or `100dbb4-dirty` when built with uncommitted changes),
so you can tell which version is running. Builds that don't record it, such
as `go run`, leave it out, and narrow screens drop it to make room for the
title.

<h3 id="tabs">Tabs</h3>

The title line has tabs: **Packets** (the packet list), **Processes**
(traffic per program; only for captures that know processes, see
[Processes](#processes)), **Conversations** (traffic per connection, see
[Conversations](#conversations)), **Protocols** (traffic per protocol, see
[Protocols](#protocols)), **DNS** (names looked up, see
[DNS](#dns)), **Traffic** (bytes per second over time, see
[Traffic](#traffic)) and **Map** (the local network, see [Map](#map)). The
tab on screen is highlighted and in brackets. `←`/`→`
switch tabs, wrapping around at the ends; `esc` goes back to Packets. On
narrow screens the tab names are shortened (Pkts, Procs, Conns, Protos, DNS,
Traffic, Map).

The other tabs share their keys: `↑`/`↓` (and the
other movement keys of the packet list) select a row, `enter` sets the
display filter to the selected row's traffic and goes back to Packets, and
`q`, `b`, `s`, `o` (options) and `/` (display filter) work as in the packet
list. The options popup and the filter field open over the tab you are on,
and closing them brings you back to it, with any change already applied. Their totals cover every packet
since the capture started or was cleared (`c`), and update as packets
arrive. The Traffic and Map tabs have keys of their own, below.

The display filter (`/`) applies to these tabs too: while one is set, they
count only the packets that pass it, and the title line shows the filter on
every tab. Setting a filter counts afresh from the packets observe still holds
(the newest `max_packets`, see [Memory](#memory)), then adds each matching packet as it arrives; clearing
it brings back the totals of every packet since the start. The capture filter
applies everywhere, since packets it rejects are never captured.

Packet view:

| Key | Action |
| --- | --- |
| `↑`/`↓`, `j`/`k`, mouse wheel | select packet (or scroll the detail pane when it has focus) |
| `u`/`d`, `ctrl+b`/`ctrl+f` | half a page / a page up or down (`PgUp`/`PgDn` too, where the terminal sends them) |
| `g`/`G` | first / last packet (`Home`/`End` too) |
| `enter` | toggle the detail pane |
| `/` | set the display filter (see below) |
| `o` | open the analysis options popup (see below) |
| `←`/`→` | switch tabs (see [Tabs](#tabs)) |
| `x` | switch the detail pane between layers and hex dump |
| `tab` | move focus between the list and the detail pane |
| `space` | pause / resume (packets keep buffering while paused) |
| `s` | stop capturing; the packets stay on screen |
| `w` | save the packets to a file (`.pcapng` keeps each packet's process; see below) |
| `f` | toggle following the newest packet |
| `c` | clear the list |
| `b` | stop and go back to the setup screen |
| `esc` | close the detail pane; with nothing open, shows how to leave |
| `q` | quit |
| `ctrl+c` | quit at once, without asking about unsaved packets |

<h3>Terminals</h3>

observe works the same in macOS Terminal, iTerm2 and VS Code's terminal:

- The mouse wheel scrolls whatever has focus. observe reads the wheel itself,
  so it doesn't depend on the terminal turning the wheel into keys.
- macOS Terminal keeps `PgUp`, `PgDn`, `Home` and `End` (fn + arrows) for
  scrolling its own window, so they never reach observe there. Use `u`/`d`,
  `ctrl+b`/`ctrl+f` and `g`/`G` instead, which work everywhere.
- Because observe reads the mouse, selecting text by dragging goes to observe
  instead of the terminal. To copy text, turn mouse reporting off for a
  moment (macOS Terminal: View → Allow Mouse Reporting, `⌘R`) or hold your
  terminal's bypass key while dragging.

If there are unsaved packets, `q` and `b` ask first: `s` saves, `d` discards,
`esc` cancels.

Saving writes a pcapng file (the default name ends in `.pcapng`) that
Wireshark, tcpdump and `observe -r` can open. Each packet's process is stored
as a packet comment (`process: curl (pid 7, sent)`), which Wireshark shows and
`observe -r` reads back, so the Process column, process filters and the
process view work on the file later. Name the file `.pcap` (or `.cap`) to write
a classic pcap file instead, for older tools; it can't hold the processes.
Saving never overwrites an existing file. Without the disk cache, only the
packets observe still holds in memory are saved (the newest `max_packets`);
with it, every packet since the capture started or was cleared is saved (see
[Memory](#memory)). When observe runs with `sudo`, the saved file is owned by
root.

<h3 id="memory">Memory and the disk cache</h3>

observe keeps the newest 20,000 packets in memory by default; older ones are
dropped from the list (the other tabs still count
them). Change the limit with `max_packets` in the settings file (1,000 to
10,000,000) or the "Keep in memory" row in the options popup, where `←`/`→`
step through 1,000, 5,000, 10,000, 20,000, 50,000 and so on up to 10,000,000.
Lowering it drops the oldest packets at once. Each packet takes about its size
plus 500 bytes, so a million full-size packets need some 2 GB.

To keep every packet without holding them all in memory, turn on the disk
cache (`disk_cache`, or "Write packets to a disk cache" in the popup). observe
then also writes every packet it receives to a pcapng file in an `observe`
folder in the system's temporary directory (with processes, as saved files
have them), in the background so the screen never waits for the disk. Saving
(`w`) then writes every packet since the capture started or was cleared, not
only those in memory, and the status line shows `disk` with how many packets
and bytes the cache holds. The cache is deleted when you quit, go back to
setup, clear the list (`c`) or switch the cache off; if observe is killed, the
system's temporary-file cleanup removes it. The cache grows with the capture,
so watch the disk on long, busy captures. If the disk can't keep up or fills
up, the cache stops and the status line says why; the packets in memory are
unaffected.


<h2>Colours</h2>

Rows in the packet list are coloured by the kind of traffic. Problems take
priority over the protocol, so a reset on port 443 is red, not lilac.

| Colour | Traffic |
| --- | --- |
| pale blue | TCP |
| lilac | TLS / HTTPS |
| green | HTTP |
| grey | TCP connection setup or teardown (SYN, FIN) |
| red | TCP reset (RST) |
| black on orange | TCP problems: retransmission, out of order, data not captured, duplicate ACK, zero window (see [TCP problems](#tcp-problems)) |
| aqua | UDP |
| gold | DNS, mDNS |
| pink | ICMP, e.g. ping |
| orange | ICMP errors, e.g. destination unreachable |
| beige | ARP |
| white on red | malformed packets |
| normal text | anything else |

Light terminal themes get darker shades of the same colours. Set `NO_COLOR=1`
to turn colours off. You can also turn them off, or pick which kinds of traffic
are coloured, in the analysis options, and change the colours themselves in the
settings file.

<h2>Analysis options</h2>

Press `o` in the packet view to open the options popup. Changes take effect
immediately in the list behind it. The popup has four tabs, **Filter**,
**Display**, **Memory** and **Colours**; `tab` and `shift+tab` switch between
them (the open one is in brackets), and `↑`/`↓` move within one. The items
below are in tab order.

- **Display filter:** the same filter as `/`. It is checked as you type and
  applied with `enter`; the popup stays open and says how many packets are
  shown.
- **Show host names:** shows names instead of IP addresses in the Source and
  Destination columns, where observe has learned them from the traffic itself
  (see [Host names](#hostnames)).
- **Columns:** one checkbox per column of the packet list, in order from left
  to right. `space` shows or hides a column and `←`/`→` moves it left or right.
  Besides the usual ones there are Captured length, TTL / hop limit, TCP flags
  and TCP problem. Process is only shown for captures that know processes.
- **Memory:** "Keep in memory" sets how many packets observe holds (`←`/`→`
  change it), and "Write packets to a disk cache" switches the disk cache on
  or off (see [Memory](#memory)). The line under them says how many packets
  are held and where the cache is.
- **Colour rows by kind of traffic:** turns all row colours on or off.
- **One checkbox per kind of traffic:** each is shown in its own colour. `a`
  switches them all on and `n` all off.
- **Port, process & protocol colours:** colour every packet of a port, a
  program or a protocol you choose. On the `+ add` row, type one of these and
  press `enter`:
  - a port number, `8080`: TCP or UDP packets to or from it;
  - part of a process name, `chrome` or `Google Chrome`: packets this
    machine's program sent or received (see [Processes](#processes));
  - `proto:` and a name from the Proto column, `proto:SSH`: packets that show
    that name, in any case.

  Each new rule gets a colour not used yet. On a rule's row, `←`/`→` changes
  its colour (red, orange, yellow, green, cyan, blue, purple, pink, black on
  yellow, white on blue) and `d` removes it. These colours take priority over
  the kind-of-traffic colours; if several rules match a packet, the one higher
  in the list wins. The "Colour rows" switch turns them off too.

Move with `↑`/`↓`, switch tabs with `tab`, toggle with `space`, and close
with `esc` (or `o` when not typing in a field). On short terminals the popup scrolls. When you close
the popup, changed column, memory, colour and host-name settings are saved to the settings file (below); the
display filter is not saved.

<h2 id="settings-file">Settings file</h2>

observe keeps its settings in `~/.config/observe/config.jsonc`
(`$XDG_CONFIG_HOME/observe/config.jsonc` if that is set; under `sudo`, the file in
your own home, not root's). Use `-config` to pick another file.

The first time observe runs it writes the file with every default value in it,
each explained by a comment, so you can see and change all of them. Nothing is
hidden in the program: `observe -defaults` prints the same file, and deleting
the file brings it back on the next run. Settings missing from the file keep
their defaults.

The file is JSON with comments: `//` and `/* */` comments and trailing commas
are allowed. When observe saves changes from the options popup, it rewrites only
the values that changed, so your comments and layout stay.

| Setting | Meaning |
| --- | --- |
| `max_packets` | how many packets to keep in memory, from 1000 to 10000000 (default 20000); see [Memory](#memory) |
| `disk_cache` | also write every packet to a cache file on disk, so saving writes them all (`true`/`false`, default `false`); see [Memory](#memory) |
| `columns` | the packet list's columns, left to right: any of `no`, `time`, `source`, `destination`, `proto`, `process`, `length`, `captured` (bytes captured), `ttl` (TTL or hop limit), `flags` (TCP flags), `problem` (TCP problem) and `info` |
| `hostnames` | show names learned from the traffic instead of IP addresses (`true`/`false`) |
| `colours` | colour rows at all (`true`/`false`) |
| `classes` | per kind of traffic (`tcp`, `tls`, `http`, `tcp_control`, `tcp_reset`, `tcp_problem`, `udp`, `dns`, `icmp`, `icmp_error`, `arp`, `malformed`): `enabled`, and its colour as `light`, `dark` and optional `background` |
| `palette` | the named colours colour rules can use, in the order `←`/`→` cycles through them |
| `colour_rules` | your colour rules, each matching one of `"port": 8080`, `"process": "chrome"` or `"protocol": "SSH"`, with a `"colour"` from the palette; the first match wins |
| `port_names` | names for ports that take priority over `/etc/services`, e.g. `"53": "DNS"`; giving it replaces the default list |

Colours are hex (`"#ff5f5f"`); ANSI 256-colour numbers (`"203"`) also work. `light` is
used on light terminal themes and `dark` on dark ones; set only one to use it
on both. If the file has a mistake, observe says which line and what is wrong,
and doesn't start until you fix it (or delete the file).

<h2>Filters</h2>

Both filters use <a href="https://biot.com/capstats/bpf.html">Berkeley Packet Filter (BPF) syntax</a>,
e.g. `udp port 53`, `host 10.0.0.1`, `tcp and not port 22`, with three
additions:

- `process NAME` matches packets of programs on this machine whose name contains
  NAME, in any case: `process chrome` matches "Google Chrome Helper". Names
  can be several words, or "quoted". Live captures only (and files saved
  with processes).
- `pid N` matches the process with id N, likewise.
- `problem` matches packets with a [TCP problem](#tcp-problems); `problem`
  followed by words matches problems containing them, in any case:
  `problem retransmission`, `problem dup ack`, `problem zero window`.
- `protocol NAME` matches packets whose Proto column is NAME, in any case:
  `protocol dns`, `protocol "TLS"`. Proto names come from port numbers (see
  [Settings file](#settings-file)), so BPF can't express them. BPF's own
  `proto` (`ip proto 17`) still works as BPF.

Mix them with BPF using `and`, `or`, `not` and parentheses:
`process chrome and tcp port 443`, `udp and not process mDNSResponder`. When a
filter uses them, each BPF part must be complete on its own: write
`port 80 or port 443`, not `port 80 or 443`.

- **Capture filter** (`-f`, trailing arguments, or the setup screen) decides which
  packets are captured at all. Packets it rejects are never seen. With
  `process`, `pid`, `problem` or `protocol`, the plain BPF parts still run in the kernel
  and observe drops the other packets as they arrive.
- **Display filter** (`/` in the packet view) only hides rows. Every packet is
  kept, and changing or clearing the filter brings hidden packets back. It also
  applies to packets that arrive later. The expression is checked as you type;
  an empty filter shows everything. While a display filter is set, the title bar
  shows it and the status line says how many packets are shown. The
  other tabs follow it too (see [Tabs](#tabs)).
  The status-line counters and saving (`w`) still cover all packets, hidden
  ones included.
<h2 id="processes">Processes</h2>

In a live capture the list has a Process column: the program on this machine
that sent or receives each packet, and the details pane (`enter`) shows its
process id. Packets don't carry this, so observe asks `lsof` for every open
socket about once a second and matches each packet's local port. That means:

- Only traffic to or from this machine has a process; traffic between other
  machines seen on the network has none.
- Without root, only your own processes are seen, but capturing needs root
  anyway.
- A connection that opens and closes between two looks (a single DNS query,
  say) may have no process.
- Packets read from a file (`-r`) have a process only if observe saved the
  file as pcapng (see saving, above). For other files, process filters, the
  column and the process view are not available.
- `lsof` must be installed. It is on macOS; on Linux it may need
  `apt install lsof` or the like. Without it, observe says so and runs
  without processes.

The Processes tab shows the traffic per program, busiest first: its process ids (or
how many processes it ran, as browsers run many), packets, bytes sent and
received, and the rate over the last 5 seconds. Packets without a process are
counted on a row of their own.
The Last minute column graphs each program's traffic over the last 60
seconds, 3 seconds a bar, scaled to that program's busiest bar, so it shows
when a program is busy rather than how busy compared with others; the Rate
column says that. In a live capture the graph keeps moving while no packets
come, so a quiet program's graph empties and its rate falls to zero.

`enter` sets the display filter to the highlighted program's packets and goes
back to the list. Process colour rules colour these rows too.

<h2 id="conversations">Conversations</h2>

The Conversations tab shows every TCP and UDP connection, busiest first:

| Column | Meaning |
| --- | --- |
| A, B | the two ends; A started the connection (sent the SYN, or else the first packet seen) |
| Proto, Process | as in the packet list (Process only for captures that know processes) |
| Packets, A → B, B → A | packets in all, and bytes each way |
| Duration | from the first packet to the last |
| Handshake | from A's SYN to A's ACK of B's SYN,ACK: one round trip, plus how long B took to accept |
| RTT | the average round-trip time: how long the ACKs for data took to come back |
| State | TCP only: `open`, `no answer` (a SYN nobody answered), `closing` (one side sent FIN), `closed` (both did) or `reset` |
| Problems | packets with a [TCP problem](#tcp-problems) |

Handshake and RTT are timed where observe captures, so they measure the whole
round trip only for connections this machine makes or answers. ACKs for data
that was sent again aren't timed, since they can't say which copy they
answer. The details pane (`enter` in the packet list) shows each ACK's round
trip.

On narrow screens the less telling columns (Duration, Packets, Proto) make
way first; the same goes for the other views.

Connections with problems are coloured like problem packets, and reset ones
like resets. `enter` sets the display filter to the highlighted connection's
packets and goes back to the list. observe keeps the 10,000 most recently active connections.

<h3 id="conversation-graph">Graph</h3>

`v` swaps the table for a graph of who talks to whom, and back. Each host is
a label (its address, or its name with `hostnames` on), and each pair of
hosts that talked is joined by a line. Busy hosts that talk to many others
end up in the middle with the rest around them.

| Key | Action |
| --- | --- |
| `↑`/`↓` (`k`/`j`) | pick the next busier or quieter host |
| `g`/`G` (`home`/`end`) | pick the busiest or quietest host |
| `enter` | set the display filter to the picked host's traffic (`host ADDRESS`) and go back to the list |
| `v` | back to the table |

The picked host is highlighted, and its lines are drawn in the colour of
their traffic, as rows are coloured (a reset, then a TCP problem, wins over a
busier connection; colour rules apply). The other lines are dimmed. The line
under the graph describes the picked host: its peers, connections, bytes
sent and received, and TCP problems.

The graph draws the busiest hosts that fit the screen, at most 40, and says
how many quieter ones it left out. Hosts stay where they are while only the
traffic changes; they move a little when a host or link comes or goes, or
the screen is resized.

<h2 id="protocols">Protocols</h2>

The Protocols tab shows the traffic per protocol, the names in the packet
list's Proto column, busiest first:

| Column | Meaning |
| --- | --- |
| Protocol | the Proto name, e.g. `TLS`, `DNS`, `SSH` or `ARP` |
| Transport | TCP, UDP, both (`TCP/UDP`) or `–` for neither |
| Packets, Bytes | in all |
| Share | a bar and the percentage of all bytes |
| Rate | bytes per second over the last 5 seconds |
| Last minute | a small graph of the last 60 seconds |

Rows are coloured like the protocol's packets, so colour rules by protocol
apply. `enter` sets the display filter to `protocol NAME` for the
highlighted row and goes back to the list.

<h2 id="dns">DNS</h2>

The DNS tab shows the names looked up with DNS, one row per name and record
type, most recent first:

| Column | Meaning |
| --- | --- |
| Name, Type | what was asked, e.g. `example.org` and `A` (IPv4) or `AAAA` (IPv6) |
| Addresses | the addresses of the latest answer, or `→ alias` when it only gave a CNAME |
| Result | `ok`, `no data` (the name exists, but has no such records), `no answer` (no response seen), or the error, e.g. `NXDOMAIN` (no such name) or `SERVFAIL` |
| Answer time, Average | how long the latest answer took after its query, and the average of all |
| Queries | how often it was asked |
| Conns | connections in the [conversations view](#conversations) to one of the addresses |
| Process, Server | the program that asked (when known) and the DNS server it asked |

Failed lookups are coloured like ICMP errors. A query asked again with the
same id is timed from its first copy, which is what the program waited.
Packet Info shows the time too, e.g. `Response 0x1a2b A example.org A
93.184.216.34 (12.3 ms)`. mDNS (port 5353) is left out: it announces names
rather than answering questions.

`enter` sets the display filter to the traffic to and from the highlighted
name's addresses (up to 8) and goes back to the list. Lookups sent over DNS
over HTTPS or TLS are encrypted, so they don't appear here.

<h2 id="traffic">Traffic</h2>

The Traffic tab charts bytes per second over time, with the scale at the
left and the time along the bottom, so bursts and stalls show at a glance. A
`▲` under the chart marks seconds with a [TCP problem](#tcp-problems) or a
reset, which shows when trouble started. The line under the chart gives the
peak (and when), the average and the latest rate.

| Key | Action |
| --- | --- |
| `u` | switch between bytes and packets per second |
| `+` / `-` | zoom in and out: 1, 2, 5, 10, 15 or 30 seconds per dot |
| `[` / `]` | move back and forward in time by half a screen |
| `G` / `End` | back to the latest second |

It keeps the last hour. Live captures use the clock, so the chart moves on
when no packets come; files use packet time.

<h2 id="map">Map</h2>

The Map tab draws the local network: this machine (green), the gateway
(yellow) and the other hosts on the link, with everything beyond the
gateway as one **internet** node. Lines join each local host to the gateway
and hosts that talked to each other directly.

observe works it out from the traffic, without sending anything:

- A host is on the local link if it answered ARP, or its packets came from
  its own Ethernet address.
- The gateway is the Ethernet address that many other addresses arrive
  with: the router forwards everything from the internet. Its IP address
  shows once it answers ARP.
- Without Ethernet (loopback, VPN tunnels) private addresses count as local
  and the panel says the map is by address only.

`↑`/`↓` (`k`/`j`, `g`/`G` for the first and last) pick a host. The panel at
the right (under the map on narrow screens) shows:

- its address, MAC address, name and role, and bytes sent and received
- **Services**: ports it accepted connections on, with the program (on this
  machine), how many clients and when last used
- **Uses**: services on other hosts it connected to
- warnings: its address claimed by another MAC address in ARP (also marked
  `Duplicate IP address` on the ARP packet, see `problem`), and ARP requests
  it sent that nobody answered
- for the internet, its busiest remote hosts

`enter` sets the display filter to the picked host (`host IP`; for the
internet, `ether host` and the gateway's MAC) and goes back to the list. At
most 40 hosts are drawn; the panel says how many quieter ones were left out.

<h2 id="tcp-problems">TCP problems</h2>

observe follows each TCP connection and marks packets that show trouble.
The Info column starts with the problem in brackets, as in
`[Retransmission] 51000 → 443 …`, and the row is black on orange:

| Problem | Meaning |
| --- | --- |
| Retransmission | data sent again: the first copy, or its ACK, was probably lost |
| Out of order | older data arriving within 3 ms of newer data: reordered on the way |
| Previous segment not captured | a gap before this data: lost, or missed by the capture |
| Dup ACK #n | the receiver repeats its last ACK: it is still waiting for missing data |
| Zero window | the sender's receive buffer is full: the other side must wait |

Filter for them with `problem` (see [Filters](#filters)), show them in their
own column with the TCP problem column (options popup or `columns` setting),
and count them per connection in the [conversations view](#conversations).
The checks are simpler than Wireshark's. Keep-alives are not problems. A
capture that starts mid-connection, or a capture filter that drops some of a
connection's packets, can make data look missing.

<h2 id="hostnames">Host names</h2>

observe names hosts from the traffic it sees, without sending any lookups of
its own:

- A DNS answer names the addresses it returns, using the name that was asked
  for (`www.example.com`, not the CNAME it leads to).
- A TLS Client Hello names its destination with the server name (SNI) the
  client asked for. The Info column shows it too: `Client Hello example.org`.

Learned names replace addresses in the Source and Destination columns (the
port stays: `example.org:443`) and are listed in the details pane. Turn this
off with "Show host names" in the options popup or `hostnames` in the
settings file. A name is only known once its DNS answer or Client Hello has
been captured, so connections already open when the capture started may stay
unnamed; with DNS over HTTPS or QUIC (HTTP/3) the names aren't visible at all.

<!--
<h1>Want to contribute to the project?</h1>
<p>Read about contribution to this project over at <a href="CONTRIBUTING.md">CONTRIBUTING.md</a></p>
-->
