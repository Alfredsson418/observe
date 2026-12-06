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

Packet view:

| Key | Action |
| --- | --- |
| `↑`/`↓`, `j`/`k`, mouse wheel | select packet (or scroll the detail pane when it has focus) |
| `u`/`d`, `ctrl+b`/`ctrl+f` | half a page / a page up or down (`PgUp`/`PgDn` too, where the terminal sends them) |
| `g`/`G` | first / last packet (`Home`/`End` too) |
| `enter` | toggle the detail pane |
| `/` | set the display filter (see below) |
| `o` | open the analysis options popup (see below) |
| `t` | show conversations: traffic per connection (see [Conversations](#conversations)) |
| `p` | show traffic per process (live captures and files saved with processes; see [Processes](#processes)) |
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
Saving never overwrites an existing file. Only the packets observe still holds
are saved, which is at most the newest 20,000. When observe runs with `sudo`,
the saved file is owned by root.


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
immediately in the list behind it.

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

Move with `↑`/`↓` or `tab`, toggle with `space`, and close with `esc` (or `o`
when not typing in a field). On short terminals the popup scrolls. When you close
the popup, changed column, colour and host-name settings are saved to the settings file (below); the
display filter is not saved.

<h2>Settings file</h2>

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

Mix them with BPF using `and`, `or`, `not` and parentheses:
`process chrome and tcp port 443`, `udp and not process mDNSResponder`. When a
filter uses them, each BPF part must be complete on its own: write
`port 80 or port 443`, not `port 80 or 443`.

- **Capture filter** (`-f`, trailing arguments, or the setup screen) decides which
  packets are captured at all. Packets it rejects are never seen. With
  `process`, `pid` or `problem`, the plain BPF parts still run in the kernel
  and observe drops the other packets as they arrive.
- **Display filter** (`/` in the packet view) only hides rows. Every packet is
  kept, and changing or clearing the filter brings hidden packets back. It also
  applies to packets that arrive later. The expression is checked as you type;
  an empty filter shows everything. While a display filter is set, the title bar
  shows it and the status line says how many packets are shown. The counters and
  saving (`w`) still cover all packets, hidden ones included.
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

Press `p` to see the traffic per program, busiest first: its process ids (or
how many processes it ran, as browsers run many), packets, bytes sent and
received, and the rate over the last 5 seconds. Packets without a process are
counted on a row of their own. The totals cover every packet since the
capture started or was cleared (`c`), whatever the display filter shows.
`enter` sets the display filter to the highlighted program's packets and goes
back to the list; `p` or `esc` goes back without changing it. Process colour
rules colour these rows too.

<h2 id="conversations">Conversations</h2>

Press `t` to see every TCP and UDP connection, busiest first:

| Column | Meaning |
| --- | --- |
| A, B | the two ends; A started the connection (sent the SYN, or else the first packet seen) |
| Proto, Process | as in the packet list (Process only for captures that know processes) |
| Packets, A → B, B → A | packets in all, and bytes each way |
| Duration | from the first packet to the last |
| State | TCP only: `open`, `no answer` (a SYN nobody answered), `closing` (one side sent FIN), `closed` (both did) or `reset` |
| Problems | packets with a [TCP problem](#tcp-problems) |

Connections with problems are coloured like problem packets, and reset ones
like resets. `enter` sets the display filter to the highlighted connection's
packets and goes back to the list; `t` or `esc` goes back without changing
it, and `p` switches to the process view. Like the process view, the totals
cover every packet since the capture started or was cleared (`c`). observe
keeps the 10,000 most recently active connections.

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
