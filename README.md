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
  -f string   BPF filter, e.g. "tcp port 443" (may also be given as trailing arguments)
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
  observe -r capture.pcap
```

Live capture needs root, or on macOS Wireshark's ChmodBPF helper.

<h2>Keys</h2>

Setup screen:

| Key | Action |
| --- | --- |
| `↑`/`↓`, `j`/`k`, `g`/`G` | choose an interface |
| `/`, `tab` | edit the filter (`tab` or `esc` goes back to the list) |
| `enter` | start capturing |
| `q`, `esc` | quit (`ctrl+c` while editing the filter) |

Packet view:

| Key | Action |
| --- | --- |
| `↑`/`↓`, `j`/`k`, `PgUp`/`PgDn` | select packet |
| `enter` | toggle the detail pane |
| `/` | set the display filter (see below) |
| `o` | open the analysis options popup (see below) |
| `x` | switch the detail pane between layers and hex dump |
| `tab` | move focus between the list and the detail pane |
| `space` | pause / resume (packets keep buffering while paused) |
| `s` | stop capturing; the packets stay on screen |
| `w` | save the packets to a `.pcap` file |
| `f` | toggle following the newest packet |
| `c` | clear the list |
| `b` | stop and go back to the setup screen |
| `esc` | close the detail pane; with nothing open, shows how to leave |
| `q` | quit |
| `ctrl+c` | quit at once, without asking about unsaved packets |

If there are unsaved packets, `q` and `b` ask first: `s` saves, `d` discards,
`esc` cancels.

Saving writes a standard pcap file that Wireshark, tcpdump and `observe -r` can
open. It never overwrites an existing file. Only the packets observe still holds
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
- **Colour rows by kind of traffic:** turns all row colours on or off.
- **One checkbox per kind of traffic:** each is shown in its own colour. `a`
  switches them all on and `n` all off.
- **Port & service colours:** colour every packet of a port or a service you
  choose. On the `+ add` row, type a port number (`8080`) or a service name
  as shown in the Proto column (`SSH`, `DNS`, `HTTP-ALT`, any case) and press
  `enter`. A port matches TCP or UDP packets to or from it; a service matches
  packets whose Proto column shows that name, whichever side is the server.
  Each new rule gets a colour not used yet. On a rule's row, `←`/`→` changes
  its colour (red, orange, yellow, green, cyan, blue, purple, pink, black on
  yellow, white on blue) and `d` removes it. These colours take priority over
  the kind-of-traffic colours; if several rules match a packet, the one higher
  in the list wins. The "Colour rows" switch turns them off too.

Move with `↑`/`↓` or `tab`, toggle with `space`, and close with `esc` (or `o`
when not typing a filter, port or service). On short terminals the popup scrolls. When you close
the popup, changed colour settings are saved to the settings file (below); the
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
| `colours` | colour rows at all (`true`/`false`) |
| `classes` | per kind of traffic (`tcp`, `tls`, `http`, `tcp_control`, `tcp_reset`, `udp`, `dns`, `icmp`, `icmp_error`, `arp`, `malformed`): `enabled`, and its colour as `light`, `dark` and optional `background` |
| `palette` | the named colours colour rules can use, in the order `←`/`→` cycles through them |
| `colour_rules` | your port and service colours, `{"port": 8080, "colour": "red"}` or `{"service": "SSH", "colour": "blue"}`; the first match wins |
| `port_names` | names for ports that take priority over `/etc/services`, e.g. `"53": "DNS"`; giving it replaces the default list |

Colours are hex (`"#ff5f5f"`); ANSI 256-colour numbers (`"203"`) also work. `light` is
used on light terminal themes and `dark` on dark ones; set only one to use it
on both. If the file has a mistake, observe says which line and what is wrong,
and doesn't start until you fix it (or delete the file).

<h2>Filters</h2>

Both filters use <a href="https://biot.com/capstats/bpf.html">Berkeley Packet Filter (BPF) syntax</a>,
e.g. `udp port 53`, `host 10.0.0.1`, `tcp and not port 22`.

- **Capture filter** (`-f`, trailing arguments, or the setup screen) decides which
  packets are captured at all. Packets it rejects are never seen.
- **Display filter** (`/` in the packet view) only hides rows. Every packet is
  kept, and changing or clearing the filter brings hidden packets back. It also
  applies to packets that arrive later. The expression is checked as you type;
  an empty filter shows everything. While a display filter is set, the title bar
  shows it and the status line says how many packets are shown. The counters and
  saving (`w`) still cover all packets, hidden ones included.
<!--
<h1>Want to contribute to the project?</h1>
<p>Read about contribution to this project over at <a href="CONTRIBUTING.md">CONTRIBUTING.md</a></p>
-->
