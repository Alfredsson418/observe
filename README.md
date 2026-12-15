<h3 align="center">observe is a terminal network analyzer written in Go: capture and inspect packets, see which programs and hosts are talking, and map the network around you.</h3>

<p align="center">On request it also discovers quiet hosts and scans their ports.</p>

<br>

<p align="center">
  <img alt="GitHub Repo stars" src="https://img.shields.io/github/stars/Alfredsson418/observe?style=for-the-badge">
  <img alt="GitHub top language" src="https://img.shields.io/github/languages/top/Alfredsson418/observe?style=for-the-badge&color=mediumaquamarine">
  <img alt="GitHub repo size" src="https://img.shields.io/github/repo-size/Alfredsson418/observe?style=for-the-badge&color=darkorange">
  <img alt="GitHub code size in bytes" src="https://img.shields.io/github/languages/code-size/Alfredsson418/observe?style=for-the-badge&color=slateblue">
  <!-- https://shields.io/badges/ -->
</p>

## Building

Requires Go and libpcap (bundled with macOS; `libpcap-dev` on Debian/Ubuntu).

```
go build -o observe .
```

## Usage

Run `sudo observe` with no arguments to pick an interface and filter on a
setup screen, or give everything on the command line:

```
observe [options] [filter expression]

  -i string   interface to capture on (default: first non-loopback interface)
  -f string   capture filter (may also be given as trailing arguments)
  -r string   read a pcap/pcapng file instead of capturing live
  -l          list interfaces and exit
  -s int      max bytes captured per packet (default 65535)
  -config     settings file (default: ~/.config/observe/config.jsonc)
  -defaults   print the default settings and exit
```

```
sudo observe -i en0 tcp port 443
sudo observe process chrome
observe -r capture.pcap
```

Live capture needs root, or Wireshark's ChmodBPF on macOS.

## Tabs

| Tab | Shows |
| --- | --- |
| Packets | every packet, with a detail pane and hex dump |
| Processes | traffic per program on this machine (live captures) |
| Conversations | traffic per TCP/UDP connection, or a graph of who talks to whom (`v`) |
| DNS | names looked up, their answers and answer times |
| Traffic | bytes or packets per second over time, with problem marks, over traffic per protocol |
| Map | the local network and the internet around the gateway, each host's open ports, port scans, trace routes and finding quiet hosts |
| Alerts | everything that looks wrong: blocklisted hosts, duplicate addresses, clear-text passwords, TCP trouble, failed DNS, new devices |

`←`/`→` switch tabs and `esc` goes back to Packets. On every tab, `enter`
filters the packet list to the selected row, and `/` and `o` set the display
filter and options. See [docs/tabs.md](docs/tabs.md).

The Map tab's port scans, trace routes and host search send packets to other hosts.
Scanning hosts or networks without permission may be illegal: only scan
those you have permission to. You do so at your own risk.

## Keys

| Key | Action |
| --- | --- |
| `↑`/`↓`, `j`/`k` | select |
| `enter` | detail pane (Packets) or filter to the row (other tabs) |
| `/` | display filter |
| `F`, `n`/`N` | search packets' contents, next / previous match |
| `t` | go to a time |
| `o` | options |
| `space` | pause / resume |
| `s` | stop capturing |
| `w` | save to a file |
| `r` | follow a TCP connection's stream |
| `b` | back to the setup screen |
| `q` | quit |

You can also click tabs, rows and hosts; a second click does what `enter`
does. All keys: [docs/keys.md](docs/keys.md).

## Filters

Filters use [BPF syntax](https://biot.com/capstats/bpf.html) (`udp port 53`,
`host 10.0.0.1`), plus:

- `process NAME` and `pid N`: traffic of a program on this machine
- `problem [WORDS]`: packets with a TCP or ARP problem
- `protocol NAME`: packets whose Proto column is NAME
- `listed [NAME]`: packets to or from a host on a blocklist (see [docs/analysis.md](docs/analysis.md#blocklists))
- `after TIME`, `before TIME`: packets in a time range (`after 14:03`, `before +90s`)

The capture filter decides what is captured; the display filter (`/`) only
hides rows. See [docs/filters.md](docs/filters.md).

## More

- [docs/settings.md](docs/settings.md): the options popup, the settings file, colours, memory and the disk cache
- [docs/analysis.md](docs/analysis.md): processes, TCP problems, host names, blocklists and saving
