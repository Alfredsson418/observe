# Settings

## Options popup

`o` opens the options popup on any tab. Changes apply at once and are saved
to the settings file when it closes (the display filter is not saved). Its
tabs:

- **Filter:** the display filter.
- **Display:** show learned host names instead of addresses, and which
  columns the packet list shows, in what order. Extra columns: Captured
  length, TTL, TCP flags and TCP problem.
- **Memory:** how many packets to keep, and the disk cache.
- **Blocklists:** the blocklist folder and the lists loaded, with their
  level, entries and skipped lines. Read only: lists are set in the
  settings file and the folder (see [Blocklists](analysis.md#blocklists)).
- **Colours:** row colours on or off, one switch per kind of traffic, and
  colour rules. On `+ add`, type a port (`8080`), part of a process name
  (`chrome`) or `proto:NAME` (`proto:SSH`). Rules win over the traffic
  colours, and the first matching rule wins.

## Settings file

`~/.config/observe/config.jsonc` (`$XDG_CONFIG_HOME` if set; under `sudo`,
your own home). `-config` picks another file. It is written on the first run
with every default and a comment for each; `observe -defaults` prints it.
Comments and trailing commas are allowed, and saving from the popup only
rewrites the values that changed.

| Setting | Meaning |
| --- | --- |
| `max_packets` | packets kept in memory, 1000 to 10000000 (default 20000) |
| `disk_cache` | also write every packet to a cache file (default `false`) |
| `columns` | packet list columns, in order: `no`, `time`, `source`, `destination`, `proto`, `process`, `length`, `captured`, `ttl`, `flags`, `problem`, `info` |
| `hostnames` | show learned names instead of addresses |
| `colours` | colour rows at all |
| `classes` | per kind of traffic (`tcp`, `tls`, `http`, `tcp_control`, `tcp_reset`, `tcp_problem`, `udp`, `dns`, `icmp`, `icmp_error`, `arp`, `malformed`): `enabled`, `light`, `dark`, optional `background` |
| `palette` | the colours rules can use, in the order `←`/`→` cycles them |
| `colour_rules` | each `"port"`, `"process"` or `"protocol"` with a `"colour"` from the palette |
| `scan` | port scans from the Map tab: `ports`, `tcp`, `udp`, `random`, `parallel` (1 to 1000), `timeout_ms` (50 to 60000), `delay_ms` (0 to 60000), `banners`; `sweep_delay_ms` (0 to 60000) for finding quiet hosts; `trace_max_hops` (1 to 64), `trace_wait_ms` (50 to 60000) and `trace_probes` (1 to 5) for trace routes |
| `blocklists` | files of known-bad hosts you downloaded, each `{"path", "name", "level"}`: `name` defaults to the file's name, `level` (`info`, `warn`, `high`) to `high`. See [Blocklists](analysis.md#blocklists) |
| `blocklist_folder` | a folder whose files are all loaded as blocklists; relative to the settings file's folder, `""` turns it off (default `blocklists`) |
| `port_names` | port names that override `/etc/services`, e.g. `"53": "DNS"` |

Colours are hex (`"#ff5f5f"`) or ANSI 256 numbers. `light` is for light
terminal themes and `dark` for dark ones. A mistake in the file stops observe
with the line and what is wrong.

## Colours

| Colour | Traffic |
| --- | --- |
| pale blue | TCP |
| lilac | TLS / HTTPS |
| green | HTTP |
| grey | TCP setup and teardown (SYN, FIN) |
| red | TCP reset |
| black on orange | [TCP problems](analysis.md#tcp-problems) |
| aqua | UDP |
| gold | DNS, mDNS |
| pink | ICMP |
| orange | ICMP errors |
| beige | ARP |
| white on red | malformed packets |

Problems win over the protocol. `NO_COLOR=1` turns colours off.

## Memory and the disk cache

observe keeps the newest `max_packets` packets (20,000 by default); older
ones leave the list, but the other tabs still count them. Each packet takes
about its size plus 500 bytes.

With `disk_cache` on, every packet is also written in the background to a
pcapng file in the system's temporary folder, and `w` saves all of them
rather than only those in memory. The status line shows its size. The file
is deleted when you quit, go back, clear or switch it off.
