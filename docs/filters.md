# Filters

Both filters use [BPF syntax](https://biot.com/capstats/bpf.html):
`udp port 53`, `host 10.0.0.1`, `tcp and not port 22`. observe adds:

| Term | Matches |
| --- | --- |
| `process NAME` | packets of a program on this machine whose name contains NAME, any case (`process chrome`); several words or "quoted" |
| `pid N` | packets of process id N |
| `problem` | packets with a [TCP problem](analysis.md#tcp-problems), a duplicate IP address in ARP or a [clear-text password](analysis.md#clear-text-passwords) |
| `problem WORDS` | problems containing the words: `problem dup ack` |
| `protocol NAME` | packets whose Proto column is NAME, any case: `protocol dns` |
| `listed` | packets to or from a host on a [blocklist](analysis.md#blocklists) |
| `listed NAME` | the same, on the list NAME or for the listed host NAME: `listed malware`, `listed bad.example` |
| `after TIME` | packets at or after TIME |
| `before TIME` | packets before TIME |

A TIME is a clock time (`14:03`, `14:03:20.5`) on the day of the first
packet, time since the first packet (`+90s`, `+2m`, `+1h30m`), or a date
and time for older files (`2024-05-01 14:03`), all in local time:
`after 14:03 and before 14:05 and tcp`. `t` in the packet list jumps to a
time written the same way.

`process` and `pid` need a live capture, or a file observe saved with
processes.

Mix them with BPF using `and`, `or`, `not` and parentheses:
`process chrome and tcp port 443`. Each BPF part must then be complete on its
own: `port 80 or port 443`, not `port 80 or 443`.

- **Capture filter** (`-f`, trailing arguments or the setup screen): packets
  it rejects are never captured.
- **Display filter** (`/`): only hides rows. Clearing it brings them back,
  and it applies to new packets and to the other tabs. The status counters
  and saving still cover every packet.
