# Tabs

Every tab except Packets counts all packets since the capture started or was
cleared (`c`). With a display filter set, they count only packets that pass
it. `enter` filters the packet list to the selected row.

## Processes

Traffic per program on this machine: process ids, packets, bytes each way,
rate over the last 5 seconds and a graph of the last minute. Only for live
captures and files observe saved with processes; see
[analysis.md](analysis.md#processes).

## Conversations

Every TCP and UDP connection, busiest first.

| Column | Meaning |
| --- | --- |
| A, B | the two ends; A started it |
| Packets, A → B, B → A | packets, and bytes each way |
| Duration | first to last packet |
| Handshake | A's SYN to A's ACK of the SYN,ACK |
| RTT | average time for data to be acknowledged |
| State | `open`, `no answer`, `closing`, `closed` or `reset` |
| Problems | packets with a [TCP problem](analysis.md#tcp-problems) |

Handshake and RTT are timed where observe captures, so they cover the whole
round trip only for this machine's connections. The 10,000 most recently
active connections are kept.

`r` follows the highlighted TCP connection's stream (see
[Follow stream](#follow-stream)).

`v` shows a graph of who talks to whom instead. The picked host's lines are
coloured by their traffic, and the line under the graph sums it up. At most
40 hosts are drawn.

### Follow stream

`r` on a TCP packet in Packets, or on a connection in Conversations, shows
what the connection carried, full screen: A's bytes and B's in their own
colours, in the order they were sent, as text with unprintable bytes as
dots. `x` switches to hex. The header gives both ends and the bytes each
sent. Retransmitted data shows once, reordered data in its place, and data
that wasn't captured as "··· N bytes not captured ···". The stream is built
from the packets held in memory (see `max_packets` in
[settings.md](settings.md)), so a long connection may have lost its start.
`esc` goes back.

## DNS

One row per name and record type looked up: the latest addresses, the result
(`ok`, `no data`, `no answer`, `NXDOMAIN`…), answer times, how often it was
asked, connections to the addresses, and the program and server. mDNS is
left out, and DNS over HTTPS or TLS can't be seen.

## Traffic

A chart of bytes per second over time (`u` for packets), over a table of
traffic per name in the Proto column: transport, packets, bytes, share of
all bytes, rate and the last minute.

The chart draws the row picked in the table: the **All** row for all
traffic, or one protocol. `enter` shows that protocol's packets. `▲` marks
seconds with a TCP problem or reset. The line under the chart says what it
shows and gives the peak, average and latest rate. `+`/`-` zoom, `[`/`]`
move through the last hour, `n` goes back to now. Click the chart to go to
the packets of that second, or press `t` to type a time. The first 24 protocols
seen keep their own chart; later ones have only their row.

## Map

The network in two frames: the **local network** (this machine in green,
the other hosts on the link) and the **internet** (the five busiest remote
hosts, the rest folded into one "+N more hosts" node). The gateway (yellow)
sits on the edge between them. Grey links stay inside the local network;
blue links carry traffic out of it.

observe works it out from the traffic, sending nothing unless you scan or
look for hosts:

- A host is local if it answered ARP, sent from its own MAC address, or is
  in the capture interface's network.
- The gateway is the MAC address many remote addresses arrive with.
- Without Ethernet (loopback, VPNs), private addresses count as local.
- Names come from DNS and TLS, and from what devices announce themselves
  (mDNS, LLMNR, NetBIOS, DHCP), so `printer.local` and `desktop-42` show.
- The device's maker comes from its MAC address, e.g. `(Apple)`. Phones
  and laptops often make up their address; those say `private address`.

The panel beside the map describes the picked host: its addresses, role,
traffic, how many hops away a remote host is, the **services** it offers
and **uses**, scan results, and warnings (its address claimed by another
MAC, ARP requests nobody answered).

The hop count is worked out from the packets the host sent, without
sending anything: senders start the TTL at 64, 128 or 255, and every router
on the way takes one off.

### Host popup

`enter` (or clicking the picked host) opens a popup with the host's **open
ports**: those its last scan found, with what they say about themselves if
banners were on, and those seen accepting connections in the traffic. Pick
a row with `↑`/`↓` and run it with `enter`:

- a port: show the host's traffic on that port
- show its traffic
- scan its ports, or stop the scan
- trace the route to it, or stop the trace (see below)
- show it in the conversations graph

For the "+N more hosts" node it lists the busiest of them instead; `enter`
on one opens that host's own popup, and `esc` goes back to the list.
`tab` on the map still picks one of the host's services, so `enter` filters
to it directly.

### Trace route

**Trace the route to it** in the host popup finds the routers between the
gateway and the host. It sends packets to them, so the first `enter` shows
the same warning as the port scan and a second `enter` starts it. The
popup lists each hop as it is found: its number, the router that answered
and its round trip, or `*` when none did. The map draws the route as a
chain from the gateway through the routers to the host, until the next
trace. A long route shows its first two and last two routers, with the
ones between folded into one "… N hops" node; `enter` on it lists them. `x` on the map
stops it.

It sends UDP probes with a rising TTL, one at a time and all from one port
to one port, so load balancers keep them on one path. The routers' answers
(ICMP "time exceeded") are read from the capture, so it needs a live
capture whose capture filter lets ICMP through. `trace_max_hops`,
`trace_wait_ms` and `trace_probes` in the settings file set how far it
goes, how long it waits and how many probes it sends per hop.

### Port scan

`p` scans the picked host for open ports. This sends packets to it.
**Scanning hosts without permission may be illegal: scan only hosts you
have permission to, at your own risk.** A popup sets:

- **Ports:** numbers and ranges, e.g. `1-1024` or `22,80,8000-8100`
- **TCP / UDP:** TCP connects to each port; UDP sends an empty datagram
- **Random order**
- **Parallel:** probes at once
- **Timeout:** how long a probe waits
- **Delay:** the least time between probes, to go easy on the host
- **Banners:** read the first line an open TCP port sends by itself, such
  as `SSH-2.0-OpenSSH_9.6`; observe never sends a request

`enter` starts the scan, which runs in the background; `x` stops it. A TCP
port is `open`, `closed` or `filtered` (no answer). UDP ports often ignore
an empty datagram, so a UDP port without an answer counts as
`open|filtered`. The settings are saved under `scan` in the settings file.

### Find quiet hosts

`f` looks for devices that haven't sent anything: it asks every address of
the local network "who has this address?" over ARP, and the ones that
answer appear on the map. It sends packets, so the first `f` says what it
would send, with the same warning as the port scan (probing networks
without permission may be illegal; you do it at your own risk), and a
second `f` starts it; `f` again stops it. It needs a live
capture on an Ethernet or Wi-Fi interface, and networks of at most 4096
addresses. `sweep_delay_ms` in the settings file sets the pace.

## Alerts

Everything that looks wrong, newest first, coloured by how serious it is
(`high` red, `warn` yellow). The tab's name says how many there are.

| Level | Alert |
| --- | --- |
| list's level (high unless set) | traffic to or from a host on a [blocklist](analysis.md#blocklists) |
| high | an IP address claimed by more than one MAC address |
| high | a password sent to a host in clear text |
| warn | a host with 10 or more TCP problems and resets |
| warn | a DNS lookup that fails or gets no answer within 3 seconds |
| info | a DNS lookup answered NXDOMAIN (search domains and blockers cause many) |
| info | an address asked for 3 or more times in ARP, never answered |
| info | a device on the local network first seen a minute or more into the capture |

`enter` shows the packets behind the alert; for a DNS lookup it shows the
name in the DNS tab. Alerts come from the same totals as the other tabs, so
they follow the display filter.
