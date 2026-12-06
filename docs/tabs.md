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

`v` shows a graph of who talks to whom instead. The picked host's lines are
coloured by their traffic, and the line under the graph sums it up. At most
40 hosts are drawn.

## Protocols

Traffic per name in the Proto column: transport, packets, bytes, share of
all bytes, rate and the last minute.

## DNS

One row per name and record type looked up: the latest addresses, the result
(`ok`, `no data`, `no answer`, `NXDOMAIN`…), answer times, how often it was
asked, connections to the addresses, and the program and server. mDNS is
left out, and DNS over HTTPS or TLS can't be seen.

## Traffic

Bytes per second over time (`u` for packets). `▲` marks seconds with a TCP
problem or reset. The line under the chart gives the peak, average and
latest rate. `+`/`-` zoom, `[`/`]` move through the last hour.

## Map

The local network: this machine (green), the gateway (yellow), other hosts
on the link, and everything beyond the gateway as one **internet** node.
observe works it out from the traffic, sending nothing:

- A host is local if it answered ARP, sent from its own MAC address, or is
  in the capture interface's network.
- The gateway is the MAC address many remote addresses arrive with.
- Without Ethernet (loopback, VPNs), private addresses count as local.

The panel for the picked host shows its addresses and role, bytes each way,
the **services** it offers (with program, clients and last use), the
services it **uses**, and warnings: its address claimed by another MAC, or
ARP requests nobody answered. For the internet it lists the busiest remote
hosts.

`tab` picks one of the host's services, so `enter` filters to
`host IP and tcp port N` instead of the whole host.
