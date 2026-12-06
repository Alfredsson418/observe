# Roadmap

Planned work, agreed but not started. Each entry says what it is for, what
it shows and how it fits the code. Follow AGENTS.md as usual. A new tab
needs a mode, an entry in `tabs` and `tabNames`, a case in `switchTab`,
`refreshTables` and `View`, help in `bottomLine`, a test in its own
`_test.go`, and a README section.

## 1. Protocols tab

**What for:** a quick answer to "what is this traffic?".

**Shows:** one row per protocol name (`Packet.Proto`: DNS, TLS, SSH, QUIC,
ARP…), busiest first, with these columns:

- Protocol and Transport (TCP, UDP or none)
- Packets and Bytes
- Share: a bar plus a percentage of all bytes
- Rate: bytes per second over the last few seconds
- Last minute: a sparkline, as in the Processes tab

**How:**
- Count it in `totals` (new map `protos`, counted in `totals.count`) so it
  follows the display filter through `retally` like the other tabs.
- Reuse the rate and sparkline ring from `procStat` (`procview.go`). Move
  it into a small shared type rather than copying it.
- Columns go through `widget.FitTable`, and rows are coloured by class.
- `enter` filters to the protocol. Proto names come from port names, so
  BPF can't express them. Add a userspace filter term `proto NAME` to
  `filter/expr.go`, next to `process` and `problem`: match `Packet.Proto`,
  ignoring case, and add it to `usesExtras`, `userspace()` and the tests.
  Document the term in the README filter section.

## 2. Traffic over time tab (I/O graph)

**What for:** to see bursts, stalls and when a problem started.

**Shows:**
- A chart of bytes per second (and packets per second, switched with a
  key) over the capture, drawn in braille with `widget.Canvas`.
- Axes: time along the bottom, with tick labels, and the scale at the
  left.
- A line under the chart with the peak, the average and the current rate.

**How:**
- Per-second buckets in `totals`, so the chart follows the display filter.
  Use a ring sized to a fixed maximum, such as one hour, kept in
  `globals.go`.
- Use packet time, and `procsNow`/`advanceClock` in live captures, so the
  chart keeps moving when no packets come.
- Optionally mark the seconds that had TCP problems or resets, as a row of
  marks under the axis coloured like `ClassTCPProblem`. That makes
  "when did it start" visible.
- Keys: ←/→ already switch tabs, so zoom with `+`/`-` (seconds per column)
  and scroll back in time with `[`/`]`. Each needs a letter alternative,
  since macOS Terminal sends no PgUp/Home. `u` switches the unit between
  bytes and packets.
- Draw only what fits: two data points per cell across, four dot rows per
  cell for the height.

## 3. Network map tab

This joins two earlier ideas: the local-network (ARP) table and listening
services.

**What for:** to see how the local network is built (which machines are
on the link, which one is the gateway, what each one serves), pick a host,
and see its ports, services and clients.

**Shows:**
- **A map like the Conversations graph.** Local hosts are placed around
  the gateway, with the internet as one node behind the gateway (or a few
  nodes, the busiest remote hosts). Reuse `widget.Canvas`,
  `widget.Layout` and the picking code in `convgraph.go`; move the shared
  parts (picking a node, labels with `freeSpot`, the steady layout keyed
  by `graphShape`) into a helper both tabs use.
- **For the picked host, a panel at the side (or below on narrow screens):**
  - IP and MAC addresses, the learned name, and its role (this machine,
    gateway, local host or remote)
  - **Services:** ports it accepted connections on, each with:
    - the port and its name (`PortNames`)
    - the process, when it is this machine
    - the number of clients
    - when it was last used
  - **Uses:** the remote services it connected to, as port and name with a
    count
  - **Warnings:** an IP address seen with two MAC addresses (a conflict, or
    ARP spoofing), and ARP requests that went unanswered
- `enter` filters to the host, as the graph does. A key could cycle the
  panel's service list and filter to `host X and port N`.

**What's needed:**
- **MAC addresses.** `packet.Packet` has none yet. Add `SrcMAC` and
  `DstMAC` (strings, empty without Ethernet), filled by `Summarize` from
  the Ethernet layer.
- **ARP details.** Add `Packet.ARP *ARPInfo` (operation, sender MAC/IP,
  target MAC/IP), like `Packet.DNS`. Test it in `packet/decode_test.go`.
- **An ARP table.** Either `analyze.ARPTable`, fed every packet in `Run`
  like `HostTable` (then the conflict warning could set `Packet.Problem`
  and colour the packet), or counted in the UI's `totals`. Prefer
  `analyze`, so every view sees the warnings.
- **Local or remote.** A host is local if its IP was seen in ARP or shares
  a subnet with this machine's interface addresses (the capture knows its
  device). The gateway is the MAC that traffic to many remote IPs is sent
  to.
- **Services.** Count them from `convStat`. B is the side that accepted,
  so a TCP connection where B answered the SYN means B listens on `bPort`.
  For UDP, take the side on the lower or named port. Count per host and
  port in `totals`, so the map follows the display filter.
- **No link layer.** Captures without Ethernet (macOS `lo0` uses the BSD
  null link type, also tunnels) have no MAC addresses. The map then falls
  back to IP-only grouping and says so.
- **Limits.** Cap the hosts and services kept (`maxMapHosts` and so on in
  `ui/globals.go`), forgetting the least recently seen, as the other tabs
  do.

**Order:** do the MAC and ARP decoding first, as its own change with
tests, then the services counting, then the map view.
