# Roadmap

Planned work, agreed but not started. Each entry says what it is for and how
it fits the code. Follow AGENTS.md as usual.

## 1. Follow stream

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

## 2. Packet search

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

## 3. Time search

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

## 4. Alert rules

**What for:** to be told when traffic breaks what the user expects of
their own network, e.g. "ssh only goes to the local network" or "nothing
talks to the printer but the laptop".

**Shows:**
- Rules in the settings file, each with a name, a level (info, warn,
  high) and a filter expression in the usual syntax:
  `{"name": "ssh leaves the LAN", "level": "high", "match": "process ssh and not dst net 10.0.0.0/8"}`.
- Each rule that matches is an alert on the Alerts tab with its name and
  count; `enter` filters to its `match`.
- A built-in rule kind for things a filter can't say: a process using the
  network for the first time in this capture.
- The options popup turns each rule on and off.

**How:**
- Compile the rules with `filter` when the settings load, and report a
  bad expression in `Validate` with the rule's name.
- Count matches per rule in `totals` as `drain` receives packets, like
  the other alerts, so they follow the display filter and `c` clears them.
- Rules only read packets: they never block or drop traffic.

## 5. Blocklists

**What for:** to catch traffic to known-bad hosts (malware, trackers,
phishing) by name or address, which a fixed list does better than rules
or machine learning.

**Shows:**
- `blocklists` in the settings: paths of files the user downloads
  themselves, each with a level. A match is an alert on the Alerts tab
  naming the host, the list and the process; `enter` filters to it.
- A filter term, `listed [NAME]`, for packets to or from listed hosts.

**How:**
- Read the common formats: one IP address, network (CIDR) or domain per
  line, and hosts files (`0.0.0.0 bad.example`). A domain matches its
  subdomains. Skip comments and say which line is wrong.
- Load the files in `main` and pass the lists in (to `ui.Start`, and on to
  `capture` for the filter term), like `packet.PortNames`; no package-level
  state. Match addresses, DNS questions and answers, and TLS SNI, so a
  host is caught even before its address is known.
- Look-ups must stay cheap at high packet rates: a map for domains
  (checking each parent), and sorted ranges for networks.
- observe never downloads the lists, so it stays passive; the docs point
  to a few well-known ones.

## 6. Unusual traffic (machine learning)

**What for:** to spot malicious or odd traffic that no fixed rule catches,
such as beaconing to a command server, data leaving at odd hours, a scan
or a program talking somewhere it never did before.

**Shows:**
- Alerts on the Alerts tab, each saying what is unusual and how far from
  normal ("curl: 40× its usual upload to 203.0.113.7"), never just a
  score. `enter` filters to the traffic behind it.
- A filter term, `unusual`, for the packets of flagged connections.
- `observe -train FILE...` learns what normal looks like from captures the
  user trusts and writes a model file next to the settings. The options
  popup turns the detection on and off and sets how sensitive it is.

**How:**
- Learn from the user's own traffic, without labels: an anomaly model
  (e.g. an isolation forest, or per-feature baselines to start) that
  flags what is far from the user's normal. Labelled public datasets don't
  match one person's network.
- Features per connection and per process over a time window: bytes and
  packets each way, duration, ports, how regular the gaps between
  connections are (beaconing), new hosts or ports for a program, DNS
  name length and entropy, the TCP problems `analyze` already finds.
- Feature extraction is a tracker in `analyze`, run in `Source.Run` like
  the others, so training (on files) and detection (live) use the same
  code. Training and scoring in plain Go: no new dependencies.
- The model file is versioned with its features, and is refused with a
  clear message when they don't match. Nothing leaves the machine.
- Test with `packettest` captures that hold a planted beacon or scan and
  check they are flagged while ordinary traffic isn't.
