# Roadmap

Planned work, agreed but not started. Each entry says what it is for and how
it fits the code. Follow AGENTS.md as usual.

## 1. Merge the Protocols and Traffic tabs

**What for:** one place for "what is the traffic, and when".

**Shows:** the traffic chart on top and the protocol table under it.
Selecting a protocol row draws the chart for that protocol only (all
traffic when no row, or an "All" row, is picked). `enter` still filters the
packet list to the protocol.

**How:**
- The chart needs a timeline per protocol. A full hour ring per protocol is
  about 100 KB, so keep rings for the busiest few protocols only (a cap in
  `globals.go`), or keep a shorter ring per protocol.
- Keys clash. The table uses ↑/↓, `g`/`G` and `enter`, and the chart uses
  `G` for "latest". Give the chart's "latest" another key, and keep `u`,
  `+`/`-` and `[`/`]` for the chart.
- One tab fewer: drop `modeProtocols` from `tabs`, `tabNames`, `switchTab`
  and `View`, and update the tab-order tests (`TestConversationViewWayOut`,
  `TestDNSViewWayOut`, `TestSettingsOnEveryTab`) and the docs.

## 2. Follow stream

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

## 3. Packet search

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

## 4. Time search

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

## 5. Alerts tab

**What for:** one list of everything that looks wrong, so problems don't
have to be found tab by tab.

**Shows:** one row per alert, newest first, with when, which host, what, and
how many times. Alerts are:
- a host with many retransmissions or resets
- DNS lookups that fail, or get no answer
- a duplicate IP address (from `analyze.ARPTable`)
- a new device on the local network (after the first minute of a capture)
- a password sent in clear text: FTP `USER`/`PASS`, Telnet, HTTP Basic
  authentication, POP3/IMAP login. Show that it happened, never the
  password.
- ARP requests nobody answers

`enter` filters the packet list to the packets behind the alert.

**How:**
- Find alerts in `totals` (so they follow the display filter) or in
  `analyze`, where they can mark packets the way TCP problems do. Prefer
  `analyze` for per-packet findings such as clear-text passwords, and
  `totals` for counts over time. Thresholds go in `globals.go`, or in the
  settings file if users will want to tune them.
- Rows coloured by how serious the alert is.
