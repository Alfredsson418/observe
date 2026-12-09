# Keys

## Setup screen

| Key | Action |
| --- | --- |
| `↑`/`↓`, `j`/`k`, `g`/`G`, mouse wheel | choose an interface |
| `/`, `tab` | edit the filter (`tab` or `esc` goes back) |
| `enter` | start capturing |
| `q`, `esc` | quit (`ctrl+c` while editing the filter) |

## Packets

| Key | Action |
| --- | --- |
| `↑`/`↓`, `j`/`k`, mouse wheel | select a packet, or scroll the detail pane when it has focus |
| `u`/`d`, `ctrl+b`/`ctrl+f` | half a page / a page up or down (`PgUp`/`PgDn` too) |
| `g`/`G` | first / last packet (`Home`/`End` too) |
| `enter` | toggle the detail pane |
| `x` | switch the detail pane between layers and hex |
| `tab` | move focus between the list and the detail pane |
| `/` | display filter |
| `F` | search the packets' bytes and Info (see below) |
| `n`/`N` | next / previous search match |
| `t` | go to a time: `14:03:20`, `+90s` or `2024-05-01 14:03` (see [filters.md](filters.md)) |
| `o` | options popup |
| `←`/`→` | switch tabs |
| `space` | pause / resume (packets keep buffering) |
| `f` | toggle following the newest packet |
| `s` | stop capturing; the packets stay |
| `w` | save to a file |
| `r` | follow the selected packet's TCP stream |
| `c` | clear the list |
| `b` | stop and go back to the setup screen |
| `esc` | close the detail pane |
| `q` | quit |
| `ctrl+c` | quit at once, without asking about unsaved packets |

`F` takes text (`password`, any case), hex bytes (`0x16 03 01`) or a
regular expression between slashes (`/user=\w+/`). It searches every packet
held when you press `enter` and selects the first match from the selected
packet on; `n` and `N` move between the matches the display filter shows,
and the line at the bottom says "match 3 of 41". `c` forgets the search.

If there are unsaved packets, `q` and `b` ask first: `s` saves, `d`
discards, `esc` cancels.

## Other tabs

| Key | Action |
| --- | --- |
| `↑`/`↓` and the list keys above | select a row |
| `enter` | filter the packet list to the row and go to it (Alerts: a DNS alert opens its name in the DNS tab) |
| `←`/`→` | switch tabs |
| `esc` | back to Packets |
| `/`, `o`, `s`, `b`, `q` | as in Packets |

Conversations graph (`v`), Map:

| Key | Action |
| --- | --- |
| `↑`/`↓` (`k`/`j`) | pick the next or previous host |
| `g`/`G` (`Home`/`End`) | pick the first or last |
| `v` | Conversations: switch between table and graph |
| `r` | Conversations table: follow the connection's TCP stream |
| `enter` | Map: open the host popup (see [tabs.md](tabs.md#host-popup)) |
| `tab`/`shift+tab` (`l`/`h`) | Map: step through the picked host's services |
| `p` | Map: scan the picked host's ports (see [tabs.md](tabs.md#port-scan)) |
| `x` | Map: stop the scan, or else the trace route |
| `f` | Map: find quiet hosts (press twice; again to stop) |

Host popup: `↑`/`↓` pick a row, `enter` runs it, `esc` closes (or goes
back to the "+N more hosts" list).

Scan popup: `↑`/`↓` move, `space` toggles, `←`/`→` change a number,
`enter` starts, `esc` closes.

Stream view (`r`): `↑`/`↓`, `u`/`d`, `g`/`G` scroll, `x` switches between
text and hex, `esc` goes back.

Traffic:

| Key | Action |
| --- | --- |
| `↑`/`↓` | pick a protocol to chart (All for everything) |
| `u` | bytes or packets per second |
| `+`/`-` | zoom in / out |
| `[`/`]` | earlier / later |
| `n` | back to now |
| `t` | go to a time in the packet list |

## Mouse

- Click a tab to open it.
- Click a row, an interface or a host on a graph or the map to select it;
  click it again to do what `enter` does.
- Click the detail pane to scroll it with the keys, and the list to go back.
- Click the Traffic chart to go to the packets of that second.

## Options popup

| Key | Action |
| --- | --- |
| `tab`/`shift+tab` | switch the popup's tabs |
| `↑`/`↓` | move |
| `space` | toggle |
| `←`/`→` | change a value, move a column, change a rule's colour |
| `a`/`n` | all colour classes on / off |
| `d` | remove a colour rule |
| `esc`, `o` | close |

## Terminals

- The mouse wheel scrolls whatever has focus.
- macOS Terminal keeps `PgUp`, `PgDn`, `Home` and `End` for itself; use
  `u`/`d`, `ctrl+b`/`ctrl+f` and `g`/`G`.
- observe reads the mouse, so dragging doesn't select text. To copy, turn
  off mouse reporting for a moment (macOS Terminal: `⌘R`) or hold your
  terminal's bypass key.
