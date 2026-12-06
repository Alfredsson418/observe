# Roadmap

Planned work, agreed but not started. Each entry says what it is for and how
it fits the code. Follow AGENTS.md as usual.

The Protocols, Traffic and Map tabs from the earlier roadmap are done. These
smaller follow-ups were left out of them:

## Map tab

- **Filter to one service.** A key that steps through the picked host's
  Services and filters to `host X and port N`.
- **Local by subnet.** A host is now local if it answered ARP or came from
  its own MAC address. Also counting addresses in the capture device's
  subnets would place quiet hosts right sooner. That needs the device's
  addresses passed in through `ui.Source`.
- **One graph helper.** `mapview.go` and `convgraph.go` each build nodes,
  keep the layout steady with a shape key, and pick nodes with ↑/↓. They
  already share `freeSpot` and `graphLabelWidth`; move the rest (the shape
  key, the steady layout, picking) into one helper.
