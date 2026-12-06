<h3 align="center">observe is a lightweight terminal UI packet capturing tool written in Go.</h3>

<br>

<p align="center">
  <img alt="GitHub Repo stars" src="https://img.shields.io/github/stars/Alfredsson418/observe?style=for-the-badge">
  <img alt="GitHub top language" src="https://img.shields.io/github/languages/top/Alfredsson418/observe?style=for-the-badge&color=mediumaquamarine">
  <img alt="GitHub repo size" src="https://img.shields.io/github/repo-size/Alfredsson418/observe?style=for-the-badge&color=darkorange">
  <img alt="GitHub code size in bytes" src="https://img.shields.io/github/languages/code-size/Alfredsson418/observe?style=for-the-badge&color=slateblue">
  <!-- https://shields.io/badges/ -->
</p>


<h1>Getting started</h1>
<h2>Compiling from source</h2>

Requires Go 1.22+ and libpcap (bundled with macOS; `libpcap-dev` on Debian/Ubuntu).

```
go build -o observe .
```

<h2>Usage</h2>

```
Usage: observe [options] [filter expression]

  -i string   interface to capture on (default: first non-loopback interface)
  -f string   BPF filter, e.g. "tcp port 443" (may also be given as trailing arguments)
  -r string   read packets from a pcap/pcapng file instead of capturing live
  -l          list available interfaces and exit
  -s int      snapshot length: max bytes captured per packet (default 65535)

Examples:
  sudo observe -i en0
  sudo observe -i lo0 tcp port 8080
  observe -r capture.pcap
```

Live capture needs root, or on macOS Wireshark's ChmodBPF helper.

<h2>Keys</h2>

| Key | Action |
| --- | --- |
| `↑`/`↓`, `j`/`k`, `PgUp`/`PgDn` | select packet |
| `enter` | toggle the detail pane |
| `x` | switch the detail pane between layers and hex dump |
| `tab` | move focus between the list and the detail pane |
| `space` | pause / resume (packets keep buffering while paused) |
| `f` | toggle following the newest packet |
| `c` | clear the list |
| `q` | quit |


<h2>Filter</h2>
The filter syntax is based upon <a src="https://biot.com/capstats/bpf.html">Berkeley Packet Filter (BPF) syntax</a>
<!--
<h1>Want to contribute to the project?</h1>
<p>Read about contribution to this project over at <a href="CONTRIBUTING.md">CONTRIBUTING.md</a></p>
-->
