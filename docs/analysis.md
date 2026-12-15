# Analysis

## Processes

In live captures each packet gets the program on this machine that sent or
receives it. observe asks `lsof` about open sockets once a second and
matches local ports, so:

- only this machine's traffic has a process;
- a connection shorter than a second may have none;
- `lsof` must be installed (on Linux, `apt install lsof` or similar).

## TCP problems

observe follows TCP connections and marks packets that show trouble. Info
starts with the problem, e.g. `[Retransmission] 51000 → 443 …`.

| Problem | Meaning |
| --- | --- |
| Retransmission | data sent again |
| Out of order | older data within 3 ms of newer data |
| Previous segment not captured | a gap before this data |
| Dup ACK #n | the receiver still waits for missing data |
| Zero window | the receiver's buffer is full |

ARP packets get `Duplicate IP address` when a second MAC address claims a
known IP address. Find them all with `problem`. A capture that starts
mid-connection can make data look missing.

## Clear-text passwords

Packets that carry a password anyone on the path can read get the problem
`Clear-text password`, with the protocol in Info: an FTP or POP3 `PASS`, an
IMAP `LOGIN`, an HTTP Basic `Authorization` header, or a Telnet session
(marked once, at the client's first data). observe never shows the password
itself. Find them with `problem clear-text`.

## Host names

Names come from the traffic, with no lookups of observe's own: DNS answers,
the server name in TLS Client Hellos, and the names local devices announce
in mDNS, LLMNR, NetBIOS and DHCP (these never replace a DNS name). They
replace addresses in the list (`example.org:443`); turn this off with
`hostnames`. DNS over HTTPS and QUIC hide them.

## Saving

`w` writes a pcapng file that Wireshark, tcpdump and `observe -r` open. Each
packet's process is kept as a comment, so `observe -r` shows processes
again. Name the file `.pcap` for classic pcap, without processes. Existing
files are never overwritten.

## Blocklists

observe can check every packet against lists of known-bad hosts
(malware, trackers, phishing). It never downloads them: get the files
yourself and put them in the blocklist folder, `blocklists` next to the
settings file (normally `~/.config/observe/blocklists`; see
`blocklist_folder`). Every file in it is loaded when observe starts, named
after the file, at alert level `high`. To use a list elsewhere, or to give
one a name or a level, list it under `blocklists` in the settings file:

```jsonc
"blocklists": [
  { "path": "~/.config/observe/blocklists/adguard.txt", "level": "info" },
  { "path": "~/lists/malware.txt", "name": "malware" }
]
```

The options popup's Blocklists tab (`o`, then `tab`) shows the folder and
every list loaded: its level, how many entries it added, whether it came
from the folder or the settings, and how many lines were skipped.

A file has one entry per line: an IP address or a network (`10.0.0.0/8`),
maybe followed by numbers (`203.0.113.7 5`); a domain (its subdomains match
too); a hosts-file line (`0.0.0.0 bad.example`: only the names count); or
an adblock domain rule (`||bad.example^`), with exceptions
(`@@||good.bad.example^`) applying to their own list. `#` and `;` start a
comment. Adblock rules with wildcards, regular expressions or options other
than `$important` aren't understood. Lines observe doesn't understand are skipped, and the first screen says how
many and which was first. A list that can't be read stops observe with the
reason.

Lists that work as they are (download the file, then point `path` at it;
check each list's terms first):

| List | What | Format |
| --- | --- | --- |
| [Spamhaus DROP](https://www.spamhaus.org/drop/drop.txt) | networks run by criminals: don't route or peer | networks |
| [Emerging Threats compromised IPs](https://rules.emergingthreats.net/blockrules/compromised-ips.txt) | hosts known to be compromised | addresses |
| [abuse.ch Feodo Tracker](https://feodotracker.abuse.ch/downloads/ipblocklist.txt) | botnet command servers (short list) | addresses |
| [Hagezi Threat Intelligence Feeds](https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt) | malware, phishing and scam domains (large: about 850,000) | domains |
| [Hagezi Pro](https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt) | ads, trackers and telemetry | domains |
| [IPsum level 3](https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt) | addresses on 3 or more public blocklists (level 1, or `ipsum.txt`, has every reported address and is noisier) | addresses |
| [StevenBlack hosts](https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts) | ads and malware | hosts file |
| [AdGuard DNS filter](https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt) | ads and trackers (about 500 wildcard and regular expression rules are skipped) | adblock |

The ad and tracker lists match a lot of everyday traffic, so give them
`"level": "info"`. Avoid lists that include private networks (such as
FireHOL level 1, which lists `10.0.0.0/8` and `192.168.0.0/16` as bogons):
every local packet would match. abuse.ch's other exports, such as
URLhaus, now need a free key from [auth.abuse.ch](https://auth.abuse.ch/).

A packet matches when a name it asks for (DNS, TLS server name), one of its
addresses, a name learned for them, or an address or alias a DNS answer
gives is listed, so a host is caught before its address is known. Its Info
starts with `[Blocklist NAME: host]`, it shows on the Alerts tab, and the
filter `listed` (or `listed NAME`) finds such packets.
