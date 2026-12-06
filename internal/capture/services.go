package capture

import (
	"bufio"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
)

// ServicesPath is the services database used to name ports.
var ServicesPath = "/etc/services"

// Overrides name ports regardless of transport and take priority over the
// services database, where the official name is less useful in a packet list
// (e.g. 53 is "domain" and 67/68 are "bootps"/"bootpc").
var Overrides = map[uint16]string{
	53:   "DNS",
	67:   "DHCP",
	68:   "DHCP",
	443:  "TLS",
	853:  "DoT",
	5353: "mDNS",
	8443: "TLS",
}

type portKey struct {
	port  uint16
	proto string // "tcp" or "udp"
}

var (
	servicesOnce sync.Once
	services     map[portKey]string
)

func loadServices() {
	services = map[portKey]string{}
	f, err := os.Open(ServicesPath)
	if err != nil {
		return // no database: fall back to plain TCP/UDP labels
	}
	defer f.Close()
	services = parseServices(f)
}

// parseServices reads the services(5) format:
//
//	name  port/protocol  [aliases...]  [# comment]
//
// The first entry for a port/protocol pair wins.
func parseServices(r io.Reader) map[portKey]string {
	m := map[portKey]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		portStr, proto, ok := strings.Cut(fields[1], "/")
		if !ok {
			continue
		}
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			continue
		}
		k := portKey{uint16(port), strings.ToLower(proto)}
		if _, seen := m[k]; !seen {
			m[k] = strings.ToUpper(fields[0])
		}
	}
	return m
}

// serviceName names a single port for the given transport ("tcp" or "udp").
func serviceName(port uint16, proto string) string {
	if n, ok := Overrides[port]; ok {
		return n
	}
	servicesOnce.Do(loadServices)
	return services[portKey{port, proto}]
}

// portName names a connection by its ports. The lower port is usually the
// server side, so it is tried first.
func portName(a, b uint16, proto string) string {
	if a > b {
		a, b = b, a
	}
	if n := serviceName(a, proto); n != "" {
		return n
	}
	return serviceName(b, proto)
}
