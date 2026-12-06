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
// (e.g. 53 is "domain" and 67/68 are "bootps"/"bootpc"). It is empty here:
// the values come from the "port_names" setting in the config file, which
// main copies in before capturing.
var Overrides = map[uint16]string{}

type portKey struct {
	port  uint16
	proto string // "tcp" or "udp"
}

var (
	servicesOnce sync.Once
	services     map[portKey]string
)

// loadServices reads ServicesPath into the package-level services map. If the
// file can't be opened it leaves the map empty, so only Overrides name ports.
// It takes no arguments and returns nothing; call it through servicesOnce.
func loadServices() {
	services = map[portKey]string{}
	f, err := os.Open(ServicesPath)
	if err != nil {
		return // no database: fall back to plain TCP/UDP labels
	}
	defer f.Close()
	services = parseServices(f)
}

// parseServices reads a services database in services(5) format from r:
//
//	name  port/protocol  [aliases...]  [# comment]
//
// It returns a map from port and lowercase protocol to the uppercased service
// name. Malformed lines are skipped, and the first entry for a port/protocol
// pair wins. Read errors end parsing early; whatever was read is returned.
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

// serviceName returns the name of port for transport proto ("tcp" or "udp").
// An entry in Overrides wins for either transport; otherwise the services
// database is consulted, loading it on first use. It returns "" if the port
// has no name.
func serviceName(port uint16, proto string) string {
	if n, ok := Overrides[port]; ok {
		return n
	}
	servicesOnce.Do(loadServices)
	return services[portKey{port, proto}]
}

// portName names a connection from its two ports a and b, in either order,
// for transport proto ("tcp" or "udp"). It tries the lower port first, since
// that is usually the server, then the higher one. It returns "" if neither
// port has a name.
func portName(a, b uint16, proto string) string {
	if a > b {
		a, b = b, a
	}
	if n := serviceName(a, proto); n != "" {
		return n
	}
	return serviceName(b, proto)
}
