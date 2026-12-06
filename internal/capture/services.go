package capture

import (
	"bufio"
	"io"
	"os"
	"strconv"
	"strings"
)

// PortNames names TCP and UDP ports for the Proto column. Overrides, which
// name a port whatever its transport, win over the services database, whose
// official names are less useful in a packet list (53 is "domain" there).
// The zero value and nil name nothing. A PortNames is never changed after it
// is made, so captures may share one.
type PortNames struct {
	overrides map[uint16]string
	db        map[portKey]string
}

// portKey is a port and its lowercase transport, "tcp" or "udp".
type portKey struct {
	port  uint16
	proto string
}

// NewPortNames returns port names from overrides (port → name, which win)
// and the services database read from db, in services(5) format. db may be
// nil for no database. overrides is copied.
func NewPortNames(overrides map[uint16]string, db io.Reader) *PortNames {
	n := &PortNames{overrides: map[uint16]string{}, db: map[portKey]string{}}
	for port, name := range overrides {
		n.overrides[port] = name
	}
	if db != nil {
		n.db = parseServices(db)
	}
	return n
}

// LoadPortNames returns port names from overrides and the services database
// at path, normally ServicesPath. If that file can't be read, only the
// overrides name ports.
func LoadPortNames(overrides map[uint16]string, path string) *PortNames {
	f, err := os.Open(path)
	if err != nil {
		return NewPortNames(overrides, nil) // no database: plain TCP/UDP labels
	}
	defer f.Close()
	return NewPortNames(overrides, f)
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

// Service returns the name of port for transport proto ("tcp" or "udp"): an
// override for the port if there is one, otherwise the services database's
// name. It returns "" if the port has no name or n is nil.
func (n *PortNames) Service(port uint16, proto string) string {
	if n == nil {
		return ""
	}
	if name, ok := n.overrides[port]; ok {
		return name
	}
	return n.db[portKey{port, proto}]
}

// Conversation names a connection from its two ports a and b, in either
// order, for transport proto ("tcp" or "udp"). It tries the lower port
// first, since that is usually the server, then the higher one. It returns
// "" if neither port has a name.
func (n *PortNames) Conversation(a, b uint16, proto string) string {
	if a > b {
		a, b = b, a
	}
	if name := n.Service(a, proto); name != "" {
		return name
	}
	return n.Service(b, proto)
}
