// Package oui names the maker of a network device from its MAC address:
// the first three bytes are a prefix the IEEE assigns to one company. The
// list is oui.txt.gz, embedded in the binary and read the first time a
// name is asked for; go generate in this folder updates it.
package oui

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"strconv"
	"strings"
	"sync"
)

//go:generate go run gen.go

//go:embed oui.txt.gz
var list []byte

// Private is what Maker says for a locally administered address: one a
// device made up (phones and laptops do, to be harder to follow), which
// names no maker.
const Private = "private address"

var (
	loadOnce sync.Once
	makers   map[uint32]string // prefix (the first three bytes) → maker
)

// load reads the embedded list into makers. A broken list leaves makers
// with what was read before the break. It returns nothing.
func load() {
	makers = map[uint32]string{}
	zr, err := gzip.NewReader(bytes.NewReader(list))
	if err != nil {
		return
	}
	s := bufio.NewScanner(zr)
	for s.Scan() {
		prefix, name, ok := strings.Cut(s.Text(), "\t")
		n, err := strconv.ParseUint(prefix, 16, 32)
		if ok && err == nil {
			makers[uint32(n)] = name
		}
	}
}

// Maker returns the company that made the device with MAC address mac
// ("aa:bb:cc:dd:ee:ff", any case): its name, Private for an address the
// device made up, or "" if mac isn't a MAC address, is a multicast one, or
// its prefix isn't on the list. It is safe for concurrent use.
func Maker(mac string) string {
	var b [3]uint64
	parts := strings.Split(mac, ":")
	if len(parts) != 6 {
		return ""
	}
	for i := range b {
		v, err := strconv.ParseUint(parts[i], 16, 8)
		if err != nil {
			return ""
		}
		b[i] = v
	}
	switch {
	case b[0]&0x01 != 0: // multicast: a group, not a device
		return ""
	case b[0]&0x02 != 0:
		return Private
	}
	loadOnce.Do(load)
	return makers[uint32(b[0]<<16|b[1]<<8|b[2])]
}
