package packet

import "encoding/binary"

// ServerName returns the server name (SNI) in b if b starts with a TLS
// Client Hello, and "" otherwise. It only reads what b holds, so a Client
// Hello split over several segments may yield nothing.
func ServerName(b []byte) string {
	// Record header: type 22 (handshake), version 3.x, length.
	if len(b) < 5 || b[0] != 22 || b[1] != 3 {
		return ""
	}
	b = b[5:]
	// Handshake header: type 1 (Client Hello), 3-byte length; then the
	// client version (2) and random (32).
	if len(b) < 4+2+32 || b[0] != 1 {
		return ""
	}
	b = b[4+2+32:]
	// Session id, cipher suites and compression methods, each with its
	// length in front.
	for _, size := range []int{1, 2, 1} {
		if len(b) < size {
			return ""
		}
		n := int(b[0])
		if size == 2 {
			n = int(binary.BigEndian.Uint16(b))
		}
		if len(b) < size+n {
			return ""
		}
		b = b[size+n:]
	}
	if len(b) < 2 {
		return ""
	}
	b = b[2:] // extensions length; read as far as there is data
	for len(b) >= 4 {
		typ, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+n {
			return ""
		}
		ext := b[4 : 4+n]
		b = b[4+n:]
		if typ != 0 { // 0 is server_name
			continue
		}
		// A list (2-byte length) of entries: type (0 is a host name),
		// 2-byte length, name.
		if len(ext) < 5 || ext[2] != 0 {
			return ""
		}
		l := int(binary.BigEndian.Uint16(ext[3:]))
		if len(ext) < 5+l {
			return ""
		}
		return string(ext[5 : 5+l])
	}
	return ""
}
