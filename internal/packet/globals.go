// Fixed values for capturing and decoding packets, kept in one place. User
// settings live in the config file instead; these are limits and system
// paths that users don't need to change.

package packet

// DefaultSnaplen is the most bytes kept per packet unless the user asks
// otherwise (-s): enough for any normal frame.
const DefaultSnaplen = 65535

// MaxSnaplen is the largest packet observe ever handles: filters are
// compiled to look this far into a packet, and files are written with it
// as their snapshot length. It only needs to cover every snapshot length
// observe captures with.
const MaxSnaplen = 262144

// ServicesPath is the usual place of the services database, services(5),
// which names ports.
const ServicesPath = "/etc/services"
