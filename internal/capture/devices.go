package capture

import (
	"errors"
	"net"
	"strings"

	"github.com/google/gopacket/pcap"
)

// Device is a capturable interface.
type Device struct {
	Name        string
	Description string
	Addresses   []string
	Loopback    bool
}

// Devices returns every interface libpcap can capture on, with its addresses
// and whether it is a loopback interface. It returns an error if libpcap
// can't list the interfaces.
func Devices() ([]Device, error) {
	ifs, err := pcap.FindAllDevs()
	if err != nil {
		return nil, err
	}
	devs := make([]Device, 0, len(ifs))
	for _, i := range ifs {
		d := Device{Name: i.Name, Description: i.Description}
		for _, a := range i.Addresses {
			d.Addresses = append(d.Addresses, a.IP.String())
			if a.IP.IsLoopback() {
				d.Loopback = true
			}
		}
		if strings.HasPrefix(i.Name, "lo") {
			d.Loopback = true
		}
		devs = append(devs, d)
	}
	return devs, nil
}

// deviceNetworks returns the address ranges of the interface named name:
// each of its addresses with its netmask, which say which hosts are on the
// same link. It returns nil if libpcap can't list interfaces or has none
// by that name.
func deviceNetworks(name string) []*net.IPNet {
	ifs, err := pcap.FindAllDevs()
	if err != nil {
		return nil
	}
	var out []*net.IPNet
	for _, i := range ifs {
		if i.Name != name {
			continue
		}
		for _, a := range i.Addresses {
			if a.IP != nil && a.Netmask != nil && len(a.IP.Mask(a.Netmask)) > 0 {
				out = append(out, &net.IPNet{IP: a.IP, Mask: a.Netmask})
			}
		}
	}
	return out
}

// interfaceMAC returns the MAC address of the interface named name, or nil
// if it has none or can't be looked up.
func interfaceMAC(name string) net.HardwareAddr {
	i, err := net.InterfaceByName(name)
	if err != nil || len(i.HardwareAddr) != 6 {
		return nil
	}
	return i.HardwareAddr
}

// DefaultDevice returns the name of the interface most likely to carry real
// traffic, as chosen by DefaultIndex. It returns an error if libpcap can't
// list interfaces or there are none.
func DefaultDevice() (string, error) {
	devs, err := Devices()
	if err != nil {
		return "", err
	}
	if len(devs) == 0 {
		return "", errors.New("no capture devices found")
	}
	return devs[DefaultIndex(devs)].Name, nil
}

// DefaultIndex returns the index in devs of the device most likely to carry
// real traffic: the first one with a routable IPv4 address (not loopback,
// link-local or unspecified), then the first with any routable address, then
// 0. It returns -1 if devs is empty.
func DefaultIndex(devs []Device) int {
	if len(devs) == 0 {
		return -1
	}
	fallback := -1
	for i, d := range devs {
		for _, s := range d.Addresses {
			ip := net.ParseIP(s)
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
				continue
			}
			if ip.To4() != nil {
				return i
			}
			if fallback < 0 {
				fallback = i
			}
		}
	}
	return max(fallback, 0)
}
