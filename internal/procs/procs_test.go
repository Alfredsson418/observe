package procs

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// sample is lsof -F pcPn output: a listener, an IPv4 and an IPv6
// connection, a UDP socket with no port, and two processes sharing a port.
const sample = `p610
cGoogle Chrome Helper
f11
PTCP
n192.168.1.10:51000->1.1.1.1:443
p627
csshd
f9
PTCP
n*:22
f10
PUDP
n*:*
p700
cnode
f3
PTCP
n[::1]:3000
f4
PUDP
n*:5353
p701
cmDNSResponder
f5
PUDP
n*:5353
`

var (
	me     = net.ParseIP("192.168.1.10")
	loop6  = net.ParseIP("::1")
	remote = net.ParseIP("1.1.1.1")
)

// table returns the table for sample on a machine with addresses me and
// ::1. It fails test t if parsing fails.
func table(t *testing.T) *Table {
	t.Helper()
	tab, err := NewTable(strings.NewReader(sample), []net.IP{me, loop6})
	if err != nil {
		t.Fatal(err)
	}
	return tab
}

// TestLookup checks that ports are found per transport, that sockets without
// a port are skipped, and that the first process listed for a port wins.
func TestLookup(t *testing.T) {
	tab := table(t)
	tests := []struct {
		proto string
		port  uint16
		want  string
	}{
		{"tcp", 51000, "Google Chrome Helper"},
		{"TCP", 22, "sshd"},
		{"udp", 22, ""},
		{"tcp", 3000, "node"},
		{"udp", 5353, "node"}, // listed before mDNSResponder
	}
	for _, tt := range tests {
		if o, _ := tab.Lookup(tt.proto, tt.port); o.Name != tt.want {
			t.Errorf("Lookup(%s, %d) = %q, want %q", tt.proto, tt.port, o.Name, tt.want)
		}
	}
	if o, _ := tab.Lookup("tcp", 51000); o.PID != 610 {
		t.Errorf("PID = %d, want 610", o.PID)
	}
}

// TestOwner checks that the local end of a packet decides the process, in
// both directions, and that remote ports are never looked up.
func TestOwner(t *testing.T) {
	tab := table(t)
	if o := tab.Owner("TCP", me, 51000, remote, 443); o.Name != "Google Chrome Helper" {
		t.Errorf("outgoing: got %q", o.Name)
	}
	if o := tab.Owner("TCP", remote, 443, me, 51000); o.Name != "Google Chrome Helper" {
		t.Errorf("incoming: got %q", o.Name)
	}
	if o := tab.Owner("TCP", remote, 22, net.ParseIP("10.0.0.9"), 22); o.Name != "" {
		t.Errorf("traffic between other machines has no local process, got %q", o.Name)
	}
	if o := tab.Owner("TCP", me, 40000, remote, 22); o.Name != "" {
		t.Errorf("the remote port (22) must not be looked up locally, got %q", o.Name)
	}
	if o := tab.Owner("", me, 51000, remote, 443); o.Name != "" {
		t.Errorf("packets without TCP/UDP have no process, got %q", o.Name)
	}
	var none *Table
	if o := none.Owner("TCP", me, 51000, remote, 443); o.Name != "" {
		t.Errorf("a nil table has no processes, got %q", o.Name)
	}
}

// TestWatcher checks that a watcher refreshes in the background, keeps the
// last good table when lsof fails, and stops.
func TestWatcher(t *testing.T) {
	out := make(chan string, 10)
	out <- "p1\ncone\nPTCP\nn192.168.1.10:1000\n"
	last := ""
	w := &Watcher{
		list: func(context.Context) ([]byte, error) {
			select {
			case s := <-out:
				last = s
			default:
			}
			if last == "fail" {
				return nil, errors.New("lsof broke")
			}
			return []byte(last), nil
		},
		addrs:    func() ([]net.IP, error) { return []net.IP{me}, nil },
		interval: time.Millisecond,
	}
	if err := w.start(); err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	if o := w.Owner("TCP", me, 1000, remote, 80); o.Name != "one" {
		t.Fatalf("first table: got %q", o.Name)
	}

	out <- "p2\nctwo\nPTCP\nn192.168.1.10:1000\n"
	waitFor(t, func() bool { return w.Owner("TCP", me, 1000, remote, 80).Name == "two" })

	out <- "fail"
	waitFor(t, func() bool { return w.Err() != nil })
	if o := w.Owner("TCP", me, 1000, remote, 80); o.Name != "two" {
		t.Errorf("a failed refresh should keep the last table, got %q", o.Name)
	}
	w.Stop()
	w.Stop() // safe twice
}

// waitFor polls cond until it holds, failing test t after a second.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(time.Second); !cond(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
	}
}

// TestRealLsof checks the watcher against the real lsof: a connection this
// test opens must be found, owned by this test process. It is skipped where
// lsof isn't installed.
func TestRealLsof(t *testing.T) {
	if _, err := exec.LookPath("lsof"); err != nil {
		t.Skip("lsof not installed")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	w, err := Start()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Stop()
	local := conn.LocalAddr().(*net.TCPAddr)
	remote := conn.RemoteAddr().(*net.TCPAddr)
	name, pid := w.Process("TCP", local.IP, uint16(local.Port), remote.IP, uint16(remote.Port))
	if pid != os.Getpid() || name == "" {
		t.Fatalf("got %q pid %d, want this process (pid %d)", name, pid, os.Getpid())
	}
}
