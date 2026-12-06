package scan

import (
	"net"
	"slices"
	"testing"
	"time"
)

// TestParsePorts checks lists, ranges, duplicates and mistakes.
func TestParsePorts(t *testing.T) {
	got, err := ParsePorts(" 443, 22,20-23 ,80")
	if want := []uint16{20, 21, 22, 23, 80, 443}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("got %v, %v; want %v", got, err, want)
	}
	if all, err := ParsePorts("1-65535"); err != nil || len(all) != 65535 {
		t.Fatalf("every port: %d, %v", len(all), err)
	}
	for _, bad := range []string{"", " , ", "0", "65536", "http", "90-80", "1-"} {
		if _, err := ParsePorts(bad); err == nil {
			t.Errorf("%q should be an error", bad)
		}
	}
}

// localPorts returns a TCP port on 127.0.0.1 that accepts connections, one
// that refuses them, and a UDP port that answers, all closed when test t
// ends.
func localPorts(t *testing.T) (openTCP, closedTCP, openUDP uint16) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("SSH-2.0-Test_1.0\r\nmore\n"))
			c.Close()
		}
	}()
	gone, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedTCP = uint16(gone.Addr().(*net.TCPAddr).Port)
	gone.Close()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 64)
		for {
			_, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			pc.WriteTo([]byte("hi"), from)
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port), closedTCP, uint16(pc.LocalAddr().(*net.UDPAddr).Port)
}

// collect returns every result of s, failing test t if it takes too long.
func collect(t *testing.T, s *Scan) map[Result]bool {
	t.Helper()
	got := map[Result]bool{}
	deadline := time.After(10 * time.Second)
	for {
		select {
		case r, ok := <-s.Results():
			if !ok {
				return got
			}
			got[r] = true
		case <-deadline:
			t.Fatal("the scan never finished")
		}
	}
}

// TestScanLocalhost scans real ports on this machine's loopback: an open
// and a closed TCP port, and a UDP port that answers.
func TestScanLocalhost(t *testing.T) {
	openTCP, closedTCP, openUDP := localPorts(t)
	s, err := Start("127.0.0.1", Options{TCP: true, UDP: true, Ports: []uint16{openTCP, closedTCP, openUDP},
		Random: true, Parallel: 4, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if s.Total() != 6 {
		t.Errorf("3 ports on 2 transports should be 6 probes, got %d", s.Total())
	}
	got := collect(t, s)
	for _, want := range []Result{{Port: openTCP, Transport: "TCP", State: Open}, {Port: closedTCP, Transport: "TCP", State: Closed}, {Port: openUDP, Transport: "UDP", State: Open}} {
		if !got[want] {
			t.Errorf("want %+v among %v", want, got)
		}
	}
	if len(got) != 6 {
		t.Errorf("want 6 results, got %v", got)
	}
}

// TestScanStop checks a stopped scan ends without running its probes, and
// that a scan with nothing to try is refused.
func TestScanStop(t *testing.T) {
	ports := make([]uint16, 1000)
	for i := range ports {
		ports[i] = uint16(i + 1)
	}
	s, err := Start("127.0.0.1", Options{TCP: true, Ports: ports, Parallel: 1, Timeout: time.Second, Delay: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	s.Stop()
	s.Stop()
	if got := collect(t, s); len(got) > 2 {
		t.Errorf("a stopped scan went on: %d results", len(got))
	}
	if _, err := Start("127.0.0.1", Options{Ports: ports}); err == nil {
		t.Error("a scan with neither TCP nor UDP should be refused")
	}
}

// TestBanners checks a scan with Banners reads the first line an open port
// sends, and that one without doesn't.
func TestBanners(t *testing.T) {
	openTCP, _, _ := localPorts(t)
	for _, banners := range []bool{true, false} {
		s, err := Start("127.0.0.1", Options{TCP: true, Ports: []uint16{openTCP}, Parallel: 1, Timeout: 2 * time.Second, Banners: banners})
		if err != nil {
			t.Fatal(err)
		}
		want := Result{Port: openTCP, Transport: "TCP", State: Open}
		if banners {
			want.Banner = "SSH-2.0-Test_1.0"
		}
		if got := collect(t, s); !got[want] {
			t.Errorf("banners %v: want %+v, got %v", banners, want, got)
		}
	}
	if got := bannerLine([]byte("\x00220 mail\x07 ready\r\nEHLO")); got != "220 mail ready" {
		t.Errorf("bannerLine: %q", got)
	}
}
