package pcapfile

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Alfredsson418/observe/internal/packet"
	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"
)

// Cache writes packets to a pcapng file on disk as they arrive, so that a
// capture can keep more packets than fit in memory and save them all
// later. Writing happens in its own goroutine: Add never waits for the
// disk. Processes are kept as packet comments, as Save does. A Cache is a
// temporary file: Remove deletes it. Its methods are safe for concurrent
// use.
type Cache struct {
	path string
	f    *os.File
	in   chan cacheItem
	done chan struct{}

	count, size atomic.Int64 // packets and bytes written and flushed
	dropped     atomic.Int64 // packets not written because the disk fell behind
	mu          sync.Mutex
	err         error // why writing stopped; nil while it works

	// sending guards c.in: Add and Sync send under its read lock, and
	// Remove closes c.in under its write lock, setting closed.
	sending sync.RWMutex
	closed  bool
}

// cacheItem is one piece of work for the writing goroutine: packets to
// write, or, when synced is set, a request to flush and report the file's
// packet count and size so far.
type cacheItem struct {
	packets []packet.Packet
	synced  chan cacheMark
}

// cacheMark is how far the cache file was written at a Sync: its packets
// and bytes, or the error that stopped writing.
type cacheMark struct {
	count, size int64
	err         error
}

// DefaultCacheDir returns where disk caches go unless told otherwise: a
// folder "observe" in the system's temporary directory, which the system
// clears from time to time.
func DefaultCacheDir() string { return filepath.Join(os.TempDir(), cacheDirName) }

// NewCache creates a new cache file in dir (DefaultCacheDir if dir is
// ""), creating dir if needed, and starts writing to it. It returns an
// error, saying where, if the file can't be created or started.
func NewCache(dir string) (*Cache, error) {
	if dir == "" {
		dir = DefaultCacheDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("can't create the cache folder: %w", err)
	}
	f, err := os.CreateTemp(dir, "observe-*.pcapng")
	if err != nil {
		return nil, fmt.Errorf("can't create a cache file: %w", err)
	}
	c := &Cache{path: f.Name(), f: f, in: make(chan cacheItem, cacheQueue), done: make(chan struct{})}
	cw := &countingWriter{w: f}
	bw := bufio.NewWriterSize(cw, cacheBuffer)
	nw, err := newNgWriter(bw, packet.MaxSnaplen)
	if err == nil {
		err = bw.Flush()
	}
	if err != nil {
		f.Close()
		os.Remove(c.path)
		return nil, fmt.Errorf("can't write the cache file %s: %w", c.path, err)
	}
	c.size.Store(cw.n)
	go c.run(bw, nw, cw)
	return c, nil
}

// run writes what arrives on c.in until it is closed, through nw and bw,
// flushing after each batch so the file is always whole; cw counts the
// bytes that reach the file. After the first write error it writes nothing
// more, keeps the error for Err, and answers syncs with it. It returns when
// c.in is closed.
func (c *Cache) run(bw *bufio.Writer, nw *ngWriter, cw *countingWriter) {
	defer close(c.done)
	for item := range c.in {
		if item.synced != nil {
			item.synced <- cacheMark{count: c.count.Load(), size: c.size.Load(), err: c.Err()}
			continue
		}
		if c.Err() != nil {
			continue
		}
		var err error
		for _, p := range item.packets {
			if err = nw.write(p); err != nil {
				break
			}
		}
		if err == nil {
			err = bw.Flush()
		}
		if err != nil {
			c.fail(fmt.Errorf("disk cache stopped: %w", err))
			continue
		}
		c.count.Add(int64(len(item.packets)))
		c.size.Store(cw.n)
	}
}

// countingWriter passes writes on to w and counts the bytes written in n.
type countingWriter struct {
	w io.Writer
	n int64
}

// Write writes b to the underlying writer and adds what was written to n.
// It returns what the underlying writer returns.
func (cw *countingWriter) Write(b []byte) (int, error) {
	n, err := cw.w.Write(b)
	cw.n += int64(n)
	return n, err
}

// fail records err as why writing stopped, unless an error is already
// recorded. It returns nothing.
func (c *Cache) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err == nil {
		c.err = err
	}
}

// Add queues packets to be written. It never waits: if the disk has fallen
// so far behind that the queue is full, the packets are not written and
// Err says so from then on. It returns nothing. Adding to a removed cache
// does nothing.
func (c *Cache) Add(packets []packet.Packet) {
	if len(packets) == 0 {
		return
	}
	c.sending.RLock()
	defer c.sending.RUnlock()
	if c.closed {
		return
	}
	select {
	case c.in <- cacheItem{packets: packets}:
	default:
		c.dropped.Add(int64(len(packets)))
		c.fail(fmt.Errorf("disk cache stopped: the disk fell behind, %d packets not cached", len(packets)))
	}
}

// Sync waits until everything added so far is written, and returns how
// many packets and bytes the file holds, or the error that stopped
// writing.
func (c *Cache) Sync() (count, size int64, err error) {
	ch := make(chan cacheMark, 1)
	c.sending.RLock()
	if c.closed {
		c.sending.RUnlock()
		return c.count.Load(), c.size.Load(), errors.New("the disk cache was removed")
	}
	c.in <- cacheItem{synced: ch}
	c.sending.RUnlock()
	m := <-ch
	return m.count, m.size, m.err
}

// Path returns the cache file's path.
func (c *Cache) Path() string { return c.path }

// Count returns how many packets have been written so far.
func (c *Cache) Count() int64 { return c.count.Load() }

// Size returns the cache file's size in bytes so far.
func (c *Cache) Size() int64 { return c.size.Load() }

// Err returns why the cache stopped writing, or nil while it works.
func (c *Cache) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Remove stops writing and deletes the cache file. It is safe to call more
// than once and returns the error from deleting the file, if any.
func (c *Cache) Remove() error {
	c.sending.Lock()
	if c.closed {
		c.sending.Unlock()
		return nil
	}
	c.closed = true
	close(c.in)
	c.sending.Unlock()
	<-c.done
	c.f.Close()
	return os.Remove(c.path)
}

// SaveTo saves everything the cache holds to a new file at path, as Save
// does with packets: pcapng, with processes, unless the name ends in .pcap
// or .cap. Packets added while it saves are not included. It returns how
// many packets it saved, and an error (removing the partly written file) if
// the cache failed, holds nothing, path exists, or writing fails.
func (c *Cache) SaveTo(path string) (n int, err error) {
	count, size, err := c.Sync()
	if err != nil {
		return 0, err
	}
	if count == 0 {
		return 0, errors.New("no packets to save")
	}
	src, err := os.Open(c.path)
	if err != nil {
		return 0, err
	}
	defer src.Close()
	data := io.LimitReader(src, size)

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if errors.Is(err, fs.ErrExist) {
		return 0, fmt.Errorf("file already exists, choose another name: %s", path)
	}
	if err != nil {
		return 0, err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(path)
		}
	}()

	bw := bufio.NewWriter(f)
	switch strings.ToLower(filepath.Ext(path)) {
	case ".pcap", ".cap":
		err = pcapngToPcap(bw, data)
	default:
		_, err = io.Copy(bw, data)
	}
	if err != nil {
		return 0, err
	}
	return int(count), bw.Flush()
}

// pcapngToPcap reads the pcapng file in r and writes its packets to w as a
// classic pcap file, with the first interface's link type (packets of other
// link types are skipped, as libpcap does). It returns the first read or
// write error.
func pcapngToPcap(w io.Writer, r io.Reader) error {
	ng, err := pcapgo.NewNgReader(r, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		return err
	}
	pw := pcapgo.NewWriter(w)
	if err := pw.WriteFileHeader(packet.MaxSnaplen, ng.LinkType()); err != nil {
		return err
	}
	for {
		data, ci, err := ng.ReadPacketData()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := pw.WritePacket(gopacket.CaptureInfo{Timestamp: ci.Timestamp, CaptureLength: len(data), Length: ci.Length}, data); err != nil {
			return err
		}
	}
}
