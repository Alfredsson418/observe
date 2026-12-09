package filter

import (
	"errors"
	"strings"
	"time"
)

// timeKind says how a time in a filter was written, and so what it is
// measured from.
type timeKind int

const (
	clockTime    timeKind = iota // "14:03:20": on the capture's first day
	sinceStart                   // "+90s": after the capture's first packet
	absoluteTime                 // "2024-05-01 14:03:20": that moment
)

// timeSpec is a time as typed: its kind, and the offset (clockTime: since
// midnight; sinceStart: since the first packet) or the moment
// (absoluteTime).
type timeSpec struct {
	kind timeKind
	d    time.Duration
	at   time.Time
}

// clockLayouts are the clock times a filter takes, most precise first.
var clockLayouts = []string{"15:04:05.999999999", "15:04:05", "15:04"}

// dateLayouts are the dates and times a filter takes, the date and time
// separated by a space or a T; a date alone means its midnight.
var dateLayouts = []string{"2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02"}

// errTimeFormat says which times a filter takes.
var errTimeFormat = errors.New("times look like 14:03:20, +90s (since the first packet) or 2024-05-01 14:03")

// parseTimeSpec parses s, a time as a user types it: a clock time
// ("14:03", "14:03:20.5"), time since the capture's first packet ("+90s",
// "+2m", "+1h30m") or a date with an optional time ("2024-05-01 14:03:20",
// also with a T between them), in the local time zone. It returns an error
// saying what it takes if s is none of these.
func parseTimeSpec(s string) (timeSpec, error) {
	s = strings.TrimSpace(s)
	if rest, ok := strings.CutPrefix(s, "+"); ok {
		d, err := time.ParseDuration(rest)
		if err != nil || d < 0 {
			return timeSpec{}, errTimeFormat
		}
		return timeSpec{kind: sinceStart, d: d}, nil
	}
	for _, l := range clockLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return timeSpec{kind: clockTime, d: t.Sub(time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC))}, nil
		}
	}
	joined := strings.Replace(s, "T", " ", 1)
	for _, l := range dateLayouts {
		if t, err := time.ParseInLocation(l, joined, time.Local); err == nil {
			return timeSpec{kind: absoluteTime, at: t}, nil
		}
	}
	return timeSpec{}, errTimeFormat
}

// resolve returns the moment ts stands for in a capture whose first
// packet was at start: a clock time on start's day (in the local time
// zone), start plus an offset, or the moment typed.
func (ts timeSpec) resolve(start time.Time) time.Time {
	switch ts.kind {
	case sinceStart:
		return start.Add(ts.d)
	case clockTime:
		s := start.In(time.Local)
		return time.Date(s.Year(), s.Month(), s.Day(), 0, 0, 0, 0, time.Local).Add(ts.d)
	}
	return ts.at
}

// ParseTime returns the moment s stands for in a capture whose first
// packet was at start: a clock time ("14:03:20") on start's day, time
// since start ("+90s") or a date and time ("2024-05-01 14:03"), in the
// local time zone. It returns an error saying which times it takes if s
// is none of these.
func ParseTime(s string, start time.Time) (time.Time, error) {
	ts, err := parseTimeSpec(s)
	if err != nil {
		return time.Time{}, err
	}
	return ts.resolve(start), nil
}
