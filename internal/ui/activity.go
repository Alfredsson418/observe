// Activity over the last minute, which the Processes and Protocols tabs show
// as a rate and a small graph.

package ui

import "time"

// activity counts bytes per second of packet time over the last
// sparkSeconds seconds, as a ring indexed by second; secs says which
// second each slot holds. The zero value has counted nothing.
type activity struct {
	recent [sparkSeconds]int
	secs   [sparkSeconds]int64
}

// add counts n bytes at time at. It returns nothing.
func (a *activity) add(at time.Time, n int) {
	sec := at.Unix()
	i := int(sec % sparkSeconds)
	if a.secs[i] != sec {
		a.secs[i], a.recent[i] = sec, 0
	}
	a.recent[i] += n
}

// bytesAt returns the bytes a counted in second sec (Unix time), 0 if none or
// if that second is no longer held.
func (a *activity) bytesAt(sec int64) int {
	i := int(sec % sparkSeconds)
	if sec < 0 || a.secs[i] != sec {
		return 0
	}
	return a.recent[i]
}

// rate returns a's average bytes per second over the rateWindow seconds up
// to now, a Unix time in seconds.
func (a *activity) rate(now int64) int {
	total := 0
	for sec := now - rateWindow + 1; sec <= now; sec++ {
		total += a.bytesAt(sec)
	}
	return total / rateWindow
}

// sparkLevels are the bars of the activity graph, lowest first.
var sparkLevels = []rune("▁▂▃▄▅▆▇█")

// spark returns a's activity graph: sparkCells bars for the sparkSeconds
// seconds up to now (a Unix time in seconds), oldest on the left, each the
// bytes of its few seconds scaled to the busiest bar of the graph. Bars with
// no traffic are blank.
func (a *activity) spark(now int64) string {
	per := int64(sparkSeconds / sparkCells)
	sums := make([]int, sparkCells)
	top := 0
	for c := range sums {
		start := now - sparkSeconds + 1 + int64(c)*per
		for sec := start; sec < start+per; sec++ {
			sums[c] += a.bytesAt(sec)
		}
		top = max(top, sums[c])
	}
	out := make([]rune, sparkCells)
	for c, n := range sums {
		out[c] = ' '
		if n > 0 {
			out[c] = sparkLevels[min(n*len(sparkLevels)/(top+1), len(sparkLevels)-1)]
		}
	}
	return string(out)
}
