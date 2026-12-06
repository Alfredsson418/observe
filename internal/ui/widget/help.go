package widget

import (
	"slices"
	"strings"

	"github.com/mattn/go-runewidth"
)

// HelpItem is one hint on the help line, such as "q quit". Lower priority
// numbers are more important: they are the last to be dropped when the line
// doesn't fit.
type HelpItem struct {
	Text     string
	Priority int
}

// FitHelp joins the texts of items with " · ", in order, dropping the least
// important items (highest priority number, latest first among equals) until
// the line is at most width cells wide. Priority-0 items are never dropped,
// so the line can still be wider than width if they alone don't fit; the
// caller cuts it. A width of 0 or less means no limit.
func FitHelp(items []HelpItem, width int) string {
	const sep = " · "
	items = slices.Clone(items) // slices.Delete below must not touch the caller's slice
	join := func() string {
		texts := make([]string, len(items))
		for i, it := range items {
			texts[i] = it.Text
		}
		return strings.Join(texts, sep)
	}
	for width > 0 && runewidth.StringWidth(join()) > width {
		drop := -1
		for i, it := range items {
			if it.Priority > 0 && (drop < 0 || it.Priority >= items[drop].Priority) {
				drop = i
			}
		}
		if drop < 0 {
			break
		}
		items = slices.Delete(items, drop, drop+1)
	}
	return join()
}
