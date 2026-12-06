// The build's commit, shown at the right end of every screen's title line.

package ui

import (
	"runtime/debug"
	"strings"
	"sync"

	"github.com/Alfredsson418/observe/internal/ui/style"
	"github.com/charmbracelet/x/ansi"
)

// buildCommit returns the short hash of the commit this binary was built
// from, with "-dirty" if the working tree had uncommitted changes, or "" if
// the build doesn't say (go run, tests, or a build outside the repository).
// Go records it at build time; it is read once.
var buildCommit = sync.OnceValue(func() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	return shortCommit(info.Settings)
})

// shortCommit returns the short commit hash in settings, a build's
// vcs.revision and vcs.modified settings, as buildCommit describes it, or
// "" if there is no revision.
func shortCommit(settings []debug.BuildSetting) string {
	var rev string
	dirty := false
	for _, s := range settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if rev == "" {
		return ""
	}
	rev = rev[:min(len(rev), shortCommitLen)]
	if dirty {
		rev += "-dirty"
	}
	return rev
}

// titleLine returns line, a styled title line, cut to width cells with
// commit at its right end, dimmed. If commit is "" or the screen is too
// narrow to give the title room (minTitleRoom cells) as well, it returns
// line cut to width, without the commit: the title matters more.
func titleLine(line, commit string, width int) string {
	if width <= 0 {
		return line
	}
	room := width - len(commit) - 1
	if commit == "" || room < minTitleRoom {
		return ansi.Truncate(line, width, "")
	}
	line = ansi.Truncate(line, room, "")
	pad := room - ansi.StringWidth(line)
	return line + strings.Repeat(" ", pad+1) + style.Dim.Render(commit)
}
