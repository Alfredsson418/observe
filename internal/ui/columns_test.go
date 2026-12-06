package ui

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/mattn/go-runewidth"

	"github.com/Alfredsson418/observe/internal/analyze"
	"github.com/Alfredsson418/observe/internal/config"
	"github.com/Alfredsson418/observe/internal/packet"
)

// titles returns the titles of the packet list's columns.
func titles(m Model) []string {
	var out []string
	for _, c := range m.list.Columns() {
		out = append(out, c.Title)
	}
	return out
}

// TestColumnsFromSettings checks that the default columns leave out
// Process when the capture has none, that the "columns" setting picks and
// orders the columns and their cells, and that the columns always fit the
// screen.
func TestColumnsFromSettings(t *testing.T) {
	m, _ := filterable(t, 1)
	if got := strings.Join(titles(m), ","); got != "No.,Time,Source,Destination,Proto,Len,Info" {
		t.Fatalf("default columns %s", got)
	}

	cfg := config.Default()
	cfg.Columns = []string{"info", "ttl", "no", "flags", "problem", "captured", "process"}
	ch := make(chan packet.Packet, 1)
	m = New(newFakeSource("test0", ""), ch, &Prefs{Config: cfg})
	p := makePacket(t, 1, false)
	p.Info, p.TTL, p.Flags, p.Problem = "hello", 64, "SYN", analyze.ProblemZeroWindow
	ch <- p
	for _, width := range []int{60, 100, 200} {
		m = send(m, tea.WindowSizeMsg{Width: width, Height: 20}, tickMsg{})
		if got := strings.Join(titles(m), ","); got != "Info,TTL,No.,Flags,Problem,Cap" {
			t.Fatalf("columns %s, want the setting's order without Process", got)
		}
		if w := runewidth.StringWidth(m.list.Line(m.rows[0].Cells)); w > width && width >= 100 {
			t.Errorf("width %d: a row is %d wide", width, w)
		}
	}
	want := []string{"hello", "64", "1", "SYN", "Zero window", strconv.Itoa(len(p.Data))}
	if got := m.rows[0].Cells; !slices.Equal(got, want) {
		t.Fatalf("cells %q, want %q", got, want)
	}
}

// TestColumnsInPopup checks moving, hiding and showing columns from the
// options popup, that the change is saved as the "columns" setting, and
// that the last column can't be hidden.
func TestColumnsInPopup(t *testing.T) {
	m, _ := filterable(t, 1)
	m = toRow(t, send(m, key("o")), optFirstColumn) // "Packet number"
	if !strings.Contains(stripANSI(m.optionsView()), "Process  (not in this capture)") {
		t.Error("the popup should say why Process isn't shown")
	}
	m = send(m, key("right"))
	if got := titles(m)[:2]; !slices.Equal(got, []string{"Time", "No."}) || m.options.cursor != optFirstColumn+1 {
		t.Fatalf("→ should move No. right and the highlight with it: %v, row %d", got, m.options.cursor)
	}
	m = send(m, key(" "))
	if slices.Contains(titles(m), "No.") || len(m.rows[0].Cells) != len(m.list.Columns()) {
		t.Fatalf("space should hide No.: %v", titles(m))
	}
	m = send(m, key("left"), key("x"))
	if got := titles(m)[:2]; !slices.Equal(got, []string{"No.", "Time"}) {
		t.Fatalf("← then x should show No. again, back in first place: %v", titles(m))
	}
	m = send(m, esc)
	if got := strings.Join(m.prefs.Config.Columns, ","); got != "no,time,source,destination,proto,process,length,info" {
		t.Errorf("saved columns %s", got)
	}

	cfg := config.Default()
	cfg.Columns = []string{"info"}
	m = New(newFakeSource("test0", ""), make(chan packet.Packet), &Prefs{Config: cfg})
	m = send(m, tea.WindowSizeMsg{Width: 100, Height: 40}, key("o"))
	m = send(toRow(t, m, optFirstColumn), key(" "))
	if !m.columns[0].on || columnInfo[m.columns[0].col].id != "info" {
		t.Fatal("the last shown column must stay")
	}
	if m = send(m, key("n")); m.list.Off[packet.ClassTCP] {
		t.Error("n on a column row should not switch the colours off")
	}
}
