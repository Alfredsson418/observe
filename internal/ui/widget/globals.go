// Fixed values for the widgets, kept in one place.

package widget

// headerLines is how many lines a List's column titles and the rule under
// them take.
const headerLines = 2

// minFlexWidth is the narrowest FitTable lets its flexible columns (names,
// addresses) get before it drops other columns.
const minFlexWidth = 16

// How Layout settles a picture: the steps and the most a node may move in
// one step (as a share of the area's height) for a new picture, the same
// for a picture redrawn from earlier positions, the pull to the middle,
// and the space kept free at the edges.
const (
	layoutSteps      = 300
	layoutHeat       = 0.1
	layoutSettle     = 40
	layoutSettleHeat = 0.01
	layoutGravity    = 1.0
	layoutMargin     = 0.02
)
