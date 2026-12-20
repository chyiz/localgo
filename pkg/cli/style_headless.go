//go:build headless

package cli

import "strings"

// PlainStyle provides a zero-dependency style stub for headless builds.
type PlainStyle struct{}

// Render joins inputs with a single space, matching lipgloss.Style.Render without ANSI codes.
func (PlainStyle) Render(strs ...string) string {
	return strings.Join(strs, " ")
}

// UI Styles (plain text in headless builds)
var (
	SuccessStyle   = PlainStyle{}
	ErrorStyle     = PlainStyle{}
	WarningStyle   = PlainStyle{}
	InfoStyle      = PlainStyle{}
	HeaderStyle    = PlainStyle{}
	MutedStyle     = PlainStyle{}
	HighlightStyle = PlainStyle{}
)
