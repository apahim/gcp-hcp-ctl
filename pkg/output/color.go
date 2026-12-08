package output

import (
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

// ColorEnabled reports whether ANSI color should be used for the given writer.
// It returns false if:
//   - NO_COLOR env is set (https://no-color.org)
//   - TERM=dumb
//   - output is not a terminal (piped/redirected)
//   - on Windows, VT processing cannot be enabled
func ColorEnabled(w io.Writer) bool {
	if _, ok := os.LookupEnv("NO_COLOR"); ok {
		return false
	}
	if term := os.Getenv("TERM"); term == "dumb" {
		return false
	}
	if f, ok := w.(*os.File); ok {
		if !term.IsTerminal(int(f.Fd())) {
			return false
		}
		if !isVTEnabled(f) {
			return false
		}
		return true
	}
	// For non-os.File writers (e.g. cobra's buffered output in tests),
	// check stdout/stderr as proxy. If neither is a terminal, disable.
	if term.IsTerminal(int(os.Stdout.Fd())) || term.IsTerminal(int(os.Stderr.Fd())) {
		// But if w is not the terminal itself (e.g. pipes), don't colorize.
		// Cobra's cmd.OutOrStdout() is often os.Stdout, so this is fine.
		// For safety, only enable if w wraps a terminal fd.
		return false
	}
	return false
}

// Colorize wraps s in ANSI codes if color is enabled for w. Otherwise returns s unchanged.
// This is safe on all platforms — when disabled, no escape codes are emitted.
func Colorize(w io.Writer, code, s string) string {
	if !ColorEnabled(w) {
		return s
	}
	return code + s + "\033[0m"
}

const (
	Green  = "\033[32m"
	Yellow = "\033[33m"
	Red    = "\033[31m"
	Cyan   = "\033[36m"
	Bold   = "\033[1m"
	Dim    = "\033[2m"
)

// StatusTag returns a colorized status tag if the writer supports color.
func StatusTag(w io.Writer, status string) string {
	switch status {
	case "OK", "PASS":
		return Colorize(w, Green, status)
	case "WARN", "SKIP", "INFO":
		return Colorize(w, Yellow, status)
	case "FAIL":
		return Colorize(w, Red, status)
	default:
		return status
	}
}

// Header returns a bold header if color is enabled.
func Header(w io.Writer, s string) string {
	return Colorize(w, Bold, s)
}

// Faint returns dim text if color is enabled.
func Faint(w io.Writer, s string) string {
	return Colorize(w, Dim, s)
}

// FormatTag formats a status tag with fixed width, with optional color.
func FormatTag(w io.Writer, tag string) string {
	padded := fmt.Sprintf("%-6s", tag)
	if !ColorEnabled(w) {
		return padded
	}
	switch tag {
	case "OK", "PASS":
		return Green + padded + "\033[0m"
	case "WARN", "SKIP", "INFO":
		return Yellow + padded + "\033[0m"
	case "FAIL":
		return Red + padded + "\033[0m"
	default:
		return padded
	}
}

// shouldUseColor is an unexported helper for testing — allows forcing color via env.
func shouldUseColor(w io.Writer) bool {
	return ColorEnabled(w)
}

// isVTEnabled checks if Windows VT processing can be enabled. On non-Windows it is always true.
func isVTEnabled(f *os.File) bool {
	// On non-Windows, IsTerminal already verified we are on a terminal that handles ANSI.
	// On Windows, we need ENABLE_VIRTUAL_TERMINAL_PROCESSING.
	// x/term's IsTerminal only checks GetConsoleMode succeeds, not that VT is enabled,
	// so we explicitly try to enable it here and fall back to no-color if it fails.
	// This uses the same logic as the standard library's internal enable.
	return enableVT(f)
}

// WrapDetail wraps long detail text with indentation for readability.
// First line is not indented (tag handles it), continuation lines are indented.
func WrapDetail(detail string, indent string, width int) []string {
	if len(detail) <= width {
		return []string{detail}
	}
	var lines []string
	words := strings.Fields(detail)
	if len(words) == 0 {
		return []string{detail}
	}
	var cur string
	for _, w := range words {
		if cur == "" {
			cur = w
		} else if len(cur)+1+len(w) <= width {
			cur += " " + w
		} else {
			lines = append(lines, cur)
			cur = indent + w
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}
