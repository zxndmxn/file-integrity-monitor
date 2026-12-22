package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/zxndmxn/file-integrity-monitor/internal/fim"
)

const (
	reset  = "\x1b[0m"
	cognac = "\x1b[38;5;173m" // the accent
	green  = "\x1b[38;5;108m"
	amber  = "\x1b[38;5;179m"
	red    = "\x1b[38;5;167m"
	dim    = "\x1b[38;5;245m"
)

func paint(on bool, code, s string) string {
	if !on {
		return s
	}
	return code + s + reset
}

// isTTY reports whether w is a terminal. Tests replace it.
var isTTY = func(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// useColor: only on a terminal, never with --no-color, NO_COLOR or TERM=dumb.
func useColor(w io.Writer, noColor bool) bool {
	return !noColor && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && isTTY(w)
}

// show makes a file name safe to print. An ordinary name is shown as it is;
// one with control, bidi or invalid bytes, or that could be mistaken for
// something else, is quoted with those bytes escaped.
func show(s string) string {
	odd := s == "" || !utf8.ValidString(s) || strings.TrimSpace(s) != s || strings.ContainsAny(s, `"\`) ||
		strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
	if odd {
		return strconv.Quote(s)
	}
	return s
}

// clean escapes unprintable characters in a message.
func clean(s string) string {
	var b strings.Builder
	for _, r := range s { // invalid bytes arrive here as U+FFFD
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteString(strings.Trim(strconv.QuoteRune(r), "'"))
		}
	}
	return b.String()
}

type cleanWriter struct{ w io.Writer }

func (c cleanWriter) Write(p []byte) (int, error) {
	lines := strings.Split(strings.ReplaceAll(string(p), "\t", "    "), "\n")
	for i := range lines {
		lines[i] = clean(lines[i])
	}
	_, err := io.WriteString(c.w, strings.Join(lines, "\n"))
	return len(p), err
}

func describe(e fim.Entry) string {
	s := clean(e.Type)
	if e.Mode != "" {
		s += "  " + clean(e.Mode)
	}
	s += fmt.Sprintf("  %d:%d", e.UID, e.GID)
	switch e.Type {
	case fim.TypeFile:
		s += fmt.Sprintf("  %d bytes", e.Size)
	case fim.TypeSymlink:
		s += "  -> " + show(e.Target)
	}
	return s
}

func writeText(w io.Writer, r fim.Report, color bool) {
	section := func(title, code string, n int) {
		if n > 0 {
			fmt.Fprintln(w, paint(color, code, fmt.Sprintf("%s (%d)", title, n)))
		}
	}
	entries := func(title, mark, code string, list []fim.Entry) {
		section(title, code, len(list))
		for _, e := range list {
			fmt.Fprintf(w, "  %s %s  %s\n", paint(color, code, mark), show(e.Path), paint(color, dim, describe(e)))
		}
	}
	entries("ADDED", "+", green, r.Added)
	entries("REMOVED", "-", red, r.Removed)
	section("CHANGED", amber, len(r.Changed))
	for _, c := range r.Changed {
		name := c.Path
		if c.PathBase64 != "" {
			name = decode(c.PathBase64)
		}
		fmt.Fprintf(w, "  %s %s\n", paint(color, amber, "~"), show(name))
		for _, d := range c.Changes {
			from, to := d.Old, d.New
			if d.Field == "target" {
				from, to = show(from), show(to)
			}
			// Nothing from the baseline or the disk is printed unescaped.
			from, to = clean(from), clean(to)
			if from == "" {
				from = "(none)"
			}
			if to == "" {
				to = "(none)"
			}
			arrow := " " + paint(color, cognac, "→") + " "
			if d.Field == "sha256" { // two lines, hashes aligned, within 80 columns
				arrow = "\n            " + paint(color, cognac, "→") + " "
			}
			fmt.Fprintf(w, "      %-7s %s%s%s\n", clean(d.Field), paint(color, dim, from), arrow, to)
		}
	}
	section("ERRORS", red, len(r.Errors))
	for _, p := range r.Errors {
		fmt.Fprintf(w, "  %s %s: %s\n", paint(color, red, "!"), show(p.Path), clean(p.Error))
	}
	summary := fmt.Sprintf("%d added, %d removed, %d changed, %d errors", len(r.Added), len(r.Removed), len(r.Changed), len(r.Errors))
	if r.Skipped > 0 {
		summary += fmt.Sprintf(", %d special files skipped", r.Skipped)
	}
	if r.Status == fim.Clean {
		summary = "clean: " + summary
	}
	fmt.Fprintln(w, paint(color, cognac, summary))
}

func decode(s string) string {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return s
	}
	return string(b)
}
