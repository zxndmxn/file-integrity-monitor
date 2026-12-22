// file-integrity-monitor records what files look like, then shows what changed.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"unicode/utf8"

	"github.com/zxndmxn/file-integrity-monitor/internal/fim"
)

var version = "dev"

const usage = `file-integrity-monitor: record what files look like, then show what changed.

Usage:
  file-integrity-monitor baseline -b FILE [--allow-partial] [--exclude PATTERN]... PATH...
  file-integrity-monitor check -b FILE [--json] [--no-color]
  file-integrity-monitor --version

Flags go before paths. Put -- before a path that starts with a dash.
PATTERN is a shell wildcard; [!a] and [^a] both mean "not a".
A baseline run with errors keeps an existing baseline; --allow-partial replaces it.
Exit codes: 0 clean, 1 changes found, 2 error.
`

const (
	exitClean   = 0
	exitChanged = 1
	exitError   = 2
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func buildVersion() string {
	if version == "dev" {
		if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			return bi.Main.Version
		}
	}
	return version
}

func fail(stderr io.Writer, format string, a ...any) int {
	fmt.Fprintln(stderr, "file-integrity-monitor: "+clean(fmt.Sprintf(format, a...)))
	return exitError
}

// reason drops the path an OS error repeats, since the caller names it.
func reason(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitError
	}
	switch args[0] {
	case "baseline":
		return baselineCmd(args[1:], stdout, stderr)
	case "check":
		return checkCmd(args[1:], stdout, stderr)
	case "--version", "-version":
		fmt.Fprintln(stdout, "file-integrity-monitor", buildVersion())
		return exitClean
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return exitClean
	}
	return fail(stderr, "unknown command %q (try --help)", args[0])
}

// parse returns ok=false with the exit code when the command should stop.
func parse(fs *flag.FlagSet, args []string, stderr io.Writer) (code int, ok bool) {
	fs.SetOutput(cleanWriter{stderr}) // its messages quote arguments as given
	fs.Usage = func() {
		fmt.Fprint(stderr, usage, "\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitClean, false
		}
		return exitError, false
	}
	// After "--" everything is a path, dash or not.
	if n := len(args) - fs.NArg(); n > 0 && args[n-1] == "--" {
		return 0, true
	}
	for _, a := range fs.Args() {
		if len(a) > 1 && a[0] == '-' {
			return fail(stderr, "flags go before paths: %q", a), false
		}
	}
	return 0, true
}

// skipSelf leaves the baseline file out of its own scan.
func skipSelf(opt *fim.Options, file string) error {
	abs, err := filepath.Abs(file)
	if err != nil {
		return err
	}
	info, err := os.Stat(filepath.Dir(abs))
	if err != nil {
		return err
	}
	opt.SkipDir, opt.SkipName = info, filepath.Base(abs)
	return nil
}

func baselineCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("baseline", flag.ContinueOnError)
	file := fs.String("b", "", "write the baseline to `file`")
	allowPartial := fs.Bool("allow-partial", false, "replace an existing baseline even if some paths could not be read")
	var exclude list
	fs.Var(&exclude, "exclude", "leave out paths matching `pattern` (repeatable)")
	if code, ok := parse(fs, args, stderr); !ok {
		return code
	}
	if *file == "" || fs.NArg() == 0 {
		return fail(stderr, "baseline needs -b FILE and at least one PATH")
	}
	for _, p := range exclude {
		if err := fim.CheckPattern(p); err != nil || !utf8.ValidString(p) {
			return fail(stderr, "bad --exclude pattern %q", p)
		}
	}
	var roots []string
	for _, a := range fs.Args() {
		if a == "" {
			return fail(stderr, "empty path")
		}
		abs, err := filepath.Abs(a)
		if err != nil {
			return fail(stderr, "%s: %v", a, err)
		}
		if !utf8.ValidString(abs) {
			return fail(stderr, "%q: a path given to baseline must be valid UTF-8", abs)
		}
		info, err := os.Lstat(abs)
		if err != nil {
			return fail(stderr, "%s: %v", a, reason(err))
		}
		if info.Mode()&os.ModeSymlink != 0 {
			fmt.Fprintf(stderr, "note: %s is a symlink: only the link is recorded, not what it points to\n", show(abs))
		}
		roots = append(roots, abs)
	}

	opt := fim.Options{Exclude: exclude}
	if err := skipSelf(&opt, *file); err != nil {
		return fail(stderr, "%s: %v", *file, reason(err))
	}
	// Say no before scanning, not after.
	if err := fim.Writable(*file); err != nil {
		return fail(stderr, "%s: %v", *file, reason(err))
	}
	res := fim.Scan(roots, opt)
	// A root that vanished since the check above must not give an empty baseline.
	if len(res.Missing) > 0 {
		return fail(stderr, "%s: vanished during the scan; no baseline written", res.Missing[0])
	}
	b := &fim.Baseline{
		Roots:      roots,
		Exclude:    append([]string{}, exclude...),
		Entries:    append([]fim.Entry{}, res.Entries...),
		Unreadable: append([]fim.Problem{}, res.Problems...),
	}
	for _, p := range res.Problems {
		fmt.Fprintf(stderr, "error: %s: %s\n", show(p.Path), clean(p.Error))
	}
	if len(res.Problems) > 0 && !*allowPartial {
		if _, err := os.Lstat(*file); !errors.Is(err, os.ErrNotExist) {
			return fail(stderr, "%s: the existing baseline was kept, because %d paths could not be read (--allow-partial replaces it)", *file, len(res.Problems))
		}
	}
	if err := fim.Save(*file, b); err != nil {
		return fail(stderr, "%s: %v", *file, reason(err))
	}
	fmt.Fprintf(stdout, "recorded %d entries (%d special files skipped, %d errors) in %s\n",
		len(res.Entries), res.Skipped, len(res.Problems), show(*file))
	if len(res.Problems) > 0 {
		return exitError
	}
	return exitClean
}

func checkCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	file := fs.String("b", "", "compare against the baseline in `file`")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	noColor := fs.Bool("no-color", false, "never colour the output (NO_COLOR also works)")
	if code, ok := parse(fs, args, stderr); !ok {
		return code
	}
	if *file == "" || fs.NArg() > 0 {
		return fail(stderr, "check needs -b FILE and takes no paths (they are in the baseline)")
	}
	b, err := fim.Load(*file)
	if err != nil {
		return fail(stderr, "%s: %v", *file, reason(err))
	}
	opt := fim.Options{Exclude: b.Exclude}
	if err := skipSelf(&opt, *file); err != nil {
		return fail(stderr, "%s: %v", *file, reason(err))
	}
	r := fim.Compare(b, fim.Scan(b.Roots, opt))

	var out bytes.Buffer
	if *asJSON {
		data, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			return fail(stderr, "%v", err)
		}
		out.Write(fim.SafeJSON(data))
		out.WriteByte('\n')
	} else {
		writeText(&out, r, useColor(stdout, *noColor))
	}
	// A report that could not be delivered is not a clean result.
	if _, err := stdout.Write(out.Bytes()); err != nil {
		return fail(stderr, "writing the report: %v", reason(err))
	}
	switch r.Status {
	case fim.Clean:
		return exitClean
	case fim.Changed:
		return exitChanged
	}
	return exitError
}
