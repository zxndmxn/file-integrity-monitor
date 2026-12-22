package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func cli(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	code = run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func write(t *testing.T, p, content string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// setup makes a tree with one file and a baseline of it.
func setup(t *testing.T) (root, base string) {
	t.Helper()
	root, base = t.TempDir(), filepath.Join(t.TempDir(), "base.json")
	write(t, filepath.Join(root, "a"), "one")
	if code, _, errs := cli(t, "baseline", "-b", base, root); code != 0 {
		t.Fatalf("baseline: exit %d, %s", code, errs)
	}
	return root, base
}

func TestExitCodes(t *testing.T) {
	root, base := setup(t)
	if code, out, errs := cli(t, "check", "-b", base); code != 0 || !strings.HasPrefix(out, "clean: ") {
		t.Errorf("clean: %d %q %q", code, out, errs)
	}
	write(t, filepath.Join(root, "a"), "two")
	if code, out, _ := cli(t, "check", "-b", base); code != 1 || !strings.Contains(out, "CHANGED (1)") {
		t.Errorf("changed: %d %q", code, out)
	}
	bad := filepath.Join(t.TempDir(), "bad")
	write(t, bad, "junk")
	for _, args := range [][]string{
		{}, {"nope"}, {"check"}, {"check", "-b", bad}, {"check", "-b", bad + "-missing"}, {"check", "-b", base, "extra"},
		{"check", "--bogus"}, {"baseline", "-b", base}, {"baseline", root}, {"baseline", "-b", base, root + "-missing"},
		{"baseline", "-b", base, root, "--exclude", "x"}, {"baseline", "-b", base, "--exclude", "[", root}, {"baseline", "-b", base, ""},
	} {
		if code, out, errs := cli(t, args...); code != 2 || out != "" || errs == "" {
			t.Errorf("%q: exit %d, out %q, err %q", args, code, out, errs)
		}
	}
	for _, args := range [][]string{{"--help"}, {"check", "-h"}, {"--version"}} {
		if code, _, _ := cli(t, args...); code != 0 {
			t.Errorf("%q: exit %d", args, code)
		}
	}
}

func TestUnreadableExitsTwo(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permissions do not stop root")
	}
	root, base := setup(t)
	if err := os.Chmod(filepath.Join(root, "a"), 0); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := cli(t, "check", "-b", base); code != 2 || !strings.Contains(out, "ERRORS (1)") || strings.Contains(out, "clean") {
		t.Errorf("check: %d %q", code, out)
	}
	if code, _, errs := cli(t, "baseline", "-b", base, root); code != 2 || !strings.Contains(errs, "permission denied") {
		t.Errorf("baseline: %d %q", code, errs)
	}
}

type broken struct{}

func (broken) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestUndeliveredReportIsNotClean(t *testing.T) {
	_, base := setup(t)
	if code := run([]string{"check", "-b", base}, broken{}, io.Discard); code != 2 {
		t.Errorf("exit %d", code)
	}
}

func TestBaselineInsideTheTreeIsIgnored(t *testing.T) {
	root := t.TempDir()
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	for _, base := range []string{filepath.Join(root, "base.json"), filepath.Join(alias, "other.json")} {
		for i := 0; i < 2; i++ { // the second run has a file to skip
			if code, _, errs := cli(t, "baseline", "-b", base, root); code != 0 {
				t.Fatalf("baseline: %s", errs)
			}
		}
		if code, out, _ := cli(t, "check", "-b", base); code != 0 {
			t.Errorf("%s: %d %s", base, code, out)
		}
		os.Remove(base)
	}
}

func TestJSONFormat(t *testing.T) {
	root, base := setup(t)
	a := filepath.Join(root, "a")
	if err := os.Chtimes(a, time.Unix(0, 0), time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	cli(t, "baseline", "-b", base, root)
	_, out, _ := cli(t, "check", "-b", base, "--json")
	want := `{
  "version": 1,
  "status": "clean",
  "added": [],
  "removed": [],
  "changed": [],
  "errors": [],
  "skipped": 0
}
`
	if out != want {
		t.Errorf("clean:\n%s", out)
	}

	if err := os.Chmod(a, 0o600); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, "b\xff"), "")
	code, out, _ := cli(t, "check", "-b", base, "--json")
	var r map[string]any
	if err := json.Unmarshal([]byte(out), &r); err != nil || code != 1 {
		t.Fatalf("%d %v\n%s", code, err, out)
	}
	for _, w := range []string{`"status": "changed"`, `"field": "mode",`, `"old": "0644",`, `"new": "0600"`, `"path_base64": "`,
		`"sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",`, `"size": 0,`, `"type": "file",`, `"target": ""`} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %s:\n%s", w, out)
		}
	}
}

func TestNamesCannotInjectTerminalCodes(t *testing.T) {
	root, base := setup(t)
	evil := "x\x1b[2J\x1b]0;t\x07\r\n\u009b31m\u202e\xff"
	write(t, filepath.Join(root, evil), "")
	if err := os.Symlink(evil, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	safe := func(label, s string) {
		for _, r := range s {
			if r != '\n' && (r < 0x20 || (r >= 0x7f && r < 0xa0) || r == 0x202e || r == 0xfffd && label != "json") {
				t.Errorf("%s: raw %U in %q", label, r, s)
			}
		}
	}
	_, out, _ := cli(t, "check", "-b", base)
	safe("text", out)
	if !strings.Contains(out, `\x1b[2J`) || strings.Count(out, "\n") != 4 {
		t.Errorf("name not shown escaped:\n%s", out)
	}
	_, out, _ = cli(t, "check", "-b", base, "--json")
	safe("json", out)

	_, _, errs := cli(t, "baseline", "-b", base, filepath.Join(root, "no\x1b[31m"))
	safe("error", errs)
	_, _, errs = cli(t, "check", "--\x1b[31m")
	safe("flag", errs)
	_, _, errs = cli(t, "\x1b[31m")
	safe("command", errs)
}

func TestColor(t *testing.T) {
	root, base := setup(t)
	write(t, filepath.Join(root, "a"), "two")
	old := isTTY
	t.Cleanup(func() { isTTY = old })
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	colored := func(args ...string) bool {
		_, out, _ := cli(t, append([]string{"check", "-b", base}, args...)...)
		return strings.Contains(out, "\x1b[")
	}

	isTTY = func(io.Writer) bool { return false }
	if colored() {
		t.Error("colour when piped")
	}
	isTTY = func(io.Writer) bool { return true }
	if _, out, _ := cli(t, "check", "-b", base); !strings.Contains(out, violet+"CHANGED (1)") || !strings.Contains(out, "38;5;141m") {
		t.Errorf("no violet accent: %q", out)
	}
	if colored("--json") || colored("--no-color") {
		t.Error("colour with --json or --no-color")
	}
	t.Setenv("TERM", "dumb")
	if colored() {
		t.Error("colour with TERM=dumb")
	}
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "1")
	if colored() {
		t.Error("colour with NO_COLOR")
	}
}
