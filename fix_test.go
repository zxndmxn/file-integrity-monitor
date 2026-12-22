package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zxndmxn/file-integrity-monitor/internal/fim"
)

func TestPartialRunKeepsTheGoodBaseline(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permissions do not stop root")
	}
	root, base := setup(t)
	good, err := os.ReadFile(base)
	if err != nil {
		t.Fatal(err)
	}
	a := filepath.Join(root, "a")
	if err := os.Chmod(a, 0); err != nil {
		t.Fatal(err)
	}
	code, out, errs := cli(t, "baseline", "-b", base, root)
	if code != 2 || out != "" || !strings.Contains(errs, "permission denied") ||
		!strings.Contains(errs, "was kept") || !strings.Contains(errs, "--allow-partial") {
		t.Errorf("exit %d, out %q, err %q", code, out, errs)
	}
	if now, _ := os.ReadFile(base); !bytes.Equal(now, good) {
		t.Error("good baseline replaced")
	}

	code, out, _ = cli(t, "baseline", "-b", base, "--allow-partial", root)
	if code != 2 || !strings.Contains(out, "1 errors") {
		t.Errorf("allow-partial: exit %d, out %q", code, out)
	}
	if now, _ := os.ReadFile(base); bytes.Equal(now, good) {
		t.Error("--allow-partial did not replace it")
	}
	// With no baseline to lose, a partial one is still written.
	fresh := filepath.Join(t.TempDir(), "new.json")
	if code, _, _ := cli(t, "baseline", "-b", fresh, root); code != 2 {
		t.Errorf("fresh: exit %d", code)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Error(err)
	}
}

func TestBaselineOnASymlinkIsRefused(t *testing.T) {
	root, base := setup(t)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(base, link); err != nil {
		t.Fatal(err)
	}
	code, _, errs := cli(t, "baseline", "-b", link, root)
	if code != 2 || !strings.Contains(errs, "is a symlink") {
		t.Errorf("exit %d, err %q", code, errs)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Error("link replaced")
	}
}

func TestDashPathAfterDoubleDash(t *testing.T) {
	d := t.TempDir()
	t.Chdir(d)
	if err := os.Mkdir("-site", 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, "-site/a", "x")
	base := filepath.Join(t.TempDir(), "base.json")
	code, out, errs := cli(t, "baseline", "-b", base, "--", "-site")
	if code != 0 || !strings.Contains(out, "recorded 2 entries") {
		t.Errorf("exit %d, out %q, err %q", code, out, errs)
	}
	// Without "--" a flag after a path is still a mistake.
	if code, _, _ := cli(t, "baseline", "-b", base, ".", "--allow-partial"); code != 2 {
		t.Errorf("trailing flag: exit %d", code)
	}
}

var hostile = fim.Report{
	Status: fim.Changed,
	Added:  []fim.Entry{{Path: "/a", Type: "\x1b[1m", Mode: "\x1b[2J", MTime: "\x1b[3m"}},
	Changed: []fim.ChangedEntry{{Path: "/b", Changes: []fim.Change{
		{Field: "mode", Old: "\x1b[31m", New: "\u009b31m"},
		{Field: "mtime", Old: "\x07", New: "\u202e"},
		{Field: "sha256", Old: "\r", New: "\x1b]0;t\x07"},
		{Field: "\x1b[5m", Old: "a", New: "b"},
	}}},
}

func TestEveryPrintedValueIsEscaped(t *testing.T) {
	var out bytes.Buffer
	writeText(&out, hostile, false)
	for _, r := range out.String() {
		if r != '\n' && (r < 0x20 || (r >= 0x7f && r < 0xa0) || r == 0x202e) {
			t.Fatalf("raw %U in %q", r, out.String())
		}
	}
}

func TestHashesFitEightyColumns(t *testing.T) {
	root, base := setup(t)
	write(t, filepath.Join(root, "a"), "two")
	_, out, _ := cli(t, "check", "-b", base)
	var hashes []string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "      ") {
			if n := len([]rune(line)); n > 80 {
				t.Errorf("%d columns: %q", n, line)
			}
			if f := strings.Fields(line); len(f) > 1 && len(f[len(f)-1]) == 64 {
				hashes = append(hashes, line)
			}
		}
	}
	// Both end in the hash, so equal width means the hashes line up.
	if len(hashes) != 2 || len([]rune(hashes[0])) != len([]rune(hashes[1])) ||
		!strings.Contains(hashes[0], " 7692c3ad") || !strings.Contains(hashes[1], "→ 3fc4ccfe") {
		t.Errorf("old and new hash not on two aligned lines:\n%s", out)
	}
}

func TestReadmeShowsEveryUsageLine(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, out, _ := cli(t, "--help")
	for _, line := range strings.Split(out, "\n") {
		if l := strings.TrimSpace(line); strings.HasPrefix(l, "file-integrity-monitor ") && !strings.Contains(string(readme), l+"\n") {
			t.Errorf("README is missing %q", l)
		}
	}
	for _, want := range []string{"--allow-partial", "[!"} {
		if !strings.Contains(out, want) {
			t.Errorf("--help does not mention %s", want)
		}
	}
	for _, want := range []string{"git clone https://github.com/zxndmxn/file-integrity-monitor", "cd file-integrity-monitor",
		"install -Dm755", "--allow-partial", "[!", "dark terminal", "256 levels"} {
		if !strings.Contains(string(readme), want) {
			t.Errorf("README does not mention %q", want)
		}
	}
}

// The times differ on every run, so they are left out of the comparison.
func TestReadmeExampleMatchesRealOutput(t *testing.T) {
	root, base := t.TempDir(), filepath.Join(t.TempDir(), "site.baseline")
	index := filepath.Join(root, "index.html")
	write(t, index, "<h1>hello</h1>\n")
	write(t, filepath.Join(root, "style.css"), "body{}\n")
	cli(t, "baseline", "-b", base, root)
	write(t, index, "<h1>HELLO</h1>\n")
	if err := os.Chmod(index, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(index, time.Unix(1, 0), time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "style.css")); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, "upload.php"), "<?php ?>\n")
	_, out, _ := cli(t, "check", "-b", base)

	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, shown, _ := strings.Cut(string(readme), "check -b site.baseline\n")
	shown, _, _ = strings.Cut(shown, "```")
	same := func(s string) string {
		s = regexp.MustCompile(`mtime .*`).ReplaceAllString(s, "mtime")
		return regexp.MustCompile(`  \d+:\d+  `).ReplaceAllString(s, "  1000:1000  ")
	}
	if got := same(strings.ReplaceAll(out, root, "/srv/site")); got != same(shown) {
		t.Errorf("README:\n%s\nreal:\n%s", shown, got)
	}
}
