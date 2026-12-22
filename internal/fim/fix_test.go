package fim

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// scanWithin fails the test if the scan does not return in time.
func scanWithin(t *testing.T, d time.Duration, root string) Result {
	t.Helper()
	done := make(chan Result, 1)
	go func() { done <- Scan([]string{root}, Options{}) }()
	select {
	case r := <-done:
		return r
	case <-time.After(d):
		t.Fatalf("scan still running after %v", d)
		return Result{}
	}
}

func TestGrowingFileDoesNotHang(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	write(t, p, "x")
	stop, stopped := make(chan struct{}), make(chan struct{})
	started := false
	setHook(t, &beforeHash, p, func() {
		started = true
		go func() {
			defer close(stopped)
			// Sparse growth, far faster than the file can be hashed.
			for size := int64(64 << 20); ; size += 64 << 20 {
				select {
				case <-stop:
					return
				default:
					os.Truncate(p, size)
					time.Sleep(50 * time.Microsecond)
				}
			}
		}()
		time.Sleep(20 * time.Millisecond)
	})
	defer func() {
		close(stop)
		if started {
			<-stopped
		}
	}()
	res := scanWithin(t, 10*time.Second, p)
	if len(res.Problems) != 1 || res.Problems[0].Error != "changed while being read" {
		t.Errorf("problems %v", res.Problems)
	}
}

func TestExcludeBangNegatesLikeTheShell(t *testing.T) {
	d := t.TempDir()
	for _, n := range []string{"a1.log", "b1.log", "!1.log", "^1.log"} {
		write(t, filepath.Join(d, n), "x")
	}
	left := func(pattern string) string {
		var names []string
		for _, e := range snapshot(d, pattern).Entries {
			if e.Type == TypeFile {
				names = append(names, filepath.Base(e.Path))
			}
		}
		return strings.Join(names, " ")
	}
	for pattern, want := range map[string]string{
		"[!a]1.log":  "a1.log",
		"[^a]1.log":  "a1.log",
		`[\!a]1.log`: "^1.log b1.log",
		"[a!]1.log":  "^1.log b1.log",
		`\[!a]1.log`: "!1.log ^1.log a1.log b1.log",
	} {
		if got := left(pattern); got != want {
			t.Errorf("%s left %q, want %q", pattern, got, want)
		}
	}
}

func TestLoadRefusesBadModeAndMtime(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "a"), "x")
	must(t, os.Symlink("a", filepath.Join(root, "l")))
	file := filepath.Join(t.TempDir(), "base.json")
	evil := "\x1b[31m"
	for name, spoil := range map[string]func(dir, f, link *Entry){
		"mode escape":   func(_, f, _ *Entry) { f.Mode = evil },
		"mode text":     func(_, f, _ *Entry) { f.Mode = "rwxr" },
		"mode missing":  func(d, _, _ *Entry) { d.Mode = "" },
		"mode on link":  func(_, _, l *Entry) { l.Mode = "0777" },
		"mtime escape":  func(_, f, _ *Entry) { f.MTime = evil },
		"mtime suffix":  func(_, f, _ *Entry) { f.MTime += evil },
		"mtime missing": func(_, f, _ *Entry) { f.MTime = "" },
		"mtime on dir":  func(d, _, _ *Entry) { d.MTime = "2026-01-02T03:04:05Z" },
	} {
		b := snapshot(root)
		spoil(&b.Entries[0], &b.Entries[1], &b.Entries[2])
		must(t, Save(file, b))
		if _, err := Load(file); err == nil {
			t.Errorf("%s: accepted", name)
		}
		must(t, os.Remove(file))
	}
	// Whatever the tool records must still load, however odd the time.
	for _, when := range []time.Time{time.Unix(0, 0), time.Unix(-5e9, 1), time.Unix(1.4e10, 999999999)} {
		must(t, os.Chtimes(filepath.Join(root, "a"), when, when))
		must(t, Save(file, snapshot(root)))
		if _, err := Load(file); err != nil {
			t.Errorf("%v: %v", when.UTC(), err)
		}
		must(t, os.Remove(file))
	}
}

func TestDepthLimit(t *testing.T) {
	root := t.TempDir()
	deep := root + strings.Repeat("/d", 300)
	must(t, os.MkdirAll(deep, 0o755))
	write(t, filepath.Join(deep, "leaf"), "x")
	res := Scan([]string{root}, Options{})
	if len(res.Entries) != 257 { // the root and 256 levels below it
		t.Errorf("%d entries", len(res.Entries))
	}
	if len(res.Problems) != 1 || !strings.Contains(res.Problems[0].Error, "deeper than 256 levels") {
		t.Errorf("problems %v", res.Problems)
	}
	// Exactly at the limit, with nothing below, is fine.
	root = t.TempDir()
	must(t, os.MkdirAll(root+strings.Repeat("/d", 256), 0o755))
	if res := Scan([]string{root}, Options{}); len(res.Problems) != 0 || len(res.Entries) != 257 {
		t.Errorf("at the limit: %d entries, %v", len(res.Entries), res.Problems)
	}
}

func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func TestHugeInvalidBaselineIsNotReadWhole(t *testing.T) {
	d := t.TempDir()
	for name, head := range map[string]string{"wrong header": "junk", "right header, too big": prefix} {
		p := filepath.Join(d, "b")
		write(t, p, head)
		must(t, os.Truncate(p, 512<<20)) // sparse
		var err error
		if used := allocated(func() { _, err = Load(p) }); used > 4<<20 {
			t.Errorf("%s: allocated %d bytes", name, used)
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if head == prefix && !strings.Contains(err.Error(), "too large") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSaveWillNotWriteWhatItCannotLoad(t *testing.T) {
	old := maxBaseline
	maxBaseline = 100
	defer func() { maxBaseline = old }()
	d := t.TempDir()
	if err := Save(filepath.Join(d, "b"), snapshot(t.TempDir())); err == nil {
		t.Error("saved an over-size baseline")
	}
	if names, _ := os.ReadDir(d); len(names) != 0 {
		t.Errorf("left behind: %v", names)
	}
}

func TestSaveRefusesASymlink(t *testing.T) {
	d := t.TempDir()
	target, link, dangling := filepath.Join(d, "real"), filepath.Join(d, "link"), filepath.Join(d, "dangling")
	must(t, Save(target, snapshot(t.TempDir())))
	must(t, os.Symlink(target, link))
	must(t, os.Symlink("nowhere", dangling))
	for _, p := range []string{link, dangling} {
		err := Save(p, snapshot(t.TempDir()))
		if err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Errorf("%s: %v", filepath.Base(p), err)
		}
		if info, err := os.Lstat(p); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Errorf("%s: link replaced", filepath.Base(p))
		}
	}
}
