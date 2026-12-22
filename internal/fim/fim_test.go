package fim

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func write(t *testing.T, p, content string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func snapshot(root string, exclude ...string) *Baseline {
	res := Scan([]string{root}, Options{Exclude: exclude})
	return &Baseline{Roots: []string{root}, Exclude: append([]string{}, exclude...), Entries: res.Entries, Unreadable: append([]Problem{}, res.Problems...)}
}

func check(b *Baseline) Report {
	return Compare(b, Scan(b.Roots, Options{Exclude: b.Exclude}))
}

func find(entries []Entry, p string) (Entry, bool) {
	i := slices.IndexFunc(entries, func(e Entry) bool { return e.Path == p })
	if i < 0 {
		return Entry{}, false
	}
	return entries[i], true
}

func paths(entries []Entry) []string {
	out := []string{}
	for _, e := range entries {
		out = append(out, e.Path)
	}
	return out
}

func fields(c ChangedEntry) string {
	var f []string
	for _, x := range c.Changes {
		f = append(f, x.Field)
	}
	return strings.Join(f, ",")
}

func skipIfRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permissions do not stop root")
	}
}

func setHook(t *testing.T, hook *func(string), target string, f func()) {
	old := *hook
	*hook = func(p string) {
		if p == target {
			f()
		}
	}
	t.Cleanup(func() { *hook = old })
}

func TestRecordsHashModeOwnerAndMtime(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "a")
	write(t, p, "hello")
	must(t, os.Chmod(p, 0o640|os.ModeSetuid))
	when := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	must(t, os.Chtimes(p, when, when))

	e, ok := find(snapshot(d).Entries, p)
	if !ok {
		t.Fatal("file not recorded")
	}
	want := Entry{Path: p, Type: TypeFile, SHA256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
		Size: 5, Mode: "4640", UID: uint32(os.Getuid()), GID: e.GID, MTime: "2026-01-02T03:04:05.000000006Z"}
	if e != want {
		t.Errorf("got  %+v\nwant %+v", e, want)
	}
}

func TestAddedRemovedChanged(t *testing.T) {
	d := t.TempDir()
	for _, n := range []string{"content", "mode", "mtime", "gone", "same", "kind"} {
		write(t, filepath.Join(d, n), "one")
	}
	must(t, os.Mkdir(filepath.Join(d, "sub"), 0o755))
	b := snapshot(d)
	if r := check(b); r.Status != Clean {
		t.Fatalf("untouched tree: %+v", r)
	}

	// Same length and same mtime: only the hash gives it away.
	p := filepath.Join(d, "content")
	info, err := os.Stat(p)
	must(t, err)
	write(t, p, "two")
	must(t, os.Chtimes(p, info.ModTime(), info.ModTime()))
	must(t, os.Chmod(filepath.Join(d, "mode"), 0o600))
	must(t, os.Chtimes(filepath.Join(d, "mtime"), time.Unix(1, 0), time.Unix(1, 0)))
	must(t, os.Remove(filepath.Join(d, "gone")))
	write(t, filepath.Join(d, "new"), "x")
	must(t, os.Chmod(filepath.Join(d, "sub"), 0o700))
	must(t, os.Remove(filepath.Join(d, "kind")))
	must(t, os.Symlink("same", filepath.Join(d, "kind")))

	r := check(b)
	if r.Status != Changed {
		t.Fatalf("status %q, errors %v", r.Status, r.Errors)
	}
	if got := paths(r.Added); !slices.Equal(got, []string{filepath.Join(d, "new")}) {
		t.Errorf("added %v", got)
	}
	if got := paths(r.Removed); !slices.Equal(got, []string{filepath.Join(d, "gone")}) {
		t.Errorf("removed %v", got)
	}
	got := map[string]string{}
	for _, c := range r.Changed {
		got[filepath.Base(c.Path)] = fields(c)
	}
	for name, want := range map[string]string{"content": "sha256", "mode": "mode", "mtime": "mtime", "sub": "mode"} {
		if got[name] != want {
			t.Errorf("%s: changed %q, want %q", name, got[name], want)
		}
	}
	if !strings.HasPrefix(got["kind"], "type,") {
		t.Errorf("kind: changed %q", got["kind"])
	}
	if len(got) != 5 {
		t.Errorf("changed %v", got)
	}
}

func TestOwnerChange(t *testing.T) {
	d := t.TempDir()
	write(t, filepath.Join(d, "a"), "x")
	b := snapshot(d)
	// Changing a real owner needs root, so change what was recorded instead.
	for i := range b.Entries {
		if b.Entries[i].Type == TypeFile {
			b.Entries[i].UID++
			b.Entries[i].GID++
		}
	}
	if r := check(b); len(r.Changed) != 1 || fields(r.Changed[0]) != "uid,gid" {
		t.Errorf("got %+v", r.Changed)
	}
}

func TestExclude(t *testing.T) {
	d := t.TempDir()
	for _, p := range []string{"keep", "a.log", "cache/x", "sub/a.log", "sub/cache/y", "sub/keep", "sub/tmp/z", "tmp/z"} {
		must(t, os.MkdirAll(filepath.Join(d, filepath.Dir(p)), 0o755))
		write(t, filepath.Join(d, p), "x")
	}
	got := []string{}
	for _, p := range paths(snapshot(d, "*.log", "cache/", "sub/tmp").Entries) {
		rel, err := filepath.Rel(d, p)
		must(t, err)
		got = append(got, rel)
	}
	want := []string{".", "keep", "sub", "sub/keep", "tmp", "tmp/z"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if _, ok := find(snapshot(d, filepath.Join(d, "keep")).Entries, filepath.Join(d, "keep")); ok {
		t.Error("absolute pattern ignored")
	}
	for _, bad := range []string{"", "/", "[", "a["} {
		if CheckPattern(bad) == nil {
			t.Errorf("pattern %q accepted", bad)
		}
	}
}

func TestSymlinksRecordedNotFollowed(t *testing.T) {
	d, outside := t.TempDir(), t.TempDir()
	write(t, filepath.Join(outside, "secret"), "x")
	link, dangling := filepath.Join(d, "link"), filepath.Join(d, "dangling")
	must(t, os.Symlink(outside, link))
	must(t, os.Symlink("nowhere", dangling))
	must(t, os.Symlink(".", filepath.Join(d, "loop")))

	b := snapshot(d)
	if len(b.Entries) != 4 || len(b.Unreadable) != 0 {
		t.Fatalf("entries %v, problems %v", paths(b.Entries), b.Unreadable)
	}
	if e, _ := find(b.Entries, link); e.Type != TypeSymlink || e.Target != outside || e.SHA256 != "" || e.Mode != "" {
		t.Errorf("link: %+v", e)
	}
	write(t, filepath.Join(outside, "secret"), "changed")
	if r := check(b); r.Status != Clean {
		t.Errorf("followed a link: %+v", r)
	}
	must(t, os.Remove(dangling))
	must(t, os.Symlink("elsewhere", dangling))
	r := check(b)
	if len(r.Changed) != 1 || r.Changed[0].Changes[0] != (Change{"target", "nowhere", "elsewhere"}) {
		t.Errorf("got %+v", r.Changed)
	}
	// A root that is a link is not followed either.
	if got := snapshot(link).Entries; len(got) != 1 || got[0].Type != TypeSymlink {
		t.Errorf("root link: %+v", got)
	}
}

func TestDirectorySwappedForSymlinkMidScan(t *testing.T) {
	d, outside := t.TempDir(), t.TempDir()
	write(t, filepath.Join(outside, "secret"), "x")
	sub := filepath.Join(d, "sub")
	must(t, os.Mkdir(sub, 0o755))
	setHook(t, &beforeRead, sub, func() {
		must(t, os.Remove(sub))
		must(t, os.Symlink(outside, sub))
	})
	res := Scan([]string{d}, Options{})
	if _, ok := find(res.Entries, filepath.Join(sub, "secret")); ok {
		t.Error("scan followed the swapped link")
	}
	if len(res.Problems) != 1 || res.Problems[0].Error != "replaced during the scan" {
		t.Errorf("problems %v", res.Problems)
	}
}

func TestSpecialFilesSkipped(t *testing.T) {
	d := t.TempDir()
	must(t, syscall.Mkfifo(filepath.Join(d, "pipe"), 0o600))
	l, err := net.Listen("unix", filepath.Join(d, "sock"))
	must(t, err)
	defer l.Close()

	res := Scan([]string{d, "/dev/null"}, Options{})
	if res.Skipped != 3 || len(res.Entries) != 1 || len(res.Problems) != 0 {
		t.Errorf("skipped %d, entries %v, problems %v", res.Skipped, paths(res.Entries), res.Problems)
	}
}

func TestPipeTakingAFilesPlaceDoesNotHang(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "a")
	write(t, p, "x")
	setHook(t, &beforeRead, p, func() {
		must(t, os.Remove(p))
		must(t, syscall.Mkfifo(p, 0o600))
	})
	res := Scan([]string{d}, Options{})
	if len(res.Problems) != 1 || res.Problems[0].Error != "replaced during the scan" {
		t.Errorf("problems %v", res.Problems)
	}
}

func TestUnreadableIsNeverClean(t *testing.T) {
	skipIfRoot(t)
	d := t.TempDir()
	file, sub := filepath.Join(d, "file"), filepath.Join(d, "sub")
	write(t, file, "x")
	must(t, os.Mkdir(sub, 0o755))
	write(t, filepath.Join(sub, "inner"), "x")
	b := snapshot(d)
	must(t, os.Chmod(file, 0))
	must(t, os.Chmod(sub, 0))
	t.Cleanup(func() { os.Chmod(sub, 0o755) })

	r := check(b)
	if r.Status != Failed || len(r.Errors) != 2 {
		t.Fatalf("status %q, errors %v", r.Status, r.Errors)
	}
	if len(r.Removed) != 0 {
		t.Errorf("unseen reported as removed: %v", paths(r.Removed))
	}
	if len(r.Changed) != 2 { // the chmods themselves still show
		t.Errorf("changed %+v", r.Changed)
	}

	// Unreadable when the baseline was made: not "clean" or "added" later.
	b = snapshot(d)
	if r := check(b); r.Status != Failed {
		t.Errorf("status %q", r.Status)
	}
	must(t, os.Chmod(file, 0o644))
	must(t, os.Chmod(sub, 0o755))
	r = check(b)
	if r.Status != Failed || len(r.Errors) != 2 || len(r.Added) != 0 {
		t.Errorf("status %q, errors %v, added %v", r.Status, r.Errors, paths(r.Added))
	}
}

func TestVanishingIsReported(t *testing.T) {
	for _, dir := range []bool{false, true} {
		d := t.TempDir()
		p := filepath.Join(d, "a")
		if dir {
			must(t, os.Mkdir(p, 0o755))
		} else {
			write(t, p, "x")
		}
		b := snapshot(d)
		setHook(t, &beforeRead, p, func() { os.Remove(p) })
		r := check(b)
		if r.Status != Failed || len(r.Errors) != 1 || r.Errors[0].Error != "vanished during the scan" || len(r.Removed) != 0 {
			t.Errorf("dir=%v: %+v", dir, r)
		}
	}
}

func TestChangingWhileReadIsReported(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "a")
	write(t, p, "x")
	b := snapshot(d)
	setHook(t, &beforeHash, p, func() { write(t, p, "longer") })
	r := check(b)
	if r.Status != Failed || len(r.Errors) != 1 || r.Errors[0].Error != "changed while being read" {
		t.Errorf("%+v", r)
	}
}

func TestMissingRootIsRemoved(t *testing.T) {
	d := filepath.Join(t.TempDir(), "root")
	must(t, os.Mkdir(d, 0o755))
	write(t, filepath.Join(d, "a"), "x")
	b := snapshot(d)
	must(t, os.RemoveAll(d))
	if r := check(b); r.Status != Changed || len(r.Removed) != 2 {
		t.Errorf("%+v", r)
	}
}

func TestBigFilesAreStreamed(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "big")
	write(t, p, "")
	must(t, os.Truncate(p, 256<<20)) // sparse: takes no disk space

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	res := Scan([]string{p}, Options{})
	runtime.ReadMemStats(&after)
	if len(res.Entries) != 1 || res.Entries[0].Size != 256<<20 || res.Entries[0].SHA256 == "" {
		t.Fatalf("%+v %v", res.Entries, res.Problems)
	}
	if used := after.TotalAlloc - before.TotalAlloc; used > 4<<20 {
		t.Errorf("allocated %d bytes for a 256 MiB file", used)
	}
}

func TestSaveModeAtomicAndVersion(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	d := t.TempDir()
	file := filepath.Join(d, "base.json")
	b := snapshot(t.TempDir())
	must(t, Save(file, b))
	first, err := os.Stat(file)
	must(t, err)
	must(t, os.Chmod(file, 0o666))
	must(t, Save(file, b))
	second, err := os.Stat(file)
	must(t, err)
	if second.Mode().Perm() != 0o600 || first.Mode().Perm() != 0o600 {
		t.Errorf("modes %v %v", first.Mode(), second.Mode())
	}
	if os.SameFile(first, second) {
		t.Error("written in place, not renamed over")
	}
	if names, _ := os.ReadDir(d); len(names) != 1 {
		t.Errorf("left behind: %v", names)
	}
	data, err := os.ReadFile(file)
	must(t, err)
	if !bytes.Contains(data, []byte(`"version":1,`)) {
		t.Errorf("no version: %s", data)
	}
	got, err := Load(file)
	must(t, err)
	if !slices.Equal(got.Entries, b.Entries) || !slices.Equal(got.Roots, b.Roots) {
		t.Errorf("round trip: %+v", got)
	}
}

func TestFailedSaveKeepsOldBaseline(t *testing.T) {
	skipIfRoot(t)
	d := t.TempDir()
	file := filepath.Join(d, "base.json")
	must(t, Save(file, snapshot(t.TempDir())))
	before, err := os.ReadFile(file)
	must(t, err)
	must(t, os.Chmod(d, 0o500))
	defer os.Chmod(d, 0o700)
	if Save(file, snapshot(t.TempDir())) == nil {
		t.Fatal("save into a read-only directory succeeded")
	}
	after, err := os.ReadFile(file)
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Error("old baseline damaged")
	}
}

func TestSaveWillNotReplaceAnotherFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "notes.txt")
	write(t, p, "important")
	if Save(p, snapshot(t.TempDir())) == nil {
		t.Fatal("replaced a file that is not a baseline")
	}
	if data, _ := os.ReadFile(p); string(data) != "important" {
		t.Errorf("content now %q", data)
	}
}

func TestLoadRefusesCorrupt(t *testing.T) {
	d, root := t.TempDir(), t.TempDir()
	write(t, filepath.Join(root, "a"), "x")
	file := filepath.Join(d, "base.json")
	must(t, Save(file, snapshot(root)))
	good, err := os.ReadFile(file)
	must(t, err)

	cases := map[string][]byte{
		"empty":        {},
		"truncated":    good[:len(good)/2],
		"no newline":   good[:len(good)-1],
		"trailing":     append(slices.Clone(good), "{}"...),
		"flipped hash": bytes.Replace(good, []byte(`"sha256":"2d`), []byte(`"sha256":"3d`), 1),
		"new version":  bytes.Replace(good, []byte(`"version":1`), []byte(`"version":2`), 1),
		"other json":   []byte("{\"a\":1}\n"),
		"not json":     []byte("hello\n"),
	}
	for name, data := range cases {
		if bytes.Equal(data, good) {
			t.Fatalf("%s: case did not change the file", name)
		}
		write(t, file, string(data))
		if _, err := Load(file); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Valid checksum, impossible contents.
	for name, spoil := range map[string]func(*Baseline){
		"no roots":      func(b *Baseline) { b.Roots = nil },
		"relative root": func(b *Baseline) { b.Roots = []string{"x"} },
		"outside root":  func(b *Baseline) { b.Entries[0].Path = "/elsewhere" },
		"bad type":      func(b *Baseline) { b.Entries[0].Type = "socket" },
		"duplicate":     func(b *Baseline) { b.Entries = append(b.Entries, b.Entries[0]) },
		"bad pattern":   func(b *Baseline) { b.Exclude = []string{"["} },
	} {
		b := snapshot(root)
		spoil(b)
		must(t, os.Remove(file))
		must(t, Save(file, b))
		if _, err := Load(file); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	pipe := filepath.Join(d, "pipe")
	must(t, syscall.Mkfifo(pipe, 0o600))
	if _, err := Load(pipe); err == nil {
		t.Error("pipe accepted")
	}
}

func TestOddNamesSurviveJSON(t *testing.T) {
	d := t.TempDir()
	names := []string{"bad\xff", "bad\xfe", "esc\x1b[31m", "c1\u009b", "bidi\u202e", "tag\U000E0001", "new\nline", `quote"\`}
	for _, n := range names {
		write(t, filepath.Join(d, n), n)
	}
	file := filepath.Join(t.TempDir(), "base.json")
	must(t, Save(file, snapshot(d)))
	raw, err := os.ReadFile(file)
	must(t, err)
	for _, r := range strings.TrimSuffix(string(raw), "\n") {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) || r == 0x202e || r == 0xE0001 {
			t.Fatalf("raw %U in the baseline", r)
		}
	}
	b, err := Load(file)
	must(t, err)
	if r := check(b); r.Status != Clean || len(b.Entries) != len(names)+1 {
		t.Errorf("round trip changed names: %+v", r)
	}
}

func TestSafeJSONKeepsValues(t *testing.T) {
	want := "a\x7f\u009b\u202e\U000E0001é"
	data, err := json.Marshal(want)
	must(t, err)
	var got string
	must(t, json.Unmarshal(SafeJSON(data), &got))
	if got != want {
		t.Errorf("got %q", got)
	}
}
