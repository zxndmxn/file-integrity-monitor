// Package fim records what files look like and compares two recordings.
//
// It is Linux only: it needs file owners and /proc/self/fd.
package fim

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Entry types. Sockets, pipes and devices are never recorded.
const (
	TypeFile    = "file"
	TypeDir     = "dir"
	TypeSymlink = "symlink"
)

// oPath opens a directory only to look names up in it, which needs no read
// permission. The syscall package does not export O_PATH.
const oPath = 0x200000

// maxDepth is how many levels below a root are scanned. Every level costs
// memory for its whole path, so a very deep tree is reported, not followed.
const maxDepth = 256

// Entry is what was recorded about one path.
type Entry struct {
	Path   string // absolute, raw bytes
	Type   string
	SHA256 string // files only; empty if the content could not be read
	Size   int64  // files only
	Mode   string // permission, setuid, setgid and sticky bits in octal; not for symlinks
	UID    uint32
	GID    uint32
	MTime  string // RFC 3339, UTC; not for directories
	Target string // symlinks only, raw bytes
}

// Problem is a path that could not be recorded completely.
type Problem struct {
	Path  string
	Error string
}

// Options controls a scan.
type Options struct {
	Exclude []string
	// SkipDir and SkipName name one file to leave out: the baseline itself.
	// The directory is matched by identity, so any route to it counts.
	SkipDir  os.FileInfo
	SkipName string
}

// Result is one scan. Both slices are sorted by path.
type Result struct {
	Entries  []Entry
	Problems []Problem
	Skipped  int      // sockets, pipes and devices
	Missing  []string // roots that do not exist
}

// beforeRead runs between seeing a file or directory and opening it. Tests use
// it to make things vanish or change at that moment.
var beforeRead = func(path string) {}

// beforeHash runs between opening a file and reading it, for the same reason.
var beforeHash = func(path string) {}

// CheckPattern reports whether an exclude pattern is usable.
func CheckPattern(p string) error {
	if strings.TrimRight(p, "/") == "" {
		return errors.New("empty pattern")
	}
	_, err := path.Match(glob(strings.TrimRight(p, "/")), "")
	return err
}

// glob turns the shell's "[!...]" into the "[^...]" that path.Match reads.
// Without this "!" would be an ordinary member and the pattern would mean the
// opposite.
func glob(p string) string {
	b := []byte(p)
	inClass := false
	for i := 0; i < len(b); i++ {
		switch {
		case b[i] == '\\':
			i++
		case inClass:
			inClass = b[i] != ']'
		case b[i] == '[':
			inClass = true
			if i+1 < len(b) && b[i+1] == '!' {
				b[i+1] = '^'
			}
			if i+1 < len(b) && b[i+1] == '^' {
				i++
			}
		}
	}
	return string(b)
}

// excluded matches a pattern without "/" against the name at any depth, one
// starting with "/" against the absolute path, and any other against the path
// below the root.
func excluded(patterns []string, abs, rel, name string) bool {
	for _, p := range patterns {
		p = glob(strings.TrimRight(p, "/"))
		subject := name
		switch {
		case strings.HasPrefix(p, "/"):
			subject = abs
		case strings.Contains(p, "/"):
			subject = rel
		}
		if ok, _ := path.Match(p, subject); ok {
			return true
		}
	}
	return false
}

type scanner struct {
	opt  Options
	res  Result
	seen map[string]bool // overlapping roots record a path once
}

// Scan records everything under each root. Roots must be absolute and clean.
// Symlinks are recorded and never followed.
func Scan(roots []string, opt Options) Result {
	s := &scanner{opt: opt, seen: map[string]bool{}}
	for _, root := range roots {
		parent, name := path.Dir(root), path.Base(root)
		if root == "/" {
			name = "."
		}
		fd, err := syscall.Open(parent, oPath|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENOTDIR) {
				s.res.Missing = append(s.res.Missing, root)
			} else {
				s.problem(root, err)
			}
			continue
		}
		s.visit(fd, name, root, "", 0)
		syscall.Close(fd)
	}
	slices.SortFunc(s.res.Entries, func(a, b Entry) int { return strings.Compare(a.Path, b.Path) })
	slices.SortStableFunc(s.res.Problems, func(a, b Problem) int { return strings.Compare(a.Path, b.Path) })
	s.res.Problems = slices.Compact(s.res.Problems)
	return s.res
}

func (s *scanner) problem(p string, err error) {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err // the path is kept apart, so it can be escaped when shown
	}
	s.res.Problems = append(s.res.Problems, Problem{p, err.Error()})
}

// gone describes an error for a name that was there a moment ago.
func gone(err error) error {
	switch {
	case errors.Is(err, syscall.ENOENT):
		return errors.New("vanished during the scan")
	case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENOTDIR):
		return errors.New("replaced during the scan")
	}
	return err
}

// visit records name inside the open directory dirfd. Everything is reached
// through that descriptor, so a parent swapped for a symlink mid-scan cannot
// lead the scan somewhere else.
func (s *scanner) visit(dirfd int, name, abs, rel string, depth int) {
	isRoot := depth == 0
	if s.seen[abs] || s.isSkipped(dirfd, name) {
		return
	}
	if !isRoot && excluded(s.opt.Exclude, abs, rel, name) {
		return
	}
	via := fmt.Sprintf("/proc/self/fd/%d/%s", dirfd, name)
	info, err := os.Lstat(via)
	if err != nil {
		if isRoot && errors.Is(err, syscall.ENOENT) {
			s.res.Missing = append(s.res.Missing, abs)
		} else {
			s.problem(abs, gone(err))
		}
		return
	}
	s.seen[abs] = true
	st := info.Sys().(*syscall.Stat_t)

	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFLNK:
		e := entry(abs, TypeSymlink, st)
		e.Mode = ""
		if e.Target, err = os.Readlink(via); err != nil {
			s.problem(abs, gone(err))
			return
		}
		s.res.Entries = append(s.res.Entries, e)
	case syscall.S_IFDIR:
		s.dir(dirfd, name, abs, rel, depth, st)
	case syscall.S_IFREG:
		s.file(dirfd, name, abs, st)
	default:
		s.res.Skipped++
	}
}

func (s *scanner) isSkipped(dirfd int, name string) bool {
	if s.opt.SkipDir == nil || name != s.opt.SkipName {
		return false
	}
	info, err := os.Stat(fmt.Sprintf("/proc/self/fd/%d", dirfd))
	return err == nil && os.SameFile(info, s.opt.SkipDir)
}

func entry(p, typ string, st *syscall.Stat_t) Entry {
	e := Entry{
		Path: p,
		Type: typ,
		Mode: fmt.Sprintf("%04o", st.Mode&0o7777),
		UID:  st.Uid,
		GID:  st.Gid,
	}
	if typ != TypeDir { // a directory's mtime moves whenever its contents do
		e.MTime = time.Unix(int64(st.Mtim.Sec), int64(st.Mtim.Nsec)).UTC().Format(time.RFC3339Nano)
	}
	return e
}

func (s *scanner) dir(dirfd int, name, abs, rel string, depth int, st *syscall.Stat_t) {
	beforeRead(abs)
	fd, err := syscall.Openat(dirfd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		s.res.Entries = append(s.res.Entries, entry(abs, TypeDir, st))
		s.problem(abs, gone(err))
		return
	}
	f := os.NewFile(uintptr(fd), abs)
	defer f.Close()
	var now syscall.Stat_t
	if err := syscall.Fstat(fd, &now); err == nil {
		st = &now
	}
	s.res.Entries = append(s.res.Entries, entry(abs, TypeDir, st))
	names, err := f.Readdirnames(-1)
	if err != nil {
		s.problem(abs, err)
	}
	if depth == maxDepth && len(names) > 0 {
		s.problem(abs, fmt.Errorf("deeper than %d levels, contents not scanned", maxDepth))
		return
	}
	slices.Sort(names)
	for _, n := range names {
		s.visit(fd, n, path.Join(abs, n), path.Join(rel, n), depth+1)
	}
}

func (s *scanner) file(dirfd int, name, abs string, st *syscall.Stat_t) {
	beforeRead(abs)
	e := entry(abs, TypeFile, st)
	e.Size = st.Size
	// O_NONBLOCK: if a pipe has taken the file's place, opening must not hang.
	fd, err := syscall.Openat(dirfd, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		// A file that is still there keeps its metadata, so chmod 000 shows up.
		if !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.ELOOP) {
			s.res.Entries = append(s.res.Entries, e)
		}
		s.problem(abs, gone(err))
		return
	}
	f := os.NewFile(uintptr(fd), abs)
	defer f.Close()

	var before, after syscall.Stat_t
	if err := syscall.Fstat(fd, &before); err != nil {
		s.problem(abs, err)
		return
	}
	if before.Mode&syscall.S_IFMT != syscall.S_IFREG {
		s.problem(abs, errors.New("replaced during the scan"))
		return
	}
	e = entry(abs, TypeFile, &before)
	e.Size = before.Size

	beforeHash(abs)
	h := sha256.New()
	// Never more than one byte past the size seen at the start, so a file that
	// keeps growing cannot hold the scan. The buffer is a fixed size.
	n, err := io.Copy(h, io.LimitReader(f, before.Size+1))
	if err == nil {
		err = syscall.Fstat(fd, &after)
	}
	switch {
	case err != nil:
		s.problem(abs, err)
	case n != before.Size || before.Size != after.Size || before.Mtim != after.Mtim || before.Ctim != after.Ctim:
		e.Size = after.Size
		s.problem(abs, errors.New("changed while being read"))
	default:
		e.SHA256 = hex.EncodeToString(h.Sum(nil))
	}
	s.res.Entries = append(s.res.Entries, e)
}
