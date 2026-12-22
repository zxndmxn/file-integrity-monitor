package fim

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	formatName = "file-integrity-monitor baseline"
	// Version of the baseline file. Only this one is read.
	Version = 1
	prefix  = `{"format":"` + formatName + `",`
)

// Baseline is a saved scan and the settings needed to repeat it.
type Baseline struct {
	Created    string    `json:"created"`
	Roots      []string  `json:"roots"`
	Exclude    []string  `json:"exclude"`
	Entries    []Entry   `json:"entries"`
	Unreadable []Problem `json:"unreadable"`
}

type envelope struct {
	Format  string          `json:"format"`
	Version int             `json:"version"`
	SHA256  string          `json:"sha256"` // of data; catches damage, not tampering
	Data    json.RawMessage `json:"data"`
}

// Save writes the baseline with mode 600. It writes a temporary file beside the
// target and renames it, so the old baseline survives any failure. It will not
// replace a symlink or a file that is not a baseline.
func Save(file string, b *Baseline) (err error) {
	if err := Writable(file); err != nil {
		return err
	}
	b.Created = time.Now().UTC().Format(time.RFC3339)
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	data = SafeJSON(data)
	sum := sha256.Sum256(data)
	head := fmt.Sprintf("%s\"version\":%d,\"sha256\":\"%x\",\"data\":", prefix, Version, sum)
	if size := int64(len(head) + len(data) + len("}\n")); size > maxBaseline {
		return tooLarge(size)
	}

	dir := filepath.Dir(file)
	tmp, err := os.CreateTemp(dir, ".baseline-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if err = tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err = fmt.Fprintf(tmp, "%s%s}\n", head, data); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), file); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func openRegular(file string) (*os.File, error) {
	f, err := os.OpenFile(file, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("not a regular file")
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Writable reports why Save would refuse this file, if it would.
func Writable(file string) error {
	if info, err := os.Lstat(file); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return errors.New("is a symlink; give the path of the baseline itself")
	}
	f, err := openRegular(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	head := make([]byte, len(prefix))
	if _, err := io.ReadFull(f, head); err != nil || string(head) != prefix {
		return errors.New("exists and is not a baseline, so it was not replaced")
	}
	return nil
}

// Load reads a baseline and refuses one that is damaged in any way.
func Load(file string) (*Baseline, error) {
	f, err := openRegular(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	corrupt := func(why string) (*Baseline, error) { return nil, fmt.Errorf("corrupt baseline: %s", why) }

	// Look at the header and the size before reading the whole file.
	head := make([]byte, len(prefix))
	if _, err := io.ReadFull(f, head); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return corrupt("wrong layout")
		}
		return nil, err
	}
	if string(head) != prefix {
		return corrupt("wrong layout")
	}
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > maxBaseline {
		return nil, tooLarge(info.Size())
	}
	rest, err := io.ReadAll(io.LimitReader(f, maxBaseline))
	if err != nil {
		return nil, err
	}
	raw := append(head, rest...)

	var env envelope
	if err := strict(raw, &env); err != nil {
		return corrupt("not readable as JSON")
	}
	if !bytes.HasSuffix(raw, []byte("}\n")) || env.Format != formatName {
		return corrupt("wrong layout")
	}
	if env.Version != Version {
		return nil, fmt.Errorf("baseline version %d is not supported (this build reads version %d)", env.Version, Version)
	}
	sum := sha256.Sum256(env.Data)
	if env.SHA256 != hex.EncodeToString(sum[:]) {
		return corrupt("checksum does not match")
	}
	// Nothing may follow the object.
	want := len(prefix) + len(fmt.Sprintf("\"version\":%d,\"sha256\":\"%x\",\"data\":", Version, sum)) + len(env.Data) + len("}\n")
	if len(raw) != want {
		return corrupt("unexpected extra data")
	}
	var b Baseline
	if err := strict(env.Data, &b); err != nil {
		return corrupt("bad contents")
	}
	if err := b.validate(); err != nil {
		return corrupt(err.Error())
	}
	return &b, nil
}

func tooLarge(size int64) error {
	return fmt.Errorf("baseline too large: %d bytes, the limit is %d", size, maxBaseline)
}

var (
	modeForm = regexp.MustCompile(`^[0-7]{4}$`)
	// Not time.Parse: some filesystems hold years with more than four digits.
	mtimeForm = regexp.MustCompile(`^-?\d{4,}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z$`)
)

// wellFormed accepts only the shape entry() writes: symlinks have no mode,
// directories have no mtime.
func wellFormed(e Entry) bool {
	mode := e.Mode == ""
	if e.Type != TypeSymlink {
		mode = modeForm.MatchString(e.Mode)
	}
	mtime := e.MTime == ""
	if e.Type != TypeDir {
		mtime = mtimeForm.MatchString(e.MTime)
	}
	return mode && mtime
}

func absClean(p string) bool { return path.IsAbs(p) && path.Clean(p) == p }

func (b *Baseline) validate() error {
	if len(b.Roots) == 0 {
		return errors.New("no paths")
	}
	for _, r := range b.Roots {
		if !absClean(r) {
			return errors.New("bad root path")
		}
	}
	for _, p := range b.Exclude {
		if CheckPattern(p) != nil {
			return errors.New("bad exclude pattern")
		}
	}
	under := func(p string) bool {
		for _, r := range b.Roots {
			if Within(p, r) {
				return true
			}
		}
		return false
	}
	seen := map[string]bool{}
	for _, e := range b.Entries {
		okType := e.Type == TypeFile || e.Type == TypeDir || e.Type == TypeSymlink
		if !okType || !absClean(e.Path) || !under(e.Path) || seen[e.Path] {
			return errors.New("bad entry")
		}
		if e.SHA256 != "" && (len(e.SHA256) != 64 || strings.Trim(e.SHA256, "0123456789abcdef") != "") {
			return errors.New("bad hash")
		}
		if !wellFormed(e) {
			return errors.New("bad mode or time")
		}
		seen[e.Path] = true
	}
	for _, p := range b.Unreadable {
		if !under(p.Path) {
			return errors.New("bad unreadable path")
		}
	}
	return nil
}

// Within reports whether p is dir or lies below it.
func Within(p, dir string) bool {
	return p == dir || dir == "/" || strings.HasPrefix(p, dir+"/")
}

// maxBaseline is the largest baseline file written or read, roughly a million
// entries. Tests lower it.
var maxBaseline int64 = 256 << 20
