package fim

import (
	"slices"
	"strconv"
	"strings"
)

// Status of a report, matching exit codes 0, 1 and 2.
const (
	Clean   = "clean"
	Changed = "changed"
	Failed  = "error"
)

// Change is one field that differs.
type Change struct {
	Field string `json:"field"`
	Old   string `json:"old"`
	New   string `json:"new"`
}

// ChangedEntry is a path present in both scans with differences.
type ChangedEntry struct {
	Path       string   `json:"path"`
	PathBase64 string   `json:"path_base64,omitempty"`
	Changes    []Change `json:"changes"`
}

// Report is the result of a check, and the --json format. Lists are sorted by
// path and are never null.
type Report struct {
	Version int            `json:"version"`
	Status  string         `json:"status"`
	Added   []Entry        `json:"added"`
	Removed []Entry        `json:"removed"`
	Changed []ChangedEntry `json:"changed"`
	Errors  []Problem      `json:"errors"`
	Skipped int            `json:"skipped"`
}

// ReportVersion is bumped if a field is renamed, removed or changes meaning.
const ReportVersion = 1

func hidden(p string, problems []Problem) bool {
	return slices.ContainsFunc(problems, func(x Problem) bool { return Within(p, x.Path) })
}

// Compare reports how now differs from the baseline. A path that could not be
// read is an error, never "removed", "added" or silently unchanged.
func Compare(b *Baseline, now Result) Report {
	r := Report{
		Version: ReportVersion,
		Added:   []Entry{},
		Removed: []Entry{},
		Changed: []ChangedEntry{},
		Errors:  append([]Problem{}, now.Problems...),
		Skipped: now.Skipped,
	}
	old := make(map[string]Entry, len(b.Entries))
	for _, e := range b.Entries {
		old[e.Path] = e
	}
	present := make(map[string]bool, len(now.Entries))
	for _, e := range now.Entries {
		present[e.Path] = true
		was, ok := old[e.Path]
		if !ok {
			if !hidden(e.Path, b.Unreadable) {
				r.Added = append(r.Added, e)
			}
			continue
		}
		if c := changes(was, e); len(c) > 0 {
			ce := ChangedEntry{Changes: c}
			ce.Path, ce.PathBase64 = pack(e.Path)
			r.Changed = append(r.Changed, ce)
		}
	}
	for _, e := range b.Entries {
		if !present[e.Path] && !hidden(e.Path, now.Problems) {
			r.Removed = append(r.Removed, e)
		}
	}
	for _, p := range b.Unreadable {
		r.Errors = append(r.Errors, Problem{p.Path, "not read when the baseline was made (" + p.Error + "); make a new baseline"})
	}
	byPath := func(a, b Entry) int { return strings.Compare(a.Path, b.Path) }
	slices.SortFunc(r.Added, byPath)
	slices.SortFunc(r.Removed, byPath)
	slices.SortStableFunc(r.Errors, func(a, b Problem) int { return strings.Compare(a.Path, b.Path) })

	switch {
	case len(r.Errors) > 0:
		r.Status = Failed
	case len(r.Added)+len(r.Removed)+len(r.Changed) > 0:
		r.Status = Changed
	default:
		r.Status = Clean
	}
	return r
}

func changes(a, b Entry) []Change {
	var out []Change
	add := func(field, old, new string) {
		if old != new {
			// Names that are not UTF-8 are quoted so JSON keeps them apart.
			if field == "target" {
				old, new = printable(old), printable(new)
			}
			out = append(out, Change{field, old, new})
		}
	}
	add("type", a.Type, b.Type)
	if a.SHA256 != "" && b.SHA256 != "" {
		add("sha256", a.SHA256, b.SHA256)
	}
	add("size", strconv.FormatInt(a.Size, 10), strconv.FormatInt(b.Size, 10))
	add("target", a.Target, b.Target)
	add("mode", a.Mode, b.Mode)
	add("uid", strconv.FormatUint(uint64(a.UID), 10), strconv.FormatUint(uint64(b.UID), 10))
	add("gid", strconv.FormatUint(uint64(a.GID), 10), strconv.FormatUint(uint64(b.GID), 10))
	add("mtime", a.MTime, b.MTime)
	return out
}

func printable(s string) string {
	if t, raw := pack(s); raw == "" {
		return t
	}
	return strconv.Quote(s)
}
