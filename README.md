# file-integrity-monitor

**Snapshot your files. Later, see exactly what moved.**

<img src="docs/hero.svg" width="480" alt="Before and after: one file added, one removed, one changed">

One Linux binary, standard library only, no network and no telemetry.

## Try it

```
$ file-integrity-monitor baseline -b site.baseline /srv/site
recorded 3 entries (0 special files skipped, 0 errors) in site.baseline
$ file-integrity-monitor check -b site.baseline
ADDED (1)
  + /srv/site/upload.php  file  0644  1000:1000  9 bytes
REMOVED (1)
  - /srv/site/style.css  file  0644  1000:1000  7 bytes
CHANGED (1)
  ~ /srv/site/index.html
      sha256  186ea20da38447cf0c59fa62a9dfaea3bdcca431517b83d3a9c00ebc2044e95a
            → 2e5dec02dba44fc28f15a35b7c9db281c0776e30c59247cb6e791a2ea930622d
      mode    0644 → 0600
      mtime   2026-12-22T10:21:28.860984084Z → 2026-12-22T10:21:29.869002803Z
1 added, 1 removed, 1 changed, 0 errors
```

## Install

Linux, Go 1.26.12+:

```
git clone https://github.com/zxndmxn/file-integrity-monitor
cd file-integrity-monitor
CGO_ENABLED=0 go build -trimpath .
install -Dm755 file-integrity-monitor ~/.local/bin/file-integrity-monitor
```

## Use

```
file-integrity-monitor baseline -b FILE [--allow-partial] [--exclude PATTERN]... PATH...
file-integrity-monitor check -b FILE [--json] [--no-color]
file-integrity-monitor --version
```

Exit `0` clean, `1` changes, `2` error. A check that could not see everything is never clean.

## What it cannot do

**Anyone who can edit the baseline can hide changes.** They can rewrite a
recorded hash to match a tampered file and recompute the checksum, which only
catches accidental damage. Mode 600 does not stop root or your own account.
Keep a copy somewhere the monitored machine cannot write, such as read-only
media or another system, and compare against that. The same applies to the
binary.

It only compares two moments. A file changed and put back between checks, with
its old modified time, is not seen.

<details>
<summary><b>Usage rules and exit codes</b></summary>

Flags go before paths. Put `--` before a path that starts with a dash. `check` takes its paths and exclude patterns from the
baseline, so both runs look at the same things. Run `baseline` again to accept
the current state.

If that run cannot read everything and a baseline already exists, the old one is
kept and the exit status is 2. `--allow-partial` replaces it anyway. With no
baseline yet, the partial one is written, and the exit status is still 2.

| Exit | Meaning |
|-----:|---------|
| 0 | clean (for `baseline`: everything was recorded) |
| 1 | changes found |
| 2 | error, including any path that could not be read |

Exit 2 wins over 1: a check that could not see everything is never clean, even
if it also lists changes. With cron, treat any non-zero status as worth a look.

</details>

<details>
<summary><b>What is recorded</b></summary>

| Type | Recorded |
|------|----------|
| file | SHA-256, size, mode, owner and group ids, modified time |
| directory | mode, owner and group ids |
| symlink | target, owner and group ids, modified time |
| socket, pipe, device | nothing: skipped and counted |

- Symlinks are never followed, including a `PATH` that is one. Symlinks in the
  directories above a `PATH` are followed.
- A directory's modified time is left out because it moves whenever something
  inside is added or removed, which is already reported.
- Other filesystems mounted below a `PATH` are scanned too.
- ACLs, extended attributes and hard links are not recorded.
- Files are read in small pieces, so size does not affect memory use. One entry
  per file is held in memory.

</details>

<details>
<summary><b>Exclude patterns</b></summary>

`--exclude` can be repeated. Patterns use shell wildcards (`*`, `?`, `[a-z]`,
and `[!a-z]` or `[^a-z]` for "none of these");
`*` does not cross a `/`, and there is no `**`. Quote them.

| Pattern | Matches against | Example |
|---------|-----------------|---------|
| no `/` | the name, at any depth | `'*.log'` |
| contains `/` | the path below `PATH` | `'var/cache'` |
| starts with `/` | the absolute path | `'/srv/site/tmp'` |

Excluding a directory excludes everything in it. A trailing `/` is ignored.

</details>

<details>
<summary><b>Errors and the baseline file</b></summary>

A file or directory that cannot be read, vanishes, is replaced or changes while
being read is listed under `ERRORS`. What could not be seen is not reported as
removed. An unreadable file still has its mode, owner and time compared. If
something was unreadable when the baseline was made, every check says so until
you make a new baseline.

Only 256 levels below each `PATH` are scanned. A directory with contents past
that is reported as an error, so a deeper tree is never clean.

A file is read no further than one byte past the size it had when opened. One
that keeps growing, or whose reported size is wrong (as under `/proc`), is
reported as changed while being read.

A `PATH` that no longer exists at `check` is reported as removed (exit 1).

### The baseline file

- Mode 600, written to a temporary file and renamed into place, so a failed run
  leaves the old one intact.
- Versioned JSON with a checksum. A damaged, edited-by-accident or unknown
  version file is refused.
- `baseline` will not overwrite a symlink or a file that is not a baseline.
- The size limit is 256 MiB, roughly a million entries.
- The baseline is left out of its own scan.
- It lists your file names and hashes, so treat it as private.

</details>

<details>
<summary><b>JSON output and terminal safety</b></summary>

`check --json` prints one object. Every key is always present except the
`_base64` ones, lists are never `null`, and each list is sorted by path.
`version` changes if a key is renamed, removed or changes meaning. If the check
cannot run at all (bad usage, corrupt baseline), nothing is printed on stdout
and the exit status is 2.

```
{
  "version": 1,
  "status": "changed",
  "added": [],
  "removed": [
    {
      "path": "/srv/site/style.css",
      "type": "file",
      "sha256": "2708d73bf31c36cdfa1aa466551ed101017280fa546caba4473cfef6e92a93b5",
      "size": 7,
      "mode": "0644",
      "uid": 1000,
      "gid": 1000,
      "mtime": "2026-01-02T03:04:05.000000006Z",
      "target": ""
    }
  ],
  "changed": [
    {
      "path": "/srv/site/index.html",
      "changes": [{ "field": "mode", "old": "0644", "new": "0600" }]
    }
  ],
  "errors": [],
  "skipped": 0
}
```

`status` is `clean`, `changed` or `error`. `added` entries have the same shape
as `removed`; `errors` entries are `{"path": ..., "error": ...}`. `field` is one
of `type`, `sha256`, `size`, `target`, `mode`, `uid`, `gid`, `mtime`.

Linux file names need not be valid UTF-8. For one that is not, `path` shows a
replacement character and `path_base64` (or `target_base64`) holds the exact
bytes.

### Terminal safety

Names with control characters, direction overrides or bad bytes are printed
quoted and escaped (`"a\x1b[2J"`), in text, JSON, errors and the baseline
file. Colour is used only on a terminal; `--no-color`, a non-empty `NO_COLOR`
or `TERM=dumb` turns it off. The colors are made for dark terminals; on a light
background, use `--no-color` or set `NO_COLOR`.

</details>

<details>
<summary><b>Build and test</b></summary>

```
go test ./...
go test -race ./...
go vet ./...
```

</details>

---

Use it only on systems you own or are authorized to test.

By [zxndmxn](https://github.com/zxndmxn) · [kamas.dev](https://kamas.dev) · [MIT](LICENSE)
