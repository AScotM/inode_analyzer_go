# Inode Analyzer — Lunar Edition

A Linux filesystem observatory written in Go. It inventories paths and
regular-file inodes, estimates logical and allocated space, and detects
permission anomalies and duplicate file content.

**Version 6.0.0 · Go 1.27 · GPLv3 · standard library only**

## Lunar terminal and HTML reports

The new terminal report uses restrained lunar gold headings, muted separators,
cool blue capacity bars and explicit scan status. It works with ordinary Linux
terminals and has plain-text and ASCII decoration modes.

The standalone HTML export has a flat dark layout, responsive overview cards,
readable tables and the same gold/blue palette. It is self-contained; no
framework, JavaScript, external font, CDN, or running HTTP server is needed.

## Build and run

```bash
go build -o inode-analyzer .
./inode-analyzer --version
./inode-analyzer --path /var --one-file-system --top 15
```

The original single-file invocation remains supported:

```bash
go run main.go --path /var --top 10
```

Use a normal account unless additional visibility is necessary. Scanning is
read-only; explicitly requested report exports write to the specified paths.

## Examples

```bash
# Basic scan and permission audit
./inode-analyzer --path /var --one-file-system --audit --top 15

# Duplicate content through SHA-256
./inode-analyzer --path ./data --duplicates

# Scope and filters
./inode-analyzer --path /var --max-depth 3 --exclude '*.tmp,cache'
./inode-analyzer --path ./data --extension log --min-size 1024
./inode-analyzer --path ./data --name '*.log' --age 30

# Generate a standalone HTML report, JSON snapshot, CSV and XML
./inode-analyzer --path ./data --html report.html --json report.json
./inode-analyzer --path ./data --csv report.csv --xml report.xml

# Snapshot comparisons and reload
./inode-analyzer --path ./data --save-state baseline.json
./inode-analyzer --path ./data --diff baseline.json --save-state latest.json
./inode-analyzer --load-state baseline.json

# Plain terminal output
./inode-analyzer --path ./data --color never --ascii --no-progress
./inode-analyzer --path ./data --color always | less -R
```

## Options

| Option | Description |
|---|---|
| `--path` | Scan root (default current directory; resolved to an absolute path) |
| `--threads` | Regular-file workers (default logical CPU count, 1–1024) |
| `--samples` | Number of retained entries per ranking (default 20) |
| `--top` | Terminal row limit (0 means all retained rows) |
| `--max-depth` | Maximum path depth (0 unlimited) |
| `--exclude` | Comma-separated filename or path glob patterns |
| `--one-file-system` | Restrict traversal to the root's device |
| `--follow` | Follow symbolic links (off by default) |
| `--duplicates` | Group matching nonempty regular-file content by SHA-256 |
| `--audit`, `--audit-limit` | Permission/filename findings and retention limit |
| `--name`, `--regex` | Filename glob or path regular expression |
| `--extension` | Case-insensitive regular-file extension filter |
| `--min-size`, `--max-size` | Size limits in bytes (0 disables each limit) |
| `--age` | Include regular files modified within this many days |
| `--json`, `--csv`, `--xml`, `--html` | Export to specified file |
| `--save-state`, `--load-state`, `--diff` | JSON snapshots and comparisons |
| `--color` | auto, always or never; default auto |
| `--ascii` | ASCII report decorations |
| `--quiet`, `--no-progress` | Suppress status/warnings or progress |
| `--mount`, `--deep` | Retained compatibility flags; mount/detailed metrics are collected by default |
| `--version` | Print tool version |

Color auto-detection respects nonterminal stdout, NO_COLOR and TERM=dumb.
The terminal does not interpret control characters from filenames or paths.
Export formats retain their own escaping and are unaffected by ANSI colors.

## Interpreting the results

- **Regular files** count in-scope observed paths; **unique regular inodes**
  count distinct device/inode pairs. The historical JSON key
  `hardlink_aliases` is the count of additional regular paths to already
  counted inodes. When following symlinks, it can also include followed
  regular-file link paths. The new `followed_file_links` field identifies how
  many such paths were included overall.
- **Logical bytes** include each counted path. **Unique logical bytes** count
  each distinct regular inode once. **Physical bytes** estimate allocated
  bytes from st_blocks × 512 once per unique regular inode. Reflinks,
  compression, shared extents, filesystem metadata and snapshots can affect
  actual storage usage.
- **Filesystem capacity** is the root filesystem's statfs view, not a sum
  of all traversed directories or mounted filesystems. Inode and block
  capacity may be unavailable, in which case reports use N/A for utilization.
- **Duplicate redundancy** is a logical estimate, not guaranteed reclaimable
  disk space. Hashing uses one path per observed inode and does not delete files.
- **Broken symlinks** have missing paths; other target resolution errors are
  separately reported as unresolved. Following links can scan outside the
  root directory; use only on trusted trees. Device-boundary restriction is
  not a security sandbox and does not necessarily exclude same-device bind
  mounts. Live path checks reduce accidental races, but this is not a
  race-free forensic acquisition system for hostile or rapidly changing trees.
- The scanner reports permission and stat errors and produces a partial
  report where possible. Optional path filters apply to regular-file
  statistics; directory and link counts describe the traversal itself.

Exit codes: 0 completed without recorded errors; 1 fatal error; 2 invalid
options; 3 completed with recorded errors; 130 interrupted.

JSON maintains the prior fields with additive availability and metadata
indicators. The new release reads legacy JSON snapshots. CSV and XML retain
their metric-oriented structure with additional metrics. Exported reports
may contain local filenames, mount sources and ownership information;
review them before sharing publicly.

## Source and verification

- `main.go`: filesystem traversal, accounting, hashing, exports, CLI and theme.
- `main_test.go`: 14 offline fixture-based regression tests.
- `go.mod`: Go 1.27, no dependencies.
- `LICENSE`: original GPLv3 license.
- `CHANGELOG.md`: release notes.

```bash
gofmt -w main.go main_test.go
go test ./...
go vet ./...
```

Tests cover bounded rankings, hard links, duplicate groups, symlinks, hashing
replacements and FIFOs, depth, capacity, terminal decoration, escaped HTML,
export round-trips and cancellation. The Go compiler is unavailable in the
preparation environment; build, gofmt, vet and test execution are pending on
the target Linux host.
