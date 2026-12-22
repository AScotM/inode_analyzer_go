# Changelog

## 6.0.0 — Lunar Edition

- Add a restrained lunar terminal theme and responsive standalone HTML export.
- Add filesystem inode and block utilization bars, automatic color detection,
  NO_COLOR support and ASCII mode.
- Preserve detailed scan reports, exports, filters, state loading and comparison.
- Improve top-N ranking performance with bounded sorted insertion.
- Validate duplicate candidates using opened file-descriptor identity,
  timestamps and size; reject changed candidates and avoid blocking on FIFOs.
- Separate missing symlink targets from other resolution errors.
- Resolve explicitly selected scan roots and recheck queued directories.
- Distinguish followed symlink paths and correct physical allocation labels.
- Report read/stat errors as completed with errors, sanitize terminal paths,
  and avoid duplicated report sections.
- Validate filename globs, numeric bounds, and color mode; load the diff
  baseline before writing any new snapshots.
- Add Go module, README and 14 offline regression tests.
