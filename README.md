# file-integrity-monitor

Baseline and verify file hashes, alert on change.

**Language:** Go · **Interface:** CLI only · **Status:** planned

## MVP (v0.1)
- Baseline a path set (SHA-256, mode, owner, mtime)
- Check and diff: added / removed / changed
- Exit codes for cron, JSON output

## Rules
- Small, single-purpose, works end to end before it grows.
- Tests for the core logic. No telemetry.
- Use only on systems you own or are authorized to test.
