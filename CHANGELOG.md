# Changelog

All notable changes to `vaultseam` are documented here. This project follows semantic versioning.

## [1.0.0] - 2026-12-29

### Added

- Manifest schema `vaultseam/manifest/v1`: sorted POSIX-path entries for files, directories and symlinks with type, mode, size, SHA-256 hash and optional `mtime_ns`. Symlinks are hashed by target and never followed.
- Canonical JSON serializer (sorted keys, compact separators, UTF-8, integers only, no NaN/Infinity) used as the MAC input with the domain prefix `vaultseam-manifest-v1`.
- HMAC-SHA256 manifest authentication with two key modes: PBKDF2-HMAC-SHA256 passphrase keys (600,000 iterations default, random 16-byte salt, minimum 8-character passphrase, passphrase only via environment, stdin or interactive prompt) and 32-byte random key files (`keygen`).
- `seal` with exclude globs, optional mtime recording and optional directory entries; `verify` in `full` (hash every file) or `quick` (existence, type and size) modes with `missing`, `changed`, `extra`, `type` and `unreadable` issues.
- `diff` between two manifests (added, removed, changed fields), `inspect` summary without salt or secrets, `keygen`, text and JSON output.
- Exit codes: 0 clean, 1 differences, 2 usage/seal error, 3 invalid manifest, schema mismatch or MAC failure.
- Composite GitHub Action, CI workflow (Linux 3.11-3.14, Windows 3.12), synthetic example backup tree and README research notes.

### Quality

- Automated tests for canonical JSON, key derivation, key files, MAC sealing and tamper detection, structure validation, entry building, exclusions, tree verification, manifest diffing, inspection and CLI flows.
- Runtime dependency: Python 3.11+ standard library only.
- MIT license.
