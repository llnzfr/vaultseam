# vaultseam

![vaultseam banner](assets/banner.svg)

[![CI](https://github.com/llnzfr/vaultseam/actions/workflows/ci.yml/badge.svg)](https://github.com/llnzfr/vaultseam/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab)
![stdlib only](https://img.shields.io/badge/dependencies-none-2f855a)
![License MIT](https://img.shields.io/badge/license-MIT-f59e0b)

**Offline backup integrity manifests: SHA-256 per file, canonical JSON, HMAC-SHA256 seal, full and quick verification.**

`vaultseam` seals a directory tree into a small JSON manifest that records every file, directory and symlink with its SHA-256 hash, then verifies the tree later against that manifest. The manifest is authenticated with HMAC-SHA256 (passphrase via PBKDF2 or a raw key file), so changes to the backup **or** to the manifest are detected. Python 3.11+ standard library only. No network, no telemetry, no backup format of its own.

```
backup tree ──▶ seal ──▶ manifest.json (canonical JSON + HMAC-SHA256) ──▶ keep separate from the backup
                   │
backup tree ──▶ verify ──▶ MAC check ──▶ missing | changed | extra | type | unreadable ──▶ exit 0 / 1 / 2 / 3
```

## Why this exists

- The CISA/MS-ISAC *StopRansomware Guide* says it is critical to keep **offline, encrypted backups** and to **regularly test backups**, because many ransomware variants search for and delete any accessible backups. A backup that is never verified is a hope, not a recovery plan.
- `restic check --read-data` re-reads repository data and verifies stored hashes, and `--read-data-subset` spreads that cost across runs. That works inside a restic repository; plain directory copies, NAS syncs, rsync targets, object-storage exports and VM file backups have no such check unless you add one.
- Checksums stored next to the data only catch accidental corruption: an attacker who can rewrite a backup file can usually rewrite a plain `sha256sum` list too. A keyed manifest kept off the backup medium raises that bar.

**Scope limit:** integrity and authenticity of directory trees. vaultseam does not encrypt data, does not copy or deduplicate it, and cannot protect a key that is stored on the same compromised host as the backup.

## Quick start

```console
$ python -m pip install .
$ export VAULTSEAM_PASSPHRASE='correct horse battery staple'   # or use --key-file
$ vaultseam seal backup/ --manifest /offline/backup.manifest.json
sealed 5 entries (3 files, 2 dirs, 0 symlinks, 413 bytes) with key id 4c65040d06c3859b -> /offline/backup.manifest.json

$ vaultseam verify backup/ --manifest /offline/backup.manifest.json
vaultseam 1.0.0 (llnzfr)
verify: OK · mode full · 5 entries checked (3 files) · 0 issue(s)
backup tree matches the sealed manifest

$ vaultseam inspect /offline/backup.manifest.json
vaultseam 1.0.0 (llnzfr)
schema: vaultseam/manifest/v1 · tool 1.0.0 · watermark llnzfr
key: kdf pbkdf2-sha256 · id 4c65040d06c3859b · iterations 600000
entries: 5 (3 files, 2 dirs, 0 symlinks) · 413 file bytes
mac: present (verification needs the key)
```

After a file changes in the backup:

```console
$ vaultseam verify backup/ --manifest /offline/backup.manifest.json; echo "exit=$?"
vaultseam 1.0.0 (llnzfr)
verify: FAILED · mode full · 5 entries checked (3 files) · 1 issue(s)
  CHANGED    notes.md  (size differs: expected 182, found 188)
exit=1
```

Wrong passphrase or a modified manifest:

```console
$ vaultseam verify backup/ --manifest /offline/backup.manifest.json
vaultseam: error: MAC verification failed: wrong key or modified manifest
$ echo $?
3
```

Comparing two manifests (for example yesterday's and today's backup):

```console
$ vaultseam diff /offline/backup.manifest.json /offline/backup2.manifest.json; echo "exit=$?"
vaultseam 1.0.0 (llnzfr)
diff: different · +1 added · -0 removed · ~0 changed
  ADDED    new.txt
exit=1
```

Run from a checkout without installing:

```console
$ PYTHONPATH=src python -m vaultseam seal examples/backup_tree --manifest backup.manifest.json
```

The numbers above come from sealing a copy of [`examples/backup_tree`](examples/backup_tree) with the demo passphrase shown; your salt and key id will differ.

## Manifest format

```json
{
  "schema": "vaultseam/manifest/v1",
  "watermark": "llnzfr",
  "tool_version": "1.0.0",
  "key": {
    "kdf": "pbkdf2-sha256",
    "salt": "6soGDCkdhfDWVlFcffqvXA==",
    "iterations": 600000,
    "id": "4c65040d06c3859b"
  },
  "generated_with": "vaultseam seal",
  "entries": [
    {"path": "data", "type": "dir", "sha256": "ce5b…6ec", "mode": 511},
    {"path": "data/config.json", "type": "file", "size": 74, "sha256": "86ea…882", "mode": 438}
  ],
  "mac": "hmac-sha256:…"
}
```

- `entries` are sorted by POSIX path relative to the root. Types: `file` (with `size` and `sha256`), `dir` (fixed domain hash) and `symlink` (`sha256` of the link target, never followed).
- `mode` is recorded for information only and is not compared during verify (restores across filesystems and operating systems change permission bits).
- `mtime_ns` is recorded only with `--include-mtime` and is never verified (copies and restores change it).
- **Canonical MAC input:** `b"vaultseam-manifest-v1\n"` + canonical JSON of the manifest without `mac` (UTF-8, keys sorted, no whitespace, integers only, no floats or NaN). Reordering keys in the file does not break the MAC; changing any value does.
- The MAC is `hmac-sha256:<hex>` computed with HMAC-SHA256 over that input.

## Keys

Two key modes, selected when sealing:

| Mode | How | Notes |
| --- | --- | --- |
| `pbkdf2-sha256` (default) | Passphrase of 8+ characters | Random 16-byte salt per manifest, 600,000 PBKDF2-HMAC-SHA256 iterations by default (`--iterations`, 50,000-5,000,000). The manifest stores salt, iterations and a 16-hex key id, never the passphrase or key. |
| `keyfile` | 32+ random bytes from `vaultseam keygen --out backup.key` | Recommended for offline backups. The manifest stores only `kdf` and key id. The key file must be available for seal and verify. |

Passphrases are never accepted as command-line arguments (they would land in shell history and process lists). Use `VAULTSEAM_PASSPHRASE`, `--passphrase-env NAME`, `--passphrase-stdin` (first line of stdin for scripts), or an interactive prompt when stdin is a terminal.

**Keep the manifest and the key off the backup medium.** If an attacker can rewrite the backup and the manifest but not the key, `verify` fails with exit 3. If the key is on the same share, the seal proves nothing.

## What verify checks

| Mode | Checks | Cost |
| --- | --- | --- |
| `full` (default) | MAC, existence, type, size and SHA-256 of every file, symlink target hash, extra paths | Reads every byte of the backup |
| `quick` | MAC, existence, type, size, extra paths (no file reads) | `stat` only; catches missing files, truncation, growth, swaps |

Issue kinds: `missing` (in manifest, absent on disk), `changed` (size or SHA-256 differs; symlink target differs), `extra` (on disk but not in the manifest), `type` (file/dir/symlink swapped) and `unreadable`. Extra directories are only compared when the manifest records directory entries (default; `--no-dirs` disables).

Typical ransomware damage shows up as `changed` or `missing`; a deleted or truncated backup shows up as `missing`; files added by an attacker show up as `extra`; a tampered manifest or wrong key gives exit 3 before any file is read. `quick` mode misses same-size in-place edits by design; run `full` before trusting a restore.

## Commands

```text
vaultseam seal ROOT --manifest FILE [--exclude GLOB]... [--include-mtime] [--no-dirs]
               [--key-file FILE | --passphrase-env NAME | --passphrase-stdin] [--iterations N]
vaultseam verify ROOT --manifest FILE [--mode full|quick] [--exclude GLOB]...
               [--format text|json] [--out FILE]
               [--key-file FILE | --passphrase-env NAME | --passphrase-stdin]
vaultseam diff OLD NEW [--format text|json] [--out FILE]
vaultseam inspect MANIFEST [--format text|json] [--out FILE]
vaultseam keygen --out FILE [--force]
```

- Excludes use glob patterns against relative paths or basenames; `dir/**` excludes the directory and everything under it. Pass the same `--exclude` values to `seal` and `verify` when the backup root contains files you do not track.
- `diff` compares paths, types, sizes and SHA-256 values; it does not need a key and never verifies MACs. Use `verify` for authenticity.
- `inspect` shows schema, key id, KDF parameters, entry counts, file bytes and whether a MAC is present. It never prints the salt.
- `--format json` output carries `tool`, `version`, `watermark` (`llnzfr`) and the command result.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Clean: manifest sealed, tree matches, manifests identical, or inspect succeeded |
| 1 | Differences: `verify` found issues or `diff` found changes |
| 2 | Usage or seal error: bad arguments, missing root, missing/short passphrase, invalid iterations, unreadable or invalid key file |
| 3 | Manifest rejected: missing file, invalid JSON, schema/structure mismatch, missing key file option or **MAC verification failed** |

`verify`, `diff` and `inspect` return 3 for any malformed or rejected manifest, so a CI job can tell "backup changed" (1) from "manifest cannot be trusted" (3).

## Use in CI or after a restore

```yaml
name: Backup integrity

on:
  schedule:
    - cron: "0 3 * * 0"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: python -m pip install .
      - name: Write key file from secret
        run: printf '%s' "$BACKUP_KEY" > backup.key
        env:
          BACKUP_KEY: ${{ secrets.BACKUP_KEY }}
      - name: Seal the weekly copy
        run: vaultseam seal backup/ --manifest backup.manifest.json --key-file backup.key
      - name: Verify in full mode
        run: vaultseam verify backup/ --manifest backup.manifest.json --key-file backup.key --format json --out verify.json
      - name: Show summary
        if: always()
        run: vaultseam inspect backup.manifest.json >> "$GITHUB_STEP_SUMMARY" || true
```

A composite action is in [`action.yml`](action.yml). Repository CI runs the suite on Linux (Python 3.11-3.14) and Windows (3.12).

A restore checklist that fits the tool:

1. Restore the files to an isolated host.
2. Verify the manifest MAC (`inspect`, then `verify --mode quick`) with the key from offline storage.
3. Run `verify --mode full` before opening any restored file.
4. If verify fails, do not restore over production; keep the evidence and restore from an earlier sealed copy.

## Use as a library

```python
from vaultseam.manifest import build_manifest, generate_key_file, load_key_file
from vaultseam.verify import verify_with_key

key = load_key_file("backup.key")
manifest, stats = build_manifest("backup/", key, {"kdf": "keyfile"}, excludes=["*.tmp"])
result = verify_with_key(manifest, "backup/", key, mode="full")
print(stats["files"], result.ok, result.issues)
```

Modules: `canonical` (canonical JSON), `manifest` (keys, MAC, entry building, manifest load/save), `verify` (tree verification, manifest diff, inspect), `globs` (exclude matching), `cli`.

## Limits and safety

- Not encryption. Data in the backup tree is stored exactly as it is. Pair vaultseam with an encrypted backup tool or encrypted medium.
- Not a backup tool. No copying, scheduling, deduplication, versioning or restore. It verifies a directory tree you already have.
- One manifest covers one root directory. Files modified outside the root, alternate data streams, xattrs, ACLs, owners and hard-link relationships are not recorded. Hard links are hashed as separate files; special files (FIFOs, sockets, devices) make `seal` fail with an explicit error.
- `mode` and `mtime_ns` are informational and not verified. On case-insensitive filesystems (default on Windows and macOS) a rename that only changes letter case can go unnoticed.
- Unicode paths are stored as-is (UTF-8 JSON, no normalization); exotic path encodings may not round-trip across operating systems.
- Integrity of the backup tree depends on the key. PBKDF2 with 600,000 iterations slows guessing but a weak passphrase is still weak; prefer a 32-byte `keygen` key stored offline. There is no key rotation command in v1.0.0: re-seal with a new key.
- Offline by design: no network, no telemetry, no update check. The manifest and reports reveal file names, sizes and hashes; store them with the same care as the backup.
- A clean `verify` means the tree matches a manifest sealed with your key at some point in time. It does not prove the data was free of malware or logically correct when it was sealed.

## Development

```console
$ PYTHONPATH=src python -m unittest discover -s tests -v
```

The suite has 89 tests (two symlink tests skip on Windows without symlink privilege): canonical JSON rules, PBKDF2 validation, key files, MAC sealing and tamper detection on every field, structure validation, sorted entries, excludes, mtime and no-dirs options, symlink hashing, full/quick tree verification (changed, missing, extra, type swaps, wrong key, tampered manifest), diffing, inspection, and CLI flows and exit codes for every command.

## Research notes

Checked while designing v1.0.0 (2026-12-29, real clock-checked research window 18:24:44-18:50:01 UTC):

- CISA and MS-ISAC, *StopRansomware Guide*, <https://www.cisa.gov/sites/default/files/publications/CISA_MS-ISAC_Ransomware%20Guide_S508C.pdf>: maintain offline, encrypted backups of data and regularly test backups; many ransomware variants attempt to find and delete accessible backups.
- restic documentation, *Working with repositories* (`045_working_with_repos.rst`, <https://restic.readthedocs.io/>): `restic check --read-data` re-reads and verifies all data hashes; `--read-data-subset` verifies a subset per run. This confirms the read-everything vs stat-only split that vaultseam exposes as `--mode full|quick`.
- GitGuardian, *The State of Secrets Sprawl 2026*, <https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/>: 28.65 million new hardcoded secrets in public GitHub commits in 2025 (+34% year over year). Relevant to backups: keys and manifests committed next to the data defeat the purpose of a keyed seal.
- Python standard library documentation: `hashlib.pbkdf2_hmac`, `hmac.compare_digest` and `json` (canonical output produced locally with sorted keys and compact separators).

The sources motivate the seal-and-verify workflow. They are not a claim that sealing a tree prevents ransomware; it makes silent changes visible when you verify.

## Roadmap

- v1.1: parallel hashing with a deterministic result order, progress output on stderr, `--manifest-out` for verify reports, and plural-correct text output.
- v1.2: multi-root manifests (`seal` several roots into one manifest), re-seal with a new key, and a JSON Schema file for `vaultseam/manifest/v1`.
- v1.3: optional tar-stream sealing (`seal --tar archive.tar`) for backups that are stored as archives, and an out-of-band manifest digest command for printing the canonical SHA-256 to compare by phone or paper.
- Later: SHA-512 option and Argon2 only if a stdlib or carefully justified path exists; the default stays stdlib-only.

## Support

If this project saves you time, you can support development at [7owy.fun](https://7owy.fun).

| Asset | Address |
|---|---|
| BTC | `bc1qnj5js9852vjmumhcdaha4mnhc7xts35s72cgwj` |
| ETH | `0x4d294f2d6Aa0561c57BaBF7Bb232F51cC478Ccbe` |
| SOL | `2td52UovFixDkG745QpEkVZaACpBnH1EdDWKej9oihLy` |

Stars, sanitized bug reports and small pull requests help too.

## Links

- Repository: <https://github.com/llnzfr/vaultseam>
- Support: <https://7owy.fun>
- License: MIT, see [LICENSE](LICENSE)
- Changes: [CHANGELOG.md](CHANGELOG.md)
