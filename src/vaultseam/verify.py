"""Verification, diff and inspection of vaultseam manifests."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
from typing import Iterable

from .globs import path_matches
from .manifest import (
    ManifestError,
    _entry_type,
    hash_file,
    hash_symlink,
    verify_manifest_mac,
)

DIR_HASH = hashlib.sha256(b"vaultseam-dir\n").hexdigest()
TYPE_LABEL = {"file": "file", "dir": "dir", "symlink": "symlink"}


@dataclass
class VerifyResult:
    ok: bool
    mode: str
    entries_checked: int
    files_checked: int
    issues: list[dict] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "mode": self.mode,
            "entries_checked": self.entries_checked,
            "files_checked": self.files_checked,
            "issues": self.issues,
        }


def verify_with_key(manifest: dict, root: str | Path, key: bytes, mode: str = "full", excludes: Iterable[str] = ()) -> VerifyResult:
    """Verify MAC first, then compare the tree at ``root`` against the manifest."""
    if mode not in {"full", "quick"}:
        raise ManifestError(f"unknown verify mode: {mode!r}")
    if not verify_manifest_mac(manifest, key):
        raise ManifestError("MAC verification failed: wrong key or modified manifest")
    return verify_tree(manifest, root, mode=mode, excludes=excludes)


def verify_tree(manifest: dict, root: str | Path, mode: str = "full", excludes: Iterable[str] = ()) -> VerifyResult:
    """Compare a directory tree against manifest entries (no MAC check)."""
    base = Path(root).resolve()
    if not base.is_dir():
        raise ManifestError(f"root is not a directory: {root}")
    entries = manifest["entries"]
    by_path = {entry["path"]: entry for entry in entries}
    issues: list[dict] = []
    files_checked = 0

    for entry in entries:
        rel = entry["path"]
        full = base / Path(*rel.split("/"))
        try:
            info = full.lstat()
        except (FileNotFoundError, NotADirectoryError):
            issues.append({"kind": "missing", "path": rel, "detail": "absent from backup tree"})
            continue
        except OSError as exc:
            issues.append({"kind": "unreadable", "path": rel, "detail": exc.strerror or str(exc)})
            continue
        kind = _entry_type(info.st_mode)
        if kind != entry["type"]:
            issues.append({"kind": "type", "path": rel, "detail": f"expected {entry['type']}, found {kind}"})
            continue
        if kind == "dir":
            continue
        if kind == "symlink":
            try:
                actual = hash_symlink(full)
            except OSError as exc:
                issues.append({"kind": "unreadable", "path": rel, "detail": exc.strerror or str(exc)})
                continue
            if actual != entry["sha256"]:
                issues.append({"kind": "changed", "path": rel, "detail": "symlink target differs"})
            continue
        # Regular file.
        files_checked += 1
        expected_size = entry.get("size")
        if expected_size is not None and info.st_size != expected_size:
            issues.append({"kind": "changed", "path": rel, "detail": f"size differs: expected {expected_size}, found {info.st_size}"})
            continue
        if mode == "quick":
            continue
        try:
            actual = hash_file(full)
        except OSError as exc:
            issues.append({"kind": "unreadable", "path": rel, "detail": exc.strerror or str(exc)})
            continue
        if actual != entry["sha256"]:
            issues.append({"kind": "changed", "path": rel, "detail": "sha256 differs"})

    # Extra paths present on disk but absent from the manifest. Directories are
    # only compared when the manifest records directory entries.
    excludes = tuple(excludes)
    check_dirs = any(entry["type"] == "dir" for entry in entries)
    for current, dirs, files in os.walk(base, followlinks=False):
        current_path = Path(current)
        rel_dir = current_path.relative_to(base).as_posix()
        kept_dirs = []
        for name in sorted(dirs):
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            full = current_path / name
            if path_matches(rel, excludes):
                continue
            if full.is_symlink():
                # os.walk lists symlinked directories under dirs; treat as a path entry.
                if rel not in by_path:
                    issues.append({"kind": "extra", "path": rel, "detail": "present on disk but not in manifest"})
                continue
            kept_dirs.append(name)
            if check_dirs and rel not in by_path:
                issues.append({"kind": "extra", "path": rel, "detail": "present on disk but not in manifest"})
        dirs[:] = kept_dirs
        for name in sorted(files):
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            if path_matches(rel, excludes):
                continue
            if rel not in by_path:
                issues.append({"kind": "extra", "path": rel, "detail": "present on disk but not in manifest"})

    issues.sort(key=lambda item: (item["path"], item["kind"]))
    return VerifyResult(ok=not issues, mode=mode, entries_checked=len(entries), files_checked=files_checked, issues=issues)


def diff_manifests(old: dict, new: dict) -> dict:
    """Return added, removed and changed paths between two manifests."""
    old_map = {entry["path"]: entry for entry in old["entries"]}
    new_map = {entry["path"]: entry for entry in new["entries"]}
    added = sorted(path for path in new_map if path not in old_map)
    removed = sorted(path for path in old_map if path not in new_map)
    changed: list[dict] = []
    for path in sorted(set(old_map) & set(new_map)):
        before, after = old_map[path], new_map[path]
        fields: list[str] = []
        if before["type"] != after["type"]:
            fields.append("type")
        if before.get("size") != after.get("size"):
            fields.append("size")
        if before.get("sha256") != after.get("sha256"):
            fields.append("sha256")
        if fields:
            changed.append({"path": path, "fields": fields})
    return {"added": added, "removed": removed, "changed": changed, "identical": not (added or removed or changed)}


def key_fingerprint(manifest: dict) -> dict:
    """Return public key metadata from a manifest (never secrets or salt material)."""
    info = manifest["key"]
    public = {"kdf": info["kdf"], "id": info.get("id")}
    if info["kdf"] == "pbkdf2-sha256":
        public["iterations"] = info.get("iterations")
    return public


def inspect_manifest(manifest: dict) -> dict:
    entries = manifest["entries"]
    files = [e for e in entries if e["type"] == "file"]
    return {
        "schema": manifest["schema"],
        "watermark": manifest["watermark"],
        "tool_version": manifest["tool_version"],
        "key": key_fingerprint(manifest),
        "entries": len(entries),
        "files": len(files),
        "dirs": sum(1 for e in entries if e["type"] == "dir"),
        "symlinks": sum(1 for e in entries if e["type"] == "symlink"),
        "file_bytes": sum(e.get("size", 0) for e in files),
        "mac_present": isinstance(manifest.get("mac"), str),
    }
