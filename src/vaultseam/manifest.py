"""Manifest creation, MAC sealing and verification for vaultseam."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
from typing import Iterable

from . import DOMAIN, SCHEMA, WATERMARK, __version__
from .canonical import CanonicalError, canonical_bytes

KDF_ITERATIONS = 600_000
KDF_MIN_ITERATIONS = 50_000
KDF_MAX_ITERATIONS = 5_000_000
MIN_PASSPHRASE_LENGTH = 8
SALT_BYTES = 16
KEY_BYTES = 32
MAC_PREFIX = "hmac-sha256:"
SIGNED_FIELDS_EXCLUDED = {"mac"}


class ManifestError(ValueError):
    """Raised for malformed manifests, bad MACs or invalid keys."""


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:  # binascii.Error, UnicodeEncodeError
        raise ManifestError("invalid base64 in manifest key material") from exc


def derive_key(passphrase: str, salt: bytes, iterations: int = KDF_ITERATIONS) -> bytes:
    """Derive a 32-byte MAC key from a passphrase with PBKDF2-HMAC-SHA256."""
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE_LENGTH:
        raise ManifestError(f"passphrase must have at least {MIN_PASSPHRASE_LENGTH} characters")
    if not isinstance(iterations, int) or isinstance(iterations, bool) or not (KDF_MIN_ITERATIONS <= iterations <= KDF_MAX_ITERATIONS):
        raise ManifestError(f"PBKDF2 iterations must be between {KDF_MIN_ITERATIONS} and {KDF_MAX_ITERATIONS}")
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations, dklen=KEY_BYTES)


def load_key_file(path: str | Path) -> bytes:
    """Load raw key bytes from a file. The file must contain at least 32 bytes."""
    target = Path(path)
    try:
        data = target.read_bytes()
    except OSError as exc:
        raise ManifestError(f"cannot read key file {target}: {exc.strerror or exc}") from exc
    if len(data) < KEY_BYTES:
        raise ManifestError(f"key file must contain at least {KEY_BYTES} bytes")
    return data


def generate_key_file(path: str | Path, force: bool = False) -> Path:
    target = Path(path)
    if target.exists() and not force:
        raise ManifestError(f"key file already exists: {target} (use --force to overwrite)")
    if target.parent and str(target.parent) not in {"", "."}:
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(os.urandom(KEY_BYTES))
    try:
        target.chmod(0o600)
    except OSError:
        pass
    return target


def key_id(key: bytes) -> str:
    return hashlib.sha256(b"vaultseam-key-id\n" + key).hexdigest()[:16]


def manifest_mac(manifest: dict, key: bytes) -> str:
    """Compute the hex MAC over the canonical manifest without its mac field."""
    unsigned = {name: value for name, value in manifest.items() if name not in SIGNED_FIELDS_EXCLUDED}
    try:
        payload = DOMAIN + canonical_bytes(unsigned)
    except CanonicalError as exc:
        raise ManifestError(f"manifest cannot be canonicalized: {exc}") from exc
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def seal_manifest(manifest: dict, key: bytes) -> dict:
    sealed = dict(manifest)
    sealed["mac"] = MAC_PREFIX + manifest_mac(sealed, key)
    return sealed


def verify_manifest_mac(manifest: dict, key: bytes) -> bool:
    mac = manifest.get("mac")
    if not isinstance(mac, str) or not mac.startswith(MAC_PREFIX):
        return False
    expected = manifest_mac(manifest, key)
    return hmac.compare_digest(mac[len(MAC_PREFIX):], expected)


def validate_manifest_structure(data: object) -> dict:
    """Structural validation of a parsed manifest (no key material required)."""
    if not isinstance(data, dict):
        raise ManifestError("manifest must be a JSON object")
    required = {"schema", "watermark", "tool_version", "key", "entries"}
    missing = sorted(required - set(data))
    if missing:
        raise ManifestError(f"manifest is missing key(s): {', '.join(missing)}")
    if data["schema"] != SCHEMA:
        raise ManifestError(f"unsupported manifest schema: {data['schema']!r}")
    if data["watermark"] != WATERMARK:
        raise ManifestError("manifest watermark mismatch")
    key_info = data["key"]
    if not isinstance(key_info, dict):
        raise ManifestError("manifest 'key' must be an object")
    if key_info.get("kdf") not in {"pbkdf2-sha256", "keyfile"}:
        raise ManifestError(f"unknown kdf: {key_info.get('kdf')!r}")
    if not isinstance(key_info.get("id"), str) or len(key_info["id"]) != 16:
        raise ManifestError("manifest key id must be a 16-hex string")
    if key_info["kdf"] == "pbkdf2-sha256":
        if not isinstance(key_info.get("salt"), str):
            raise ManifestError("pbkdf2 manifests need a salt")
        iterations = key_info.get("iterations")
        if not isinstance(iterations, int) or isinstance(iterations, bool) or not (KDF_MIN_ITERATIONS <= iterations <= KDF_MAX_ITERATIONS):
            raise ManifestError("manifest iterations out of range")
    if not isinstance(data.get("mac"), str):
        raise ManifestError("manifest has no mac (seal it first)")
    entries = data["entries"]
    if not isinstance(entries, list):
        raise ManifestError("manifest 'entries' must be a list")
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ManifestError(f"entry {index} must be an object")
        for field in ("path", "type", "sha256"):
            if not isinstance(entry.get(field), str):
                raise ManifestError(f"entry {index} needs string '{field}'")
        if entry["type"] not in {"file", "dir", "symlink"}:
            raise ManifestError(f"entry {index} has unknown type {entry['type']!r}")
        for field in ("size", "mode"):
            if field in entry and (not isinstance(entry[field], int) or isinstance(entry[field], bool)):
                raise ManifestError(f"entry {index} '{field}' must be an integer")
        if "mtime_ns" in entry and isinstance(entry["mtime_ns"], float):
            raise ManifestError(f"entry {index} 'mtime_ns' must not be a float")
        if entry["type"] == "file" and "size" not in entry:
            raise ManifestError(f"file entry {index} needs 'size'")
    return data


def _entry_type(mode: int) -> str:
    if stat.S_ISLNK(mode):
        return "symlink"
    if stat.S_ISDIR(mode):
        return "dir"
    return "file"


def hash_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def hash_symlink(path: Path) -> str:
    target = os.readlink(path)
    return hashlib.sha256(b"vaultseam-symlink\n" + target.encode("utf-8", errors="surrogateescape")).hexdigest()


def build_entries(
    root: str | Path,
    excludes: Iterable[str] = (),
    include_mtime: bool = False,
    include_dirs: bool = True,
    follow_symlinks: bool = False,
) -> tuple[list[dict], int, int]:
    """Walk ``root`` and return (entries sorted by POSIX path, file_count, total_bytes).

    Paths are relative to ``root``. Symlinks are recorded by target hash, never followed.
    """
    base = Path(root).resolve()
    if not base.is_dir():
        raise ManifestError(f"root is not a directory: {root}")
    from .globs import path_matches

    entries: list[dict] = []
    file_count = 0
    total_bytes = 0
    for current, dirs, files in os.walk(base, followlinks=False):
        current_path = Path(current)
        rel_dir = current_path.relative_to(base).as_posix()
        dirs[:] = sorted(d for d in dirs if not path_matches((d if rel_dir == "." else f"{rel_dir}/{d}"), excludes))
        for name in sorted(dirs + files):
            full = current_path / name
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            if path_matches(rel, excludes):
                continue
            try:
                info = full.lstat()
            except OSError as exc:
                raise ManifestError(f"cannot stat {rel}: {exc.strerror or exc}") from exc
            kind = _entry_type(info.st_mode)
            if kind == "file" and not stat.S_ISREG(info.st_mode):
                raise ManifestError(f"unsupported file type at {rel}: only regular files, directories and symlinks are supported")
            if kind == "symlink":
                entry = {"path": rel, "type": "symlink", "sha256": hash_symlink(full), "mode": stat.S_IMODE(info.st_mode)}
                if include_mtime:
                    entry["mtime_ns"] = info.st_mtime_ns
                entries.append(entry)
                continue
            if kind == "dir":
                if include_dirs:
                    entry = {"path": rel, "type": "dir", "sha256": hashlib.sha256(b"vaultseam-dir\n").hexdigest(), "mode": stat.S_IMODE(info.st_mode)}
                    if include_mtime:
                        entry["mtime_ns"] = info.st_mtime_ns
                    entries.append(entry)
                continue
            digest = hash_file(full)
            entry = {
                "path": rel,
                "type": "file",
                "size": info.st_size,
                "sha256": digest,
                "mode": stat.S_IMODE(info.st_mode),
            }
            if include_mtime:
                entry["mtime_ns"] = info.st_mtime_ns
            entries.append(entry)
            file_count += 1
            total_bytes += info.st_size
    entries.sort(key=lambda item: item["path"])
    return entries, file_count, total_bytes


def build_manifest(
    root: str | Path,
    key: bytes,
    key_info: dict,
    excludes: Iterable[str] = (),
    include_mtime: bool = False,
    include_dirs: bool = True,
) -> tuple[dict, dict]:
    """Return (sealed manifest, stats)."""
    entries, file_count, total_bytes = build_entries(root, excludes, include_mtime, include_dirs)
    manifest = {
        "schema": SCHEMA,
        "watermark": WATERMARK,
        "tool_version": __version__,
        "key": {**key_info, "id": key_id(key)},
        "generated_with": "vaultseam seal",
        "entries": entries,
    }
    sealed = seal_manifest(manifest, key)
    stats = {"files": file_count, "dirs": sum(1 for e in entries if e["type"] == "dir"), "symlinks": sum(1 for e in entries if e["type"] == "symlink"), "bytes": total_bytes, "entries": len(entries)}
    return sealed, stats


def dumps_manifest(manifest: dict) -> str:
    return json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=False) + "\n"


def load_manifest(path: str | Path) -> dict:
    target = Path(path)
    try:
        text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise ManifestError(f"cannot read manifest {target}: {exc.strerror or exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ManifestError(f"manifest is not valid JSON: {exc}") from exc
    return validate_manifest_structure(data)
