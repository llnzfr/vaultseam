"""Command-line interface for vaultseam."""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
from pathlib import Path
import sys

from . import WATERMARK, __version__
from .manifest import (
    KDF_ITERATIONS,
    ManifestError,
    _b64e,
    build_manifest,
    derive_key,
    dumps_manifest,
    generate_key_file,
    load_key_file,
    load_manifest,
)
from .verify import diff_manifests, inspect_manifest, verify_with_key

EXIT_OK = 0
EXIT_DIFF = 1
EXIT_USAGE = 2
EXIT_MANIFEST = 3
DEFAULT_MANIFEST = "vaultseam.manifest.json"
DEFAULT_ENV = "VAULTSEAM_PASSPHRASE"


def _write(text: str, out: str | None) -> None:
    if out is None or out == "-":
        sys.stdout.write(text)
        sys.stdout.flush()
        return
    target = Path(out)
    if target.parent and str(target.parent) not in {"", "."}:
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8", newline="\n")


def _emit_json(payload: dict, out: str | None = None) -> None:
    _write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", out)


def _get_passphrase(args: argparse.Namespace) -> str:
    if getattr(args, "passphrase_stdin", False):
        line = sys.stdin.readline()
        if not line:
            raise ManifestError("no passphrase on standard input")
        return line.rstrip("\r\n")
    name = getattr(args, "passphrase_env", None) or DEFAULT_ENV
    value = os.environ.get(name)
    if value:
        return value
    if sys.stdin.isatty():
        first = getpass.getpass("Passphrase: ")
        second = getpass.getpass("Repeat passphrase: ")
        if first != second:
            raise ManifestError("passphrases do not match")
        return first
    raise ManifestError(
        f"no passphrase: set {name}, pass --passphrase-env NAME, use --passphrase-stdin, or pass --key-file"
    )


def _resolve_key_for_manifest(manifest: dict, args: argparse.Namespace) -> bytes:
    info = manifest["key"]
    if info["kdf"] == "keyfile":
        if not getattr(args, "key_file", None):
            raise ManifestError("manifest is sealed with a key file: pass --key-file FILE")
        key = load_key_file(args.key_file)
    else:
        passphrase = _get_passphrase(args)
        try:
            salt = base64.b64decode(info["salt"].encode("ascii"), validate=True)
        except Exception as exc:
            raise ManifestError("manifest has an invalid salt") from exc
        key = derive_key(passphrase, salt, info["iterations"])
    return key


def _key_info_for_seal(args: argparse.Namespace) -> tuple[bytes, dict]:
    if getattr(args, "key_file", None):
        key = load_key_file(args.key_file)
        return key, {"kdf": "keyfile"}
    passphrase = _get_passphrase(args)
    salt = os.urandom(16)
    iterations = args.iterations
    key = derive_key(passphrase, salt, iterations)
    info = {"kdf": "pbkdf2-sha256", "salt": _b64e(salt), "iterations": iterations}
    return key, info


def _cmd_seal(args: argparse.Namespace) -> int:
    root = Path(args.root)
    if not root.is_dir():
        raise ManifestError(f"root is not a directory: {args.root}")
    key, info = _key_info_for_seal(args)
    manifest, stats = build_manifest(
        root,
        key,
        info,
        excludes=args.exclude or [],
        include_mtime=args.include_mtime,
        include_dirs=not args.no_dirs,
    )
    text = dumps_manifest(manifest)
    _write(text, args.manifest)
    print(
        f"sealed {stats['entries']} entries ({stats['files']} files, {stats['dirs']} dirs, {stats['symlinks']} symlinks, "
        f"{stats['bytes']} bytes) with key id {manifest['key']['id']} -> {args.manifest}"
    )
    return EXIT_OK


def _cmd_verify(args: argparse.Namespace) -> int:
    manifest = load_manifest(args.manifest)
    key = _resolve_key_for_manifest(manifest, args)
    result = verify_with_key(manifest, args.root, key, mode=args.mode, excludes=args.exclude or [])
    payload = {"tool": "vaultseam", "version": __version__, "watermark": WATERMARK, "manifest": args.manifest, **result.as_dict()}
    if args.format == "json":
        _write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", args.out)
    else:
        lines = [
            f"vaultseam {__version__} ({WATERMARK})",
            f"verify: {'OK' if result.ok else 'FAILED'} · mode {result.mode} · {result.entries_checked} entries checked "
            f"({result.files_checked} files) · {len(result.issues)} issue(s)",
        ]
        for issue in result.issues:
            lines.append(f"  {issue['kind'].upper():10s} {issue['path']}  ({issue['detail']})")
        if result.ok:
            lines.append("backup tree matches the sealed manifest")
        lines.append("")
        _write("\n".join(lines), args.out)
    return EXIT_OK if result.ok else EXIT_DIFF


def _cmd_diff(args: argparse.Namespace) -> int:
    old = load_manifest(args.old)
    new = load_manifest(args.new)
    result = diff_manifests(old, new)
    if args.format == "json":
        payload = {"tool": "vaultseam", "version": __version__, "watermark": WATERMARK, "old": args.old, "new": args.new, **result}
        _write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", args.out)
    else:
        lines = [
            f"vaultseam {__version__} ({WATERMARK})",
            f"diff: {'identical' if result['identical'] else 'different'} · +{len(result['added'])} added · "
            f"-{len(result['removed'])} removed · ~{len(result['changed'])} changed",
        ]
        for path in result["added"]:
            lines.append(f"  ADDED    {path}")
        for path in result["removed"]:
            lines.append(f"  REMOVED  {path}")
        for item in result["changed"]:
            lines.append(f"  CHANGED  {item['path']}  ({', '.join(item['fields'])})")
        lines.append("")
        _write("\n".join(lines), args.out)
    return EXIT_OK if result["identical"] else EXIT_DIFF


def _cmd_inspect(args: argparse.Namespace) -> int:
    manifest = load_manifest(args.manifest)
    summary = inspect_manifest(manifest)
    if args.format == "json":
        payload = {"tool": "vaultseam", "version": __version__, "watermark": WATERMARK, "manifest": args.manifest, **summary}
        _write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", args.out)
    else:
        key = summary["key"]
        lines = [
            f"vaultseam {__version__} ({WATERMARK})",
            f"schema: {summary['schema']} · tool {summary['tool_version']} · watermark {summary['watermark']}",
            f"key: kdf {key['kdf']} · id {key['id']}" + (f" · iterations {key['iterations']}" if "iterations" in key else ""),
            f"entries: {summary['entries']} ({summary['files']} files, {summary['dirs']} dirs, {summary['symlinks']} symlinks) · "
            f"{summary['file_bytes']} file bytes",
            f"mac: {'present' if summary['mac_present'] else 'absent'} (verification needs the key)",
            "",
        ]
        _write("\n".join(lines), args.out)
    return EXIT_OK


def _cmd_keygen(args: argparse.Namespace) -> int:
    target = generate_key_file(args.out, force=args.force)
    print(f"wrote {target} (32 random bytes; keep it offline and out of the backup tree)")
    return EXIT_OK


def _add_key_args(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("key options")
    group.add_argument("--key-file", default=None, help="raw key file (at least 32 bytes)")
    group.add_argument("--passphrase-env", default=None, help=f"environment variable with the passphrase (default {DEFAULT_ENV})")
    group.add_argument("--passphrase-stdin", action="store_true", help="read the passphrase from the first stdin line")
    group.add_argument("--iterations", type=int, default=KDF_ITERATIONS, help="PBKDF2 iterations for seal (default 600000)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vaultseam", description="Offline backup integrity manifests with authenticated hashes.")
    parser.add_argument("--version", action="version", version=f"vaultseam {__version__} ({WATERMARK})")
    sub = parser.add_subparsers(dest="command", required=True)

    seal = sub.add_parser("seal", help="hash a backup tree and write a sealed manifest")
    seal.add_argument("root")
    seal.add_argument("--manifest", default=DEFAULT_MANIFEST)
    seal.add_argument("--exclude", action="append", default=[], metavar="GLOB")
    seal.add_argument("--include-mtime", action="store_true", help="also record mtime_ns (informational; never verified)")
    seal.add_argument("--no-dirs", action="store_true", help="do not record directory entries")
    _add_key_args(seal)
    seal.set_defaults(func=_cmd_seal)

    verify = sub.add_parser("verify", help="verify a backup tree against a sealed manifest")
    verify.add_argument("root")
    verify.add_argument("--manifest", default=DEFAULT_MANIFEST)
    verify.add_argument("--mode", choices=["full", "quick"], default="full")
    verify.add_argument("--exclude", action="append", default=[], metavar="GLOB")
    verify.add_argument("--format", choices=["text", "json"], default="text")
    verify.add_argument("--out", default=None)
    _add_key_args(verify)
    verify.set_defaults(func=_cmd_verify)

    diff = sub.add_parser("diff", help="compare two manifests")
    diff.add_argument("old")
    diff.add_argument("new")
    diff.add_argument("--format", choices=["text", "json"], default="text")
    diff.add_argument("--out", default=None)
    diff.set_defaults(func=_cmd_diff)

    inspect = sub.add_parser("inspect", help="show manifest metadata and totals")
    inspect.add_argument("manifest")
    inspect.add_argument("--format", choices=["text", "json"], default="text")
    inspect.add_argument("--out", default=None)
    inspect.set_defaults(func=_cmd_inspect)

    keygen = sub.add_parser("keygen", help="write a random 32-byte key file")
    keygen.add_argument("--out", required=True)
    keygen.add_argument("--force", action="store_true")
    keygen.set_defaults(func=_cmd_keygen)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    command = args.command
    try:
        return int(args.func(args))
    except ManifestError as exc:
        sys.stderr.write(f"vaultseam: error: {exc}\n")
        if command in {"verify", "diff", "inspect"}:
            return EXIT_MANIFEST
        return EXIT_USAGE
    except (ValueError, OSError) as exc:
        sys.stderr.write(f"vaultseam: error: {exc}\n")
        return EXIT_USAGE
