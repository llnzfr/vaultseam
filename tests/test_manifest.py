import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest

from vaultseam import DOMAIN, SCHEMA, WATERMARK
from vaultseam.manifest import (
    KDF_ITERATIONS,
    MAC_PREFIX,
    ManifestError,
    build_entries,
    build_manifest,
    derive_key,
    dumps_manifest,
    generate_key_file,
    hash_file,
    hash_symlink,
    key_id,
    load_key_file,
    load_manifest,
    manifest_mac,
    seal_manifest,
    validate_manifest_structure,
    verify_manifest_mac,
)

KEY = bytes(range(32))
KEY2 = bytes(range(1, 33))
SALT = b"0123456789abcdef"
INFO = {"kdf": "pbkdf2-sha256", "salt": "MDEyMzQ1Njc4OWFiY2RlZg==", "iterations": 100000}


def make_tree(root: Path):
    (root / "docs").mkdir(parents=True)
    (root / "data").mkdir()
    (root / "docs" / "readme.txt").write_text("hello vault\n", encoding="utf-8", newline="\n")
    (root / "data" / "config.json").write_text('{"k": 1}\n', encoding="utf-8", newline="\n")
    (root / "notes.md").write_text("notes\n", encoding="utf-8", newline="\n")
    return root


class KeyDerivationTests(unittest.TestCase):
    def test_derivation_is_deterministic(self):
        first = derive_key("correct horse battery", SALT, 60000)
        second = derive_key("correct horse battery", SALT, 60000)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 32)

    def test_salt_and_passphrase_change_key(self):
        base = derive_key("correct horse battery", SALT, 60000)
        self.assertNotEqual(base, derive_key("correct horse battery", b"x" * 16, 60000))
        self.assertNotEqual(base, derive_key("correct horse batterY", SALT, 60000))

    def test_short_passphrase_rejected(self):
        for bad in ("", "short", "1234567"):
            with self.assertRaises(ManifestError):
                derive_key(bad, SALT, 60000)

    def test_iterations_validation(self):
        for bad in (0, -1, 1000, 10_000_000, True, "600000"):
            with self.assertRaises(ManifestError):
                derive_key("correct horse battery", SALT, bad)
        self.assertEqual(len(derive_key("correct horse battery", SALT, 50_000)), 32)

    def test_default_iterations_value(self):
        self.assertEqual(KDF_ITERATIONS, 600_000)


class KeyFileTests(unittest.TestCase):
    def test_generate_and_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "sub" / "backup.key"
            created = generate_key_file(target)
            self.assertEqual(created, target)
            data = target.read_bytes()
            self.assertEqual(len(data), 32)
            self.assertEqual(load_key_file(target), data)

    def test_generate_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "k"
            generate_key_file(target)
            before = target.read_bytes()
            with self.assertRaises(ManifestError):
                generate_key_file(target)
            generate_key_file(target, force=True)
            self.assertEqual(len(target.read_bytes()), 32)
            self.assertNotEqual(before, target.read_bytes())

    def test_load_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            short = Path(tmp) / "short.key"
            short.write_bytes(b"x" * 31)
            with self.assertRaises(ManifestError):
                load_key_file(short)
            with self.assertRaises(ManifestError):
                load_key_file(Path(tmp) / "missing.key")
            exact = Path(tmp) / "exact.key"
            exact.write_bytes(b"y" * 32)
            self.assertEqual(load_key_file(exact), b"y" * 32)
            self.assertEqual(key_id(load_key_file(exact)), key_id(b"y" * 32))

    def test_key_id_format(self):
        fingerprint = key_id(KEY)
        self.assertEqual(len(fingerprint), 16)
        int(fingerprint, 16)
        self.assertNotEqual(fingerprint, key_id(KEY2))


class MacTests(unittest.TestCase):
    def base_manifest(self):
        return {
            "schema": SCHEMA,
            "watermark": WATERMARK,
            "tool_version": "1.0.0",
            "key": {"kdf": "keyfile", "id": key_id(KEY)},
            "entries": [{"path": "a.txt", "type": "file", "size": 3, "sha256": "0" * 64, "mode": 420}],
        }

    def test_mac_roundtrip(self):
        manifest = seal_manifest(self.base_manifest(), KEY)
        self.assertTrue(manifest["mac"].startswith(MAC_PREFIX))
        self.assertEqual(len(manifest["mac"]), len(MAC_PREFIX) + 64)
        self.assertTrue(verify_manifest_mac(manifest, KEY))

    def test_mac_covers_domain_prefix_and_canonical_form(self):
        import hmac as _hmac
        from vaultseam.canonical import canonical_bytes

        manifest = self.base_manifest()
        expected = manifest_mac(manifest, KEY)
        self.assertEqual(
            expected,
            _hmac.new(KEY, DOMAIN + canonical_bytes(manifest), hashlib.sha256).hexdigest(),
        )
        self.assertEqual(len(expected), 64)
        self.assertEqual(expected, manifest_mac(manifest, KEY))

    def test_wrong_key_fails(self):
        manifest = seal_manifest(self.base_manifest(), KEY)
        self.assertFalse(verify_manifest_mac(manifest, KEY2))
        with self.assertRaises(ManifestError):
            manifest_mac({"entries": [{"size": 1.5}]}, KEY)

    def test_tampering_any_field_fails(self):
        original = seal_manifest(self.base_manifest(), KEY)
        mutations = [
            lambda m: m["entries"][0].__setitem__("size", 4),
            lambda m: m["entries"][0].__setitem__("sha256", "1" * 64),
            lambda m: m["entries"].append({"path": "b.txt", "type": "file", "size": 0, "sha256": "2" * 64}),
            lambda m: m["key"].__setitem__("id", "0" * 16),
            lambda m: m.__setitem__("note", "extra"),
            lambda m: m["entries"].pop(),
        ]
        for mutate in mutations:
            tampered = json.loads(json.dumps(original))
            mutate(tampered)
            self.assertFalse(verify_manifest_mac(tampered, KEY))

    def test_removing_mac_field_does_not_verify(self):
        manifest = seal_manifest(self.base_manifest(), KEY)
        manifest.pop("mac")
        self.assertFalse(verify_manifest_mac(manifest, KEY))
        manifest["mac"] = "md5:abc"
        self.assertFalse(verify_manifest_mac(manifest, KEY))
        manifest["mac"] = 123
        self.assertFalse(verify_manifest_mac(manifest, KEY))

    def test_reordering_keys_does_not_break_mac(self):
        manifest = seal_manifest(self.base_manifest(), KEY)
        reordered = {name: manifest[name] for name in reversed(list(manifest))}
        self.assertTrue(verify_manifest_mac(reordered, KEY))


class StructureTests(unittest.TestCase):
    def sealed(self):
        manifest = {
            "schema": SCHEMA,
            "watermark": WATERMARK,
            "tool_version": "1.0.0",
            "key": {"kdf": "keyfile", "id": key_id(KEY)},
            "entries": [{"path": "a.txt", "type": "file", "size": 3, "sha256": "0" * 64, "mode": 420}],
        }
        return seal_manifest(manifest, KEY)

    def test_valid_manifest_passes(self):
        manifest = self.sealed()
        self.assertIs(validate_manifest_structure(manifest), manifest)

    def test_bad_top_level(self):
        for bad in ([], "x", 3):
            with self.assertRaises(ManifestError):
                validate_manifest_structure(bad)
        manifest = self.sealed()
        manifest.pop("entries")
        with self.assertRaises(ManifestError):
            validate_manifest_structure(manifest)
        manifest = self.sealed()
        manifest["schema"] = "vaultseam/manifest/v2"
        with self.assertRaises(ManifestError):
            validate_manifest_structure(manifest)
        manifest = self.sealed()
        manifest["watermark"] = "other"
        with self.assertRaises(ManifestError):
            validate_manifest_structure(manifest)

    def test_bad_key_section(self):
        manifest = self.sealed()
        manifest["key"] = "x"
        with self.assertRaises(ManifestError):
            validate_manifest_structure(manifest)
        manifest = self.sealed()
        manifest["key"]["kdf"] = "scrypt"
        with self.assertRaises(ManifestError):
            validate_manifest_structure(manifest)
        manifest = self.sealed()
        manifest["key"]["id"] = "short"
        with self.assertRaises(ManifestError):
            validate_manifest_structure(manifest)
        manifest = self.sealed()
        manifest["key"] = {"kdf": "pbkdf2-sha256", "id": "0" * 16, "iterations": 100000}
        with self.assertRaises(ManifestError):
            validate_manifest_structure(manifest)
        manifest["key"]["salt"] = "c2FsdA=="
        manifest["key"]["iterations"] = 10
        with self.assertRaises(ManifestError):
            validate_manifest_structure(manifest)
        manifest["key"]["iterations"] = True
        with self.assertRaises(ManifestError):
            validate_manifest_structure(manifest)

    def test_missing_mac(self):
        manifest = self.sealed()
        manifest.pop("mac")
        with self.assertRaises(ManifestError):
            validate_manifest_structure(manifest)

    def test_bad_entries(self):
        cases = [
            lambda m: m.__setitem__("entries", {}),
            lambda m: m["entries"].__setitem__(0, "x"),
            lambda m: m["entries"][0].pop("path"),
            lambda m: m["entries"][0].pop("sha256"),
            lambda m: m["entries"][0].__setitem__("type", "fifo"),
            lambda m: m["entries"][0].__setitem__("size", "3"),
            lambda m: m["entries"][0].__setitem__("size", True),
            lambda m: m["entries"][0].__setitem__("mode", 1.5),
            lambda m: m["entries"][0].__setitem__("mtime_ns", 1.5),
            lambda m: m["entries"][0].pop("size"),
        ]
        for mutate in cases:
            manifest = self.sealed()
            mutate(manifest)
            with self.assertRaises(ManifestError):
                validate_manifest_structure(manifest)


class EntryBuildTests(unittest.TestCase):
    def test_entries_sorted_with_hashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_tree(Path(tmp))
            entries, files, total = build_entries(root)
            paths = [e["path"] for e in entries]
            self.assertEqual(paths, sorted(paths))
            self.assertEqual(paths, ["data", "data/config.json", "docs", "docs/readme.txt", "notes.md"])
            self.assertEqual(files, 3)
            self.assertEqual(total, sum(e["size"] for e in entries if e["type"] == "file"))
            readme = next(e for e in entries if e["path"] == "docs/readme.txt")
            self.assertEqual(readme["sha256"], hashlib.sha256(b"hello vault\n").hexdigest())
            self.assertEqual(readme["size"], 12)
            self.assertEqual(readme["type"], "file")
            self.assertEqual(readme["mode"], os.stat(root / "docs" / "readme.txt").st_mode & 0o777)
            self.assertNotIn("mtime_ns", readme)

    def test_excludes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_tree(Path(tmp))
            (root / "debug.log").write_text("log\n", encoding="utf-8")
            (root / "data" / "tmp.bin").write_bytes(b"\x00\x01")
            entries, _, _ = build_entries(root, excludes=["*.log", "data/**"])
            paths = [e["path"] for e in entries]
            self.assertNotIn("debug.log", paths)
            self.assertNotIn("data", paths)
            self.assertNotIn("data/config.json", paths)
            self.assertIn("notes.md", paths)
            self.assertIn("docs/readme.txt", paths)

    def test_include_mtime(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_tree(Path(tmp))
            entries, _, _ = build_entries(root, include_mtime=True)
            for entry in entries:
                self.assertIsInstance(entry["mtime_ns"], int)
                self.assertFalse(isinstance(entry["mtime_ns"], bool))
            filtered = [e for e in entries if "mtime_ns" in e]
            self.assertEqual(len(filtered), len(entries))

    def test_no_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_tree(Path(tmp))
            entries, _, _ = build_entries(root, include_dirs=False)
            self.assertEqual([e["path"] for e in entries], ["data/config.json", "docs/readme.txt", "notes.md"])

    def test_symlinks_are_hashed_not_followed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "target.txt").write_text("data\n", encoding="utf-8")
            try:
                os.symlink("target.txt", root / "link.txt")
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are not available for this user")
            entries, files, _ = build_entries(root)
            link = next(e for e in entries if e["path"] == "link.txt")
            self.assertEqual(link["type"], "symlink")
            self.assertEqual(link["sha256"], hash_symlink(root / "link.txt"))
            self.assertEqual(link["sha256"], hashlib.sha256(b"vaultseam-symlink\n" + b"target.txt").hexdigest())
            self.assertEqual(files, 1)

    def test_root_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "file"
            target.write_text("x", encoding="utf-8")
            with self.assertRaises(ManifestError):
                build_entries(target)
            with self.assertRaises(ManifestError):
                build_entries(Path(tmp) / "missing")

    def test_hash_file_matches_hashlib(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "a.bin"
            target.write_bytes(b"abc" * 1000)
            self.assertEqual(hash_file(target), hashlib.sha256(b"abc" * 1000).hexdigest())


class BuildManifestTests(unittest.TestCase):
    def test_build_and_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_tree(Path(tmp))
            manifest, stats = build_manifest(root, KEY, {"kdf": "keyfile"})
            self.assertEqual(manifest["schema"], SCHEMA)
            self.assertEqual(manifest["watermark"], WATERMARK)
            self.assertEqual(manifest["key"], {"kdf": "keyfile", "id": key_id(KEY)})
            self.assertTrue(verify_manifest_mac(manifest, KEY))
            self.assertEqual(stats["files"], 3)
            self.assertEqual(stats["dirs"], 2)
            self.assertEqual(stats["symlinks"], 0)
            self.assertEqual(stats["entries"], 5)
            manifest_path = Path(tmp) / "m.json"
            text = dumps_manifest(manifest)
            self.assertTrue(text.endswith("\n"))
            manifest_path.write_text(text, encoding="utf-8")
            loaded = load_manifest(manifest_path)
            self.assertEqual(loaded, manifest)

    def test_build_with_passphrase_info(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_tree(Path(tmp))
            manifest, _ = build_manifest(root, KEY, INFO)
            self.assertEqual(manifest["key"]["kdf"], "pbkdf2-sha256")
            self.assertEqual(manifest["key"]["iterations"], 100000)
            self.assertTrue(verify_manifest_mac(manifest, KEY))

    def test_load_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ManifestError):
                load_manifest(Path(tmp) / "missing.json")
            bad = Path(tmp) / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ManifestError):
                load_manifest(bad)
            wrong = Path(tmp) / "wrong.json"
            wrong.write_text(json.dumps({"schema": "nope"}), encoding="utf-8")
            with self.assertRaises(ManifestError):
                load_manifest(wrong)
