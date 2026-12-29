import json
import os
from pathlib import Path
import tempfile
import unittest

from vaultseam.manifest import ManifestError, build_manifest, seal_manifest, verify_manifest_mac
from vaultseam.verify import diff_manifests, inspect_manifest, verify_tree, verify_with_key

KEY = bytes(range(32))
WRONG = bytes(range(1, 33))


def make_tree(root: Path):
    (root / "data").mkdir(parents=True)
    (root / "docs").mkdir()
    (root / "data" / "config.json").write_text('{"k": 1}\n', encoding="utf-8", newline="\n")
    (root / "docs" / "readme.txt").write_text("hello vault\n", encoding="utf-8", newline="\n")
    (root / "notes.md").write_text("notes\n", encoding="utf-8", newline="\n")
    return root


class VerifyTreeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = make_tree(Path(self.tmp.name) / "backup")
        self.manifest, _ = build_manifest(self.root, KEY, {"kdf": "keyfile"})

    def verify(self, mode="full", key=KEY, excludes=()):
        return verify_with_key(self.manifest, self.root, key, mode=mode, excludes=excludes)

    def kinds(self, result):
        return sorted((issue["kind"], issue["path"]) for issue in result.issues)

    def test_clean_tree_full(self):
        result = self.verify()
        self.assertTrue(result.ok)
        self.assertEqual(result.entries_checked, 5)
        self.assertEqual(result.files_checked, 3)
        self.assertEqual(result.issues, [])
        self.assertEqual(result.as_dict()["ok"], True)

    def test_clean_tree_quick(self):
        result = self.verify(mode="quick")
        self.assertTrue(result.ok)
        self.assertEqual(result.mode, "quick")
        self.assertEqual(result.files_checked, 3)

    def test_content_change_same_size_full_vs_quick(self):
        (self.root / "notes.md").write_text("NOTES\n", encoding="utf-8", newline="\n")
        full = self.verify()
        self.assertFalse(full.ok)
        self.assertEqual(self.kinds(full), [("changed", "notes.md")])
        self.assertIn("sha256 differs", full.issues[0]["detail"])
        quick = self.verify(mode="quick")
        self.assertTrue(quick.ok)

    def test_size_change_detected_by_quick(self):
        (self.root / "notes.md").write_text("notes and more\n", encoding="utf-8")
        quick = self.verify(mode="quick")
        self.assertFalse(quick.ok)
        self.assertEqual(self.kinds(quick), [("changed", "notes.md")])
        self.assertIn("size differs", quick.issues[0]["detail"])
        full = self.verify()
        self.assertEqual(self.kinds(full), [("changed", "notes.md")])

    def test_missing_file(self):
        (self.root / "data" / "config.json").unlink()
        result = self.verify()
        self.assertFalse(result.ok)
        self.assertEqual(self.kinds(result), [("missing", "data/config.json")])

    def test_missing_directory(self):
        import shutil

        shutil.rmtree(self.root / "docs")
        result = self.verify()
        self.assertEqual(
            self.kinds(result),
            [("missing", "docs"), ("missing", "docs/readme.txt")],
        )

    def test_extra_file(self):
        (self.root / "injected.sh").write_text("echo hi\n", encoding="utf-8")
        result = self.verify()
        self.assertEqual(self.kinds(result), [("extra", "injected.sh")])
        self.assertIn("not in manifest", result.issues[0]["detail"])

    def test_extra_directory(self):
        (self.root / "newdir").mkdir()
        (self.root / "newdir" / "x.txt").write_text("x\n", encoding="utf-8")
        result = self.verify()
        self.assertEqual(self.kinds(result), [("extra", "newdir"), ("extra", "newdir/x.txt")])

    def test_excludes_hide_extra_paths(self):
        (self.root / "cache").mkdir()
        (self.root / "cache" / "tmp.bin").write_bytes(b"1")
        result = verify_with_key(self.manifest, self.root, KEY, excludes=["cache/**"])
        self.assertTrue(result.ok)

    def test_type_change(self):
        (self.root / "notes.md").unlink()
        (self.root / "notes.md").mkdir()
        result = self.verify()
        self.assertIn(("type", "notes.md"), self.kinds(result))
        detail = [issue for issue in result.issues if issue["path"] == "notes.md"][0]["detail"]
        self.assertIn("expected file, found dir", detail)

    def test_directory_replaced_by_file(self):
        import shutil

        shutil.rmtree(self.root / "data")
        (self.root / "data").write_text("x\n", encoding="utf-8")
        result = self.verify()
        self.assertIn(("type", "data"), self.kinds(result))
        self.assertIn(("missing", "data/config.json"), self.kinds(result))

    def test_wrong_key_or_tampered_manifest_raises(self):
        with self.assertRaises(ManifestError):
            self.verify(key=WRONG)
        tampered = json.loads(json.dumps(self.manifest))
        tampered["entries"][0]["sha256"] = "0" * 64
        with self.assertRaises(ManifestError):
            verify_with_key(tampered, self.root, KEY)

    def test_bad_mode_and_root(self):
        with self.assertRaises(ManifestError):
            verify_with_key(self.manifest, self.root, KEY, mode="fast")
        with self.assertRaises(ManifestError):
            verify_with_key(self.manifest, self.root / "missing", KEY)
        with self.assertRaises(ManifestError):
            verify_with_key(self.manifest, self.root / "notes.md", KEY)

    def test_verify_tree_does_not_check_mac(self):
        tampered = json.loads(json.dumps(self.manifest))
        tampered["mac"] = "hmac-sha256:" + "0" * 64
        self.assertTrue(verify_tree(tampered, self.root).ok)

    def test_mtime_is_not_verified(self):
        os.utime(self.root / "notes.md", (1_000_000, 1_000_000))
        self.assertTrue(self.verify().ok)

    def test_empty_directory(self):
        empty = Path(self.tmp.name) / "empty"
        empty.mkdir()
        manifest, stats = build_manifest(empty, KEY, {"kdf": "keyfile"})
        self.assertEqual(stats["entries"], 0)
        result = verify_with_key(manifest, empty, KEY)
        self.assertTrue(result.ok)
        self.assertEqual(result.entries_checked, 0)

    def test_manifest_without_dirs_verifies(self):
        manifest, _ = build_manifest(self.root, KEY, {"kdf": "keyfile"}, include_dirs=False)
        self.assertEqual(len(manifest["entries"]), 3)
        self.assertTrue(verify_with_key(manifest, self.root, KEY).ok)
        (self.root / "newdir").mkdir()
        (self.root / "newdir" / "x.txt").write_text("x\n", encoding="utf-8")
        result = verify_with_key(manifest, self.root, KEY)
        self.assertEqual(self.kinds(result), [("extra", "newdir/x.txt")])

    def test_symlink_verification(self):
        link = self.root / "link.txt"
        try:
            os.symlink("notes.md", link)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available for this user")
        manifest, _ = build_manifest(self.root, KEY, {"kdf": "keyfile"})
        self.assertTrue(verify_with_key(manifest, self.root, KEY).ok)
        link.unlink()
        os.symlink("docs/readme.txt", link)
        result = verify_with_key(manifest, self.root, KEY)
        self.assertEqual(self.kinds(result), [("changed", "link.txt")])
        self.assertIn("symlink target differs", result.issues[0]["detail"])

    def test_quick_mode_still_detects_missing_and_extra(self):
        (self.root / "notes.md").unlink()
        (self.root / "extra.txt").write_text("x", encoding="utf-8")
        result = self.verify(mode="quick")
        self.assertEqual(self.kinds(result), [("extra", "extra.txt"), ("missing", "notes.md")])


class DiffAndInspectTests(unittest.TestCase):
    def test_diff_identical(self):
        diff = diff_manifests(self.manifest_a(), self.manifest_a())
        self.assertTrue(diff["identical"])
        self.assertEqual(diff["added"], [])
        self.assertEqual(diff["removed"], [])
        self.assertEqual(diff["changed"], [])

    def manifest_a(self):
        return {
            "entries": [
                {"path": "a.txt", "type": "file", "size": 1, "sha256": "a" * 64},
                {"path": "b.txt", "type": "file", "size": 2, "sha256": "b" * 64},
                {"path": "dir", "type": "dir", "sha256": "d" * 64},
            ]
        }

    def manifest_b(self):
        return {
            "entries": [
                {"path": "a.txt", "type": "file", "size": 1, "sha256": "c" * 64},
                {"path": "c.txt", "type": "file", "size": 3, "sha256": "e" * 64},
                {"path": "dir", "type": "dir", "sha256": "d" * 64},
            ]
        }

    def test_diff_changes(self):
        diff = diff_manifests(self.manifest_a(), self.manifest_b())
        self.assertFalse(diff["identical"])
        self.assertEqual(diff["added"], ["c.txt"])
        self.assertEqual(diff["removed"], ["b.txt"])
        self.assertEqual(diff["changed"], [{"path": "a.txt", "fields": ["sha256"]}])

    def test_diff_detects_size_and_type(self):
        new = self.manifest_a()
        new["entries"] = [
            {"path": "a.txt", "type": "file", "size": 99, "sha256": "a" * 64},
            {"path": "b.txt", "type": "dir", "size": 2, "sha256": "b" * 64},
            {"path": "dir", "type": "dir", "sha256": "d" * 64},
        ]
        diff = diff_manifests(self.manifest_a(), new)
        fields = {item["path"]: item["fields"] for item in diff["changed"]}
        self.assertEqual(fields["a.txt"], ["size"])
        self.assertEqual(fields["b.txt"], ["type"])

    def test_diff_manifest_against_itself_with_real_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_tree(Path(tmp) / "backup")
            first, _ = build_manifest(root, KEY, {"kdf": "keyfile"})
            second, _ = build_manifest(root, KEY, {"kdf": "keyfile"})
            self.assertTrue(diff_manifests(first, second)["identical"])

    def test_inspect_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_tree(Path(tmp) / "backup")
            manifest, _ = build_manifest(
                root, KEY, {"kdf": "pbkdf2-sha256", "salt": "MDEyMzQ1Njc4OWFiY2RlZg==", "iterations": 100000}
            )
            summary = inspect_manifest(manifest)
            self.assertEqual(summary["entries"], 5)
            self.assertEqual(summary["files"], 3)
            self.assertEqual(summary["dirs"], 2)
            self.assertEqual(summary["symlinks"], 0)
            self.assertEqual(summary["file_bytes"], 12 + 9 + 6)
            self.assertEqual(summary["key"], {"kdf": "pbkdf2-sha256", "id": manifest["key"]["id"], "iterations": 100000})
            self.assertTrue(summary["mac_present"])
            self.assertNotIn("salt", json.dumps(summary))
           