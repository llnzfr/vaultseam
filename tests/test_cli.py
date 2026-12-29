import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from vaultseam.cli import main

ROOT = Path(__file__).resolve().parent.parent
PASS = "correct horse battery staple"


def run_cli(args, env=None, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    patched_env = dict(os.environ)
    patched_env.pop("VAULTSEAM_PASSPHRASE", None)
    if env:
        patched_env.update(env)
    old_stdin = sys.stdin
    if stdin_text is not None:
        sys.stdin = io.StringIO(stdin_text)
    try:
        with mock.patch.dict(os.environ, patched_env, clear=True), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(args)
    finally:
        sys.stdin = old_stdin
    return code, out.getvalue(), err.getvalue()


def make_tree(root: Path):
    (root / "docs").mkdir(parents=True)
    (root / "data").mkdir()
    (root / "docs" / "readme.txt").write_text("hello vault\n", encoding="utf-8", newline="\n")
    (root / "data" / "config.json").write_text('{"k": 1}\n', encoding="utf-8", newline="\n")
    (root / "notes.md").write_text("notes\n", encoding="utf-8", newline="\n")
    return root


class CliBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = make_tree(self.base / "backup")
        self.manifest = self.base / "backup.vaultseam.json"
        self.env = {"VAULTSEAM_PASSPHRASE": PASS}

    def seal(self, *extra):
        args = ["seal", str(self.root), "--manifest", str(self.manifest), "--iterations", "50000", *extra]
        return run_cli(args, env=self.env)

    def verify(self, *extra, env=None):
        return run_cli(["verify", str(self.root), "--manifest", str(self.manifest), *extra], env=self.env if env is None else env)


class SealCliTests(CliBase):
    def test_seal_and_verify_roundtrip(self):
        code, out, err = self.seal()
        self.assertEqual(code, 0, err)
        self.assertIn("sealed 5 entries (3 files, 2 dirs, 0 symlinks", out)
        manifest = json.loads(self.manifest.read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema"], "vaultseam/manifest/v1")
        self.assertEqual(manifest["key"]["kdf"], "pbkdf2-sha256")
        self.assertEqual(manifest["key"]["iterations"], 50000)
        self.assertTrue(manifest["mac"].startswith("hmac-sha256:"))
        self.assertNotIn(PASS, self.manifest.read_text(encoding="utf-8"))
        code, out, err = self.verify()
        self.assertEqual(code, 0, err)
        self.assertIn("verify: OK", out)
        self.assertIn("5 entries checked (3 files) · 0 issue(s)", out)
        self.assertIn("backup tree matches the sealed manifest", out)

    def test_verify_json(self):
        self.seal()
        code, out, _ = self.verify("--format", "json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["watermark"], "llnzfr")
        self.assertTrue(data["ok"])
        self.assertEqual(data["entries_checked"], 5)
        self.assertEqual(data["files_checked"], 3)
        self.assertEqual(data["issues"], [])

    def test_passphrase_from_stdin(self):
        manifest = self.base / "stdin.json"
        args = ["seal", str(self.root), "--manifest", str(manifest), "--iterations", "50000", "--passphrase-stdin"]
        code, out, err = run_cli(args, env={}, stdin_text=PASS + "\n")
        self.assertEqual(code, 0, err)
        code, out, err = run_cli(
            ["verify", str(self.root), "--manifest", str(manifest), "--passphrase-stdin"],
            env={}, stdin_text=PASS + "\n",
        )
        self.assertEqual(code, 0, err)

    def test_custom_passphrase_env(self):
        manifest = self.base / "custom.json"
        args = ["seal", str(self.root), "--manifest", str(manifest), "--iterations", "50000", "--passphrase-env", "MY_VAULT_PASS"]
        code, _, err = run_cli(args, env={"MY_VAULT_PASS": PASS})
        self.assertEqual(code, 0, err)
        code, _, err = run_cli(
            ["verify", str(self.root), "--manifest", str(manifest), "--passphrase-env", "MY_VAULT_PASS"],
            env={"MY_VAULT_PASS": PASS},
        )
        self.assertEqual(code, 0, err)

    def test_missing_passphrase_is_usage_error(self):
        args = ["seal", str(self.root), "--manifest", str(self.manifest), "--iterations", "50000"]
        code, _, err = run_cli(args, env={})
        self.assertEqual(code, 2)
        self.assertIn("no passphrase", err)

    def test_short_passphrase_rejected(self):
        code, _, err = run_cli(
            ["seal", str(self.root), "--manifest", str(self.manifest), "--iterations", "50000"],
            env={"VAULTSEAM_PASSPHRASE": "short"},
        )
        self.assertEqual(code, 2)
        self.assertIn("at least 8", err)

    def test_bad_iterations_rejected(self):
        code, _, err = run_cli(
            ["seal", str(self.root), "--manifest", str(self.manifest), "--iterations", "10"],
            env=self.env,
        )
        self.assertEqual(code, 2)
        self.assertIn("iterations", err)

    def test_seal_missing_root(self):
        code, _, err = run_cli(
            ["seal", str(self.base / "missing"), "--manifest", str(self.manifest)],
            env=self.env,
        )
        self.assertEqual(code, 2)
        self.assertIn("not a directory", err)

    def test_key_file_flow(self):
        key = self.base / "keys" / "backup.key"
        code, out, err = run_cli(["keygen", "--out", str(key)])
        self.assertEqual(code, 0, err)
        self.assertEqual(len(key.read_bytes()), 32)
        self.assertNotIn(key.read_bytes().hex(), out)
        code, _, err = self.seal("--key-file", str(key))
        self.assertEqual(code, 0, err)
        manifest = json.loads(self.manifest.read_text(encoding="utf-8"))
        self.assertEqual(manifest["key"]["kdf"], "keyfile")
        self.assertNotIn("salt", manifest["key"])
        code, _, err = self.verify("--key-file", str(key), env={})
        self.assertEqual(code, 0, err)
        # Missing --key-file for a keyfile manifest.
        code, _, err = self.verify(env={})
        self.assertEqual(code, 3)
        self.assertIn("--key-file", err)
        # Wrong key file.
        other = self.base / "other.key"
        run_cli(["keygen", "--out", str(other)])
        code, _, err = self.verify("--key-file", str(other), env={})
        self.assertEqual(code, 3)
        self.assertIn("MAC verification failed", err)

    def test_keygen_refuses_overwrite(self):
        key = self.base / "backup.key"
        run_cli(["keygen", "--out", str(key)])
        code, _, err = run_cli(["keygen", "--out", str(key)])
        self.assertEqual(code, 2)
        self.assertIn("already exists", err)
        code, _, _ = run_cli(["keygen", "--out", str(key), "--force"])
        self.assertEqual(code, 0)

    def test_extra_empty_dirs_are_recorded(self):
        (self.root / "empty").mkdir()
        code, out, _ = self.seal()
        self.assertEqual(code, 0)
        self.assertIn("6 entries", out)
        code, out, _ = self.verify()
        self.assertEqual(code, 0)

    def test_no_dirs_and_excludes(self):
        (self.root / "cache").mkdir()
        (self.root / "cache" / "x.bin").write_bytes(b"1")
        code, out, _ = self.seal("--no-dirs", "--exclude", "cache/**")
        self.assertEqual(code, 0)
        self.assertIn("3 files, 0 dirs", out)
        code, out, err = self.verify("--exclude", "cache/**")
        self.assertEqual(code, 0, err)
        self.assertIn("3 entries checked", out)

    def test_include_mtime(self):
        code, _, _ = self.seal("--include-mtime")
        self.assertEqual(code, 0)
        manifest = json.loads(self.manifest.read_text(encoding="utf-8"))
        readme = next(e for e in manifest["entries"] if e["path"] == "docs/readme.txt")
        self.assertIsInstance(readme["mtime_ns"], int)
        code, _, _ = self.verify()
        self.assertEqual(code, 0)


class VerifyCliTests(CliBase):
    def setUp(self):
        super().setUp()
        code, _, err = self.seal()
        self.assertEqual(code, 0, err)

    def test_changed_file_exits_one(self):
        (self.root / "notes.md").write_text("changed\n", encoding="utf-8")
        code, out, _ = self.verify()
        self.assertEqual(code, 1)
        self.assertIn("verify: FAILED", out)
        self.assertIn("CHANGED    notes.md", out)
        self.assertIn("size differs", out)

    def test_same_size_change_full_vs_quick(self):
        (self.root / "notes.md").write_text("NOTES\n", encoding="utf-8", newline="\n")
        code, out, _ = self.verify()
        self.assertEqual(code, 1)
        self.assertIn("sha256 differs", out)
        code, out, _ = self.verify("--mode", "quick")
        self.assertEqual(code, 0)
        self.assertIn("mode quick", out)

    def test_missing_and_extra_json(self):
        (self.root / "data" / "config.json").unlink()
        (self.root / "rogue.txt").write_text("rogue\n", encoding="utf-8")
        code, out, _ = self.verify("--format", "json")
        self.assertEqual(code, 1)
        data = json.loads(out)
        kinds = sorted((issue["kind"], issue["path"]) for issue in data["issues"])
        self.assertEqual(kinds, [("extra", "rogue.txt"), ("missing", "data/config.json")])
        self.assertFalse(data["ok"])

    def test_wrong_passphrase_exits_three(self):
        code, _, err = self.verify(env={"VAULTSEAM_PASSPHRASE": "wrong passphrase here"})
        self.assertEqual(code, 3)
        self.assertIn("MAC verification failed", err)

    def test_tampered_manifest_exits_three(self):
        manifest = json.loads(self.manifest.read_text(encoding="utf-8"))
        manifest["entries"][0]["sha256"] = "0" * 64
        self.manifest.write_text(json.dumps(manifest), encoding="utf-8")
        code, _, err = self.verify()
        self.assertEqual(code, 3)
        self.assertIn("MAC verification failed", err)

    def test_malformed_manifest_exits_three(self):
        self.manifest.write_text("{not json", encoding="utf-8")
        code, _, err = self.verify()
        self.assertEqual(code, 3)
        self.assertIn("not valid JSON", err)
        self.manifest.write_text(json.dumps({"schema": "other"}), encoding="utf-8")
        code, _, err = self.verify()
        self.assertEqual(code, 3)
        self.assertIn("missing", err.lower())

    def test_missing_manifest_exits_three(self):
        code, _, err = run_cli(
            ["verify", str(self.root), "--manifest", str(self.base / "nope.json")],
            env=self.env,
        )
        self.assertEqual(code, 3)
        self.assertIn("cannot read manifest", err)

    def test_missing_root_exits_three(self):
        code, _, err = run_cli(
            ["verify", str(self.base / "gone"), "--manifest", str(self.manifest)],
            env=self.env,
        )
        self.assertEqual(code, 3)
        self.assertIn("not a directory", err)

    def test_out_file(self):
        out_file = self.base / "report.json"
        code, out, _ = self.verify("--format", "json", "--out", str(out_file))
        self.assertEqual(code, 0)
        self.assertEqual(out, "")
        self.assertTrue(json.loads(out_file.read_text(encoding="utf-8"))["ok"])


class DiffInspectCliTests(CliBase):
    def test_diff_identical_and_changed(self):
        self.seal()
        code, out, _ = run_cli(["diff", str(self.manifest), str(self.manifest)])
        self.assertEqual(code, 0)
        self.assertIn("diff: identical", out)
        (self.root / "notes.md").write_text("changed content\n", encoding="utf-8")
        (self.root / "new.txt").write_text("new\n", encoding="utf-8")
        (self.root / "docs" / "readme.txt").unlink()
        other = self.base / "other.json"
        code, _, err = run_cli(
            ["seal", str(self.root), "--manifest", str(other), "--iterations", "50000"],
            env=self.env,
        )
        self.assertEqual(code, 0, err)
        code, out, _ = run_cli(["diff", str(self.manifest), str(other)])
        self.assertEqual(code, 1)
        self.assertIn("diff: different", out)
        self.assertIn("ADDED    new.txt", out)
        self.assertIn("REMOVED  docs/readme.txt", out)
        self.assertIn("CHANGED  notes.md", out)
        code, out, _ = run_cli(["diff", str(self.manifest), str(other), "--format", "json"])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data["added"], ["new.txt"])
        self.assertEqual(data["removed"], ["docs/readme.txt"])
        self.assertEqual(data["changed"][0]["path"], "notes.md")
        self.assertIn("size", data["changed"][0]["fields"])
        self.assertIn("sha256", data["changed"][0]["fields"])

    def test_diff_malformed_exits_three(self):
        self.seal()
        bad = self.base / "bad.json"
        bad.write_text("{}", encoding="utf-8")
        code, _, err = run_cli(["diff", str(self.manifest), str(bad)])
        self.assertEqual(code, 3)

    def test_inspect_text_and_json(self):
        code, _, err = self.seal("--exclude", "docs/**")
        self.assertEqual(code, 0, err)
        code, out, _ = run_cli(["inspect", str(self.manifest)])
        self.assertEqual(code, 0)
        self.assertIn("schema: vaultseam/manifest/v1", out)
        self.assertIn("kdf pbkdf2-sha256", out)
        self.assertIn("iterations 50000", out)
        self.assertIn("entries: 3 (2 files, 1 dirs, 0 symlinks)", out)
        self.assertIn("mac: present", out)
        self.assertNotIn("salt", out)
        code, out, _ = run_cli(["inspect", str(self.manifest), "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["files"], 2)
        self.assertEqual(data["key"]["kdf"], "pbkdf2-sha256")
        self.assertEqual(data["watermark"], "llnzfr")
        self.assertNotIn("salt", out)

    def test_inspect_invalid_exits_three(self):
        bad = self.base / "bad.json"
        bad.write_text("[]", encoding="utf-8")
        code, _, err = run_cli(["inspect", str(bad)])
        self.assertEqual(code, 3)

    def test_version_subprocess(self):
        env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
        proc = subprocess.run(
            [sys.executable, "-m", "vaultseam", "--version"],
            capture_output=True, text=True, encoding="utf-8", env=env, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "vaultseam 1.0.0 (llnzfr)")
