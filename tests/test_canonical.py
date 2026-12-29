import hashlib
import unittest

from vaultseam.canonical import CanonicalError, canonical_bytes, sha256_hex


class CanonicalTests(unittest.TestCase):
    def test_keys_are_sorted_and_compact(self):
        self.assertEqual(canonical_bytes({"b": 1, "a": [2, 3]}), b'{"a":[2,3],"b":1}')

    def test_unicode_is_kept_as_utf8(self):
        self.assertEqual(canonical_bytes({"name": "café"}), '{"name":"café"}'.encode("utf-8"))

    def test_primitives(self):
        self.assertEqual(canonical_bytes(None), b"null")
        self.assertEqual(canonical_bytes(True), b"true")
        self.assertEqual(canonical_bytes(False), b"false")
        self.assertEqual(canonical_bytes(0), b"0")
        self.assertEqual(canonical_bytes(-7), b"-7")
        self.assertEqual(canonical_bytes("x"), b'"x"')

    def test_nested_stability(self):
        first = {"z": {"y": 1, "x": 2}, "a": [{"d": 1, "c": 2}]}
        second = {"a": [{"c": 2, "d": 1}], "z": {"x": 2, "y": 1}}
        self.assertEqual(canonical_bytes(first), canonical_bytes(second))

    def test_floats_are_rejected(self):
        with self.assertRaises(CanonicalError):
            canonical_bytes({"size": 1.5})
        with self.assertRaises(CanonicalError):
            canonical_bytes(float("nan"))
        with self.assertRaises(CanonicalError):
            canonical_bytes(float("inf"))

    def test_non_string_keys_rejected(self):
        with self.assertRaises(CanonicalError):
            canonical_bytes({1: "a"})

    def test_unsupported_types_rejected(self):
        for value in ({1, 2}, b"bytes", object()):
            with self.assertRaises(CanonicalError):
                canonical_bytes({"v": value})

    def test_sha256_hex(self):
        self.assertEqual(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        self.assertEqual(sha256_hex(b"abc"), hashlib.sha256(b"abc").hexdigest())
