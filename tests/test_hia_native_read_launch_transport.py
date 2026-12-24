# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual strict decoder controls for compiled NativeRead launch transport."""

import base64
import hashlib
import pathlib
import unittest
import zlib

SOURCE = pathlib.Path(__file__).resolve().parents[1] / "src/mcp/runtime/hia_native_read_launch_transport.py"
NAMESPACE = {"__name__": "_native_read_transport_test"}
exec(compile(SOURCE.read_bytes(), str(SOURCE), "exec", dont_inherit=True, optimize=0), NAMESPACE)
decode = NAMESPACE["_hnr_decode_launch_payload"]


def arguments(raw):
    return (base64.b64encode(zlib.compress(raw, 9)).decode("ascii"),
            len(raw), hashlib.sha256(raw).hexdigest())


class NativeReadLaunchTransportTests(unittest.TestCase):
    def test_complete_utf8_bytes_are_preserved(self):
        raw = "# hépta\r\nvalue = '世界'\n".encode("utf-8")
        result = decode(*arguments(raw))
        self.assertIs(type(result), bytes)
        self.assertEqual(result, raw)

    def test_decoder_returns_source_without_executing_it(self):
        raw = b"raise RuntimeError('source must remain data')\n"
        self.assertEqual(decode(*arguments(raw)), raw)

    def test_original_maximum_source_extent_is_accepted(self):
        raw = b"#" + b"x" * 262142 + b"\n"
        self.assertEqual(len(raw), 262144)
        self.assertEqual(decode(*arguments(raw)), raw)

    def test_wrong_encoded_types_are_rejected(self):
        encoded, count, digest = arguments(b"pass\n")
        for value in (None, True, 1, encoded.encode(), [], {}):
            with self.subTest(value=repr(value)):
                with self.assertRaises(ValueError):
                    decode(value, count, digest)

    def test_encoded_extent_is_bounded(self):
        _, count, digest = arguments(b"pass\n")
        for value in ("", "A", "AAAAA", "A" * 131076):
            with self.subTest(length=len(value)):
                with self.assertRaises(ValueError):
                    decode(value, count, digest)

    def test_noncanonical_base64_is_rejected(self):
        encoded, count, digest = arguments(b"pass\n")
        aliases = [encoded + "\n", encoded + "====", " " + encoded,
                   encoded[:4] + "\n" + encoded[4:], encoded[:-1] + "é"]
        # A nonzero unused padding bit can decode to exactly the same bytes.
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        padding = len(encoded) - len(encoded.rstrip("="))
        self.assertIn(padding, (1, 2))
        position = len(encoded) - padding - 1
        alias = encoded[:position] + alphabet[alphabet.index(encoded[position]) | 1] + encoded[position + 1:]
        self.assertNotEqual(alias, encoded)
        self.assertEqual(base64.b64decode(alias, validate=True), base64.b64decode(encoded))
        aliases.append(alias)
        for value in aliases:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    decode(value, count, digest)

    def test_invalid_base64_alphabet_is_rejected(self):
        _, count, digest = arguments(b"pass\n")
        for value in ("!!!!", "____", "----", "===="):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    decode(value, count, digest)

    def test_wrong_source_extent_types_and_bounds_are_rejected(self):
        encoded, count, digest = arguments(b"pass\n")
        for value in (None, True, False, 1.0, str(count), 0, -1, 262145):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    decode(encoded, value, digest)

    def test_changed_source_extent_is_rejected(self):
        encoded, count, digest = arguments(b"pass\n")
        for value in (count - 1, count + 1):
            with self.subTest(count=value):
                with self.assertRaises(ValueError):
                    decode(encoded, value, digest)

    def test_wrong_digest_types_and_formats_are_rejected(self):
        encoded, count, digest = arguments(b"pass\n")
        for value in (None, True, digest.encode(), "", digest[:-1], digest.upper(), "g" * 64):
            with self.subTest(value=repr(value)):
                with self.assertRaises(ValueError):
                    decode(encoded, count, value)

    def test_changed_digest_is_rejected(self):
        encoded, count, digest = arguments(b"pass\n")
        changed = ("0" if digest[0] != "0" else "1") + digest[1:]
        with self.assertRaises(ValueError):
            decode(encoded, count, changed)

    def test_truncated_zlib_stream_is_rejected(self):
        raw = b"pass\n"
        compressed = zlib.compress(raw, 9)
        encoded, count, digest = arguments(raw)
        for cut in (1, 2, len(compressed) - 1):
            with self.subTest(cut=cut):
                damaged = base64.b64encode(compressed[:-cut]).decode("ascii")
                with self.assertRaises(ValueError):
                    decode(damaged, count, digest)

    def test_trailing_and_concatenated_streams_are_rejected(self):
        raw = b"pass\n"
        encoded, count, digest = arguments(raw)
        compressed = zlib.compress(raw, 9)
        for suffix in (b"\x00", b"trailing", zlib.compress(b"second source", 9)):
            with self.subTest(suffix=repr(suffix)):
                damaged = base64.b64encode(compressed + suffix).decode("ascii")
                with self.assertRaises(ValueError):
                    decode(damaged, count, digest)

    def test_decompression_cannot_exceed_declared_source(self):
        compressed = base64.b64encode(zlib.compress(b"x" * 524288, 9)).decode("ascii")
        with self.assertRaises(ValueError):
            decode(compressed, 262144, hashlib.sha256(b"x" * 262144).hexdigest())

    def test_non_zlib_input_is_rejected(self):
        encoded = base64.b64encode(b"not zlib").decode("ascii")
        with self.assertRaises(ValueError):
            decode(encoded, 5, hashlib.sha256(b"pass\n").hexdigest())

    def test_non_utf8_source_is_rejected(self):
        with self.assertRaises(UnicodeDecodeError):
            decode(*arguments(b"\xff\xfe"))

    def test_empty_decoded_source_is_rejected(self):
        with self.assertRaises(ValueError):
            decode(*arguments(b""))


if __name__ == "__main__":
    unittest.main(verbosity=2)
