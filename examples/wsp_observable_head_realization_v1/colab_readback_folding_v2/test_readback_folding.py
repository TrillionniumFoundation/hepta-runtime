# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Only synthetic bytes and fake Contents responses; no SDK or provider."""
import base64
import os
from pathlib import Path
import tempfile
import unittest
import colab_input_stage as m

COUNTS = {"fake_GET": 0, "fake_PUT": 0, "fake_metadata": 0}

class FixedContents:
    def __init__(self, value):
        self.value = value
    def _request(self, method, path, params=None):
        assert method == "GET" and params == {"content": "1"}
        COUNTS["fake_GET"] += 1
        return self.value

class FoldedContents:
    def __init__(self):
        self.dirs, self.files, self.puts = set(), {}, []
        self.fail_after_write = False
        self.get_override = None
        self.get_error = None
    def list_dir(self, path):
        COUNTS["fake_metadata"] += 1
        if path in self.dirs:
            return {"type": "directory", "content": [
                {"name": p.rsplit("/", 1)[1], "type": "file"}
                for p in sorted(self.files) if p.rsplit("/", 1)[0] == path]}
        if path in self.files:
            return {"type": "file", "size": len(self.files[path])}
        raise FileNotFoundError()
    def _request(self, method, path, params=None, json_data=None):
        if method == "PUT":
            assert json_data == {"type": "directory"}
            assert path not in self.dirs
            COUNTS["fake_PUT"] += 1
            self.puts.append("__directory__")
            self.dirs.add(path)
            return {"type": "directory"}
        assert method == "GET" and params == {"content": "1"}
        COUNTS["fake_GET"] += 1
        raw = self.files[path]
        if path.endswith("/OWNER.json"):
            return {"type": "file", "format": "text", "content": raw.decode("utf-8")}
        if self.get_error is not None:
            raise self.get_error
        if self.get_override is not None:
            return self.get_override
        return {"type": "file", "format": "base64",
                "content": base64.encodebytes(raw).decode("ascii")}
    def upload(self, local, remote):
        assert remote not in self.files
        COUNTS["fake_PUT"] += 1
        self.puts.append(remote.rsplit("/", 1)[1])
        self.files[remote] = Path(local).read_bytes()
        if self.fail_after_write and remote.endswith("/inputs.tar"):
            raise TimeoutError("fixture-secret-never-log")

class FoldingTests(unittest.TestCase):
    payload = bytes(range(256))

    def read(self, value, size=None, sha=None):
        raw = self.payload
        stage = object.__new__(m.Stage)
        stage.contents, stage.remote = FixedContents(value), "/synthetic"
        return stage.readback("fixed", len(raw) if size is None else size,
                              m.digest(raw) if sha is None else sha)

    def test_01_canonical_unfolded(self):
        text = base64.b64encode(self.payload).decode("ascii")
        self.assertEqual(m.decode_readback_base64(text, len(self.payload)), self.payload)

    def test_02_jupyter_LF_and_old_strict_failure(self):
        text = base64.encodebytes(self.payload).decode("ascii")
        with self.assertRaises(ValueError):
            base64.b64decode(text, validate=True)
        self.assertEqual(m.decode_readback_base64(text, len(self.payload)), self.payload)

    def test_03_CRLF(self):
        text = base64.encodebytes(self.payload).decode("ascii").replace("\n", "\r\n")
        self.assertEqual(m.decode_readback_base64(text, len(self.payload)), self.payload)

    def test_04_padding_and_fold_boundaries(self):
        for size in (0, 1, 2, 3, 57, 58):
            with self.subTest(size=size):
                raw = self.payload[:size]
                for text in (base64.b64encode(raw).decode(),
                             base64.encodebytes(raw).decode(),
                             base64.encodebytes(raw).decode().replace("\n", "\r\n")):
                    self.assertEqual(m.decode_readback_base64(text, size), raw)

    def test_05_exact_UTF8_text(self):
        raw = "owner-\u03bb".encode("utf-8")
        result = self.read({"type": "file", "format": "text", "content": raw.decode()},
                           len(raw), m.digest(raw))
        self.assertEqual(result, {"bytes": len(raw), "sha256": m.digest(raw)})

    def test_06_non_ASCII_rejected(self):
        for bad in ("Zg=\u00a0", "Zg=\u2028", "Zg=\ud800"):
            with self.subTest(kind=repr(bad)):
                with self.assertRaises(m.StageError):
                    m.decode_readback_base64(bad, 1)

    def test_07_other_ASCII_whitespace_rejected(self):
        for c in (" ", "\t", "\v", "\f"):
            with self.subTest(character=ord(c)):
                with self.assertRaises(m.StageError):
                    m.decode_readback_base64("Zg=="+c, 1)

    def test_08_bare_CR_rejected(self):
        for bad in ("Zg==\r", "Zg=\r=", "Zg==\r\r\n"):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(m.StageError):
                    m.decode_readback_base64(bad, 1)

    def test_09_padding_and_invalid_alphabet(self):
        for bad in ("Zg=", "Zg===", "Zg=!", "!g==", "===="):
            with self.subTest(bad=bad):
                with self.assertRaises(m.StageError):
                    m.decode_readback_base64(bad, 1)

    def test_10_noncanonical_pad_bits_rejected(self):
        # Python's strict decoder accepts this spelling but canonical Base64 does not.
        self.assertEqual(base64.b64decode("Zh==", validate=True), b"f")
        with self.assertRaisesRegex(m.StageError, "INPUT_REMOTE_NONCANONICAL_BASE64"):
            m.decode_readback_base64("Zh==", 1)

    def test_11_declared_length_and_folding_cap(self):
        for bad, size in (("Zg==\n\n\n", 1), ("Zg==", 0), ("Zg==", True),
                          ("", m.MAX_TOTAL+1)):
            with self.subTest(size=size):
                with self.assertRaises(m.StageError):
                    m.decode_readback_base64(bad, size)

    def test_12_raw_length_and_SHA_required(self):
        value = {"type": "file", "format": "base64", "content": "Zm8="}
        with self.assertRaisesRegex(m.StageError, "INPUT_REMOTE_BYTES_MISMATCH"):
            self.read(value, 3, m.digest(b"foo"))
        value["content"] = base64.encodebytes(self.payload).decode()
        with self.assertRaisesRegex(m.StageError, "INPUT_REMOTE_BYTES_MISMATCH"):
            self.read(value, len(self.payload), "0"*64)

    def test_13_contents_schema_required(self):
        for value in (None, [], {}, {"type": "directory"},
                      {"type": "file", "format": None, "content": None},
                      {"type": "file", "format": "base64", "content": []},
                      {"type": "file", "format": "text", "content": 123}):
            with self.subTest(value_type=type(value).__name__):
                with self.assertRaises(m.StageError):
                    self.read(value)

    def stage_fixture(self):
        tmp = tempfile.TemporaryDirectory(prefix="folded-readback-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).resolve()
        os.chmod(root, 0o700)
        original = root/"original"
        m.write_new(original, self.payload)
        row = {"name": "inputs.tar", "path": str(original),
               "bytes": len(self.payload), "sha256": m.digest(self.payload)}
        manifest = {"schema": "hepta-private-input-manifest-v1",
                    "owning_task": "pure-fixture", "is_private": True,
                    "license_name": "synthetic-test", "total_bytes": row["bytes"],
                    "files": [row]}
        raw = m.canonical(manifest)+b"\n"
        contents = FoldedContents()
        stage = m.Stage(root/"state", {"task_id": "pure-fixture"}, raw, manifest, contents)
        return stage, contents

    def test_14_full_stage_LF_READY_once(self):
        stage, contents = self.stage_fixture()
        result = stage.advance()
        self.assertEqual(result["status"], "READY_FOR_EXECUTION")
        self.assertEqual(contents.puts, ["__directory__", "OWNER.json", "inputs.tar"])
        result = stage.advance(observe_only=True)
        self.assertEqual(result["status"], "READY_FOR_EXECUTION")
        self.assertEqual(len(contents.puts), 3)

    def test_15_unknown_PUT_observed_never_replayed(self):
        stage, contents = self.stage_fixture()
        contents.fail_after_write = True
        first = stage.advance()
        self.assertEqual(first["status"], "RECONCILIATION_REQUIRED")
        self.assertEqual(first["effects"]["inputs.tar"]["write_attempts"], 1)
        result = stage.advance(observe_only=True)
        self.assertEqual(result["status"], "READY_FOR_EXECUTION")
        self.assertEqual(len(contents.puts), 3)
        self.assertNotIn("fixture-secret", m.canonical(result).decode())

    def test_16_safe_encoding_diagnostics_preserved(self):
        stage, contents = self.stage_fixture()
        secret = "fixture-secret-never-log"
        contents.get_override = {"type": "file", "format": "base64", "content": secret}
        result = stage.advance()
        effect = result["effects"]["inputs.tar"]
        self.assertEqual(result["status"], "RECONCILIATION_REQUIRED")
        self.assertEqual(effect["error_type"], "StageError")
        self.assertIn(effect["error_code"], m.READBACK_ERROR_CODES)
        self.assertEqual(effect["readback_metadata"]["content_characters"], len(secret))
        self.assertIsNone(effect["readback_metadata"]["http_status"])
        self.assertIsNone(effect["readback_metadata"]["wire_response_bytes"])
        self.assertNotIn(secret, m.canonical(result).decode())
        self.assertEqual(len(contents.puts), 3)

    def test_17_unknown_transport_exception_not_exposed_or_replayed(self):
        stage, contents = self.stage_fixture()
        contents.get_error = RuntimeError("fixture-token-never-log")
        first = stage.advance()
        self.assertEqual(first["status"], "RECONCILIATION_REQUIRED")
        self.assertEqual(first["effects"]["inputs.tar"]["error_code"],
                         "INPUT_READBACK_UNCLASSIFIED")
        self.assertNotIn("fixture-token", m.canonical(first).decode())
        second = stage.advance(observe_only=True)
        self.assertEqual(second["status"], "RECONCILIATION_REQUIRED")
        self.assertEqual(len(contents.puts), 3)

    def test_18_mismatch_hash_is_retained_without_content(self):
        stage, contents = self.stage_fixture()
        wrong = bytes(reversed(self.payload))
        contents.get_override = {"type": "file", "format": "base64",
                                 "content": base64.encodebytes(wrong).decode()}
        result = stage.advance()
        effect = result["effects"]["inputs.tar"]
        self.assertEqual(effect["error_code"], "INPUT_REMOTE_BYTES_MISMATCH")
        self.assertEqual(effect["readback_metadata"]["decoded_bytes"], len(wrong))
        self.assertEqual(effect["readback_metadata"]["decoded_sha256"], m.digest(wrong))
        self.assertEqual(effect["write_attempts"], 1)
        self.assertEqual(len(contents.puts), 3)
