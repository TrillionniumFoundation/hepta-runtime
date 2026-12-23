#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Pure source/data controls. No Runtime, controller, SSH or device execution."""
import base64
import hashlib
import importlib.util
import json
import os
import pathlib
import stat
import struct
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("mac_public", HERE / "qualify_macos_private_public_subset.py")
subject = importlib.util.module_from_spec(spec)
spec.loader.exec_module(subject)

class SourceControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hepta-mac-source-control-")
        self.root = pathlib.Path(self.temporary.name).resolve()

    def tearDown(self):
        self.temporary.cleanup()

    def file(self, name="input", data=b"exact bytes\n"):
        path = self.root / name
        path.write_bytes(data)
        return path

    def test_complete_capture_and_private_creation(self):
        path = self.file()
        raw, pin = subject.capture(path)
        self.assertEqual(raw, b"exact bytes\n")
        self.assertEqual(pin["sha256"], hashlib.sha256(raw).hexdigest())
        other = self.root / "installed"
        self.assertEqual(subject.write_new(other, raw, 0o500)[0], raw)
        self.assertEqual(stat.S_IMODE(other.stat().st_mode), 0o500)

    def test_capture_refuses_hardlink_and_symlink(self):
        path = self.file()
        alias = self.root / "alias"
        alias.symlink_to(path)
        with self.assertRaises(ValueError):
            subject.capture(alias)
        alias.unlink()
        os.link(path, alias)
        with self.assertRaises(ValueError):
            subject.capture(path)

    def test_fifo_replacement_refuses_without_blocking(self):
        path = self.file(data=b"")
        original = subject.os.open
        attempted = []
        def replace(name, flags, *args, **kwargs):
            if pathlib.Path(name) == path:
                attempted.append(flags)
                path.unlink()
                os.mkfifo(path)
            return original(name, flags, *args, **kwargs)
        with mock.patch.object(subject.os, "open", replace), self.assertRaises(ValueError):
            subject.capture(path)
        self.assertEqual(len(attempted), 1)
        self.assertTrue(attempted[0] & os.O_NONBLOCK)

    def test_capture_rejects_growth_during_read(self):
        path = self.file()
        original = subject.os.read
        changed = False
        def mutate(fd, size):
            nonlocal changed
            raw = original(fd, size)
            if not changed:
                changed = True
                with path.open("ab") as writer:
                    writer.write(b"changed")
            return raw
        with mock.patch.object(subject.os, "read", mutate), self.assertRaises(ValueError):
            subject.capture(path)

    def test_install_never_replaces_existing_file(self):
        path = self.file()
        before = path.read_bytes()
        with self.assertRaises(FileExistsError):
            subject.write_new(path, b"replacement")
        self.assertEqual(path.read_bytes(), before)

    def one_source(self):
        root = self.root / "source"
        root.mkdir()
        raw = b"original-source\n"
        (root / "one.py").write_bytes(raw)
        rows = {"one.py": {"mode": "100644", "bytes": len(raw),
                           "sha256": subject.sha(raw),
                           "blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}}
        manifest = self.root / "rows.json"
        manifest.write_bytes(subject.canonical(rows))
        return root, rows, manifest

    def test_full_source_snapshot_and_changed_byte_refusal(self):
        root, rows, manifest = self.one_source()
        pin, tree = subject.sha(manifest.read_bytes()), subject.git_tree(rows)
        first = subject.source_snapshot(root, manifest, pin, tree)
        self.assertEqual(first["files"], 1)
        (root / "one.py").write_bytes(b"changed-source\n")
        with self.assertRaises(ValueError):
            subject.source_snapshot(root, manifest, pin, tree)

    def test_source_manifest_repin_does_not_bypass_git_tree(self):
        root, rows, manifest = self.one_source()
        tree = subject.git_tree(rows)
        rows["one.py"]["blob"] = "0" * 40
        manifest.write_bytes(subject.canonical(rows))
        with self.assertRaises(ValueError):
            subject.source_snapshot(root, manifest, subject.sha(manifest.read_bytes()), tree)

    def test_source_path_traversal_and_mode_refused(self):
        _, rows, _ = self.one_source()
        row = next(iter(rows.values()))
        for key in ("../bad", "/bad", "a//b", "a/./b"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                subject.git_tree({key: row})
        with self.assertRaises(ValueError):
            subject.git_tree({"one": {**row, "mode": "100600"}})

    def sample_macho(self):
        return struct.pack("<8I", 0xfeedfacf, 0x0100000c, 0, 2, 1, 8, 0, 0) + struct.pack("<2I", 0, 8)

    def test_native_macho_header_and_wrong_architecture(self):
        raw = self.sample_macho()
        self.assertEqual(subject.macho_arm64(raw)["cpu_type"], 0x0100000c)
        for offset, value in ((0, 0x464c457f), (4, 0x01000007), (12, 6), (16, 2), (20, 4096), (36, 7)):
            changed = bytearray(raw)
            struct.pack_into("<I", changed, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                subject.macho_arm64(changed)

    def test_reply_identity_error_and_extent_controls(self):
        for raw in (b'{"jsonrpc":"2.0","id":7,"result":{"ok":true}}',
                    b'data: {"jsonrpc":"2.0","id":7,"result":{"ok":true}}\n\n'):
            self.assertEqual(subject.decode_reply(raw, 7), {"ok": True})
            with self.assertRaises(ValueError):
                subject.decode_reply(raw, 8)
        with self.assertRaises(RuntimeError):
            subject.decode_reply(b'{"id":7,"error":{"code":-32600}}', 7)
        with self.assertRaises(ValueError):
            subject.decode_reply(b"x" * (subject.MAX_WIRE + 1), 7)

    def test_original_replay_cannot_change_id_or_dispatch(self):
        original = {"request_id": "a" * 64}
        replay = {"request_id": "a" * 64, "reused": True,
                  "this_call_dispatch_started": False, "original_request_replayed": False}
        subject.validate_replay(original, replay)
        for key, value in (("request_id", "b" * 64), ("reused", False),
                           ("this_call_dispatch_started", True), ("original_request_replayed", True)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                subject.validate_replay(original, {**replay, key: value})

    def test_response_partial_retained_on_original_timeout(self):
        error = TimeoutError("original transport timeout")
        class Reply:
            count = 0
            def read1(self, limit):
                self.count += 1
                if self.count == 1:
                    return b"already observed original bytes"
                raise error
        partial = bytearray()
        with self.assertRaises(TimeoutError) as caught:
            subject.read_response(Reply(), partial, subject.time.monotonic() + 1)
        self.assertIs(caught.exception, error)
        self.assertEqual(partial, b"already observed original bytes")

    def test_request_identity_never_claims_delivery_or_auto_retry(self):
        result = {"_meta": {subject.ID_META: {"request_id": "a" * 64, "automatic_retry": False,
                                           "delivery_proven": False}}}
        self.assertEqual(subject.request_identity(result), "a" * 64)
        for key in ("automatic_retry", "delivery_proven"):
            changed = json.loads(json.dumps(result))
            changed["_meta"][subject.ID_META][key] = True
            with self.assertRaises(ValueError):
                subject.request_identity(changed)


    def actual_result(self):
        raw = (HERE / "original_native_result_record.json").read_bytes()
        self.assertEqual(subject.sha(raw), "1f19b0d5a81a45f9a5c02e6a007ba1965e9a521cabe02d9125d3a7bd8bd66177")
        record = json.loads(raw)
        payload = base64.b64decode(record["payload_base64"], validate=True)
        self.assertEqual(len(payload), record["payload_bytes"])
        self.assertEqual(subject.sha(payload), record["payload_sha256"])
        class Client:
            def call(self, name, args):
                if name != "request_result" or args["request_id"] != record["request_id"]:
                    raise AssertionError("unexpected public page request")
                offset, limit = args["offset"], args["limit"]
                chunk = payload[offset:offset + limit]
                return {"request_id": record["request_id"], "offset": offset,
                        "immutable_snapshot": True, "automatic_retry": False, "delivery_proven": False,
                        "total_bytes": len(payload), "result_sha256": subject.sha(payload),
                        "data_base64": base64.b64encode(chunk).decode(),
                        "next_offset": offset + len(chunk), "eof": offset + len(chunk) == len(payload)}
        path = self.root / "request-results-v2/archive" / record["request_id"][:2] / (record["request_id"] + ".json")
        path.parent.mkdir(parents=True)
        path.write_bytes(raw)
        return record, payload, path, Client()

    def test_actual_80ff_archive_result_and_all_public_pages(self):
        record, payload, _, client = self.actual_result()
        self.assertFalse((self.root / "request-results").exists())
        reconstructed, result = subject.reconstruct(client, self.root, record["request_id"])
        self.assertEqual(reconstructed, payload)
        self.assertEqual(result, {"request_id": record["request_id"], "sha256": record["payload_sha256"],
                                  "bytes": len(payload), "pages": 4})

    def test_archive_record_identity_extent_and_payload_refuse_mutation(self):
        record, payload, path, client = self.actual_result()
        changes = [("request_id", "b" * 64), ("state", "accepted"),
                   ("payload_bytes", len(payload) - 1), ("payload_bytes", True),
                   ("payload_sha256", "0" * 64),
                   ("payload_base64", base64.b64encode(payload + b"\n").decode())]
        for key, value in changes:
            path.write_bytes(subject.canonical({**record, key: value}))
            with self.subTest(field=key), self.assertRaises(ValueError):
                subject.reconstruct(client, self.root, record["request_id"])

    def test_fresh_archive_does_not_fall_back_to_legacy_or_wrong_shard(self):
        record, _, path, client = self.actual_result()
        raw = path.read_bytes()
        path.unlink()
        legacy = self.root / "request-results" / path.name
        legacy.parent.mkdir()
        legacy.write_bytes(raw)
        wrong = self.root / "request-results-v2/archive/00" / path.name
        wrong.parent.mkdir()
        wrong.write_bytes(raw)
        with self.assertRaises(FileNotFoundError):
            subject.reconstruct(client, self.root, record["request_id"])

if __name__ == "__main__":
    unittest.main()
