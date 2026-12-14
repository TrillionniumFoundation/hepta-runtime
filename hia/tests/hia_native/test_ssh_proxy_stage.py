#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent receipt and create-only publication controls; fixtures never execute."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("ssh_stage_under_test", ROOT / "scripts/hia_native_ssh_proxy_stage.py")
STAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STAGE)


class SshProxyStageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="ssh-stage-controls-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.bundle = self.root / "bundle"
        self.bundle.mkdir()
        self.raw = b"opaque test artifact: never executed\n"
        self.commit = "1" * 40
        self.manifest = {
            "schema": STAGE.SCHEMA, "target": "linux-x86_64", "scope": "test_fixture_only",
            "runtime": {"commit": self.commit},
            "capsule": {"name": STAGE.CAPSULE, "mode": "0500", "bytes": len(self.raw),
                        "sha256": hashlib.sha256(self.raw).hexdigest()},
        }
        (self.bundle / STAGE.CAPSULE).write_bytes(self.raw)
        self.trusted_sha = self.write_manifest(self.manifest)

    def write_manifest(self, manifest):
        raw = (json.dumps(manifest, sort_keys=True) + "\n").encode()
        (self.bundle / "manifest.json").write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def snapshot(self, expected_sha=None, expected_commit=None):
        return STAGE.capsule_snapshot(self.bundle, expected_commit or self.commit,
                                      expected_sha or self.trusted_sha)

    def test_snapshot_and_new_persistent_file_have_exact_bytes_and_mode(self):
        manifest, raw = self.snapshot()
        self.assertEqual(manifest, self.manifest)
        self.assertEqual(raw, self.raw)
        output = self.root / "staged"
        STAGE.publish(output, raw)
        self.assertEqual(output.read_bytes(), raw)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o500)
        self.assertEqual(list(self.root.glob(".ssh-proxy-stage-*")), [])

    def test_coherent_replacement_cannot_replace_independently_trusted_digest(self):
        replacement = b"a different internally consistent transfer\n"
        changed = json.loads(json.dumps(self.manifest))
        changed["capsule"].update(bytes=len(replacement), sha256=hashlib.sha256(replacement).hexdigest())
        (self.bundle / STAGE.CAPSULE).write_bytes(replacement)
        replacement_sha = self.write_manifest(changed)
        (self.bundle / "SHA256SUMS").write_text(replacement_sha + "  manifest.json\n")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.snapshot()

    def test_different_commit_is_refused(self):
        with self.assertRaisesRegex(ValueError, "different Runtime commit"):
            self.snapshot(expected_commit="2" * 40)

    def test_changed_short_and_long_capsules_are_refused(self):
        for raw in (b"X" + self.raw[1:], self.raw[:-1], self.raw + b"X"):
            with self.subTest(bytes=len(raw)):
                (self.bundle / STAGE.CAPSULE).write_bytes(raw)
                with self.assertRaises(ValueError):
                    self.snapshot()

    def test_manifest_semantics_remain_required_under_an_exact_digest(self):
        cases = [("schema", "unknown"), ("target", "darwin-aarch64"), ("scope", "")]
        for key, value in cases:
            changed = json.loads(json.dumps(self.manifest))
            changed[key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                self.snapshot(expected_sha=self.write_manifest(changed))
        for key, value in (("name", "../elsewhere"), ("mode", "0755"), ("bytes", True),
                           ("sha256", "0" * 63)):
            changed = json.loads(json.dumps(self.manifest))
            changed["capsule"][key] = value
            with self.subTest(field=key), self.assertRaises(ValueError):
                self.snapshot(expected_sha=self.write_manifest(changed))

    def test_symlink_and_fifo_inputs_are_refused_without_following_or_waiting(self):
        for name in ("manifest.json", STAGE.CAPSULE):
            path = self.bundle / name
            original = path.read_bytes()
            target = self.root / (name + ".retained")
            target.write_bytes(original)
            for kind in ("symlink", "fifo"):
                path.unlink()
                if kind == "symlink":
                    path.symlink_to(target)
                else:
                    os.mkfifo(path)
                try:
                    with self.subTest(name=name, kind=kind), self.assertRaises((OSError, ValueError)):
                        self.snapshot()
                    self.assertEqual(target.read_bytes(), original)
                finally:
                    path.unlink()
                    path.write_bytes(original)

    def test_existing_paths_and_competing_publications_preserve_one_owner(self):
        retained = self.root / "retained"
        retained.write_bytes(b"original")
        identity = (retained.stat().st_dev, retained.stat().st_ino, retained.read_bytes())
        for name, target in (("retained", None), ("linked", retained),
                             ("dangling", self.root / "missing")):
            output = self.root / name
            if target is not None:
                output.symlink_to(target)
            with self.subTest(name=name), self.assertRaises(FileExistsError):
                STAGE.publish(output, self.raw)
            self.assertEqual((retained.stat().st_dev, retained.stat().st_ino,
                              retained.read_bytes()), identity)
            if target is not None:
                self.assertEqual(output.readlink(), target)
        barrier = threading.Barrier(2)
        output = self.root / "race"

        def contender(raw):
            barrier.wait(timeout=5)
            try:
                STAGE.publish(output, raw)
                return raw
            except FileExistsError:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(contender, raw) for raw in (b"first", b"second")]
            winners = [raw for future in futures if (raw := future.result(timeout=5)) is not None]
        self.assertEqual(len(winners), 1)
        self.assertEqual(output.read_bytes(), winners[0])
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o500)
        self.assertEqual(list(self.root.glob(".ssh-proxy-stage-*")), [])


if __name__ == "__main__":
    unittest.main()
