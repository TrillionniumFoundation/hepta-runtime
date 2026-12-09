# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Real filesystem controls for source capture before native construction."""
from __future__ import annotations

import importlib.util
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
READERS = (
    ("scripts/public_hia_service_compiler.py", "read_regular"),
    ("scripts/public_hia_service_external.py", "read_regular"),
    ("scripts/public_current_member_compiler.py", "read"),
    ("scripts/public_current_service_helper.py", "read"),
)


def load_reader(relative, function):
    spec = importlib.util.spec_from_file_location("source_capture_" + Path(relative).stem,
                                                 ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return getattr(module, function)


class SourceCaptureTests(unittest.TestCase):
    def test_source_regeneration_preserves_the_complete_prior_domain(self):
        correction = json.loads((ROOT / "authoring/source_capture_20261209/RELATION.json").read_bytes())
        retained = correction["source_graph_preservation"]
        binding = json.loads((ROOT / "native/runtime_mcp_sources.json").read_bytes())
        relation = json.loads((ROOT / ".github/scripts/hia_runtime_public_source_relation.json").read_bytes())
        names = sorted(set(binding["sources"]) - set(retained["new_sources"]))
        self.assertEqual(len(names), retained["prior_source_count"])
        raw = (json.dumps(names, sort_keys=True, separators=(",", ":")) + "\n").encode()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), retained["prior_source_names_sha256"])
        for name, expected in retained["previously_unregistered_inputs"].items():
            with self.subTest(source=name):
                raw = (ROOT / name).read_bytes()
                self.assertEqual({"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}, expected)
                self.assertEqual(binding["sources"][name], expected)
                self.assertEqual({key: relation["additions"][name][key] for key in expected}, expected)

    def test_capture_correction_preserves_every_other_source_byte(self):
        relation = json.loads((ROOT / "authoring/source_capture_20261209/RELATION.json").read_bytes())
        self.assertEqual(set(relation["files"]), {name for name, _ in READERS})
        self.assertFalse(relation["current_product_qualified"])
        self.assertFalse(relation["historical_pass_relabelled"])
        for relative, row in relation["files"].items():
            with self.subTest(reader=relative):
                current = (ROOT / relative).read_bytes()
                self.assertEqual({"bytes": len(current), "sha256": hashlib.sha256(current).hexdigest()},
                                 row["current"])
                previous = current.decode()
                for change in reversed(row["changes"]):
                    self.assertEqual(previous.count(change["after"]), 1)
                    previous = previous.replace(change["after"], change["before"], 1)
                previous = previous.encode()
                self.assertEqual({"bytes": len(previous), "sha256": hashlib.sha256(previous).hexdigest()},
                                 row["prior"])
                restored = previous.decode()
                for change in row["changes"]:
                    self.assertEqual(restored.count(change["before"]), 1)
                    restored = restored.replace(change["before"], change["after"], 1)
                self.assertEqual(restored.encode(), current)

    def test_unchanged_empty_and_binary_files_are_captured_exactly(self):
        with tempfile.TemporaryDirectory(prefix="hia-source-capture-") as folder:
            path = Path(folder).resolve() / "input"
            for relative, name in READERS:
                for raw in (b"", bytes(range(256)) * 8192):
                    with self.subTest(reader=relative, length=len(raw)):
                        path.write_bytes(raw)
                        path.chmod(0o644)
                        self.assertEqual(load_reader(relative, name)(path), raw)

    def test_fifo_replacement_after_metadata_cannot_block_source_capture(self):
        # A separate process makes an old blocking open a bounded, observable
        # failure. The race replaces a real regular input with a writerless FIFO
        # immediately after its first lstat; no artificial read result is used.
        child = r'''
import importlib.util,json,os,sys,tempfile
from pathlib import Path
from unittest.mock import patch
spec=importlib.util.spec_from_file_location("capture_reader",sys.argv[1])
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
with tempfile.TemporaryDirectory(prefix="hia-capture-fifo-") as folder:
    path=Path(folder).resolve()/"source"
    path.write_bytes(b"admitted source")
    path.chmod(0o644)
    original=Path.lstat
    changed=False
    def replace_after_metadata(self,*args,**kwargs):
        global changed
        observed=original(self,*args,**kwargs)
        if self==path and not changed:
            changed=True
            path.unlink()
            os.mkfifo(path,0o644)
        return observed
    descriptors=len(os.listdir("/proc/self/fd"))
    with patch.object(Path,"lstat",replace_after_metadata):
        try:
            getattr(module,sys.argv[2])(path)
        except (ValueError,OSError):
            assert changed
        else:
            raise AssertionError("replaced non-regular source was accepted")
    assert len(os.listdir("/proc/self/fd"))==descriptors
    print(json.dumps({"fifo_replaced":changed,"rejected":True,"descriptor_leak":False}))
'''
        for relative, name in READERS:
            with self.subTest(reader=relative):
                try:
                    result = subprocess.run([sys.executable, "-I", "-B", "-c", child,
                                             str(ROOT / relative), name],
                                            capture_output=True, timeout=3, check=False)
                except subprocess.TimeoutExpired:
                    self.fail(relative + " blocked opening a FIFO after its metadata check")
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual(json.loads(result.stdout), {
                    "fifo_replaced": True, "rejected": True, "descriptor_leak": False})

    def test_symlink_and_hardlink_sources_are_refused(self):
        with tempfile.TemporaryDirectory(prefix="hia-source-alias-") as folder:
            root = Path(folder).resolve()
            actual = root / "actual"
            actual.write_bytes(b"source")
            actual.chmod(0o644)
            (root / "symlink").symlink_to(actual)
            (root / "hardlink").hardlink_to(actual)
            for relative, name in READERS:
                reader = load_reader(relative, name)
                for alias in ("actual", "symlink", "hardlink"):
                    with self.subTest(reader=relative, alias=alias):
                        with self.assertRaises((ValueError, OSError)):
                            reader(root / alias)

    def test_growth_during_capture_is_bounded_and_rejected_without_descriptor_leaks(self):
        with tempfile.TemporaryDirectory(prefix="hia-source-growth-") as folder:
            path = Path(folder).resolve() / "input"
            original_read = os.read
            for relative, name in READERS:
                with self.subTest(reader=relative):
                    original = b"x" * (2 * 1024 * 1024)
                    path.write_bytes(original)
                    path.chmod(0o644)
                    changed, captured = False, 0

                    def grow_after_read(descriptor, count):
                        nonlocal changed, captured
                        chunk = original_read(descriptor, count)
                        captured += len(chunk)
                        if not changed:
                            changed = True
                            with path.open("ab") as stream:
                                stream.write(b"y" * (3 * 1024 * 1024))
                        return chunk

                    reader = load_reader(relative, name)
                    descriptors = len(os.listdir("/proc/self/fd"))
                    with patch.object(os, "read", grow_after_read):
                        with self.assertRaises(ValueError):
                            reader(path)
                    self.assertTrue(changed)
                    self.assertLessEqual(captured, len(original) + 1)
                    self.assertEqual(len(os.listdir("/proc/self/fd")), descriptors)


if __name__ == "__main__":
    unittest.main()
