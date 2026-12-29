#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offline controls for the independent local ARM object observer."""

from argparse import Namespace
from copy import deepcopy
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch


API = runpy.run_path(str(Path(__file__).resolve().with_name("hia_arm64_local_objects.py")))


class LocalObjectTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.args = Namespace(hepta=self.root / "source", runtime=self.root / "runtime",
                              cold=self.root / "cold.json", output=self.root / "new",
                              cold_sha256=API["digest"](b"untrusted"))
        self.args.cold.write_bytes(b"untrusted")
        path = self.args.runtime / API["EXPORT"]
        path.parent.mkdir(parents=True)
        path.write_bytes(b"raise AssertionError('untrusted code executed')")

    def test_pins_are_checked_before_execution_or_writes(self):
        with patch("subprocess.run", side_effect=AssertionError("unexpected launch")):
            with self.assertRaisesRegex(ValueError, "original Runtime"):
                API["run"](self.args)
            self.args.cold_sha256 = "0" * 64
            with self.assertRaisesRegex(ValueError, "original cold"):
                API["run"](self.args)
        self.assertFalse(self.args.output.exists())

    def test_overlap_and_reuse_refused(self):
        for output in (self.args.runtime / "a", self.args.hepta / "b", self.args.cold.with_suffix(".cold") / "c",
                       self.root, Path("relative")):
            self.args.output = output
            with self.subTest(path=output), self.assertRaisesRegex(ValueError, "disjoint"):
                API["run"](self.args)

    def test_original_inputs_and_disallowed_claims(self):
        roles = tuple("owner-" + str(i) for i in range(6))
        prep = {name: {"image_sha256": str(i) * 64} for i, name in enumerate(roles)}
        prep["compiler_sha256"] = "6" * 64
        pins = {"backend_sha256": "7" * 64}
        source_pins = {"source_snapshot_sha256": "8" * 64}
        selection = {"target": "aarch64-linux-android", "format": "ELF64"}
        flags = ("fallback_used", "external_assembler_used", "external_linker_used",
                 "llvm_ir_used", "target_execution_established", "backend_refinement_proved")
        producer = dict(deepcopy(prep), **selection, **source_pins, **dict.fromkeys(flags, False),
                        native_owner_count=6, core_sha256=API["digest"](b"core"),
                        artifact_sha256=API["digest"](b"object"), text_sha256=API["digest"](b"text"))
        receipt = {"native_build": {"producer_receipt": producer}, "installation": pins,
                   "object_artifact": {"sha256": producer["artifact_sha256"]}}

        def verify(row):
            API["validate_producer"](row, selection, pins, source_pins, prep, roles, b"core", b"object", b"text")

        verify(receipt)
        for field in producer:
            changed = deepcopy(receipt)
            changed["native_build"]["producer_receipt"][field] = True if field in flags else "different"
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify(changed)
        for field in ("installation", "object_artifact"):
            changed = deepcopy(receipt)
            changed[field] = {"sha256": "0" * 64}
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify(changed)


if __name__ == "__main__":
    unittest.main()
