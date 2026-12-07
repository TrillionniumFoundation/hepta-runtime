#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise the current paired audit source and final-layout rejection controls."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest

ARGS = None


class CurrentPairedAudit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = ARGS.runtime.resolve(strict=True)
        raw = ARGS.helper.read_bytes()
        cls.module = types.ModuleType("current_paired_audit_under_test")
        cls.module.__file__ = str(ARGS.helper)
        exec(compile(raw, str(ARGS.helper), "exec", dont_inherit=True), cls.module.__dict__)
        if ARGS.previous is not None:
            cls.previous = ARGS.previous.read_bytes()
        else:
            sys.path.insert(0, str(cls.root / "scripts"))
            import public_nine_build as public
            prior = public.verify_prior_public_source(cls.root, public._prior_adapter_source)
            cls.previous = public.extend_process_list_adapter(
                cls.root, public.extend_adapter(cls.root, prior)).encode()
        captured = []
        original_guard = cls.module.final_guard
        def capture(root, assembly):
            captured.append(assembly)
            return original_guard(root, assembly)
        cls.module.final_guard = capture
        try:
            cls.guarded, cls.proof = cls.module.derive(cls.root, cls.previous)
        finally:
            cls.module.final_guard = original_guard
        if len(captured) != 1:
            raise ValueError("actual final guard was not executed exactly once")
        cls.paired = captured[0]
        if cls.module.identity(cls.paired.encode()) != cls.module.PAIRED:
            raise ValueError("actual paired intermediate differs")
        cls.inner = {role: ARGS.inner / ("mcp_job_bridge_" + role + ".hepta")
                     for role in cls.module.INNER_PINS}
        cls.outer = ARGS.outer or cls.root / cls.module.OUTER_SOURCE
        cls.helper_pin = cls.module.identity(raw)

    def fixture(self):
        temporary = tempfile.TemporaryDirectory(prefix="hia-current-audit-control-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        for name in {*self.module.INPUT_PINS, *self.module.CONTEXTS}:
            destination = root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((self.root / name).read_bytes())
            destination.chmod(0o644)
        return root

    def pair_fixture(self):
        temporary = tempfile.TemporaryDirectory(prefix="hia-current-audit-pair-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        target = root / self.module.OUTER_SOURCE
        target.parent.mkdir()
        target.write_bytes(self.outer.read_bytes())
        return root

    def test_complete_actual_composition(self):
        self.assertEqual(self.module.identity(self.guarded), self.module.GUARDED)
        self.assertEqual(len(self.proof["edits"]), 34)
        self.assertEqual(len(self.proof["final_node_layout"]["fields"]), 86)
        self.assertIs(self.proof["whole_previous_complete_adapter_inverse_exact"], True)
        self.assertIs(self.proof["complete_original_mechanical_projections_reproduced"], True)
        self.assertIs(self.proof["final_node_layout"]["complete_original_guard_inverse_exact"], True)
        self.assertIs(self.proof["paired_native_execution_qualified"], False)
        self.assertIs(self.proof["whole_runtime_qualified"], False)

    def test_changed_complete_prefix_refused(self):
        with self.assertRaisesRegex(ValueError, "complete current public adapter differs"):
            self.module.derive(self.root, self.previous + b"\n")

    def test_changed_original_mechanical_source_refused(self):
        root = self.fixture()
        path = root / "asm/jobs_audit_pump.S"
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "original mechanical input differs"):
            self.module.derive(root, self.previous)

    def test_changed_original_patch_refused(self):
        root = self.fixture()
        path = root / "authoring/public_audit_await/scheduler.patch"
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "audit source differs"):
            self.module.derive(root, self.previous)

    def test_symlink_author_source_refused(self):
        root = self.fixture()
        path = root / "authoring/jobs_audit_intent/outer_stat_marker.S"
        path.unlink()
        path.symlink_to(self.root / path.relative_to(root))
        with self.assertRaisesRegex(ValueError, "unaliased"):
            self.module.derive(root, self.previous)

    def test_hardlink_author_source_refused(self):
        root = self.fixture()
        path = root / "authoring/jobs_audit_intent/outer_stat_marker.S"
        os.link(path, root / "second-marker-link")
        with self.assertRaisesRegex(ValueError, "single-link"):
            self.module.derive(root, self.previous)

    def test_current_list_group_must_be_complete(self):
        before = ".equ PN_LIST_OUTMAP,3568\n"
        self.assertEqual(self.paired.count(before), 1)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.module.final_guard(self.root, self.paired.replace(before, "", 1))

    def test_current_list_overlap_refused(self):
        before = ".equ PN_LIST_DESCRIPTORS,3296\n"
        self.assertEqual(self.paired.count(before), 1)
        with self.assertRaisesRegex(ValueError, "overlap"):
            self.module.final_guard(self.root, self.paired.replace(
                before, ".equ PN_LIST_DESCRIPTORS,3280\n", 1))

    def test_current_list_exact_offsets_retained(self):
        before = ".equ PN_LIST_ACTIVE,3280\n"
        self.assertEqual(self.paired.count(before), 1)
        with self.assertRaisesRegex(ValueError, "field offsets differ"):
            self.module.final_guard(self.root, self.paired.replace(
                before, ".equ PN_LIST_ACTIVE,3272\n", 1))

    def test_unknown_node_field_refused(self):
        with self.assertRaisesRegex(ValueError, "unreviewed task-node field"):
            self.module.final_guard(self.root, self.paired + "\n.equ PN_UNREVIEWED,4000\n")

    def test_assembler_cannot_temporarily_reassign_current_fields(self):
        if shutil.which("as") is None:
            self.fail("GNU as is required; this control cannot be skipped")
        with tempfile.TemporaryDirectory(prefix="hia-current-layout-as-") as temporary:
            root = Path(temporary).resolve()
            source = root / "mutated.S"
            source.write_bytes(self.guarded + (
                "\n.set PN_LIST_ACTIVE,3288\n.set PN_LIST_ACTIVE,3280\n").encode())
            result = subprocess.run(["as", "--64", "-o", str(root / "mutated.o"), str(source)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"PN_LIST_ACTIVE", result.stderr)

    def test_both_inner_and_outer_physical_sources_admitted(self):
        root = self.pair_fixture()
        actual = self.module.verify_paired_sources(root, self.inner)
        self.assertEqual(actual[self.module.OUTER_SOURCE], self.module.OUTER_PIN)
        for role in self.module.INNER_PINS:
            self.assertEqual({key: actual[role][key] for key in ("bytes", "sha256")},
                             self.module.INNER_PINS[role])

    def test_missing_inner_partner_refused(self):
        root = self.pair_fixture()
        with self.assertRaisesRegex(ValueError, "both inner audit roles"):
            self.module.verify_paired_sources(root, {"audit": self.inner["audit"]})

    def test_mixed_inner_role_refused(self):
        root = self.pair_fixture()
        wrong = {**self.inner, "audit": self.inner["registry"]}
        with self.assertRaisesRegex(ValueError, "paired inner HIA role differs"):
            self.module.verify_paired_sources(root, wrong)

    def test_changed_outer_owner_refused(self):
        root = self.pair_fixture()
        path = root / self.module.OUTER_SOURCE
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "paired outer HIA owner differs"):
            self.module.verify_paired_sources(root, self.inner)


def main():
    global ARGS
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", required=True, type=Path)
    parser.add_argument("--helper", required=True, type=Path)
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--inner", required=True, type=Path)
    parser.add_argument("--outer", type=Path)
    parser.add_argument("--report", required=True, type=Path)
    ARGS = parser.parse_args()
    started = time.monotonic_ns()
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(CurrentPairedAudit))
    report = {
        "schema": "hepta.runtime.current-paired-audit-source-controls.v1",
        "passed": result.wasSuccessful() and result.testsRun == 15 and not result.skipped,
        "tests": result.testsRun, "failures": len(result.failures),
        "errors": len(result.errors), "skips": len(result.skipped),
        "wall_ns": time.monotonic_ns() - started,
        "helper": getattr(CurrentPairedAudit, "helper_pin", None),
        "paired_native_execution_qualified": False,
    }
    with ARGS.report.open("x") as stream:
        stream.write(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))
    raise SystemExit(0 if report["passed"] else 1)


if __name__ == "__main__":
    main()
