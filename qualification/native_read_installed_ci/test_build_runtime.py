#!/usr/bin/env python3
"""Inert controls for the independent release-build harness; no Cargo/native jobs."""
import hashlib
import importlib.util
import os
import struct
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

WRAPPER_SHA = "615d86f9510444c50ae4fffb53ee2ba0416835430906462c238333305e50048f"
wrapper_path = Path(sys.argv.pop(1))
owner_path = Path(sys.argv.pop(1))
wrapper_raw = wrapper_path.read_bytes()
if len(wrapper_raw) != 19197 or hashlib.sha256(wrapper_raw).hexdigest() != WRAPPER_SHA:
    raise ValueError("reviewed wrapper differs")
spec = importlib.util.spec_from_file_location("_build_harness_controls", wrapper_path)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
original_owner = owner_path.read_bytes()

def completed():
    return {
        "schema": "hepta.hia.selfhost-process-owner.v1",
        "status": "OWNED_PROCESS_COMPLETED", "qualification_seconds": 1800,
        "cleanup_seconds": 3, "returncode": 0, "supervisor_returncode": 0,
        "qualification_started": True, "subreaper_enabled": True,
        "exit_observed_before_deadline": True, "timed_out": False,
        "interrupted_signals": [], "event_overflow": False,
        "cleanup": {"complete": True, "observed_echild": True,
                    "leader_reaped": True, "deadline_exceeded": False,
                    "errors": [], "remaining_direct_children": []},
    }

class BuildHarnessControls(unittest.TestCase):
    def test_projection_changes_one_declaration_and_full_inverse(self):
        projected = m.project_build_owner(original_owner)
        self.assertEqual(len(projected), len(original_owner) + 1)
        self.assertEqual(projected.replace(b"QUALIFICATION_SECONDS = 1800\n",
            b"QUALIFICATION_SECONDS = 180\n", 1), original_owner)
        self.assertIn(b"CLEANUP_SECONDS = 3\n", projected)

    def test_projection_refuses_any_other_source_change(self):
        with self.assertRaises(ValueError):
            m.project_build_owner(original_owner + b"\n")

    def test_projection_refuses_preexpanded_budget(self):
        with self.assertRaises(ValueError):
            m.project_build_owner(original_owner.replace(
                b"QUALIFICATION_SECONDS = 180\n", b"QUALIFICATION_SECONDS = 1800\n"))

    def test_original_build_arguments_budget_and_pair_are_fixed(self):
        self.assertEqual(m.BUILD_ARGUMENTS,
            ["build", "--locked", "--release", "--bins", "--all-features"])
        self.assertEqual((m.BUILD_SECONDS, m.CLEANUP_SECONDS), (1800, 3))
        self.assertEqual(m.RUNTIME, ("0f10c8915f4519a469717b79971809c67853bc00",
            "a3ef8f95facdcad4d3b3698305783cd1146de9c1", 11702))
        self.assertEqual(m.CORE, ("c55348220e0195db2ba6c14cf171e3a92dbe392d",
            "3ff1ad07a5a9665ce055f954b0fa3cc12295d8e1", 4781))

    def test_full_original_owner_terminal_is_accepted(self):
        self.assertTrue(m.owner_completed(completed(), 1800))

    def test_missing_terminal_fields_are_rejected(self):
        for name in completed():
            with self.subTest(field=name):
                value = completed()
                del value[name]
                self.assertFalse(m.owner_completed(value, 1800))

    def test_failure_timeout_interruption_and_wrong_budgets_are_rejected(self):
        for key, bad in (
            ("status", "QUALIFICATION_FAILED"), ("returncode", 7),
            ("returncode", False), ("supervisor_returncode", False),
            ("supervisor_returncode", 1), ("qualification_seconds", 1801),
            ("cleanup_seconds", 4), ("timed_out", True),
            ("exit_observed_before_deadline", False),
            ("interrupted_signals", [15]), ("event_overflow", True),
            ("subreaper_enabled", False), ("qualification_started", False),
            ("owner_error", "injected failure"),
        ):
            with self.subTest(field=key):
                value = completed()
                value[key] = bad
                self.assertFalse(m.owner_completed(value, 1800))

    def test_incomplete_cleanup_and_live_children_are_rejected(self):
        for key, bad in (
            ("complete", False), ("observed_echild", False),
            ("leader_reaped", False), ("deadline_exceeded", True),
            ("errors", ["incomplete"]), ("remaining_direct_children", [123]),
        ):
            with self.subTest(field=key):
                value = completed()
                value["cleanup"][key] = bad
                self.assertFalse(m.owner_completed(value, 1800))

    def test_product_target_and_evidence_overlap_are_rejected(self):
        base = Path("/opt/frozen-product")
        for candidate in (base, base / "target", Path("/opt")):
            with self.subTest(path=str(candidate)):
                with self.assertRaises(ValueError):
                    m.require_separate(candidate, [base])
        m.require_separate(Path("/var/tmp/independent-target"), [base])

    def test_bootstrap_exact_whole_file_is_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.py"
            path.write_bytes(b"pass\n")
            digest = hashlib.sha256(b"pass\n").hexdigest()
            self.assertEqual(m.bootstrap_read(path, 5, digest)[0], b"pass\n")
            with self.assertRaises(ValueError):
                m.bootstrap_read(path, 6, digest)
            with self.assertRaises(ValueError):
                m.bootstrap_read(path, 5, "0" * 64)

    def test_bootstrap_symlink_and_hardlink_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "input.py"
            source.write_bytes(b"pass\n")
            digest = hashlib.sha256(b"pass\n").hexdigest()
            link = root / "alias"
            link.symlink_to(source)
            with self.assertRaises(ValueError):
                m.bootstrap_read(link, 5, digest)
            os.link(source, root / "hardlink")
            with self.assertRaises(ValueError):
                m.bootstrap_read(source, 5, digest)

    def _cargo_shape(self, target, suffix="0123456789abcdef"):
        release = target / "release"
        deps = release / "deps"
        deps.mkdir(parents=True)
        raw = bytearray(64)
        raw[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<H", raw, 16, 3)
        struct.pack_into("<H", raw, 18, 62)
        main = release / "hepta-runtime"
        main.write_bytes(raw)
        main.chmod(0o700)
        alias = deps / ("hepta_runtime-" + suffix)
        os.link(main, alias)
        return main, alias, bytes(raw)

    def test_cargo_original_two_link_pair_is_observed_exactly(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            main, alias, expected = self._cargo_shape(target)
            raw, rows, directory = m.observe_cargo_pair(target, "hepta-runtime")
            self.assertEqual(raw, expected)
            self.assertEqual([row["path"] for row in rows], [str(main), str(alias)])
            self.assertEqual(rows[0]["physical"], rows[1]["physical"])
            self.assertEqual(rows[0]["physical"][3], 2)
            self.assertEqual(directory["path"], str(alias.parent))

    def test_cargo_singleton_third_link_and_wrong_suffix_are_refused(self):
        for change in ("unlink", "third", "suffix"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp)
                main, alias, _ = self._cargo_shape(target,
                    suffix="short" if change == "suffix" else "0123456789abcdef")
                if change == "unlink":
                    alias.unlink()
                if change == "third":
                    os.link(main, target / "third-alias")
                with self.assertRaises(ValueError):
                    m.observe_cargo_pair(target, "hepta-runtime")

    def test_cargo_same_bytes_at_different_inode_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            main, alias, raw = self._cargo_shape(target)
            alias.unlink()
            alias.write_bytes(raw)
            os.link(main, target / "outside-deps")
            with self.assertRaises(ValueError):
                m.observe_cargo_pair(target, "hepta-runtime")

    def test_tools_keep_their_original_link_count_without_relaxing_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            path = target / "tool"
            path.write_bytes(b"tool")
            os.link(path, target / "tool-alias")
            raw, physical = m.read_regular(path, 8)
            self.assertEqual((raw, physical[3]), (b"tool", 2))
            with self.assertRaises(ValueError):
                m.bootstrap_read(path, 4, hashlib.sha256(b"tool").hexdigest())

    def test_read_error_remains_primary_when_descriptor_close_also_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input"
            path.write_bytes(b"data")
            actual_close = os.close
            def close_then_fail(fd):
                actual_close(fd)
                raise OSError("close-secondary")
            with mock.patch.object(m.os, "read", side_effect=OSError("read-primary")), \
                 mock.patch.object(m.os, "close", side_effect=close_then_fail):
                with self.assertRaisesRegex(OSError, "read-primary") as caught:
                    m.read_regular(path, 8, 1)
            self.assertTrue(any("close-secondary" in note
                for note in getattr(caught.exception, "__notes__", [])))

if __name__ == "__main__":
    unittest.main()
