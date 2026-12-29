#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Local refusal controls. The actual B3 exercise runs only on explicit inputs."""
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qualify_hia_selfhost_selector as q
from source_byte_boundary import UnsafeSourcePath


class SelectorControls(unittest.TestCase):
    def test_caller_matches_original(self):
        self.assertEqual(q.digest(q.CALLER),
                         "e1c9da66274a705b0c5c9dd0e361919dc703e750e331ec8db8e4eed5da203fba")

    def test_pins_aliases_and_byte_limits(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp).resolve()
            source = folder / "source"
            source.write_bytes(b"fixed")
            source.chmod(0o600)
            pin = q.digest(b"fixed")
            self.assertEqual(q.snapshot(source, pin), b"fixed")
            with self.assertRaises(q.Refusal):
                q.snapshot(source, "0" * 64)
            with self.assertRaises(q.Refusal):
                q.snapshot(source, pin, 4)
            alias = folder / "alias"
            alias.symlink_to(source)
            with self.assertRaises(UnsafeSourcePath):
                q.snapshot(alias, pin)
            alias.unlink()
            alias.hardlink_to(source)
            with self.assertRaises(UnsafeSourcePath):
                q.snapshot(source, pin)

    def test_no_ambiguous_receipts(self):
        for data in (b'{"a":0,"a":1}', b'{"a":NaN}', b'{"a":Infinity}'):
            with self.assertRaises(ValueError):
                q.decode(data)

    def test_wrong_compiler_rejected_before_any_read(self):
        with patch.object(q, "snapshot", side_effect=AssertionError("unexpected read")):
            with self.assertRaisesRegex(q.Refusal, "B3 family"):
                q.inputs(q.argparse.Namespace(compiler_sha256="0" * 64))

    def test_owner_requires_complete_cleanup_and_exact_exit(self):
        owner = dict(schema="hepta.hia.selfhost-process-owner.v1", platform="linux",
                     status="OWNED_PROCESS_COMPLETED", implementation_sha256="a" * 64,
                     qualification_seconds=180, cleanup_seconds=3, subreaper_enabled=True,
                     timed_out=False, qualification_started=True, exit_observed_before_deadline=True,
                     event_overflow=False, interrupted_signals=[], returncode=0,
                     cleanup=dict(complete=True, attempted=True, observed_echild=True,
                                  leader_reaped=True, deadline_exceeded=False,
                                  errors=[], remaining_direct_children=[]))

        def check(row):
            q.check_owner(dict(row, receipt_sha256=q.digest(q.wire(row) + b"\n"),
                               supervisor_returncode=0), 180, "a" * 64)

        check(owner)
        for key, value in (("returncode", False), ("returncode", 1), ("timed_out", True),
                           ("qualification_seconds", 181), ("subreaper_enabled", False),
                           ("implementation_sha256", "b" * 64)):
            with self.subTest(key=key), self.assertRaises(q.Refusal):
                check({**owner, key: value})
        for key, value in (("complete", 1), ("observed_echild", False), ("leader_reaped", False),
                           ("remaining_direct_children", [9]), ("errors", ["failure"])):
            changed = deepcopy(owner)
            changed["cleanup"][key] = value
            with self.subTest(key=key), self.assertRaises(q.Refusal):
                check(changed)

    def test_modified_pair_refused_before_worker_observation(self):
        with patch.object(q, "_git", return_value="0" * 40), patch.object(q, "_git_bytes", return_value=b"{}"), \
                patch.object(q, "check_pair", side_effect=AssertionError("unexpected worker launch")):
            with self.assertRaisesRegex(q.Refusal, "committed pin"):
                q.pair(Path("."))


if __name__ == "__main__":
    unittest.main()
