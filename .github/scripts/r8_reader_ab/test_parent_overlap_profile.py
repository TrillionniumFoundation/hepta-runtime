"""Explicit overlap routing controls; original hook and original 52 tests stay intact."""
import importlib.util
from pathlib import Path
import signal
import sys
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("overlap_hook_support", ROOT / "test_reader_profile.py")
old = importlib.util.module_from_spec(spec)
spec.loader.exec_module(old)
profile, m, t = old.profile, old.m, old.t


class ParentOverlapHookControls(unittest.TestCase):
    setUp = old.HookControls.setUp
    tearDown = old.HookControls.tearDown
    binding = old.HookControls.binding

    def test_explicit_overlap_reaches_actual_helper_without_changing_original_clock_or_owner(self):
        prior, checker, original = self.binding()
        selected = profile.Binding(prior.entry, ["prepare"], prior.source, prior.preparation, t.PLAN,
                                   self.root / "overlapped", prior.deadline, "parallel", parent_overlap=True)
        original_handler = signal.getsignal(signal.SIGALRM)
        signal.signal(signal.SIGALRM, lambda *args: None)
        started = time.monotonic()
        signal.setitimer(signal.ITIMER_REAL, 5)
        seen = []
        def run(program, output, report, evidence, deadline, owner, raw, *, mode, parent_overlap):
            self.assertIs(parent_overlap, True)
            self.assertEqual(mode, "parallel")
            self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
            self.assertLessEqual(deadline, started + 5.01)
            self.assertEqual(raw, t.OWNER)
            m.original_owner(owner, raw)
            seen.append((mode, parent_overlap))
            return {"status": "COMPLETE_ORIGINAL_READER_STATEMENTS", "fixture_only": True}
        try:
            with patch.object(m, "run", run):
                with selected:
                    self.assertIsNone(checker.check_input_pins(self.root, {}))
            self.assertEqual(seen, [("parallel", True)])
            self.assertIs(checker.check_input_pins, original)
            self.assertLessEqual(signal.getitimer(signal.ITIMER_REAL)[0], 5)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, original_handler)

    def test_invalid_overlap_scope_is_rejected_before_accessing_original_modules(self):
        for mode, value in (("serial", True), ("parallel", 1), ("parallel", "true")):
            with self.subTest(mode=mode, value=value):
                with self.assertRaisesRegex(ValueError, "explicit two-reader mode"):
                    profile.Binding(None, ["prepare"], self.root, None, t.PLAN, self.root / "never-created",
                                    time.monotonic() + 1, mode, parent_overlap=value)
        self.assertFalse((self.root / "never-created").exists())

    def test_serial_driver_cannot_request_parent_overlap_or_read_a_corpus(self):
        argv = [str(ROOT / "observe_ab.py"), "--mode", "serial", "--parent-overlap",
                "--evidence", str(self.root / "must-not-exist"), "--manifest-sha256", "0" * 64]
        with patch.object(sys, "argv", argv):
            with self.assertRaisesRegex(ValueError, "explicit parallel diagnostic arm"):
                old.driver.main()
        self.assertFalse((self.root / "must-not-exist").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
