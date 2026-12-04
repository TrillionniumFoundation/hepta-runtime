"""Real ordinary Python pipe lifetime and strict private warning-cache controls.

These controls do not execute the archived/native/Rust comparison workload.
The exact admitted twelve-module closure and the original private binding are
used; every original comparison function keeps its code and input assertions.
"""
from __future__ import annotations

import gc
import sys
import types
import unittest
import warnings

import test_continuation_profile as old
import batch_continuation_profile as profile


class WarningRegistryControls(unittest.TestCase):
    setUp = old.SourceBindingControls.setUp

    def pipe_lifetime(self, name):
        before = {key: sys.modules.get(key) for key in profile.MEMBERS}
        with profile.bind(self.selection) as selected:
            module = selected[name]
            namespace = dict(module.__dict__)
            # This reproduces the original replay_render pipe lifetime. The
            # child exits and is waited; dropping the unclosed read stream
            # makes CPython touch the caller module's ignored-warning cache.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", ResourceWarning)
                exec(compile(
                    "_probe_process = __import__('subprocess').Popen([sys.executable, '-I', '-B', '-c', 'pass'], stdout=__import__('subprocess').PIPE)\n"
                    "try:\n"
                    "    assert _probe_process.wait(timeout=2) == 0\n"
                    "finally:\n"
                    "    if _probe_process.poll() is None:\n"
                    "        _probe_process.kill()\n"
                    "        _probe_process.wait(timeout=2)\n"
                    "    del _probe_process\n",
                    str(old.SOURCE / profile.MEMBERS[name]), "exec"), module.__dict__)
                gc.collect()
            # No Python/source namespace is exempted. The new cache was
            # already in the snapshot; the old adapter fails this context.
        self.assertEqual(set(module.__dict__) - set(namespace), set())
        self.assertIs(module.__dict__["__warningregistry__"], namespace["__warningregistry__"])
        self.assertEqual(set(module.__dict__["__warningregistry__"]), {"version"})
        self.assertIs(type(module.__dict__["__warningregistry__"]["version"]), int)
        self.assertEqual(self.selection.active_bindings, 0)
        for key, module in before.items():
            self.assertIs(sys.modules.get(key), module)

    def test_actual_original_pipe_lifetime_has_owned_namespace(self):
        self.pipe_lifetime("compare_batch_write_original")

    def test_actual_wide_pipe_lifetime_has_owned_namespace(self):
        self.pipe_lifetime("compare_batch_write_wide_retained")

    def test_all_five_registries_are_private_and_distinct(self):
        with profile.bind(self.selection) as selected:
            registries = [module.__dict__["__warningregistry__"] for module in selected.values()]
            self.assertEqual(len({id(value) for value in registries}), len(profile.MEMBERS))
            for value in registries:
                self.assertIs(type(value), dict)
                self.assertEqual(value, {})

    def test_original_registry_is_never_shared_or_mutated(self):
        original = types.ModuleType("owned-warning-unit")
        original.__warningregistry__ = {"version": 12, ("prior", UserWarning, 1): True}
        retained = original.__warningregistry__
        contents = dict(retained)
        selected = profile.clone_module(original)
        self.assertIsNot(selected.__warningregistry__, retained)
        self.assertEqual(selected.__warningregistry__, {})
        selected.__warningregistry__["version"] = 13
        self.assertIs(original.__warningregistry__, retained)
        self.assertEqual(original.__warningregistry__, contents)

    def test_version_marker_is_the_only_allowed_nonempty_state(self):
        with profile.bind(self.selection) as selected:
            selected["compare_batch_write_original"].__warningregistry__["version"] = 0
            selected["compare_batch_write_wide_retained"].__warningregistry__["version"] = 1234

    def test_warning_records_and_unknown_keys_refuse(self):
        for key in (("hidden warning", UserWarning, 1), "foreign"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "selected warning registry changed"):
                with profile.bind(self.selection) as selected:
                    selected["compare_batch_write_original"].__warningregistry__[key] = True
            self.assertEqual(self.selection.active_bindings, 0)

    def test_negative_boolean_and_noninteger_versions_refuse(self):
        for value in (-1, True, 0.0, "0", None):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "selected warning registry changed"):
                with profile.bind(self.selection) as selected:
                    selected["compare_batch_write_wide_retained"].__warningregistry__["version"] = value

    def test_equal_registry_replacement_refuses(self):
        with self.assertRaisesRegex(ValueError, "selected module namespace changed"):
            with profile.bind(self.selection) as selected:
                selected["compare_batch_write_original"].__warningregistry__ = {}

    def test_deleted_registry_refuses(self):
        with self.assertRaisesRegex(ValueError, "selected module namespace changed"):
            with profile.bind(self.selection) as selected:
                del selected["compare_batch_write_original"].__warningregistry__

    def test_arbitrary_module_namespace_growth_still_refuses(self):
        with self.assertRaisesRegex(ValueError, "selected module namespace changed"):
            with profile.bind(self.selection) as selected:
                selected["compare_batch_write_wide_retained"].unknown_native_result = "PASS"

    def test_first_error_and_traceback_survive_registry_refusal(self):
        class Primary(RuntimeError):
            def add_note(self, value):
                raise AssertionError("overridden add_note must not be called")
        first = Primary("first business refusal")
        before = {name: sys.modules.get(name) for name in profile.MEMBERS}
        with self.assertRaises(Primary) as caught:
            with profile.bind(self.selection) as selected:
                selected["compare_batch_write_original"].__warningregistry__["foreign"] = 1
                raise first
        self.assertIs(caught.exception, first)
        self.assertTrue(any("selected warning registry changed" in note for note in first.__notes__))
        self.assertEqual(self.selection.active_bindings, 0)
        for name, module in before.items():
            self.assertIs(sys.modules.get(name), module)


if __name__ == "__main__":
    unittest.main(verbosity=2)
