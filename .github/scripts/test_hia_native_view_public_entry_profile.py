# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check explicit public entry composition while preserving original shell callers."""
from __future__ import annotations

from contextlib import ExitStack
import io
from pathlib import Path
import sys
import types
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_native_observer_pipeline as dispatcher
import test_hia_native_shell_real_os_pipeline as original

ROOT = Path(__file__).resolve().parents[2]


class PublicEntryControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        original.ORIGINAL_PIPELINE = ROOT / "scripts/hia_native_pipeline.py"
        original.source_controls.ORIGINAL_SOURCE = ROOT
        original.DispatcherControls.setUpClass()

    def setUp(self):
        self.fixture = original.DispatcherControls()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.events = []
        self.selection = object()
        self.consumer = object()
        self.pipeline = self.fixture.pipeline
        self.entry = types.SimpleNamespace(
            __file__=str(self.fixture.source / "scripts/hia_native_rust_pipeline.py"),
            main=self.body)

    def body(self):
        self.events.append("body")
        return 0

    def context(self, name, result=None):
        events = self.events
        class Scope:
            def __enter__(scope):
                events.append(name + ":enter")
                return scope if result is None else result
            def __exit__(scope, *args):
                events.append(name + ":exit")
                return False
            def require_output(scope):
                events.append(name + ":final")
        return Scope()

    def invoke(self, *, public=True, entry="original", profile=None):
        fixture = self.fixture
        command = [str(ROOT / ".github/scripts/hia_native_observer_pipeline.py"),
                   "--profile", dispatcher.PROFILE, "--source", str(fixture.source),
                   "--entry", entry]
        if public:
            command += ["--view-public-profile", profile or dispatcher.VIEW_PUBLIC_PROFILE]
        command += ["--", str(fixture.source / "scripts/hia_native_rust_pipeline.py"),
                    "prepare", "--output", str(fixture.output)]
        shell_scope = self.context("shell")
        shell_scope.private = fixture.base / "shell"
        shell_scope.activate = lambda selected: self.events.append("shell:activate")
        fs_scope = self.context("filesystem")
        fs_scope.private, fs_scope.view_private = fixture.base / "fs", fixture.base / "view"
        fs_scope.view_selection = self.selection
        fs_scope.activate = lambda *selected: self.events.append("filesystem:activate")
        public_scope = self.context("public", self.consumer)
        original_scope = self.context("original")

        def load(source, name, namespace):
            self.assertEqual(source, fixture.source)
            self.assertEqual(namespace, Path(name).stem)
            if name == "scripts/hia_native_pipeline.py":
                return self.pipeline
            self.assertEqual(name, "scripts/hia_native_rust_pipeline.py")
            if public:
                self.assertIn("public:enter", self.events)
            return self.entry

        def bind_public(selection, output):
            self.assertIs(selection, self.selection)
            self.assertEqual(output, fixture.output)
            return public_scope

        def bind_original(selected_entry, consumer, arguments):
            self.assertIs(selected_entry, self.entry)
            self.assertIs(consumer, self.consumer)
            self.assertEqual(arguments, ["prepare", "--output", str(fixture.output)])
            return original_scope

        old_path, old_argv = sys.path[:], sys.argv[:]
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "argv", command))
            stack.enter_context(mock.patch.object(dispatcher.shell, "load_module", side_effect=load))
            stack.enter_context(mock.patch.object(dispatcher.shell, "PipelineBinding", return_value=shell_scope))
            stack.enter_context(mock.patch.object(dispatcher, "FilesystemBinding", return_value=fs_scope))
            stack.enter_context(mock.patch.object(dispatcher.shell, "reopen", return_value=object()))
            stack.enter_context(mock.patch.object(dispatcher, "reopen_filesystem", return_value=object()))
            stack.enter_context(mock.patch.object(dispatcher, "reopen_view_fixtures", return_value=self.selection))
            public_call = stack.enter_context(mock.patch.object(dispatcher.view_public, "Binding", side_effect=bind_public))
            original_call = stack.enter_context(mock.patch.object(dispatcher.view_original, "Binding", side_effect=bind_original))
            try:
                result = dispatcher.main()
                self.assertEqual((public_call.call_count, original_call.call_count),
                                 (1, 1) if public else (0, 0))
            finally:
                self.assertEqual(sys.path, old_path)
                self.assertEqual(sys.argv, command)
        self.assertEqual(sys.argv, old_argv)
        return result

    def test_explicit_selection_binds_before_load_and_keeps_original_argument_tail(self):
        self.assertEqual(self.invoke(), 0)
        self.assertEqual(self.events, ["shell:enter", "filesystem:enter", "shell:activate",
            "filesystem:activate", "public:enter", "original:enter", "body", "shell:final",
            "filesystem:final", "original:final", "original:exit", "public:exit",
            "filesystem:exit", "shell:exit"])

    def test_unselected_entry_never_constructs_public_context(self):
        self.assertEqual(self.invoke(public=False), 0)
        self.assertFalse(any(event.startswith(("public:", "original:")) for event in self.events))

    def test_original_failure_propagates_and_all_selected_contexts_restore(self):
        def refuse():
            raise RuntimeError("original entry refusal")
        self.entry.main = refuse
        with self.assertRaisesRegex(RuntimeError, "original entry refusal"):
            self.invoke()
        self.assertEqual(self.events[-4:], ["original:exit", "public:exit", "filesystem:exit", "shell:exit"])
        self.assertFalse(any(event.endswith(":final") for event in self.events))

    def test_native_entry_refuses_selection_before_source_or_binding(self):
        with mock.patch.object(dispatcher.preparation, "snapshot", side_effect=AssertionError("source accessed")):
            with self.assertRaisesRegex(ValueError, "explicit original entry"):
                self.invoke(entry="native")
        self.assertEqual(self.events, [])

    def test_partition_entry_refuses_selection_before_source_or_binding(self):
        with mock.patch.object(dispatcher.preparation, "snapshot", side_effect=AssertionError("source accessed")):
            with self.assertRaisesRegex(ValueError, "explicit original entry"):
                self.invoke(entry="partition")
        self.assertEqual(self.events, [])

    def test_unknown_profile_is_rejected_by_original_argument_parser(self):
        with mock.patch.object(sys, "stderr", io.StringIO()), self.assertRaises(SystemExit) as raised:
            self.invoke(profile="hepta.runtime.view-public-pipeline-fixture.unknown")
        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(self.events, [])


if __name__ == "__main__":
    unittest.main()
