# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source and real Linux disappearance controls; not whole native qualification."""
from __future__ import annotations

import argparse
import ast
import errno
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_native_shell_real_os_profile as p

ORIGINAL_SOURCE = None
ACTUAL_WINDOWS = []


def module(raw, filename):
    result = types.ModuleType("controlled_original_or_selected")
    result.__file__ = str(filename)
    exec(compile(raw, str(filename), "exec"), result.__dict__)
    return result


class RealOsProfileControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = {name: (ORIGINAL_SOURCE / name).read_bytes() for name in p.ORIGINAL}
        if any(p.pin(cls.raw[name]) != pin for name, pin in p.ORIGINAL.items()):
            raise ValueError("complete frozen original test inputs differ")
        cls.original_runner = module(cls.raw[p.RUNNER], ORIGINAL_SOURCE / p.RUNNER)
        cls.selected_runner = module(p.derive(cls.raw, ORIGINAL_SOURCE)[p.RUNNER], ORIGINAL_SOURCE / p.RUNNER)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="shell-real-os-profile-control-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.source = self.base / "original"
        self.source.mkdir(mode=0o700)
        for name, raw in self.raw.items():
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(0o644)
        (self.source / "scripts/unrelated.py").write_bytes(b"ORIGINAL_UNRELATED = True\n")
        self.expected = p.preparation.snapshot(self.source)
        self.private = self.base / "selected"

    def selection(self):
        return p.Selection(self.source, self.private, self.expected, create=True)

    def argv(self, relative=p.RUNNER):
        command = [sys.executable, "-I", "-B", str(self.source / relative),
                   "--native-manifest", "/original/output/build/shell/manifest.json",
                   "--output", "/original/output/shell/native-os"]
        if relative == p.RUNNER:
            command += ["--cases-source", str(self.source / p.CASES), "--jobs", "2"]
        return command

    def qualification(self):
        commands = {Path(p.RUNNER).name: self.argv(), Path(p.CONTROLS).name: self.argv(p.CONTROLS),
                    "shell_process_transport.py": ["unchanged-original-transport"]}
        q = types.SimpleNamespace(ROOT=self.source,
            shell_process_test_commands=lambda output, report: commands.copy(),
            _shell_test_module=lambda name: ("original-module", name))
        return q

    def test_real_owned_child_disappears_after_two_proc_fds_open(self):
        self.assertEqual(sys.platform, "linux", "this actual disappearance control requires Linux")
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import sys; sys.stdin.buffer.read(1)"],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        descriptors = []
        try:
            before = self.original_runner.process_identity(child.pid)
            self.assertEqual(before["ppid"], os.getpid())
            path = Path("/proc") / str(child.pid) / "stat"
            descriptors = [os.open(path, os.O_RDONLY | os.O_CLOEXEC) for _ in range(2)]
            stdout, stderr = child.communicate(b"x", timeout=3)
            self.assertEqual((child.returncode, stdout, stderr), (0, b"", b""))

            def original_read(_path, *args, **kwargs):
                self.assertEqual(_path, path)
                return os.read(descriptors[0], 65536).decode()

            def selected_read(_path, *args, **kwargs):
                self.assertEqual(_path, path)
                return os.read(descriptors[1], 65536).decode()

            with mock.patch.object(Path, "read_text", original_read):
                with self.assertRaises(ProcessLookupError) as caught:
                    self.original_runner.process_identity(child.pid)
            self.assertEqual(caught.exception.errno, errno.ESRCH)
            with mock.patch.object(Path, "read_text", selected_read):
                self.assertIsNone(self.selected_runner.process_identity(child.pid))
            ACTUAL_WINDOWS.append({"pid": child.pid, "before": before, "exit_code": child.returncode,
                                   "original_errno": caught.exception.errno,
                                   "selected_result": None, "held_fds_opened_before_exit": 2})
        finally:
            for descriptor in descriptors:
                os.close(descriptor)
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=3)

    def test_live_stat_parsing_and_all_fields_are_original(self):
        raw = Path(f"/proc/{os.getpid()}/stat").read_text()
        with mock.patch.object(Path, "read_text", return_value=raw):
            self.assertEqual(self.original_runner.process_identity(os.getpid()),
                             self.selected_runner.process_identity(os.getpid()))
        self.assertEqual(self.selected_runner.process_identity(os.getpid())["pid"], os.getpid())

    def test_enoent_still_returns_none(self):
        with mock.patch.object(Path, "read_text", side_effect=FileNotFoundError(errno.ENOENT, "gone")):
            self.assertIsNone(self.selected_runner.process_identity(1))

    def test_eacces_is_not_swallowed(self):
        with mock.patch.object(Path, "read_text", side_effect=PermissionError(errno.EACCES, "refused")):
            with self.assertRaises(PermissionError):
                self.selected_runner.process_identity(1)

    def test_eio_is_not_swallowed(self):
        with mock.patch.object(Path, "read_text", side_effect=OSError(errno.EIO, "failed")):
            with self.assertRaises(OSError) as caught:
                self.selected_runner.process_identity(1)
        self.assertEqual(caught.exception.errno, errno.EIO)

    def test_other_oserror_errnos_propagate(self):
        for value in (errno.EINTR, errno.EMFILE, errno.ENOMEM, errno.ENOTDIR, errno.ELOOP):
            with self.subTest(errno=value), mock.patch.object(Path, "read_text", side_effect=OSError(value, "refuse")):
                with self.assertRaises(OSError) as caught:
                    self.selected_runner.process_identity(1)
                self.assertEqual(caught.exception.errno, value)

    def test_malformed_stat_still_refuses(self):
        with mock.patch.object(Path, "read_text", return_value="not a proc stat"):
            with self.assertRaisesRegex(ValueError, "malformed proc stat"):
                self.selected_runner.process_identity(1)

    def test_runner_full_inverse_and_other_functions_are_identical(self):
        selected = p.derive(self.raw, self.source)[p.RUNNER]
        self.assertEqual(selected.replace(p.AFTER, p.BEFORE), self.raw[p.RUNNER])
        old_ast, new_ast = ast.parse(self.raw[p.RUNNER]), ast.parse(selected)
        old = {n.name: ast.dump(n) for n in old_ast.body if isinstance(n, ast.FunctionDef)}
        new = {n.name: ast.dump(n) for n in new_ast.body if isinstance(n, ast.FunctionDef)}
        self.assertEqual(set(old), set(new))
        self.assertEqual({k: v for k, v in old.items() if k != "process_identity"},
                         {k: v for k, v in new.items() if k != "process_identity"})

    def test_reader_functions_and_predicates_remain_original(self):
        reader = p.derive(self.raw, self.source)[p.READER]
        functions = lambda raw: [ast.dump(n) for n in ast.parse(raw).body if isinstance(n, (ast.FunctionDef, ast.ClassDef))]
        self.assertEqual(functions(reader), functions(self.raw[p.READER]))
        root = ("ROOT = Path(" + repr(str(self.source)) + ")\n").encode()
        self.assertEqual(reader.replace(p.SELECTED_RUNNER, p.READER_RUNNER).replace(root, p.READER_ROOT),
                         self.raw[p.READER])

    def test_38_cases_and_physical_control_script_are_whole_original_bytes(self):
        selected = p.derive(self.raw, self.source)
        self.assertEqual(selected[p.CASES], self.raw[p.CASES])
        self.assertEqual(selected[p.CONTROLS], self.raw[p.CONTROLS])
        cases = module(selected[p.CASES], self.source / p.CASES)
        self.assertEqual(len(cases.specs()), 38)
        self.assertEqual(len({row["name"] for row in cases.specs()}), 38)

    def test_changed_complete_original_runner_refuses(self):
        raw = dict(self.raw, **{p.RUNNER: self.raw[p.RUNNER] + b"\n"})
        with self.assertRaises(ValueError):
            p.derive(raw, self.source)

    def test_changed_complete_original_cases_refuses(self):
        raw = dict(self.raw, **{p.CASES: self.raw[p.CASES] + b"\n"})
        with self.assertRaises(ValueError):
            p.derive(raw, self.source)

    def test_omitted_original_inventory_member_refuses(self):
        expected = dict(self.expected)
        expected.pop("scripts/unrelated.py")
        with self.assertRaises(ValueError):
            p.Selection(self.source, self.private, expected, create=True)

    def test_unrelated_original_mutation_refuses(self):
        selected = self.selection()
        (self.source / "scripts/unrelated.py").write_bytes(b"CHANGED\n")
        with self.assertRaises(ValueError):
            selected.verify()

    def test_new_original_namespace_member_refuses(self):
        selected = self.selection()
        (self.source / "scripts/new.py").write_bytes(b"NEW\n")
        with self.assertRaises(ValueError):
            selected.verify()

    def test_same_bytes_new_selected_inode_refuses(self):
        selected = self.selection()
        target = self.private / p.RUNNER
        raw = target.read_bytes()
        target.unlink()
        target.write_bytes(raw)
        target.chmod(0o400)
        with self.assertRaises(ValueError):
            selected.verify()

    def test_selected_mode_change_refuses(self):
        selected = self.selection()
        (self.private / p.RUNNER).chmod(0o600)
        with self.assertRaises(ValueError):
            selected.verify()

    def test_selected_hardlink_refuses(self):
        selected = self.selection()
        os.link(self.private / p.RUNNER, self.base / "extra-link")
        with self.assertRaises(ValueError):
            selected.verify()

    def test_selected_symlink_refuses(self):
        selected = self.selection()
        target = self.private / p.RUNNER
        target.unlink()
        target.symlink_to(self.source / p.RUNNER)
        with self.assertRaises((ValueError, OSError)):
            selected.verify()

    def test_selected_parent_replacement_refuses(self):
        selected = self.selection()
        old = self.base / "retained-scripts"
        (self.private / "scripts").rename(old)
        (self.private / "scripts").symlink_to(old, target_is_directory=True)
        with self.assertRaises((ValueError, OSError)):
            selected.verify()
        self.assertEqual(stat.S_IMODE(old.stat().st_mode), 0o700)

    def test_extra_private_member_refuses(self):
        selected = self.selection()
        (self.private / "scripts/unregistered.py").write_bytes(b"unexpected\n")
        with self.assertRaises(ValueError):
            selected.verify()

    def test_changed_explicit_profile_scope_refuses(self):
        selected = self.selection()
        target = self.private / p.RECEIPT
        data = json.loads(target.read_bytes())
        data["whole_pipeline_qualified"] = True
        target.chmod(0o600)
        target.write_bytes(p.encoded(data))
        target.chmod(0o400)
        with self.assertRaises(ValueError):
            selected.verify()

    def test_full_reopen_and_five_members_round_trip(self):
        selected = self.selection()
        values = selected.transport()
        self.assertEqual(set(values), set(p.MEMBERS))
        restored = p.Selection(self.source, self.private, self.expected, create=False)
        self.assertEqual(restored.transport(), values)
        self.assertEqual(restored.description, selected.description)

    def test_create_is_exclusive(self):
        self.selection()
        with self.assertRaises(FileExistsError):
            self.selection()

    def test_native_command_changes_only_actual_runner_path(self):
        selected = self.selection()
        original = self.argv()
        observed = selected.command(original, p.RUNNER, timeout_seconds=180)
        self.assertEqual(observed[3], str(self.private / p.RUNNER))
        observed[3] = original[3]
        self.assertEqual(observed, original)

    def test_budget_or_partial_case_selection_refuses(self):
        selected = self.selection()
        with self.assertRaises(ValueError):
            selected.command(self.argv(), p.RUNNER, timeout_seconds=181)
        with self.assertRaises(ValueError):
            selected.command(self.argv() + ["--names", "missing_cwd"], p.RUNNER, timeout_seconds=180)

    def test_changed_cases_argument_or_jobs_refuses(self):
        selected = self.selection()
        for flag, replacement in (("--cases-source", str(self.private / p.CASES)), ("--jobs", "1")):
            command = self.argv()
            command[command.index(flag) + 1] = replacement
            with self.assertRaises(ValueError):
                selected.command(command, p.RUNNER, timeout_seconds=180)

    def test_selected_reader_and_control_modules_bind_actual_sources(self):
        selected = self.selection()
        reader = selected.module(p.READER)
        self.assertEqual(reader.ROOT, self.source)
        self.assertEqual(reader.RUNNER, self.private / p.RUNNER)
        self.assertEqual(reader.CASES, self.source / p.CASES)
        controls = selected.module(p.CONTROLS)
        sources = controls.source_files()
        self.assertEqual(set(sources), set(p.ORIGINAL))
        for name, value in sources.items():
            self.assertEqual(value, {"size": len(selected.values[name]), "sha256": p.pin(selected.values[name])[1]})

    def test_native_binding_restores_commands_module_owner_and_root(self):
        selected, q = self.selection(), self.qualification()
        old_commands, old_modules = q.shell_process_test_commands, q._shell_test_module
        old_reader = sys.modules.get(p.READER_MODULE)
        with selected.bind(q):
            commands = q.shell_process_test_commands(None, {})
            self.assertEqual(commands[Path(p.RUNNER).name][3], str(self.private / p.RUNNER))
            self.assertEqual(commands[Path(p.CONTROLS).name][3], str(self.private / p.CONTROLS))
            self.assertEqual(commands["shell_process_transport.py"], ["unchanged-original-transport"])
            self.assertEqual(q._shell_test_module("shell_process_transport.py"),
                             ("original-module", "shell_process_transport.py"))
            self.assertEqual(q._shell_test_module(Path(p.CONTROLS).name).SOURCE, self.private / p.CONTROLS)
            self.assertEqual(sys.modules[p.READER_MODULE].RUNNER, self.private / p.RUNNER)
            self.assertEqual(q.ROOT, self.source)
        self.assertIs(q.shell_process_test_commands, old_commands)
        self.assertIs(q._shell_test_module, old_modules)
        self.assertIs(sys.modules.get(p.READER_MODULE), old_reader)

    def test_exception_restores_all_bound_owners(self):
        selected, q = self.selection(), self.qualification()
        old_commands, old_modules = q.shell_process_test_commands, q._shell_test_module
        old_reader = sys.modules.get(p.READER_MODULE)
        with self.assertRaisesRegex(RuntimeError, "actual body failure"):
            with selected.bind(q):
                raise RuntimeError("actual body failure")
        self.assertIs(q.shell_process_test_commands, old_commands)
        self.assertIs(q._shell_test_module, old_modules)
        self.assertIs(sys.modules.get(p.READER_MODULE), old_reader)

    def test_unknown_reader_owner_refuses(self):
        selected, q = self.selection(), self.qualification()
        unknown = types.SimpleNamespace(__file__="/unregistered/reader.py")
        with mock.patch.dict(sys.modules, {p.READER_MODULE: unknown}):
            with self.assertRaises(ValueError):
                with selected.bind(q):
                    pass
            self.assertIs(sys.modules[p.READER_MODULE], unknown)

    def test_original_rust_command_changes_only_runner_and_restores(self):
        selected = self.selection()
        actual = {"shell-process-rust-compare": self.argv() + ["--oracle-executable", "/original/oracle"],
                  "shell-process-rust-build": ["original-build"],
                  "shell-background-rust-compare": ["original-background"]}
        original = types.SimpleNamespace(ROOT=self.source,
            shell_process_original_commands=lambda output, report, rustc: actual.copy())
        saved = original.shell_process_original_commands
        with selected.bind_original(original):
            chosen = original.shell_process_original_commands(None, {}, None)
            self.assertEqual(chosen["shell-process-rust-compare"][3], str(self.private / p.RUNNER))
            chosen["shell-process-rust-compare"][3] = actual["shell-process-rust-compare"][3]
            self.assertEqual(chosen, actual)
        self.assertIs(original.shell_process_original_commands, saved)

    def test_failed_creation_closes_owned_fds_preserves_caller_fd(self):
        caller = os.open(self.source, os.O_RDONLY | os.O_DIRECTORY)
        try:
            before = set(os.listdir("/proc/self/fd"))
            with mock.patch.object(p.os, "fsync", side_effect=OSError(errno.EIO, "injected durable-write error")):
                with self.assertRaises(OSError):
                    self.selection()
            self.assertEqual(set(os.listdir("/proc/self/fd")), before)
            self.assertTrue(stat.S_ISDIR(os.fstat(caller).st_mode))
        finally:
            os.close(caller)


def main():
    global ORIGINAL_SOURCE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original-source", type=Path, required=True)
    arguments = parser.parse_args()
    ORIGINAL_SOURCE = arguments.original_source.resolve(strict=True)
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(RealOsProfileControls))
    print(json.dumps({"schema": "shell-real-os-profile-source-controls.v1",
                      "tests_run": result.testsRun, "failures": len(result.failures),
                      "errors": len(result.errors), "skipped": len(result.skipped),
                      "actual_disappearance_windows": ACTUAL_WINDOWS,
                      "original_38_case_suite_executed": False,
                      "whole_pipeline_qualified": False}, sort_keys=True), flush=True)
    return 0 if result.wasSuccessful() and not result.skipped else 1


if __name__ == "__main__":
    raise SystemExit(main())
