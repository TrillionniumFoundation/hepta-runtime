#!/usr/bin/env python3
"""Current scoped workspace observer controls; no installed parent or native run.

The ten published neutral compiler/linker controls remain exact below. All new
Git trees, pair documents and parent fragments are explicitly synthetic. They
cannot qualify an installation, forty-five native tests, MCP, or retirement of
the remaining host responsibilities.
"""
from __future__ import annotations

import ast
import builtins
import contextlib
import hashlib
from hashlib import sha256
import importlib._bootstrap_external
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import sys
import tempfile
import types
import unittest
from unittest.mock import patch
import zlib

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "hia_current_installed_workspace_toolchain.py"
SOURCE_RAW = SOURCE.read_bytes()
q = types.ModuleType("current_workspace_scope_control_subject")
q.__file__ = str(SOURCE)
q.__package__ = ""
exec(compile(SOURCE_RAW, str(SOURCE), "exec"), q.__dict__)

class InstalledPairControls(unittest.TestCase):
    def fixture(self, directory):
        root = Path(directory)
        generated = root / 'generated'
        installed = root / 'installed'
        generated.mkdir(mode=0o700)
        installed.mkdir(mode=0o700)
        # These nonexecuted 64-byte files are ordinary admission fixtures.
        # They are not a complete ELF, package, parent or compiler capability.
        raw = b'\x7fELF\x02\x01\x01' + bytes(56)
        for name, suffix in (('hia-workspace-compile', b'c'),
                             ('hia-elf-link-direct-shared', b'l')):
            for base, mode in ((generated, 0o700), (installed, 0o500)):
                path = base / name
                path.write_bytes(raw + suffix)
                path.chmod(mode)
        class Neutral:
            setups = 0
            @classmethod
            def setUpClass(cls):
                cls.setups += 1
                cls.executable = generated / 'hia-workspace-compile'
                cls.shared_executable = generated / 'hia-elf-link-direct-shared'
        return Neutral, generated, installed

    def test_mismatched_installed_shared_linker_is_refused_before_binding(self):
        with tempfile.TemporaryDirectory(prefix='workspace-pair-neutral-') as folder:
            cls, generated, installed = self.fixture(folder)
            linker = installed / 'hia-elf-link-direct-shared'
            linker.chmod(0o600)
            linker.write_bytes(linker.read_bytes()[:-1] + b'X')
            linker.chmod(0o500)
            rows = []
            q.bind_pipeline_class(cls, installed / 'hia-workspace-compile', q.Captures(), rows)
            with self.assertRaisesRegex(ValueError, 'differs from installed'):
                cls.setUpClass()
            self.assertEqual(cls.executable, generated / 'hia-workspace-compile')
            self.assertEqual(cls.shared_executable, generated / 'hia-elf-link-direct-shared')
            self.assertEqual(rows, [])

    def test_complete_pair_selects_both_installed_paths_after_one_original_setup(self):
        with tempfile.TemporaryDirectory(prefix='workspace-pair-neutral-') as folder:
            cls, generated, installed = self.fixture(folder)
            captures, rows = q.Captures(), []
            original = q.bind_pipeline_class(cls, installed / 'hia-workspace-compile', captures, rows)
            with patch.object(q.subprocess, 'Popen', side_effect=AssertionError('no native fixture execution')), \
                 patch.object(q.subprocess, 'run', side_effect=AssertionError('no native fixture execution')):
                cls.setUpClass()
            self.assertEqual(cls.setups, 1)
            self.assertEqual(cls.executable, installed / 'hia-workspace-compile')
            self.assertEqual(cls.shared_executable, installed / 'hia-elf-link-direct-shared')
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['installed_depot'], str(installed))
            self.assertEqual([x['attribute'] for x in rows[0]['tools']], ['executable', 'shared_executable'])
            for row, (_, member) in zip(rows[0]['tools'], q.INSTALLED_TOOLS):
                self.assertEqual(row['installed'], str(installed / member))
                self.assertEqual(row['normal_generated'], str(generated / member))
                self.assertEqual(row['image']['sha256'], sha256((installed / member).read_bytes()).hexdigest())
            captures.unchanged()
            cls.setUpClass = original

    def test_wrong_compiler_bytes_do_not_switch_either_path(self):
        with tempfile.TemporaryDirectory(prefix='workspace-pair-neutral-') as folder:
            cls, generated, installed = self.fixture(folder)
            path = installed / 'hia-workspace-compile'
            path.chmod(0o600)
            path.write_bytes(path.read_bytes()[:-1] + b'X')
            path.chmod(0o500)
            rows = []
            q.bind_pipeline_class(cls, path, q.Captures(), rows)
            with self.assertRaisesRegex(ValueError, 'differs from installed'):
                cls.setUpClass()
            self.assertEqual(cls.executable, generated / 'hia-workspace-compile')
            self.assertEqual(cls.shared_executable, generated / 'hia-elf-link-direct-shared')
            self.assertEqual(rows, [])

    def test_absent_installed_linker_refuses_with_no_partial_binding(self):
        with tempfile.TemporaryDirectory(prefix='workspace-pair-neutral-') as folder:
            cls, generated, installed = self.fixture(folder)
            (installed / 'hia-elf-link-direct-shared').unlink()
            rows = []
            q.bind_pipeline_class(cls, installed / 'hia-workspace-compile', q.Captures(), rows)
            with self.assertRaises(FileNotFoundError):
                cls.setUpClass()
            self.assertEqual(cls.executable, generated / 'hia-workspace-compile')
            self.assertEqual(rows, [])

    def test_missing_normal_linker_is_not_substituted_from_the_package(self):
        with tempfile.TemporaryDirectory(prefix='workspace-pair-neutral-') as folder:
            cls, generated, installed = self.fixture(folder)
            actual = cls.setUpClass.__func__
            def setup(selected):
                actual(selected)
                del selected.shared_executable
            cls.setUpClass = classmethod(setup)
            rows = []
            q.bind_pipeline_class(cls, installed / 'hia-workspace-compile', q.Captures(), rows)
            with self.assertRaisesRegex(ValueError, 'omitted a required tool'):
                cls.setUpClass()
            self.assertEqual(cls.executable, generated / 'hia-workspace-compile')
            self.assertEqual(rows, [])

    def test_equal_nonelf_linker_does_not_bind_the_compiler(self):
        with tempfile.TemporaryDirectory(prefix='workspace-pair-neutral-') as folder:
            cls, generated, installed = self.fixture(folder)
            for base, mode in ((generated, 0o700), (installed, 0o500)):
                path = base / 'hia-elf-link-direct-shared'
                path.chmod(0o600)
                path.write_bytes(b'ordinary text is not an executable')
                path.chmod(mode)
            rows = []
            q.bind_pipeline_class(cls, installed / 'hia-workspace-compile', q.Captures(), rows)
            with self.assertRaisesRegex(ValueError, 'not the native ELF'):
                cls.setUpClass()
            self.assertEqual(cls.executable, generated / 'hia-workspace-compile')
            self.assertEqual(rows, [])

    def test_exact_bytes_replacement_of_captured_linker_remains_sticky(self):
        with tempfile.TemporaryDirectory(prefix='workspace-pair-neutral-') as folder:
            cls, generated, installed = self.fixture(folder)
            captures, rows = q.Captures(), []
            linker = installed / 'hia-elf-link-direct-shared'
            captures.file(linker, mode=0o500)
            replacement = Path(folder) / 'replacement'
            replacement.write_bytes(linker.read_bytes())
            replacement.chmod(0o500)
            os.replace(replacement, linker)
            q.bind_pipeline_class(cls, installed / 'hia-workspace-compile', captures, rows)
            with self.assertRaisesRegex(ValueError, 'changed after admission'):
                cls.setUpClass()
            self.assertEqual(cls.executable, generated / 'hia-workspace-compile')
            self.assertEqual(rows, [])
            with self.assertRaisesRegex(ValueError, 'previously failed'):
                captures.unchanged()

    def test_compiler_replaced_during_linker_read_refuses_before_switch(self):
        with tempfile.TemporaryDirectory(prefix='workspace-pair-neutral-') as folder:
            cls, generated, installed = self.fixture(folder)
            captures, rows = q.Captures(), []
            actual_read = captures.file
            changed = []
            def read(path, **options):
                result = actual_read(path, **options)
                if path == installed / 'hia-elf-link-direct-shared' and not changed:
                    target = installed / 'hia-workspace-compile'
                    replacement = Path(folder) / 'replacement'
                    replacement.write_bytes(target.read_bytes())
                    replacement.chmod(0o500)
                    os.replace(replacement, target)
                    changed.append(True)
                return result
            q.bind_pipeline_class(cls, installed / 'hia-workspace-compile', captures, rows)
            with patch.object(captures, 'file', side_effect=read), \
                 self.assertRaisesRegex(ValueError, 'changed after admission'):
                cls.setUpClass()
            self.assertEqual(changed, [True])
            self.assertEqual(cls.executable, generated / 'hia-workspace-compile')
            self.assertEqual(cls.shared_executable, generated / 'hia-elf-link-direct-shared')
            self.assertEqual(rows, [])

    def test_wrong_member_name_refuses_before_setup(self):
        with tempfile.TemporaryDirectory(prefix='workspace-pair-neutral-') as folder:
            cls, _, installed = self.fixture(folder)
            with self.assertRaisesRegex(ValueError, 'member name differs'):
                q.bind_pipeline_class(cls, installed / 'other-name', q.Captures(), [])
            self.assertEqual(cls.setups, 0)

    def test_original_setup_failure_does_not_read_installed_tools(self):
        class Refusal:
            @classmethod
            def setUpClass(cls):
                raise RuntimeError('original setup failed')
        captures, rows = q.Captures(), []
        q.bind_pipeline_class(Refusal, Path('/not-read/hia-workspace-compile'), captures, rows)
        with patch.object(captures, 'file', side_effect=AssertionError('early installed read')), \
             self.assertRaisesRegex(RuntimeError, 'original setup failed'):
            Refusal.setUpClass()
        self.assertEqual(rows, [])


class CurrentWorkspacePairControls(unittest.TestCase):
    def valid(self):
        return {"schema": q.PAIR_SCHEMA, "profile": q.DISTRIBUTION_PROFILE,
                "source": dict(zip(("commit", "tree"), q.SOURCE_F)),
                "distribution": {"commit": "3" * 40, "tree": "4" * 40},
                "runtime": {"commit": "5" * 40, "tree": "6" * 40},
                "catalog_sha256": q.CATALOG_SHA256}

    def test_exact_f3_external_pair_is_preserved(self):
        value = self.valid()
        self.assertEqual(q.pair_contract(q.encoded(value)), value)
        self.assertEqual(q.SOURCE_F, ("87a3cdc42a8dcefefa2f2ccfb1ed28b7126f5cb2",
                                    "44d1bb1819ee4655756edbfec3c11e6885897c8a"))

    def test_any_two_commit_labels_equal_are_rejected(self):
        for first, second in (("source", "distribution"), ("source", "runtime"),
                              ("distribution", "runtime")):
            value = self.valid()
            value[second]["commit"] = value[first]["commit"]
            with self.subTest(first=first, second=second), self.assertRaisesRegex(ValueError, "distinct"):
                q.pair_contract(q.encoded(value))

    def test_pair_missing_extra_duplicate_and_unresolved_fields_refuse(self):
        for change in ("missing", "extra", "unknown-profile", "null-runtime", "zero-source"):
            value = self.valid()
            if change == "missing":
                del value["runtime"]
            elif change == "extra":
                value["qualification"] = True
            elif change == "unknown-profile":
                value["profile"] = "legacy"
            elif change == "null-runtime":
                value["runtime"]["commit"] = None
            else:
                value["source"]["commit"] = "0" * 40
            with self.subTest(change=change), self.assertRaises(ValueError):
                q.pair_contract(q.encoded(value))
        raw = q.encoded(self.valid())
        with self.assertRaisesRegex(ValueError, "duplicate"):
            q.pair_contract(raw[:-2] + b',"runtime":null}\n')

    def test_pair_requires_original_f3_and_same_catalog(self):
        for key in ("source", "catalog"):
            value = self.valid()
            if key == "source":
                value["source"]["commit"] = "a" * 40
            else:
                value["catalog_sha256"] = "b" * 64
            with self.subTest(key=key), self.assertRaises(ValueError):
                q.pair_contract(q.encoded(value))

    def test_external_complete_pair_pin_precedes_use(self):
        with tempfile.TemporaryDirectory(prefix="scoped-pair-input-") as directory:
            path = Path(directory) / "PAIR.json"
            raw = q.encoded(self.valid())
            path.write_bytes(raw)
            path.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "external pair contract changed"):
                q.read_pair(path, "f" * 64, q.Captures())
            selected, observed = q.read_pair(path, sha256(raw).hexdigest(), q.Captures())
            self.assertEqual((selected, observed), (self.valid(), raw))

    def test_same_bytes_pair_replacement_remains_rejected(self):
        with tempfile.TemporaryDirectory(prefix="scoped-pair-input-") as directory:
            path = Path(directory) / "PAIR.json"
            raw = q.encoded(self.valid())
            path.write_bytes(raw)
            path.chmod(0o600)
            captures = q.Captures()
            q.read_pair(path, sha256(raw).hexdigest(), captures)
            replacement = Path(directory) / "replacement"
            replacement.write_bytes(raw)
            replacement.chmod(0o600)
            os.replace(replacement, path)
            with self.assertRaises(ValueError):
                q.read_pair(path, sha256(raw).hexdigest(), captures)


class CurrentWorkspaceScopeControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = ROOT.parent / ".github/scripts/test_hia_common_candidate_current_scope.py"
        raw = path.read_bytes()
        if sha256(raw).hexdigest() != "938bee11017731852f9706f3b7cb1c91690870e8d45b7d4613491b88cfc0624e":
            raise AssertionError("fixed synthetic Git fixture author differs")
        nodes = [node for node in ast.parse(raw).body
                 if isinstance(node, ast.FunctionDef) and node.name in {"object_id", "fixture_repository"}]
        if len(nodes) != 2:
            raise AssertionError("fixed Git fixture function inventory differs")
        namespace = {"hashlib": hashlib, "os": os, "stat": stat, "struct": struct, "zlib": zlib}
        exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), namespace)
        cls.fixture_repository = staticmethod(namespace["fixture_repository"])
        helper_path = ROOT / "hia_current_runtime_source_scope.py"
        helper_raw = helper_path.read_bytes()
        if sha256(helper_raw).hexdigest() != q.RUNTIME_SCOPE_READER_SHA256:
            raise AssertionError("fixed Runtime scope helper differs")
        module = types.ModuleType("workspace_control_scope_fixture")
        module.__file__ = str(helper_path)
        exec(compile(helper_raw, str(helper_path), "exec"), module.__dict__)
        cls.helper = module

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="current-workspace-scoped-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        files = {}
        for name in self.helper.SELECTED_PATHS:
            if name.startswith("tests/"):
                raw = (ROOT / name.rsplit("/", 1)[-1]).read_bytes()
            elif name in {"deploy/" + item for item in self.helper.DEPLOY_MODULES}:
                raw = (ROOT.parent / name).read_bytes()
            else:
                raw = b"explicit synthetic data; no source or release qualification\n"
            files[name] = raw
        self.sentinel = "tests/unselected_workspace_sentinel.py"
        files[self.sentinel] = b"raise AssertionError('unselected fixture')\n"
        self.runtime = self.fixture_repository(self.base / "runtime", files)
        self.f = self.fixture_repository(self.base / "F", {"README.txt": b"synthetic F\n"})
        self.d = self.fixture_repository(self.base / "D", {"README.txt": b"synthetic D\n"})
        self.expected = (self.runtime["commit"], self.runtime["tree"])
        self.pair = {"schema": q.PAIR_SCHEMA, "profile": q.DISTRIBUTION_PROFILE,
                     "source": dict(zip(("commit", "tree"), q.SOURCE_F)),
                     "distribution": {"commit": "3" * 40, "tree": "4" * 40},
                     "runtime": dict(zip(("commit", "tree"), self.expected)),
                     "catalog_sha256": q.CATALOG_SHA256}
        self.captures = q.Captures()
        prefix = sys.pycache_prefix
        self.addCleanup(setattr, sys, "pycache_prefix", prefix)

    def capture(self):
        return q.captured_runtime_scope(self.runtime["root"], self.expected, self.captures)

    @contextlib.contextmanager
    def no_unselected_open(self):
        actual_builtin, actual_io, actual_os = builtins.open, io.open, os.open
        attempted = []
        def guard(function):
            def opened(path, *args, **kwargs):
                if isinstance(path, (str, bytes, os.PathLike)) and \
                        Path(os.fsdecode(path)).name == Path(self.sentinel).name:
                    attempted.append(os.fsdecode(path))
                    raise AssertionError("unselected Runtime content read")
                return function(path, *args, **kwargs)
            return opened
        with patch.object(builtins, "open", guard(actual_builtin)), \
                patch.object(io, "open", guard(actual_io)), patch.object(os, "open", guard(actual_os)):
            yield
        self.assertEqual(attempted, [])

    def test_actual_safe_modules_load_without_runtime_whole_source_calls(self):
        with self.no_unselected_open(), \
                patch.object(q, "source_inventory", side_effect=AssertionError("whole source reader")):
            value = self.capture()
            modules, distribution, imports = q.checked_runtime_modules(
                self.runtime["root"], self.d["root"], self.captures, self.base / "cache", value)
            self.assertEqual(set(modules), set(q.RUNTIME_MODULES))
            for name, module in modules.items():
                self.assertEqual(Path(module.__file__), self.runtime["root"] / "tests" / q.RUNTIME_MODULES[name])
            self.assertEqual(Path(distribution.__file__), self.runtime["root"] / q.DISTRIBUTION_READER)
            self.assertEqual(len(imports), 1)
            self.assertEqual(imports[0]["files"], 0)
            self.assertEqual(value.verify(), value.binding)
            self.captures.unchanged()

    def test_root_guard_accepts_the_original_nested_f_and_d_layout(self):
        nested_f = self.runtime["root"] / "hia-frozen-source"
        nested_d = self.runtime["root"] / "hia-source"
        self.f["root"].rename(nested_f)
        self.d["root"].rename(nested_d)
        with self.no_unselected_open():
            boundary = q.checked_source_roots(self.runtime["root"], nested_f, nested_d,
                                              self.pair, self.captures)
            value = self.capture()
            value.admit_hepta(nested_f, self.pair["source"]["commit"])
            value.admit_hepta(nested_d, self.pair["distribution"]["commit"])
            self.assertEqual(boundary["roots"]["runtime"]["path"], str(self.runtime["root"]))
            self.assertEqual(value.verify(), value.binding)

    def test_scope_reader_tamper_refuses_before_git_or_exec(self):
        (self.runtime["root"] / q.RUNTIME_SCOPE_READER).write_bytes(b"raise AssertionError('never execute')\n")
        with patch.object(q, "git", side_effect=AssertionError("must fail before Git")):
            with self.assertRaisesRegex(ValueError, "execution-scope reader differs"):
                self.capture()

    def test_foreign_scope_module_is_never_reused(self):
        foreign = types.ModuleType("workspace_runtime_scope")
        with patch.dict(sys.modules, {"workspace_runtime_scope": foreign}):
            with self.assertRaisesRegex(ValueError, "foreign Runtime scope"):
                self.capture()
            self.assertIs(sys.modules["workspace_runtime_scope"], foreign)

    def test_valid_timestamp_cache_is_never_executed(self):
        target = self.runtime["root"] / q.RUNTIME_SCOPE_READER
        marker = self.base / "unexpected-pyc-execution"
        cache = Path(importlib.util.cache_from_source(str(target)))
        cache.parent.mkdir()
        info = target.stat()
        code = compile("from pathlib import Path\nPath(" + repr(str(marker)) + ").write_text('BAD')\n",
                       str(target), "exec")
        cache.write_bytes(importlib._bootstrap_external._code_to_timestamp_pyc(
            code, int(info.st_mtime), info.st_size))
        self.assertEqual(self.capture().identity, dict(zip(("commit", "tree"), self.expected)))
        self.assertFalse(marker.exists())

    def test_selected_runtime_reader_tamper_and_missing_refuse(self):
        value = self.capture()
        path = self.runtime["root"] / "tests" / q.RUNTIME_MODULES["consumer"]
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "reader differs"):
            q.checked_runtime_modules(self.runtime["root"], self.d["root"], self.captures,
                                      self.base / "cache", value)
        (self.runtime["root"] / "Cargo.lock").unlink()
        with self.assertRaises(OSError):
            self.capture()

    def test_parent_must_bind_the_complete_current_physical_runtime_scope(self):
        value = self.capture()
        current = value.binding
        self.assertEqual(q.checked_parent_runtime_scope({"runtime_source_scope": current}, value), current)
        for parent in ({}, {"runtime_source_scope": {"schema": current["schema"]}}):
            with self.subTest(parent=parent), self.assertRaisesRegex(ValueError, "another physical"):
                q.checked_parent_runtime_scope(parent, value)

    def test_parent_scope_recheck_rejects_same_bytes_file_replacement(self):
        value = self.capture()
        parent = {"runtime_source_scope": value.binding}
        target = self.runtime["root"] / "Cargo.lock"
        replacement = self.base / "replaced-cargo"
        replacement.write_bytes(target.read_bytes())
        replacement.chmod(0o644)
        os.replace(replacement, target)
        with self.assertRaisesRegex(RuntimeError, "changed"):
            q.checked_parent_runtime_scope(parent, value)

    def test_source_root_terminal_observation_rejects_same_contents_new_directory(self):
        before = q.checked_source_roots(self.runtime["root"], self.f["root"], self.d["root"],
                                        self.pair, self.captures)
        moved = self.f["root"].with_name("retained-F")
        self.f["root"].rename(moved)
        shutil.copytree(moved, self.f["root"])
        after = q.checked_source_roots(self.runtime["root"], self.f["root"], self.d["root"],
                                       self.pair, self.captures)
        self.assertNotEqual(before, after)
        with self.assertRaisesRegex(ValueError, "boundary changed"):
            q.require(before == after, "source root boundary changed during the original gate")

    def test_original_hepta_cache_shadow_refusal_is_preserved(self):
        value = self.capture()
        (self.d["root"] / "shadow.pyc").write_bytes(b"untrusted cache")
        with self.assertRaisesRegex(RuntimeError, "cache or extension shadow"):
            q.checked_runtime_modules(self.runtime["root"], self.d["root"], self.captures,
                                      self.base / "cache", value)

    def launch_arguments(self, *, hepta=None, source=None):
        inputs = self.base / "inputs"
        inputs.mkdir(exist_ok=True)
        receipts = self.base / "receipts"
        receipts.mkdir(exist_ok=True)
        pair_path = inputs / "PAIR.json"
        pair_raw = q.encoded(self.pair)
        pair_path.write_bytes(pair_raw)
        pair_path.chmod(0o600)
        return types.SimpleNamespace(hepta=hepta or self.d["root"],
            runtime_source=self.runtime["root"], hepta_source=source or self.f["root"],
            pair_contract=pair_path, pair_contract_sha256=sha256(pair_raw).hexdigest(),
            parent_report=receipts / "parent.json", parent_report_sha256="7" * 64,
            observer_sha256=sha256(SOURCE_RAW).hexdigest(), output=self.base / "output")

    def test_launch_alias_is_refused_before_owner_source_or_process(self):
        args = self.launch_arguments(hepta=self.runtime["root"])
        actual = q.Captures.file
        owner_reads = []
        def read(captures, path, **options):
            if str(path).endswith(q.OWNER_PATH):
                owner_reads.append(str(path))
                raise AssertionError("owner source should not be read")
            return actual(captures, path, **options)
        with patch.object(q.Captures, "file", read), self.no_unselected_open():
            with self.assertRaisesRegex(RuntimeError, "contain Runtime"):
                q.launch(args)
        self.assertEqual(owner_reads, [])
        self.assertFalse(args.output.exists())

    def test_launch_runtime_tracked_subtree_is_refused_before_owner_source(self):
        args = self.launch_arguments(hepta=self.runtime["root"] / "tests")
        with self.no_unselected_open():
            with self.assertRaisesRegex(RuntimeError, "tracked Runtime"):
                q.launch(args)
        self.assertFalse(args.output.exists())

    def test_child_duplicate_runtime_commit_refuses_before_any_legacy_source_reader(self):
        inputs = self.base / "inputs"
        inputs.mkdir()
        output = self.base / "child-output"
        output.mkdir()
        self.pair["distribution"] = dict(self.pair["runtime"])
        pair_raw = q.encoded(self.pair)
        pair_path = inputs / "PAIR.json"
        pair_path.write_bytes(pair_raw)
        pair_path.chmod(0o600)
        request = {"schema": q.SCHEMA, "profile": q.PROFILE,
                   "observer": {"path": str(SOURCE), **q.pin(SOURCE_RAW)},
                   "hepta": str(self.runtime["root"]), "runtime": str(self.runtime["root"]),
                   "hepta_source": str(self.f["root"]), "pair_contract": str(pair_path),
                   "pair_contract_sha256": sha256(pair_raw).hexdigest(),
                   "parent_report": str(inputs / "parent.json"), "parent_report_sha256": "7" * 64,
                   "output": str(output), "aggregate_seconds": 1800, "cleanup_seconds": 3}
        raw = q.encoded(request)
        path = inputs / "INVOCATION.json"
        path.write_bytes(raw)
        path.chmod(0o600)
        with patch.object(q, "source_inventory", side_effect=AssertionError("whole source read")), \
                self.no_unselected_open():
            with self.assertRaisesRegex(ValueError, "three distinct"):
                q.child(path, sha256(raw).hexdigest())
        self.assertEqual(list(output.iterdir()), [])

    def test_remaining_host_responsibility_and_budgets_stay_explicit(self):
        self.assertTrue(q.scope()["python_active_selection_install_copies_and_saved_request_custody_remain"])
        self.assertTrue(q.scope()["host_loader_and_filesystem_request_custody_remain"])
        self.assertTrue(q.scope()["native_artifact_payload_case_required"])
        self.assertTrue(q.scope()["new_host_responsibility_replacement_requires_case_and_terminal_readback"])
        self.assertFalse(q.scope()["whole_runtime_physical_inventory"])
        self.assertFalse(q.scope()["whole_native_delivery_qualified"])
        self.assertEqual((q.AGGREGATE_SECONDS, q.CLEANUP_SECONDS), (1800, 3))
        self.assertEqual(sum(row[1] for row in q.TESTS), 45)

    def test_actual_child_reader_arguments_exclude_runtime_from_legacy_scans(self):
        tree = ast.parse(SOURCE_RAW)
        child = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "child")
        modules = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "checked_runtime_modules")
        for node in ast.walk(child):
            if not isinstance(node, ast.Call):
                continue
            target = ast.unparse(node.func)
            if target in {"source_inventory", "common.source_identity", "common.source_import_inventory"}:
                self.assertIn(ast.unparse(node.args[0]), ("hepta", "source"))
        prepares = [node for node in ast.walk(modules) if isinstance(node, ast.Call)
                    and ast.unparse(node.func) == "common.prepare_source_imports"]
        self.assertEqual([ast.unparse(node.args[0]) for node in prepares], ["[hepta]"])
        self.assertIn("checked_parent_runtime_scope(parent, runtime_scope)", ast.unparse(child))
        root_gate = [node for node in ast.walk(child) if isinstance(node, ast.Call)
                     and ast.unparse(node.func) == "checked_source_roots"]
        self.assertEqual(len(root_gate), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
