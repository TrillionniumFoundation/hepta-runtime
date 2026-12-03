# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Controls for explicit source selection, not a filesystem qualification run."""
from __future__ import annotations

import argparse
import ast
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import copy
import hashlib
import importlib.util
import inspect
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

HERE = Path(__file__).absolute().parent
PARSER = argparse.ArgumentParser()
PARSER.add_argument("--source", type=Path, default=HERE.parents[1])
PARSER.add_argument("--preparation", type=Path, default=HERE / "hia_native_prepare.py")
PARSER.add_argument("--qualifier", type=Path)
PARSER.add_argument("--partition", type=Path, default=HERE / "hia_native_partition.py")
ARGS, UNIT_ARGS = PARSER.parse_known_args()
SOURCE = ARGS.source.absolute()
QUALIFIER = ARGS.qualifier or SOURCE / "scripts/qualify_hia_runtime_native.py"


def module(path, name):
    result = types.ModuleType(name)
    result.__file__ = str(path.absolute())
    sys.modules[name] = result
    exec(compile(path.read_bytes(), str(path), "exec"), result.__dict__)
    return result


preparation = module(ARGS.preparation, "hia_native_prepare")
profile = module(HERE / "hia_native_filesystem_hex_profile.py", "hia_native_filesystem_hex_profile")
ORIGINAL_BYTES = {name: (SOURCE / name).read_bytes() for name in profile.ORIGINAL}
BUILD_BYTES = (SOURCE / profile.BUILD_PIPELINE).read_bytes()
if profile.pin(BUILD_BYTES) != {"bytes": 15402, "sha256": "44850ccdd0e63c50b3f04cb45ba80d2266ca64710ae24f2aa46e96cc031d2afa"}:
    raise ValueError("complete original filesystem build reader required")
ACTUAL_PIPELINE = (SOURCE / profile.PIPELINE).read_bytes()
if profile.pin(ACTUAL_PIPELINE) != {"bytes": 43102, "sha256": "8cc59319f38ce0323faf58278f712b2253c31c102e474a0763af0d31614f376a"}:
    raise ValueError("complete original filesystem evidence pipeline required")
MAPPER_NODE = next(node for node in ast.parse(ACTUAL_PIPELINE).body
                   if isinstance(node, ast.FunctionDef) and node.name == "mapper")
MAPPER_CODE = compile(ast.fix_missing_locations(ast.Module(body=[MAPPER_NODE], type_ignores=[])),
                      str(SOURCE / profile.PIPELINE), "exec")
RECORD_NODE = next(node for node in ast.parse(QUALIFIER.read_bytes()).body
                   if isinstance(node, ast.FunctionDef) and node.name == "record_check")
RECORD_CODE = compile(ast.fix_missing_locations(ast.Module(body=[
    ast.ImportFrom(module="__future__", names=[ast.alias(name="annotations")], level=0), RECORD_NODE
], type_ignores=[])), str(QUALIFIER), "exec")
PARTITION_NODES = [node for node in ast.parse(ARGS.partition.read_bytes()).body
                   if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in ("Checks", "progress", "pin")]
if len(PARTITION_NODES) != 3:
    raise ValueError("complete original scheduler control source required")
PARTITION_CODE = compile(ast.fix_missing_locations(ast.Module(body=PARTITION_NODES, type_ignores=[])),
                         str(ARGS.partition), "exec")
SCRIPT = b'''import json,os,sys
print(json.dumps({"cwd": os.getcwd(), "file": __file__, "arguments": sys.argv[1:]},sort_keys=True))
if "--fail" in sys.argv: sys.exit(7)
'''
PIPELINE = b'''from pathlib import Path
import sys
from hia_native_filesystem_public_build import dual_build_evidence
def producer_sources(root): return str(root)
def prepare_native(root,*args,**kwargs):return str(root),args,kwargs
def test_commands(root,output,report,**kwargs):
 return {"test_filesystem_public.py":[sys.executable,"-I","-B",str(Path(root)/"tests/hia_native/test_filesystem_public.py")]}
def native_evidence(root,output,report,completed):return {"root":str(root),"report":report}
def native_fixture_evidence(root,output,report,completed,**kwargs):return {"root":str(root),"report":report,"options":kwargs}
def original_command(root,*args,**kwargs):return str(root),args,kwargs
def full_original(root,*args,**kwargs):return str(root),args,kwargs
def retained_original(root,output,report,completed):return {"root":str(root),"report":report}
def execute_original(root,output,report,rustc,record_check,completed):
 for name,script in (("filesystem-public-original","test_filesystem_public_original.py"),("test_filesystem_public_original_evidence.py","test_filesystem_public_original_evidence.py")):
  record_check(output,report,name=name,command=[sys.executable,"-I","-B",str(Path(root)/"tests/hia_native"/script)],timeout=180,record_identity=True)
 return retained_original(root,output,report,completed)
'''


# Retain the original loader body in the tiny selected-pipeline fixture. The
# adapter now isolates the SDK's independently loaded build function as well.
_LOADER = next(node for node in ast.parse(ACTUAL_PIPELINE).body
               if isinstance(node, ast.FunctionDef) and node.name == "load")
PIPELINE += (
    "\nimport importlib.util\nimport types\n"
    "reference_source = types.SimpleNamespace(regular=lambda root, name: Path(root) / name)\n"
    + ast.get_source_segment(ACTUAL_PIPELINE.decode(), _LOADER) + "\n"
).encode()


class Controls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-fs-profile-control-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.source, self.private = self.base / "source", self.base / "private"
        self.source.mkdir()
        for name, raw in ORIGINAL_BYTES.items():
            self.write(self.source / name, raw)
        self.write(self.source / profile.PIPELINE, PIPELINE)
        self.write(self.source / profile.BUILD_PIPELINE, BUILD_BYTES)
        self.original_build = types.ModuleType("hia_native_filesystem_public_build")
        self.original_build.__file__ = str(self.source / profile.BUILD_PIPELINE)
        exec(compile(BUILD_BYTES, self.original_build.__file__, "exec"), self.original_build.__dict__)
        modules = mock.patch.dict(sys.modules, {"hia_native_filesystem_public_build": self.original_build})
        modules.start()
        self.addCleanup(modules.stop)
        for name in profile.CHECKS.values():
            self.write(self.source / name, SCRIPT)
        self.extra = "tests/unrelated.source"
        self.write(self.source / self.extra, b"unchanged source outside the six-member edit\n", mode=0o755)
        self.inventory = preparation.snapshot(self.source)
        self.output = self.base / "output"
        self.output.mkdir()

    @staticmethod
    def write(path, raw, mode=0o644):
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(raw)
        path.chmod(mode)

    def select(self):
        return profile.Selection(self.source, self.private, self.inventory, create=True)

    def report(self):
        return {"phase": "control-only", "checks": [],
                "source_sha256": {name: row["sha256"] for name, row in self.inventory.items()},
                "unrelated": {"value": [1, 2, 3]}}

    def qualification(self):
        def save(path, value):
            path.write_bytes(profile.encoded(value))
        namespace = dict(ROOT=self.source, Path=Path, subprocess=subprocess, time=time, os=os,
                         signal=signal, hashlib=hashlib,
                         batch_recipe=types.SimpleNamespace(TESTS=()),
                         storage_pipeline=types.SimpleNamespace(process_folder=lambda output, name: None),
                         process_summary=lambda name, stdout: json.loads(stdout), save_report=save)
        exec(RECORD_CODE, namespace)
        return types.SimpleNamespace(ROOT=self.source, record_check=namespace["record_check"])

    @contextmanager
    def bindings(self, selection, q, *, rust="absent"):
        previous = types.ModuleType(profile.MODULE)
        values = {profile.MODULE: previous}
        if rust != "absent":
            values["compare_hia_runtime_rust"] = rust
        with mock.patch.dict(sys.modules, values):
            if rust == "absent":
                sys.modules.pop("compare_hia_runtime_rust", None)
            with selection.bind(q):
                yield sys.modules[profile.MODULE]
            self.assertIs(sys.modules[profile.MODULE], previous)

    def test_six_complete_successors_and_exact_original_inventory(self):
        selected = self.select()
        self.assertEqual(preparation.snapshot(self.source), self.inventory)
        self.assertEqual(preparation.snapshot(self.private), selected.selected_inventory)
        changed = [name for name in self.inventory if self.inventory[name] != selected.selected_inventory[name]]
        self.assertEqual(set(changed), set(profile.ORIGINAL))
        self.assertEqual(selected.verify(), selected.description)
        self.assertFalse(selected.description["whole_pipeline_qualified"])

    def test_each_original_source_pin_is_required(self):
        for name in profile.ORIGINAL:
            with self.subTest(name=name):
                changed = dict(ORIGINAL_BYTES)
                changed[name] += b"\n"
                with self.assertRaises(ValueError): profile.successors(changed)

    def test_large_unchanged_source_and_mode_are_copied_completely(self):
        raw = bytes(range(256)) * 8193
        name = "native/over-one-mib.bin"
        self.write(self.source / name, raw, 0o755)
        self.inventory = preparation.snapshot(self.source)
        selected = self.select()
        self.assertEqual((self.private / name).read_bytes(), raw)
        self.assertEqual(stat.S_IMODE((self.private / name).stat().st_mode), 0o755)
        selected.verify()

    def test_transport_is_exactly_six_sources_and_receipt(self):
        selected = self.select()
        values = selected.transport()
        self.assertEqual(set(values), set(profile.MEMBERS))
        self.assertEqual(len(values), 7)
        self.assertEqual(profile.unique_json(values[profile.RECEIPT]), selected.description)
        self.assertEqual({name: values[name] for name in profile.ORIGINAL}, selected.successors)

    def test_reopen_requires_identical_complete_profile(self):
        first = self.select()
        second = profile.Selection(self.source, self.private, self.inventory, create=False)
        self.assertEqual(first.description, second.description)
        self.assertEqual(first.transport(), second.transport())

    def test_create_is_exclusive(self):
        selected = self.select()
        with self.assertRaises(FileExistsError): self.select()
        selected.verify()

    def test_private_cannot_be_inside_original(self):
        with self.assertRaises(ValueError):
            profile.Selection(self.source, self.source / "private", self.inventory, create=True)

    def test_incomplete_admitted_inventory_is_refused(self):
        inventory = copy.deepcopy(self.inventory)
        del inventory[self.extra]
        with self.assertRaises(ValueError):
            profile.Selection(self.source, self.private, inventory, create=True)

    def test_unrelated_original_change_is_refused(self):
        selected = self.select()
        (self.source / self.extra).write_bytes(b"changed")
        with self.assertRaises(ValueError): selected.verify()

    def test_original_hardlink_is_refused(self):
        os.link(self.source / self.extra, self.base / "alias")
        with self.assertRaises(ValueError): self.select()

    def test_private_extra_file_is_refused(self):
        selected = self.select()
        self.write(self.private / "extra", b"extra")
        with self.assertRaises(ValueError): selected.verify()

    def test_private_empty_extra_directory_is_refused(self):
        selected = self.select()
        (self.private / "extra").mkdir(mode=0o700)
        with self.assertRaises(ValueError): selected.verify()

    def test_private_ignored_cache_directory_is_refused(self):
        selected = self.select()
        (self.private / "tests/__pycache__").mkdir(mode=0o700)
        with self.assertRaises(ValueError): selected.verify()

    def test_private_symlink_is_refused(self):
        selected = self.select()
        path = self.private / self.extra
        path.unlink()
        path.symlink_to(self.source / self.extra)
        with self.assertRaises(ValueError): selected.verify()

    def test_private_hardlink_is_refused(self):
        selected = self.select()
        os.link(self.private / self.extra, self.base / "private-alias")
        with self.assertRaises(ValueError): selected.verify()

    def test_private_mode_change_is_refused(self):
        selected = self.select()
        (self.private / self.extra).chmod(0o644)
        with self.assertRaises(ValueError): selected.verify()

    def test_receipt_mode_change_is_refused(self):
        selected = self.select()
        (self.private / profile.RECEIPT).chmod(0o600)
        with self.assertRaises(ValueError): selected.verify()

    def test_directory_mode_change_is_refused(self):
        selected = self.select()
        (self.private / "tests").chmod(0o755)
        with self.assertRaises(ValueError): selected.verify()

    def test_private_unrelated_content_change_is_refused(self):
        selected = self.select()
        (self.private / self.extra).write_bytes(b"changed")
        with self.assertRaises(ValueError): selected.verify()

    def test_identical_bytes_replacement_is_refused(self):
        selected = self.select()
        path = self.private / self.extra
        raw = path.read_bytes()
        path.rename(path.with_name("old"))
        self.write(path, raw, 0o755)
        path.with_name("old").unlink()
        with self.assertRaises(ValueError): selected.verify()

    def test_changed_original_during_copy_is_refused(self):
        copy_member = profile._copy
        once = []
        def changed(*args):
            result = copy_member(*args)
            if not once:
                once.append(True)
                (self.source / self.extra).write_bytes(b"changed during copy")
            return result
        with mock.patch.object(profile, "_copy", side_effect=changed):
            with self.assertRaises(ValueError): self.select()

    def test_held_directory_chmod_does_not_follow_replacement(self):
        outside = self.base / "outside"
        outside.mkdir(mode=0o755)
        original_mode = stat.S_IMODE(outside.stat().st_mode)
        fchmod = os.fchmod
        once = []
        def swapped(descriptor, mode):
            if not once:
                once.append(True)
                self.private.rename(self.base / "owned-original")
                self.private.symlink_to(outside, target_is_directory=True)
            return fchmod(descriptor, mode)
        with mock.patch.object(profile.os, "fchmod", side_effect=swapped):
            with self.assertRaises(ValueError): self.select()
        self.assertEqual(stat.S_IMODE(outside.stat().st_mode), original_mode)
        self.assertEqual(list(outside.iterdir()), [])

    def test_report_projection_changes_only_six_source_hashes(self):
        selected, report = self.select(), self.report()
        before = copy.deepcopy(report)
        projected = selected.project_report(report)
        self.assertEqual(report, before)
        self.assertIs(projected["checks"], report["checks"])
        self.assertIs(projected["unrelated"], report["unrelated"])
        self.assertEqual({key for key in report["source_sha256"]
                          if report["source_sha256"][key] != projected["source_sha256"][key]}, set(profile.ORIGINAL))

    def test_report_with_selected_hashes_cannot_masquerade_as_original(self):
        selected = self.select()
        projected = selected.project_report(self.report())
        with self.assertRaises(ValueError): selected.project_report(projected)

    def test_real_record_check_code_runs_selected_child_and_saves_original_report(self):
        selected, q, report = self.select(), self.qualification(), self.report()
        original = q.record_check
        with self.bindings(selected, q) as pipeline:
            private_record = inspect.getclosurevars(q.record_check).nonlocals["private_record"]
            self.assertIs(private_record.__code__, original.__code__)
            self.assertEqual(q.ROOT, self.source)
            command = pipeline.test_commands(self.source, self.output, report)["test_filesystem_public.py"]
            completed = q.record_check(self.output, report, name="test_filesystem_public.py", command=command,
                                       timeout=180, record_identity=True)
            self.assertEqual(json.loads(completed.stdout)["cwd"], str(self.private))
            evidence = pipeline.native_evidence(self.source, self.output, report, None)
            self.assertEqual(evidence["root"], str(self.private))
            self.assertEqual(evidence["report"]["source_sha256"][profile.READER], profile.EXECUTION[profile.READER][1])
        self.assertIs(q.record_check, original)
        saved = json.loads((self.output / "result.json").read_bytes())
        self.assertEqual(saved["source_sha256"][profile.READER], profile.ORIGINAL[profile.READER][1])
        self.assertEqual(saved["checks"][0]["cwd"], str(self.private))
        self.assertEqual(saved["checks"][0]["timeout_seconds"], 180)

    def test_original_execution_callback_persists_unprojected_report(self):
        selected, q, report = self.select(), self.qualification(), self.report()
        with self.bindings(selected, q) as pipeline:
            result = pipeline.execute_original(self.source, self.output, report, Path(sys.executable), q.record_check, None)
            self.assertEqual(result["root"], str(self.private))
        self.assertEqual(len(report["checks"]), 2)
        self.assertTrue(all(row["cwd"] == str(self.private) and row["timeout_seconds"] == 180 for row in report["checks"]))
        saved = json.loads((self.output / "result.json").read_bytes())
        self.assertEqual(saved["source_sha256"], self.report()["source_sha256"])

    def test_nonfilesystem_record_check_keeps_original_working_directory(self):
        selected, q, report = self.select(), self.qualification(), self.report()
        with self.bindings(selected, q):
            completed = q.record_check(self.output, report, name="unrelated-control",
                command=[sys.executable, "-I", "-B", "-c", "import os,json;print(json.dumps({'cwd':os.getcwd()}))"],
                timeout=17, record_identity=True)
        self.assertEqual(json.loads(completed.stdout)["cwd"], str(self.source))
        self.assertEqual(report["checks"][0]["timeout_seconds"], 17)

    def test_original_scheduler_private_receipt_and_collect_execute_unchanged(self):
        selected, q, report = self.select(), self.qualification(), self.report()
        report["phase"] = "native_components"
        save = q.record_check.__globals__["save_report"]
        namespace = dict(Path=Path, preparation=preparation, hashlib=hashlib, json=json, sys=sys,
                         ThreadPoolExecutor=ThreadPoolExecutor)
        exec(PARTITION_CODE, namespace)
        with self.bindings(selected, q) as pipeline:
            commands = pipeline.test_commands(self.source, self.output, report)
            checks = namespace["Checks"](self.output, report, "view", commands, {}, q.record_check, save)
            try:
                checks.submit("test_filesystem_public.py")
                checks.collect("test_filesystem_public.py")
            finally:
                checks.close()
        path = self.output / "current-native-schedule-view/test_filesystem_public.py.execution.json"
        private = json.loads(path.read_bytes())
        self.assertEqual(set(private), {"phase", "checks"})
        self.assertEqual(private["phase"], "native_components")
        self.assertEqual(private["checks"], report["checks"])
        self.assertEqual(json.loads((self.output / "test_filesystem_public.py.stdout").read_bytes())["cwd"], str(self.private))
        self.assertEqual(json.loads((self.output / "result.json").read_bytes())["source_sha256"],
                         self.report()["source_sha256"])

    def test_source_free_receipt_requires_previously_admitted_command(self):
        selected, q = self.select(), self.qualification()
        name = "test_filesystem_public.py"
        command = [sys.executable, "-I", "-B", str(self.private / profile.CHECKS[name])]
        with self.bindings(selected, q):
            with self.assertRaises(ValueError):
                q.record_check(self.output, {"phase": "native_components", "checks": []}, name=name,
                    command=command, timeout=180, env={}, record_identity=False,
                    report_path=self.output / "current-native-schedule-view" / (name + ".execution.json"))
        self.assertEqual(list(self.output.iterdir()), [])

    def test_source_free_receipt_rejects_changed_shape_path_and_repeat(self):
        selected, q = self.select(), self.qualification()
        name = "test_filesystem_public.py"
        folder = self.output / "current-native-schedule-view"
        folder.mkdir(mode=0o700)
        path = folder / (name + ".execution.json")
        with self.bindings(selected, q) as pipeline:
            command = pipeline.test_commands(self.source, self.output, self.report())[name]
            options = dict(name=name, command=command, timeout=180, env={}, record_identity=False, report_path=path)
            for private in ({"phase": "other", "checks": []},
                            {"phase": "native_components", "checks": [], "extra": True},
                            {"phase": "native_components", "checks": [{}]}):
                with self.subTest(private=private), self.assertRaises(ValueError):
                    q.record_check(self.output, private, **options)
            with self.assertRaises(ValueError):
                q.record_check(self.output, {"phase": "native_components", "checks": []},
                               **dict(options, report_path=self.output / "wrong.json"))
            private = {"phase": "native_components", "checks": []}
            q.record_check(self.output, private, **options)
            with self.assertRaises(ValueError):
                q.record_check(self.output, {"phase": "native_components", "checks": []}, **options)
        self.assertEqual(len(private["checks"]), 1)

    def test_selected_process_failure_retains_original_streams_and_report(self):
        selected, q, report = self.select(), self.qualification(), self.report()
        with self.bindings(selected, q) as pipeline:
            command = pipeline.test_commands(self.source, self.output, report)["test_filesystem_public.py"] + ["--fail"]
            with self.assertRaises(RuntimeError):
                q.record_check(self.output, report, name="test_filesystem_public.py", command=command, timeout=180)
        self.assertEqual(report["checks"][0]["exit_code"], 7)
        self.assertEqual(report["checks"][0]["stdout_bytes"], len((self.output / "test_filesystem_public.py.stdout").read_bytes()))
        self.assertFalse(report["checks"][0]["timed_out"])

    def test_changed_budget_or_original_script_is_refused_before_execution(self):
        selected, q, report = self.select(), self.qualification(), self.report()
        with self.bindings(selected, q) as pipeline:
            command = pipeline.test_commands(self.source, self.output, report)["test_filesystem_public.py"]
            for budget in (179, 181, True, float("inf")):
                with self.subTest(budget=budget), self.assertRaises(ValueError):
                    q.record_check(self.output, report, name="test_filesystem_public.py", command=command, timeout=budget)
            old = command[:]
            old[3] = str(self.source / profile.CHECKS["test_filesystem_public.py"])
            with self.assertRaises(ValueError):
                q.record_check(self.output, report, name="test_filesystem_public.py", command=old, timeout=180)
        self.assertEqual(report["checks"], [])
        self.assertEqual(list(self.output.iterdir()), [])

    def test_unknown_original_callback_is_refused(self):
        selected, q, report = self.select(), self.qualification(), self.report()
        with self.bindings(selected, q) as pipeline:
            with self.assertRaises(ValueError):
                pipeline.execute_original(self.source, self.output, report, Path(sys.executable), lambda *args: None, None)
        self.assertEqual(report["checks"], [])

    def test_existing_rust_alias_is_selected_and_restored(self):
        selected, q = self.select(), self.qualification()
        original = q.record_check
        rust = types.ModuleType("compare_hia_runtime_rust")
        rust.record_check = original
        with self.bindings(selected, q, rust=rust):
            self.assertIs(rust.record_check, q.record_check)
            self.assertIsNot(rust.record_check, original)
        self.assertIs(rust.record_check, original)

    def test_late_rust_alias_is_restored(self):
        selected, q = self.select(), self.qualification()
        original = q.record_check
        with self.bindings(selected, q):
            rust = types.ModuleType("compare_hia_runtime_rust")
            rust.record_check = q.record_check
            sys.modules["compare_hia_runtime_rust"] = rust
        self.assertIs(rust.record_check, original)

    def test_unknown_existing_rust_alias_is_refused(self):
        selected, q = self.select(), self.qualification()
        original = q.record_check
        rust = types.ModuleType("compare_hia_runtime_rust")
        rust.record_check = lambda *args: None
        with mock.patch.dict(sys.modules, {"compare_hia_runtime_rust": rust}):
            with self.assertRaises(ValueError):
                with selected.bind(q): pass
        self.assertIs(q.record_check, original)

    def test_actual_build_self_read_obeys_original_mapper(self):
        selected, q = self.select(), self.qualification()
        namespace = dict(Path=Path, need=profile.require,
                         read=lambda root, name: profile.ordinary(root, name),
                         reference_source=types.SimpleNamespace(relative=profile._relative, pin=profile.pin))
        exec(MAPPER_CODE, namespace)
        read, locate, artifacts = namespace["mapper"](self.private, self.output, self.private, self.output)
        # The prior cached original function tries its actual old __file__.
        with self.assertRaisesRegex(ValueError, "unmapped recorded origin"):
            self.original_build.dual_build_evidence(self.private, self.output / "public.json",
                                                    self.output / "private.json", read_bytes=read)
        class OwnReaderAdmitted(Exception):
            pass
        observed = []
        def first_read(path):
            observed.append(path)
            self.assertEqual(read(path), BUILD_BYTES)
            raise OwnReaderAdmitted()
        with self.bindings(selected, q) as pipeline:
            with self.assertRaises(OwnReaderAdmitted):
                pipeline.dual_build_evidence(self.private, self.output / "public.json",
                                             self.output / "private.json", read_bytes=first_read)
            self.assertEqual(observed, [self.private / profile.BUILD_PIPELINE])
        self.assertEqual(artifacts["source"][profile.BUILD_PIPELINE], profile.pin(BUILD_BYTES))

    def test_private_build_reader_does_not_replace_shared_build_module(self):
        selected, q = self.select(), self.qualification()
        old_function = self.original_build.dual_build_evidence
        with self.bindings(selected, q) as pipeline:
            self.assertIs(sys.modules["hia_native_filesystem_public_build"], self.original_build)
            self.assertIs(self.original_build.dual_build_evidence, old_function)
            self.assertEqual(inspect.unwrap(pipeline.dual_build_evidence).__globals__["__file__"],
                             str(self.private / profile.BUILD_PIPELINE))
            self.assertEqual(old_function.__globals__["__file__"], str(self.source / profile.BUILD_PIPELINE))
        self.assertIs(sys.modules["hia_native_filesystem_public_build"], self.original_build)


    def test_actual_build_path_insertion_is_scoped_before_later_import(self):
        late_name = "_hia_fs_path_scope_late_control"
        self.write(self.source / "scripts" / (late_name + ".py"), b"VALUE = 'unchanged'\n")
        self.inventory = preparation.snapshot(self.source)
        selected, q = self.select(), self.qualification()
        scripts = str(self.private / "scripts")
        source_scripts = str(self.source / "scripts")
        unrelated = str(self.base / "other-owner-scripts")
        source_manifest = profile.encoded({
            "schema": "hepta.runtime.public-source-closure.v2", "sources": {}})
        reader = ("import sys\n"
                  "assert sys.path[0] == " + repr(scripts) + "\n"
                  "sys.path.insert(0, " + repr(unrelated) + ")\n"
                  "raise RuntimeError('controlled after original path insertion')\n").encode()

        def read(path):
            if path in (self.source / profile.BUILD_PIPELINE, self.private / profile.BUILD_PIPELINE):
                return BUILD_BYTES
            if path == self.private / "native/runtime_mcp_sources.json":
                return source_manifest
            if path == self.private / "scripts/hia_native_runtime_mcp_evidence.py":
                return reader
            self.fail("unexpected original reader request: " + str(path))

        original_call = (self.private, self.output / "public.json", self.output / "private.json")
        # Execute the unchanged function past its real insertion first. This is
        # the observed cross-reader effect, not a replacement build algorithm.
        baseline = [source_scripts, *sys.path]
        with mock.patch.object(sys, "path", list(baseline)):
            with self.assertRaisesRegex(RuntimeError, "controlled after original path insertion"):
                self.original_build.dual_build_evidence(*original_call, read_bytes=read)
            self.assertEqual(sys.path, [unrelated, scripts, *baseline])
            self.assertEqual(importlib.util.find_spec(late_name).origin,
                             str(self.private / "scripts" / (late_name + ".py")))

        for existing in (0, 2):
            with self.subTest(existing_private_entries=existing):
                baseline = [source_scripts, *([scripts] * existing), *sys.path]
                with mock.patch.object(sys, "path", list(baseline)):
                    with self.bindings(selected, q) as pipeline:
                        original = inspect.unwrap(pipeline.dual_build_evidence)
                        self.assertEqual(original.__code__.co_code,
                                         self.original_build.dual_build_evidence.__code__.co_code)
                        with self.assertRaisesRegex(RuntimeError, "controlled after original path insertion"):
                            pipeline.dual_build_evidence(*original_call, read_bytes=read)
                        self.assertEqual(sys.path, [unrelated, *baseline])
                        self.assertEqual(importlib.util.find_spec(late_name).origin,
                                         str(self.source / "scripts" / (late_name + ".py")))
                    self.assertEqual(sys.path, [unrelated, *baseline])
    def test_bindings_restore_after_exception(self):
        selected, q = self.select(), self.qualification()
        original = q.record_check
        previous = types.ModuleType(profile.MODULE)
        with mock.patch.dict(sys.modules, {profile.MODULE: previous}):
            with self.assertRaisesRegex(RuntimeError, "controlled exception"):
                with selected.bind(q):
                    raise RuntimeError("controlled exception")
            self.assertIs(q.record_check, original)
            self.assertIs(sys.modules[profile.MODULE], previous)
        selected.verify()


    def nested_reader_fixture(self):
        """Use the exact original SDK and its separately loaded build reader."""
        names = {
            "bound": "tests/hia_native/filesystem_public/strict_native.py",
            "primitive": "scripts/hia_native_runtime_mcp_evidence.py",
            "shell": "scripts/hia_native_shell_process_evidence.py",
            "cases": "tests/hia_native/shell_process_cases.py",
        }
        wanted = {
            "bound": (9282, "402d1f76c81d52471b972e9862db8ae807720c69d9bc3377fe65ee36628d6884"),
            "primitive": (70582, "637211611515e0813ef38371c1c0a1b836014a7ff9b9f6bf395995bb4b34c881"),
            "shell": (84048, "87f5156ce29968944db90c891f8b5cdfcad25cf9cb69ef2714a41e0f995de3e5"),
            "cases": (13503, "629a9aeb54520af0f4272ee19cc578185e3903776e077c02c6af617d907db1fc"),
        }
        sources = {}
        for key, name in names.items():
            raw = (SOURCE / name).read_bytes()
            self.assertEqual((len(raw), hashlib.sha256(raw).hexdigest()), wanted[key])
            self.write(self.source / name, raw)
            sources[key] = raw
        entry_names = ("producer_sources", "prepare_native", "native_evidence",
                       "native_fixture_evidence", "original_command", "full_original",
                       "retained_original", "execute_original")
        nodes = ast.parse(PIPELINE)
        for node in nodes.body:
            if isinstance(node, ast.FunctionDef) and node.name in entry_names:
                node.body = ast.parse("return REPLAY_CALL()").body
        (self.source / profile.PIPELINE).write_bytes(
            (ast.unparse(ast.fix_missing_locations(nodes)) + "\n").encode())
        self.inventory = preparation.snapshot(self.source)
        selection, qualification = self.select(), self.qualification()
        scripts = str(self.private / "scripts")
        other = str(self.base / "other-owner-scripts")
        source_manifest = profile.encoded({
            "schema": "hepta.runtime.public-source-closure.v2", "sources": {}})
        controlled_primitive = (
            "import sys\n"
            "assert sys.path[0] == " + repr(scripts) + "\n"
            "sys.path.insert(0, " + repr(other) + ")\n"
            "raise RuntimeError('nested unchanged build reached original insertion')\n"
        ).encode()

        def artifact(path):
            if path == self.private / profile.BUILD_PIPELINE:
                return BUILD_BYTES
            if path == self.private / "native/runtime_mcp_sources.json":
                return source_manifest
            if path == self.private / names["primitive"]:
                return controlled_primitive
            self.fail("unexpected original nested build read: " + str(path))

        class Captured:
            def json(self, name):
                if name == "SOURCE.json":
                    return {"builds": {"public": {"path": str(self.output / "public.json")},
                                       "fixture": {"path": str(self.output / "private.json")}}}
                if name == "INPUTS.json":
                    return {}
                raise AssertionError("unexpected captured member " + name)
        captured = Captured()
        captured.output = self.output
        original = types.SimpleNamespace(
            Binder=lambda path: captured,
            sha=lambda raw: hashlib.sha256(raw).hexdigest(),
            same=lambda left, right, message: profile.require(left == right, message))

        def replay_from(sdk):
            actual_graph_loader = sdk.load
            self.assertEqual(Path(sdk.__file__), self.private / names["bound"])
            self.assertEqual(inspect.unwrap(actual_graph_loader).__code__.co_filename,
                             str(self.private / names["bound"]))
            # Only unrelated capture bootstrap data is replaced by tiny fixtures.
            # Graph loading, its complete frozen SHA, _bound, and dual_build
            # all execute the unchanged original code and real source files.
            def fixture_load(path, name, expected=None):
                if Path(path).name == "strict_observations.py":
                    return types.SimpleNamespace()
                if Path(path).name == "strict_original.py":
                    return types.SimpleNamespace(bootstrap=lambda path: original)
                return actual_graph_loader(path, name, expected)
            sdk.load = fixture_load

            def replay():
                return sdk._bound(
                    native_capture=self.output,
                    original_reader=self.private / "tests/hia_native/filesystem_sdk_oracle/strict_reference.py",
                    native_source=self.private, build_reader=self.private / profile.BUILD_PIPELINE,
                    build_primitive=self.private / names["primitive"], artifact_reader=artifact)
            return replay

        bare = types.ModuleType("_actual_original_sdk_without_adapter")
        bare.__file__ = str(self.private / names["bound"])
        exec(compile(sources["bound"], bare.__file__, "exec"), bare.__dict__)
        return selection, qualification, replay_from, bare, scripts, other, names

    @staticmethod
    def selected_entry_replay(pipeline, name, replay):
        values = inspect.getclosurevars(getattr(pipeline, name)).nonlocals
        if "original" in values:
            values["original"].__globals__["REPLAY_CALL"] = replay
        else:
            values["selected"].__dict__["REPLAY_CALL"] = replay

    def test_nested_original_build_restores_before_actual_shell_reader_import(self):
        selected, q, replay_from, bare, scripts, other, names = self.nested_reader_fixture()
        source_scripts = str(self.source / "scripts")
        module_name = "hia_native_shell_process_evidence"
        expected = {"path": str(self.source / names["cases"]), "size": 13503,
                    "sha256": "629a9aeb54520af0f4272ee19cc578185e3903776e077c02c6af617d907db1fc"}
        baseline = [source_scripts, *sys.path]
        # Reproduce the exact original loader chain's namespace failure first.
        with mock.patch.object(sys, "path", list(baseline)), mock.patch.dict(sys.modules):
            sys.modules.pop(module_name, None)
            with self.assertRaisesRegex(RuntimeError, "nested unchanged build reached"):
                replay_from(bare)()
            self.assertEqual(sys.path, [other, scripts, *baseline])
            reader = importlib.import_module(module_name)
            self.assertEqual(reader.CASES, self.private / names["cases"])
            with self.assertRaisesRegex(reader.EvidenceError, "file identity differs"):
                reader.check_pin(reader.CASES, expected)
        for existing in (0, 2):
            for namespace in ("_hia_filesystem_public_native", "_hia_filesystem_public_complete"):
                with self.subTest(preexisting_private_entries=existing, sdk_namespace=namespace):
                    baseline = [source_scripts, *([scripts] * existing), *sys.path]
                    with mock.patch.object(sys, "path", list(baseline)), mock.patch.dict(sys.modules):
                        sys.modules.pop(module_name, None)
                        with self.bindings(selected, q) as pipeline:
                            sdk = pipeline.load(self.private, names["bound"], namespace)
                            replay = replay_from(sdk)
                            def inside_selected_entry():
                                with self.assertRaisesRegex(RuntimeError, "nested unchanged build reached"):
                                    replay()
                                # This import occurs before the outer selected
                                # entry returns, so outer-finally-only fails.
                                self.assertEqual(sys.path, [other, *baseline])
                                reader = importlib.import_module(module_name)
                                self.assertEqual(reader.CASES, self.source / names["cases"])
                                self.assertEqual(reader.file_pin(reader.CASES), expected)
                                return reader.check_pin(reader.CASES, expected)
                            self.selected_entry_replay(pipeline, "native_evidence", inside_selected_entry)
                            self.assertEqual(pipeline.native_evidence(
                                self.source, self.output, self.report(), None),
                                (SOURCE / names["cases"]).read_bytes())
                        self.assertEqual(sys.path, [other, *baseline])
        selected.verify()

    def test_nested_graph_success_and_two_calls_clean_up_before_caller_continues(self):
        selected, q, replay_from, bare, scripts, other, names = self.nested_reader_fixture()
        for namespace in ("_hia_filesystem_public_native", "_hia_filesystem_public_complete"):
            with self.subTest(namespace=namespace):
                baseline = [str(self.source / "scripts"), scripts, scripts, *sys.path]
                with mock.patch.object(sys, "path", list(baseline)):
                    with self.bindings(selected, q) as pipeline:
                        sdk = pipeline.load(self.private, names["bound"], namespace)
                        graph = sdk.load(self.private / profile.BUILD_PIPELINE,
                                         "_fs_final_dual_build", hashlib.sha256(BUILD_BYTES).hexdigest())
                        actual = inspect.unwrap(graph.dual_build_evidence)
                        self.assertEqual(actual.__code__.co_code, self.original_build.dual_build_evidence.__code__.co_code)
                        # The preceding control executes the original graph.
                        # Here exercise this same scoped wrapper's success path.
                        seen = []
                        def complete(*args, **kwargs):
                            scripts_path = str(self.private / "scripts")
                            sys.path.insert(0, scripts_path)
                            sys.path.insert(0, other)
                            seen.append(tuple(sys.path))
                            return "completed-nested-control"
                        # Reuse the exact product wrapper code with only its
                        # closed-over build callable replaced in this control.
                        cell = (lambda value: lambda: value)(complete).__closure__[0]
                        closure = tuple(cell if name == "function" else value
                                        for name, value in zip(graph.dual_build_evidence.__code__.co_freevars,
                                                               graph.dual_build_evidence.__closure__))
                        success = types.FunctionType(graph.dual_build_evidence.__code__,
                            graph.dual_build_evidence.__globals__, closure=closure)
                        for count in (1, 2):
                            self.assertEqual(success(), "completed-nested-control")
                            self.assertEqual(sys.path, [other] * count + baseline)
                        self.assertEqual(len(seen), 2)
                    self.assertEqual(sys.path, [other, other, *baseline])
        selected.verify()

    def test_nested_graph_cancellation_preserves_other_owner_and_existing_paths(self):
        selected, q, replay_from, bare, scripts, other, names = self.nested_reader_fixture()
        class ControlledCancellation(BaseException):
            pass
        baseline = [str(self.source / "scripts"), scripts, scripts, *sys.path]
        with mock.patch.object(sys, "path", list(baseline)):
            with self.bindings(selected, q) as pipeline:
                sdk = pipeline.load(self.private, names["bound"], "_hia_filesystem_public_complete")
                graph = sdk.load(self.private / profile.BUILD_PIPELINE,
                                 "_fs_final_dual_build", hashlib.sha256(BUILD_BYTES).hexdigest())
                def cancelled(*args, **kwargs):
                    sys.path.insert(0, scripts)
                    sys.path.insert(0, other)
                    raise ControlledCancellation()
                cell = (lambda value: lambda: value)(cancelled).__closure__[0]
                closure = tuple(cell if name == "function" else value
                                for name, value in zip(graph.dual_build_evidence.__code__.co_freevars,
                                                       graph.dual_build_evidence.__closure__))
                call = types.FunctionType(graph.dual_build_evidence.__code__,
                    graph.dual_build_evidence.__globals__, closure=closure)
                with self.assertRaises(ControlledCancellation):
                    call()
                self.assertEqual(sys.path, [other, *baseline])
            self.assertEqual(sys.path, [other, *baseline])
        selected.verify()

    def test_nested_sdk_and_graph_identity_mismatch_are_rejected(self):
        selected, q, replay_from, bare, scripts, other, names = self.nested_reader_fixture()
        with self.bindings(selected, q) as pipeline:
            with self.assertRaisesRegex(ValueError, "SDK loader identity"):
                pipeline.load(self.source, names["bound"], "_hia_filesystem_public_native")
            with self.assertRaisesRegex(ValueError, "SDK loader identity"):
                pipeline.load(self.private, names["bound"], "_unregistered_namespace")
            sdk = pipeline.load(self.private, names["bound"], "_hia_filesystem_public_complete")
            with self.assertRaisesRegex(ValueError, "nested build reader identity"):
                sdk.load(self.private / profile.BUILD_PIPELINE, "_unregistered_graph",
                         hashlib.sha256(BUILD_BYTES).hexdigest())
            with self.assertRaisesRegex(ValueError, "frozen reader changed"):
                sdk.load(self.private / profile.BUILD_PIPELINE, "_fs_final_dual_build", "0" * 64)
        selected.verify()


class IdentityTraversalControls(unittest.TestCase):
    """Exercise actual filesystem substitutions and descriptor ownership."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-identity-traversal-")
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.root = self.base / "source"
        self.root.mkdir()
        self.names = ("Cargo.toml", "scripts/a.txt", "scripts/deep/b.txt",
                      "scripts/deep/level/c.txt", "tests/z.txt")
        for index, name in enumerate(self.names):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((str(index) + ": complete original bytes\n").encode())
            path.chmod(0o755 if index == 3 else 0o644)
        self.outside = self.base / "outside"
        self.outside.mkdir(mode=0o751)
        (self.outside / "sentinel").write_bytes(b"outside remains unchanged\n")
        self.raw_open, self.raw_close = os.open, os.close
        self.raw_fstat = os.fstat
        self.caller = self.raw_open(self.outside / "sentinel", os.O_RDONLY)
        self.addCleanup(self.raw_close, self.caller)
        self.caller_identity = profile._stamp(self.raw_fstat(self.caller))
        self.outside_bytes = (self.outside / "sentinel").read_bytes()
        self.outside_mode = stat.S_IMODE(self.outside.stat().st_mode)

    def baseline(self, names):
        result = {}
        for name in sorted(names):
            with profile._held_file(self.root, name) as (_descriptor, info):
                result[name] = profile._stamp(info)
        return result

    @contextmanager
    def calls(self, *, change=None, at="c.txt", error=None):
        owned, opened, closed, leaves = set(), [], [], []
        fired = []
        def opened_file(path, flags, *args, **kwargs):
            if error is not None and os.fspath(path) == at:
                raise error
            fd = self.raw_open(path, flags, *args, **kwargs)
            self.assertNotIn(fd, owned)
            owned.add(fd)
            opened.append((fd, os.fspath(path), flags))
            if not flags & os.O_DIRECTORY:
                leaves.append((os.fspath(path), flags))
            return fd
        def observed(fd):
            value = self.raw_fstat(fd)
            if change is not None and fd in owned and not fired:
                path = next(path for number, path, _flags in reversed(opened) if number == fd)
                if path == at and stat.S_ISREG(value.st_mode):
                    fired.append(True)
                    change()
            return value
        def closed_file(fd):
            self.assertNotEqual(fd, self.caller, "must not close the existing caller descriptor")
            self.assertIn(fd, owned, "must only close a descriptor owned by this traversal")
            self.raw_close(fd)
            owned.remove(fd)
            closed.append(fd)
        with mock.patch.object(os, "open", opened_file), mock.patch.object(os, "fstat", observed), \
                mock.patch.object(os, "close", closed_file):
            try:
                yield dict(owned=owned, opened=opened, closed=closed, leaves=leaves, fired=fired)
            finally:
                self.assertFalse(owned, "all owned descriptors must close on success or failure")
                self.assertEqual(len(opened), len(closed))
                self.assertEqual(profile._stamp(self.raw_fstat(self.caller)), self.caller_identity)
        self.assertEqual((self.outside / "sentinel").read_bytes(), self.outside_bytes)
        self.assertEqual(stat.S_IMODE(self.outside.stat().st_mode), self.outside_mode)

    def changed(self, operation, *, at="c.txt", reason=ValueError):
        with self.calls(change=operation, at=at) as calls:
            with self.assertRaises(reason):
                profile._identities(self.root, self.names)
            self.assertTrue(calls["fired"])

    def test_complete_eight_field_identities_equal_original_and_sorted(self):
        expected = self.baseline(self.names)
        with self.calls() as calls:
            result = profile._identities(self.root, reversed(self.names))
        self.assertEqual(result, expected)
        self.assertEqual(list(result), sorted(self.names))
        self.assertTrue(all(len(value) == 8 for value in result.values()))
        self.assertEqual(len(calls["leaves"]), len(self.names))

    def test_each_round_reopens_every_leaf_and_retains_no_descriptor(self):
        with self.calls() as calls:
            first = profile._identities(self.root, self.names)
            self.assertFalse(calls["owned"])
            second = profile._identities(self.root, self.names)
        self.assertEqual(first, second)
        self.assertEqual(len(calls["leaves"]), len(self.names) * 2)
        for _name, flags in calls["leaves"]:
            self.assertEqual(flags & (os.O_NOFOLLOW | os.O_NONBLOCK), os.O_NOFOLLOW | os.O_NONBLOCK)

    def test_parent_rename_and_symlink_swap_cannot_follow_outside(self):
        def replace():
            parent = self.root / "scripts/deep"
            parent.rename(self.base / "old-deep")
            parent.symlink_to(self.outside, target_is_directory=True)
        self.changed(replace)

    def test_same_bytes_parent_replacement_fails_named_reachability(self):
        def replace():
            parent = self.root / "scripts/deep"
            parent.rename(self.base / "old-deep")
            parent.mkdir()
            for path in (self.base / "old-deep").rglob("*"):
                target = parent / path.relative_to(self.base / "old-deep")
                if path.is_dir():
                    target.mkdir()
                else:
                    target.write_bytes(path.read_bytes())
                    target.chmod(stat.S_IMODE(path.stat().st_mode))
        self.changed(replace)

    def test_root_rename_and_symlink_swap_is_refused(self):
        def replace():
            self.root.rename(self.base / "old-source")
            self.root.symlink_to(self.outside, target_is_directory=True)
        self.changed(replace)

    def test_two_child_directories_exchanged_during_read_are_refused(self):
        spare = self.root / "scripts/spare"
        spare.mkdir()
        (spare / "c.txt").write_bytes((self.root / "scripts/deep/level/c.txt").read_bytes())
        def exchange():
            child = self.root / "scripts/deep/level"
            temporary = self.root / "scripts/exchanging"
            child.rename(temporary)
            spare.rename(child)
            temporary.rename(spare)
        self.changed(exchange)

    def test_ancestor_chmod_and_restore_is_still_refused(self):
        def changed():
            parent = self.root / "scripts"
            mode = stat.S_IMODE(parent.stat().st_mode)
            parent.chmod(mode ^ 0o100)
            parent.chmod(mode)
        self.changed(changed)

    def test_same_bytes_leaf_inode_replacement_is_refused(self):
        def replace():
            path = self.root / "scripts/deep/level/c.txt"
            raw, mode = path.read_bytes(), stat.S_IMODE(path.stat().st_mode)
            path.rename(self.base / "old-leaf")
            path.write_bytes(raw)
            path.chmod(mode)
        self.changed(replace)

    def test_leaf_symlink_swap_during_held_read_is_refused(self):
        def replace():
            path = self.root / "scripts/deep/level/c.txt"
            path.unlink()
            path.symlink_to(self.outside / "sentinel")
        self.changed(replace)

    def test_leaf_mode_change_during_held_read_is_refused(self):
        self.changed(lambda: (self.root / "scripts/deep/level/c.txt").chmod(0o644))

    def test_same_length_content_change_during_held_read_is_refused(self):
        path = self.root / "scripts/deep/level/c.txt"
        def change():
            raw = path.read_bytes()
            path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        self.changed(change)

    def test_hardlinked_leaf_is_refused(self):
        os.link(self.root / "scripts/deep/level/c.txt", self.base / "hardlink")
        with self.calls():
            with self.assertRaisesRegex(ValueError, "unique ordinary"):
                profile._identities(self.root, self.names)

    def test_fifo_leaf_is_rejected_without_waiting_for_a_writer(self):
        path = self.root / "scripts/deep/level/c.txt"
        path.unlink()
        os.mkfifo(path, 0o600)
        def expired(_signum, _frame):
            raise AssertionError("FIFO open blocked instead of immediate ordinary-file refusal")
        previous = signal.signal(signal.SIGALRM, expired)
        signal.setitimer(signal.ITIMER_REAL, 1)
        started = time.monotonic()
        try:
            with self.calls():
                with self.assertRaisesRegex(ValueError, "unique ordinary"):
                    profile._identities(self.root, self.names)
            self.assertLess(time.monotonic() - started, 1)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)

    def test_missing_deep_leaf_closes_owned_descriptors_only(self):
        (self.root / "scripts/deep/level/c.txt").unlink()
        with self.calls():
            with self.assertRaises(FileNotFoundError):
                profile._identities(self.root, self.names)

    def test_deep_open_failure_closes_owned_descriptors_only(self):
        with self.calls(error=PermissionError("controlled deep leaf refusal")):
            with self.assertRaisesRegex(PermissionError, "controlled deep leaf"):
                profile._identities(self.root, self.names)

    def test_deep_cancellation_closes_owned_descriptors_only(self):
        class ControlledCancellation(BaseException):
            pass
        def cancelled():
            raise ControlledCancellation()
        self.changed(cancelled, reason=ControlledCancellation)

    def test_empty_domain_preserves_original_no_open_behavior(self):
        with self.calls() as calls:
            self.assertEqual(profile._identities(self.base / "absent", ()), {})
        self.assertEqual(calls["opened"], [])

    def test_full_snapshot_still_rehashes_changed_bytes_between_rounds(self):
        first = preparation.snapshot(self.root)
        identities = profile._identities(self.root, self.names)
        path = self.root / "scripts/a.txt"
        before, raw = path.stat(), path.read_bytes()
        path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        second = preparation.snapshot(self.root)
        self.assertEqual(first["scripts/a.txt"]["bytes"], second["scripts/a.txt"]["bytes"])
        self.assertNotEqual(first["scripts/a.txt"]["sha256"], second["scripts/a.txt"]["sha256"])
        self.assertNotEqual(identities, profile._identities(self.root, self.names))

    def test_original_source_aliases_and_noncanonical_names_are_refused(self):
        alias = self.base / "source-alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            profile._identities(alias, self.names)
        for names in (("../outside/sentinel",), ("scripts//a.txt",), ("./Cargo.toml",)):
            with self.subTest(names=names):
                with self.assertRaises(ValueError):
                    profile._identities(self.root, names)

    def test_nonselected_namespace_addition_remains_visible_to_full_snapshot(self):
        before = preparation.snapshot(self.root)
        (self.root / "scripts/added.txt").write_bytes(b"new member")
        after = preparation.snapshot(self.root)
        self.assertNotEqual(before, after)
        self.assertIn("scripts/added.txt", after)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0], *UNIT_ARGS], verbosity=2)
