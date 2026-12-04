"""New scheduler controls only: no native program or original gate is run.

The actual frozen 144-statement AST and eight original Owner methods are bound
in full. Small engine fixtures replace evidence calls only in scheduler tests.
"""
from __future__ import annotations
import ast
import builtins
import copy
import ctypes
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("candidate_parallel_reader", ROOT / "parallel_reader.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
SOURCE = (ROOT / "frozen_compare.py").read_bytes()
PLAN = (ROOT / "plan.json").read_bytes()
OWNER = (ROOT / "prepare.py").read_bytes()


def code_named(compiled, name):
    return next(row for row in compiled.co_consts if type(row) is types.CodeType and row.co_name == name)


def original_owner():
    code = compile(OWNER, str(ROOT / "prepare.py"), "exec", dont_inherit=True, optimize=0)
    env = dict(__name__="frozen_owner_controls", ctypes=ctypes, os=os, signal=signal,
               Path=Path, sys=sys, time=time, subprocess=subprocess)
    for name in ("require", "proc_table"):
        env[name] = types.FunctionType(code_named(code, name), env)
    return builtins.__build_class__(types.FunctionType(code_named(code, "Owner"), env), "Owner")


def program():
    code = compile(SOURCE, str(ROOT / "frozen_compare.py"), "exec", dont_inherit=True, optimize=0)
    original = types.FunctionType(code_named(code, "check_input_pins"), {"Path": Path})
    return m.Program(original, SOURCE, PLAN)


def engine_fixture(callback=None):
    p = program()
    def compile_fixture(group, begin, end, observed):
        def execute(output, report):
            for index in p.indexes(group):
                begin(index)
                def actual():
                    if callback is not None:
                        callback(group, index, output, report)
                    return {"index": index, "all_bytes": [0, 255, "\u03b1"], "exact_integer": 2**63 + 17}
                value = observed(str(index) + ":control", actual)
                if value["index"] != index:
                    raise AssertionError("fixture full value differs")
                end(index)
        return execute, {"scope": "scheduler-controls-only", "original_gate_executed": False,
                         "original_statement_indices": p.indexes(group)}
    p.compile_group = compile_fixture
    return p


class OriginalSourceControls(unittest.TestCase):
    def test_complete_source_and_plan_are_required(self):
        p = program()
        for source, plan in ((SOURCE + b"\n", PLAN), (SOURCE, PLAN + b" ")):
            with self.assertRaisesRegex(ValueError, "differs"):
                m.Program(p.original, source, plan)

    def test_actual_loaded_function_code_is_required(self):
        p = program()
        changed = p.original.__code__.replace(co_consts=p.original.__code__.co_consts + ("changed",))
        with self.assertRaisesRegex(ValueError, "executed original checker code"):
            m.Program(types.FunctionType(changed, p.original.__globals__), SOURCE, PLAN)

    def test_all_144_statement_bodies_inverse_exactly(self):
        p = program()
        seen = []
        for group in ("serial_admission", "serial_materialization", *m.GROUPS, "serial_final"):
            _, generated = p.compile_group(group, lambda i: None, lambda i: None, lambda *a: None)
            fn = next(n for n in ast.parse(generated["generated_source"]).body if isinstance(n, ast.FunctionDef))
            indexes = p.indexes(group)
            self.assertEqual(len(fn.body), len(indexes) * 3)
            for start, index in zip(range(0, len(fn.body), 3), indexes):
                node = m.Unobserve().visit(copy.deepcopy(fn.body[start + 1]))
                self.assertEqual(m.full_ast(node), m.full_ast(p.function.body[index]))
                self.assertEqual(fn.body[start].value.func.id, "_begin_reader_statement")
                self.assertEqual(fn.body[start + 2].value.func.id, "_end_reader_statement")
            seen.extend(indexes)
        self.assertEqual(sorted(seen), list(range(144)))

    def test_all_original_owner_methods_are_bound(self):
        cls = original_owner()
        self.assertEqual(len(m.original_owner(cls, OWNER)["class_methods"]), 8)
        cls.tick = lambda self: None
        with self.assertRaisesRegex(ValueError, "owner method"):
            m.original_owner(cls, OWNER)

    def test_semantic_calls_cover_workers_and_parent_checks(self):
        p = program()
        calls = []
        for group in ("serial_admission", "serial_materialization", *m.GROUPS, "serial_final"):
            _, generated = p.compile_group(group, lambda i: None, lambda i: None, lambda *a: None)
            calls += [row["call"] for row in generated["call_descriptors"]]
        for name in ("sources", "verify_pipeline_receipts", "verify_collected_receipts",
                     "check_original_sources", "validate_cold_evidence", "retained_filesystem_parity",
                     "filesystem_public_original", "service_pipeline.original_fixture_transport",
                     "retained_config_original", "retained_execution_original", "check_compiled_modules"):
            self.assertIn(name, calls)

    def test_complete_plan_inverse_preserves_all_144_asts_and_51_edges(self):
        old_raw = (ROOT / "plan-original-v1.json").read_bytes()
        self.assertEqual(m.pin(old_raw)["git_blob"], "f2429595bb73180df36075fe7534dd4056bc6dba")
        current = json.loads(PLAN)
        inverse = copy.deepcopy(current)
        service = inverse.pop("service_constructor_successor")
        inverse["schema"] = service["previous_schema"]
        inverse["check_input_pins"]["groups"] = service["previous_groups"]
        for index in service["complete_connected_closure"]:
            inverse["check_input_pins"]["statements"][index]["owner"] = "readers_b"
        previous_raw = (ROOT / "plan-parent-materialization-v2.json").read_bytes()
        self.assertEqual(m.pin(previous_raw)["git_blob"], "2c96a9ed0ffbed0fb3ac3a23d57eaa4ad5d4b075")
        self.assertEqual(m.encoded(inverse), previous_raw)
        provenance = inverse.pop("partition_successor")
        inverse["schema"] = provenance["original_schema"]
        inverse["elapsed_seconds"] = provenance["original_author_elapsed_seconds"]
        inverse["check_input_pins"]["groups"] = provenance["original_groups"]
        for index in provenance["complete_connected_closure"]:
            inverse["check_input_pins"]["statements"][index]["owner"] = "readers_a"
        self.assertEqual(m.encoded(inverse), old_raw)
        p = program()
        self.assertEqual(p.plan["groups"]["serial_materialization"],
                         [56, 57, 58, 59, 60, 61, 63, 64, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79,
                          119, 120, 134])
        self.assertEqual(len(p.plan["dependencies"]), 51)
        self.assertEqual(p.plan["dependencies"], inverse["check_input_pins"]["dependencies"])
        self.assertEqual(len(p.indexes("readers_serial")), 106)
        self.assertFalse(set(p.indexes("readers_serial")) & set(p.indexes("serial_materialization")))
        self.assertEqual(provenance["cross_group_locals"], [])
        self.assertFalse(provenance["reader_result_cache"])
        self.assertFalse(provenance["original_total_event_order_preserved"])
        self.assertTrue(provenance["all_original_dependency_orders_preserved"])

    def test_partial_mixed_reordered_or_extra_group_refuses(self):
        p = program()
        changes = []
        omitted = json.loads(PLAN)
        omitted["check_input_pins"]["groups"]["serial_materialization"].remove(76)
        changes.append(omitted)
        mixed = json.loads(PLAN)
        mixed["check_input_pins"]["groups"]["serial_materialization"].remove(76)
        mixed["check_input_pins"]["groups"]["readers_a"].append(76)
        mixed["check_input_pins"]["groups"]["readers_a"].sort()
        mixed["check_input_pins"]["statements"][76]["owner"] = "readers_a"
        changes.append(mixed)
        reordered = json.loads(PLAN)
        rows = reordered["check_input_pins"]["groups"]["serial_materialization"]
        rows[0], rows[1] = rows[1], rows[0]
        changes.append(reordered)
        renamed = json.loads(PLAN)
        renamed["check_input_pins"]["groups"]["unqualified_parent"] = renamed["check_input_pins"]["groups"].pop("serial_materialization")
        changes.append(renamed)
        wrong_owner = json.loads(PLAN)
        wrong_owner["check_input_pins"]["statements"][76]["owner"] = "readers_a"
        changes.append(wrong_owner)
        duplicated = json.loads(PLAN)
        duplicated["check_input_pins"]["groups"]["readers_a"].append(76)
        changes.append(duplicated)
        for number, value in enumerate(changes):
            with self.subTest(mutation=number):
                raw = m.encoded(value)
                # Exercise partition guards independently of the first full-pin
                # guard; an actual caller may never repin a mutated plan.
                with patch.object(m, "PLAN_GIT", m.pin(raw)["git_blob"]), patch.object(m, "PLAN_BYTES", len(raw)):
                    with self.assertRaises(ValueError):
                        m.Program(p.original, SOURCE, raw)

    def test_service_constructor_closure_cannot_be_split_or_moved_back_to_a_worker(self):
        p = program()
        self.assertEqual(json.loads(PLAN)["service_constructor_successor"]["complete_connected_closure"],
                         [119, 120, 134])
        for index in (119, 120, 134):
            for group in ("readers_a", "readers_b"):
                with self.subTest(index=index, group=group):
                    changed = json.loads(PLAN)
                    selected = changed["check_input_pins"]
                    selected["groups"]["serial_materialization"].remove(index)
                    selected["groups"][group].append(index)
                    selected["groups"][group].sort()
                    selected["statements"][index]["owner"] = group
                    raw = m.encoded(changed)
                    with patch.object(m, "PLAN_GIT", m.pin(raw)["git_blob"]), patch.object(m, "PLAN_BYTES", len(raw)):
                        with self.assertRaises(ValueError):
                            m.Program(p.original, SOURCE, raw)


class DirectoryControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="reader-directory-control-")
        self.root = Path(self.temp.name)
    def tearDown(self):
        self.temp.cleanup()

    def test_parent_rename_symlink_never_writes_outside(self):
        inside = self.root / "inside"; inside.mkdir()
        outside = self.root / "outside"; outside.mkdir(mode=0o751)
        d = m.Directory(inside / "owned", create=True)
        inside.rename(self.root / "moved")
        inside.symlink_to(outside, target_is_directory=True)
        try:
            with self.assertRaisesRegex(ValueError, "ancestor"):
                d.save("must-not-exist", b"new")
            with self.assertRaises(ValueError):
                d.close()
            self.assertFalse((outside / "must-not-exist").exists())
            self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o751)
        finally:
            d.close(verify=False)

    def test_same_bytes_inode_replacement_refuses(self):
        d = m.Directory(self.root / "owned", create=True)
        d.save("value", b"pinned")
        original_read, swapped = os.read, False
        def read(fd, count):
            nonlocal swapped
            raw = original_read(fd, count)
            if not swapped:
                swapped = True
                (d.path / "value").unlink()
                (d.path / "value").write_bytes(b"pinned")
            return raw
        try:
            with patch.object(m.os, "read", side_effect=read):
                with self.assertRaisesRegex(ValueError, "changed"):
                    d.read("value", limit=32)
        finally:
            d.close()

    def test_hardlink_fifo_symlink_are_rejected(self):
        d = m.Directory(self.root / "owned", create=True)
        d.save("original", b"value")
        os.link(d.path / "original", d.path / "hard")
        os.mkfifo(d.path / "fifo")
        (d.path / "symlink").symlink_to(d.path / "original")
        try:
            for name in ("hard", "fifo", "symlink"):
                with self.assertRaises((ValueError, OSError)):
                    d.read(name, limit=32)
        finally:
            d.close()

    def test_create_only_keeps_first_failure(self):
        d = m.Directory(self.root / "owned", create=True)
        try:
            d.save("first", b"original-failure")
            with self.assertRaises(FileExistsError):
                d.save("first", b"replacement")
            self.assertEqual(d.read("first", limit=100), b"original-failure")
        finally:
            d.close()

    def test_mode_change_refuses_and_closes_all_owned_fds(self):
        baseline = set(os.listdir("/proc/self/fd"))
        d = m.Directory(self.root / "owned", create=True)
        os.chmod(d.path, 0o750)
        with self.assertRaisesRegex(ValueError, "directory identity"):
            d.close()
        self.assertEqual(set(os.listdir("/proc/self/fd")), baseline)

    def test_relative_dirfd_write_is_rejected(self):
        d = m.Directory(self.root / "owned", create=True)
        try:
            with m.ReadOnlyCalls():
                with self.assertRaisesRegex(ValueError, "filesystem write"):
                    os.open("outside", os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=d.fd)
            self.assertFalse((d.path / "outside").exists())
        finally:
            d.close()


class SchedulerControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="reader-scheduler-control-")
        self.root = Path(self.temp.name)
        self.report = {"scope": "engine-control", "large_integer": 2**63 + 1}
        self.owner = original_owner()
    def tearDown(self):
        self.assertFalse(m.descendants(), "control left a live or unreaped child")
        self.temp.cleanup()

    def run_selected(self, name="parallel", *, callback=None, mode="parallel", allowance=8):
        return m.run(engine_fixture(callback), self.root, self.report, self.root / name,
                     time.monotonic() + allowance, self.owner, OWNER, mode=mode)

    def test_serial_parallel_full_results_and_144_statements_equal(self):
        serial = self.run_selected("serial", mode="serial")
        parallel = self.run_selected("parallel")
        self.assertEqual(m.semantic_results(self.root / "serial"), m.semantic_results(self.root / "parallel"))
        self.assertEqual(len(m.semantic_results(self.root / "parallel")["complete_reader_values"]), 144)
        self.assertEqual(len(serial["children"]), 1)
        self.assertEqual(len(parallel["children"]), 2)
        self.assertTrue(parallel["cleanup"]["observed_echild"])
        self.assertFalse(parallel["original_stage_qualification"])
        for row in parallel["children"].values():
            self.assertGreater(row["start_ticks"], 0)
            self.assertEqual(row["pid"], row["group"])
            self.assertEqual(row["pid"], row["session"])

    def test_first_reader_failure_and_partial_results_are_preserved(self):
        def error(group, index, output, report):
            if group == "readers_a" and index == 50:
                raise LookupError("first-reader-error")
        with self.assertRaisesRegex(ValueError, "group failed"):
            self.run_selected(callback=error)
        terminal = json.loads((self.root / "parallel/readers_a/terminal.json").read_bytes())
        self.assertEqual(terminal["status"], "HOLD")
        self.assertEqual(terminal["error"]["message"], "first-reader-error")
        self.assertEqual(terminal["completed_statements"], [])
        self.assertEqual(terminal["entered_statements"], [50])
        rows = list(map(json.loads, (self.root / "parallel/readers_a/readers.jsonl").read_bytes().splitlines()))
        self.assertEqual(rows[-1]["event"], "reader_error")
        owner = json.loads((self.root / "parallel/owner.json").read_bytes())
        self.assertTrue(owner["cleanup"]["complete"])
        self.assertEqual(owner["status"], "HOLD")
        self.assertIn("terminal.json", owner["group_files"]["readers_a"])

    def test_report_mutation_refuses_private_child_memory(self):
        def change(group, index, output, report):
            if group == "readers_a" and index == 50:
                report["large_integer"] = 0
        with self.assertRaises(ValueError):
            self.run_selected(callback=change)
        terminal = json.loads((self.root / "parallel/readers_a/terminal.json").read_bytes())
        self.assertIn("input report", terminal["error"]["message"])
        self.assertEqual(self.report["large_integer"], 2**63 + 1)

    def test_shared_source_write_refuses_before_modification(self):
        source = self.root / "source"; source.write_bytes(b"frozen")
        before = m.identity(source.stat())
        def change(group, index, output, report):
            if group == "readers_a" and index == 50:
                source.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.run_selected(callback=change)
        self.assertEqual(source.read_bytes(), b"frozen")
        self.assertEqual(m.identity(source.stat()), before)

    def test_actual_admit_prepared_mkdir_belongs_to_parent_admission(self):
        # Execute the complete original function and its real physical helpers.
        # Compiler/source/cold values here are explicitly tiny engine fixtures;
        # this is not a prepared native artifact or a native qualification.
        raw = (ROOT / "frozen_pipeline.py").read_bytes()
        code = compile(raw, str(ROOT / "frozen_pipeline.py"), "exec", dont_inherit=True, optimize=0)
        base = self.root / "tiny-admission"; base.mkdir()
        (base / "input").write_bytes(b"complete tiny input")
        (base / "image").write_bytes(b"tiny image, never executed")
        (base / "build/bootstrap").mkdir(parents=True)
        (base / "build/bootstrap/bootstrap.json").write_bytes(b"{}\n")
        hepta = self.root / "compiler-fixture"
        context = {"scope": "engine-control", "invocation": "fixed-control"}
        env = dict(Path=Path, PurePosixPath=PurePosixPath, os=os, stat=stat, hashlib=hashlib,
                   json=json, SHA256=re.compile(r"[0-9a-f]{64}\Z"),
                   BUILD_SEAL="native-build.json", BUILD_REPORT="prepared-report.json")
        for name in ("digest", "read_json", "relative_path", "owned", "verify_files", "admit_prepared"):
            env[name] = types.FunctionType(code_named(code, name), env)
        digest = env["digest"]
        seal = {"schema": "hepta.runtime.native-build.v1", "context": context,
                "files": {"input": {"bytes": 19, "sha256": digest(base / "input"), "mode": 0o644}},
                "directories": ["restored/empty"], "partitions": {}}
        report = dict(status="NATIVE_BUILD_READY", phase="native_build_complete",
                      native_components_status="PENDING", rust_comparison_status="PENDING",
                      retained_python_comparison_status="PENDING", source_sha256={"tiny": "fixture"},
                      checkout_head="engine-control", compiler_checkout=str(hepta), inventory={}, modules={},
                      whole_runtime_replaced=False, production_activated=False, old_stack_removal_qualified=False,
                      compiler_image_sha256=digest(base / "image"),
                      compiler_bootstrap_sha256=digest(base / "build/bootstrap/bootstrap.json"),
                      compiler_cold_evidence={"scope": "engine-control"}, compiler_cold_status="PASS",
                      matching_source_full_cold_qualified=True)
        (base / "native-build.json").write_text(json.dumps(seal))
        (base / "prepared-report.json").write_text(json.dumps(report))
        builder = types.SimpleNamespace(identity={"scope": "engine-control"}, bootstrap=lambda: base / "image")
        env.update(context=lambda *args: context, partition_tests=lambda: {},
                   validate_cold_process=lambda output, actual, compiler: self.assertEqual(actual, report),
                   q=types.SimpleNamespace(ROOT=base, MODULES=(), sources=lambda: report["source_sha256"],
                       git_head=lambda: "engine-control", inspect=lambda root: {},
                       NativeBuild=lambda *args: builder,
                       validate_cold_evidence=lambda *args, **kwargs: report["compiler_cold_evidence"]))
        events = []
        mkdir = Path.mkdir
        def actual_mkdir(path, *args, **kwargs):
            if path.is_relative_to(base):
                events.append((os.getpid(), str(path.relative_to(base)), dict(kwargs)))
            return mkdir(path, *args, **kwargs)
        parent_pid = os.getpid()
        source_pin = m.pin(raw)
        def admission(group, index, output, incoming):
            if group == "serial_admission" and index == 1:
                with patch.object(Path, "mkdir", actual_mkdir):
                    for _ in range(2):
                        actual = env["admit_prepared"](base, hepta, digest(base / "native-build.json"),
                                                       "fixed-control", exact=False)
                        self.assertEqual(actual[:2], (seal, report))
        self.run_selected("actual-admission", callback=admission)
        self.assertTrue(events)
        self.assertEqual({row[0] for row in events}, {parent_pid})
        self.assertTrue((base / "restored/empty").is_dir())
        self.assertEqual(stat.S_IMODE((base / "restored/empty").stat().st_mode), 0o700)
        self.assertEqual((base / "input").read_bytes(), b"complete tiny input")
        self.assertEqual(m.pin((ROOT / "frozen_pipeline.py").read_bytes()), source_pin)
        terminal = json.loads((self.root / "actual-admission/serial_admission/terminal.json").read_bytes())
        self.assertEqual(terminal["completed_statements"], list(range(11)))
        self.assertEqual(terminal["identity"]["pid"], parent_pid)

    def test_each_worker_group_mkdir_is_rejected_before_creation(self):
        for selected, mode in (("readers_a", "parallel"), ("readers_b", "parallel"),
                               ("readers_serial", "serial")):
            with self.subTest(group=selected):
                target = self.root / (selected + "-forbidden-mkdir")
                first = engine_fixture().indexes(selected)[0]
                def mutation(group, index, output, report):
                    if group == selected and index == first:
                        target.mkdir(mode=0o700)
                name = selected + "-mkdir-control"
                with self.assertRaises(ValueError):
                    self.run_selected(name, callback=mutation, mode=mode)
                self.assertFalse(target.exists())
                terminal = json.loads((self.root / name / selected / "terminal.json").read_bytes())
                self.assertEqual(terminal["status"], "HOLD")
                self.assertIn("filesystem mutation", terminal["error"]["message"])
                self.assertEqual(terminal["completed_statements"], [])
                owner = json.loads((self.root / name / "owner.json").read_bytes())
                self.assertTrue(owner["cleanup"]["observed_echild"])
                self.assertTrue(owner["cleanup"]["complete"])

    def test_original_service_constructor_paths_are_parent_owned_without_worker_mkdir_exemption(self):
        # Use the complete original method/function code objects. Only the
        # compiler contract values and bundle fixtures are tiny stand-ins;
        # bootstrap stops at an explicit sentinel before any native execution.
        files = {
            "frozen_hia_native_build.py": "690b545c8f2a277612a646af215f90bc17ef6631",
            "frozen_hia_native_service_pipeline.py": "ba674729134f523694ade82ba43c7a589523d474",
            "frozen_hia_native_directory_service_build.py": "96a63b06e63be0d0c3faa9c9e5184ffd076ae241",
            "frozen_hia_native_workdir_service_build.py": "63d96252aea7965aaf71b8db2f061817a01d6a25",
        }
        raw = {name: (ROOT / name).read_bytes() for name in files}
        self.assertEqual({name: m.pin(value)["git_blob"] for name, value in raw.items()}, files)
        codes = {name: compile(value, str(ROOT / name), "exec", dont_inherit=True, optimize=0)
                 for name, value in raw.items()}
        compiler = self.root / "tiny-service-compiler"; compiler.mkdir()
        output = self.root / "tiny-service-output"; output.mkdir()
        build = output / "build"; build.mkdir(mode=0o700)
        manifest = output / "manifest.json"; manifest.write_bytes(b"{}\n")
        original_init = code_named(code_named(codes["frozen_hia_native_build.py"], "NativeBuild"), "__init__")
        tiny_sys = types.SimpleNamespace(modules={}, path=[], dont_write_bytecode=False)
        env = {"Path": Path, "sys": tiny_sys,
               "check_dependency": lambda root: {"commit": "tiny-contract-fixture"}}
        init = types.FunctionType(original_init, env)
        class StopAtBootstrap(Exception):
            pass
        class TinyBuild:
            __init__ = init
            def bootstrap(self):
                raise StopAtBootstrap("original constructor completed; no bootstrap executed")
        def frozen_verify(name, fields):
            verify_env = {"Path": Path, "ROOT": self.root, "NativeBuild": TinyBuild,
                          "load_sources": lambda source: fields}
            function = types.FunctionType(code_named(codes[name], "verify_bundle"), verify_env)
            function.__kwdefaults__ = {"source_root": self.root, "build": None}
            return function
        service_env = {"Path": Path,
                       "bundle": lambda *args: manifest,
                       "directory": types.SimpleNamespace(native=types.SimpleNamespace(
                           verify_bundle=frozen_verify("frozen_hia_native_directory_service_build.py",
                                                       (self.root, {}, {}, {}, [])))),
                       "workdir": types.SimpleNamespace(native=types.SimpleNamespace(
                           verify_bundle=frozen_verify("frozen_hia_native_workdir_service_build.py",
                                                       (self.root, {}, {}, []))))}
        service_code = codes["frozen_hia_native_service_pipeline.py"]
        service_env["inspect_bundle"] = types.FunctionType(code_named(service_code, "inspect_bundle"), service_env)
        service_env.update(original_command=lambda *a: ["tiny-original-command"],
                           original_check=lambda key: key,
                           completed_process=lambda *a: ({}, {}), WORKDIR_ORIGINAL="workdir-original")
        service_env["retained_original"] = types.FunctionType(code_named(service_code, "retained_original"), service_env)
        retirement = types.FunctionType(code_named(service_code, "original_fixture_transport"), service_env)
        retirement.__kwdefaults__ = {"create": False}
        incoming = {"compiler_checkout": str(compiler)}
        fake_tools = types.ModuleType("tools")
        fake_contract = types.ModuleType("tools.hia_selfhost_contract")
        fake_contract.validate_contract = lambda: {"scope": "tiny-source-control"}
        before = m.identity(build.stat())
        paths = []
        mkdir = Path.mkdir
        def actual_mkdir(path, *args, **kwargs):
            if path == build:
                paths.append((os.getpid(), dict(kwargs)))
            return mkdir(path, *args, **kwargs)
        def inspect(key):
            return service_env["inspect_bundle"](self.root, output, incoming, key)
        def retire():
            return retirement(self.root, output, incoming, self.root / "unused-rustc", lambda *a: None)
        calls = (lambda: inspect("directory_service"), lambda: inspect("workdir_service"), retire)
        with patch.dict(sys.modules, {"tools": fake_tools, "tools.hia_selfhost_contract": fake_contract}):
            for call in calls:
                with self.assertRaisesRegex(ValueError, "filesystem mutation"):
                    with m.ReadOnlyCalls():
                        call()
            self.assertEqual(m.identity(build.stat()), before)
            for mode in ("serial", "parallel"):
                parent = os.getpid()
                paths.clear()
                def callback(group, index, unused_output, report):
                    if index not in (120, 134):
                        return
                    self.assertEqual(group, "serial_materialization")
                    selected = calls[:2] if index == 120 else calls[2:]
                    with patch.object(Path, "mkdir", actual_mkdir):
                        for call in selected:
                            with self.assertRaisesRegex(StopAtBootstrap, "no bootstrap executed"):
                                call()
                name = "service-constructor-" + mode
                self.run_selected(name, callback=callback, mode=mode)
                self.assertEqual(len(paths), 3)
                self.assertEqual({pid for pid, _ in paths}, {parent})
                self.assertTrue(all(options == {"parents": True, "exist_ok": True, "mode": 0o700}
                                    for _, options in paths))
                self.assertEqual(m.identity(build.stat()), before)
                terminal = json.loads((self.root / name / "serial_materialization/terminal.json").read_bytes())
                self.assertEqual(terminal["completed_statements"], program().indexes("serial_materialization"))
                self.assertEqual(terminal["identity"]["pid"], parent)
                self.assertEqual(len(m.semantic_results(self.root / name)["complete_reader_values"]), 144)
        self.assertEqual({name: (ROOT / name).read_bytes() for name in files}, raw)

    def test_parent_cancellation_reaps_both_readers(self):
        def cancel(group, index, output, report):
            if group == "readers_a" and index == 50:
                os.kill(os.getppid(), signal.SIGTERM)
                time.sleep(0.2)
        with self.assertRaises(InterruptedError):
            self.run_selected(callback=cancel)
        owner = json.loads((self.root / "parallel/owner.json").read_bytes())
        self.assertEqual(owner["status"], "HOLD")
        self.assertTrue(owner["cleanup"]["complete"])
        self.assertEqual(owner["cleanup"]["remaining_children"], [])
        self.assertEqual(owner["cleanup"]["cleanup_seconds"], 3)

    def test_materialization_closure_writes_only_in_parent_before_fork(self):
        parent = os.getpid()
        indexes = engine_fixture().indexes("serial_materialization")
        for mode in ("serial", "parallel"):
            events, temporary_paths = [], []
            def observe(group, index, output, report):
                if group == "serial_materialization":
                    self.assertEqual(os.getpid(), parent)
                    events.append(index)
                    if index in (76, 77):
                        with tempfile.TemporaryDirectory(prefix="parent-materialization-control-", dir=self.root) as temporary:
                            path = Path(temporary); temporary_paths.append(path)
                            (path / "crate").mkdir()
                            (path / "crate/carrier").write_bytes(bytes(range(256)))
                            self.assertEqual((path / "crate/carrier").read_bytes(), bytes(range(256)))
                elif group in (*m.GROUPS, "readers_serial"):
                    self.assertNotEqual(os.getpid(), parent)
                    self.assertEqual(events, indexes)
                    self.assertTrue(all(not path.exists() for path in temporary_paths))
            result = self.run_selected("parent-materialization-" + mode, mode=mode, callback=observe)
            self.assertEqual(events, indexes)
            self.assertEqual(result["status"], "COMPLETE_ORIGINAL_READER_STATEMENTS")
            terminal = json.loads((self.root / ("parent-materialization-" + mode) / "serial_materialization/terminal.json").read_bytes())
            self.assertEqual(terminal["identity"]["pid"], parent)
            self.assertEqual(terminal["completed_statements"], indexes)
            self.assertEqual(len(m.semantic_results(self.root / ("parent-materialization-" + mode))["complete_reader_values"]), 144)

    def test_materialization_failure_retains_original_error_and_never_forks(self):
        def error(group, index, output, report):
            if group == "serial_materialization" and index == 76:
                raise LookupError("original-parent-materialization-error")
        with self.assertRaisesRegex(LookupError, "original-parent-materialization-error"):
            self.run_selected("materialization-failure", callback=error)
        owner = json.loads((self.root / "materialization-failure/owner.json").read_bytes())
        terminal = json.loads((self.root / "materialization-failure/serial_materialization/terminal.json").read_bytes())
        self.assertEqual(owner["children"], {})
        self.assertEqual(owner["exit_codes"], {})
        self.assertTrue(owner["cleanup"]["complete"])
        self.assertTrue(owner["cleanup"]["observed_echild"])
        self.assertEqual(terminal["error"]["message"], "original-parent-materialization-error")
        self.assertEqual(terminal["error"]["statement"], 76)
        self.assertNotIn(76, terminal["completed_statements"])
        self.assertEqual(terminal["entered_statements"][-1], 76)
        self.assertEqual((self.root / "materialization-failure/readers_a").stat().st_mode & 0o777, 0o700)
        self.assertEqual(list((self.root / "materialization-failure/readers_a").iterdir()), [])
        with self.assertRaises(ValueError):
            m.semantic_results(self.root / "materialization-failure")

    def test_term_ignoring_new_session_descendant_is_killed_reaped(self):
        def orphan(group, index, output, report):
            if group == "readers_a" and index == 50:
                child = os.fork()
                if child == 0:
                    os.setsid()
                    signal.signal(signal.SIGTERM, signal.SIG_IGN)
                    time.sleep(20)
                    os._exit(0)
                time.sleep(0.03)
                raise RuntimeError("fail-after-new-session-child")
        with self.assertRaises(ValueError):
            self.run_selected(callback=orphan)
        owner = json.loads((self.root / "parallel/owner.json").read_bytes())
        self.assertTrue(owner["cleanup"]["complete"])
        self.assertLess(owner["cleanup"]["elapsed_seconds"], 3)
        killed = {row["pid"] for row in owner["events"]
                  if row["kind"] == "cleanup_signal" and row["signal"] == signal.SIGKILL}
        reaped = {row["pid"] for row in owner["events"] if row["kind"] == "reaped"}
        self.assertTrue(killed)
        self.assertTrue(killed <= reaped)

    def test_absolute_deadline_has_no_per_worker_reset(self):
        def pause(group, index, output, report):
            if group.startswith("readers"):
                time.sleep(0.05)
        started = time.monotonic()
        with self.assertRaises((TimeoutError, ValueError)):
            self.run_selected(callback=pause, allowance=0.3)
        self.assertLess(time.monotonic() - started, 3.6)
        owner = json.loads((self.root / "parallel/owner.json").read_bytes())
        self.assertEqual(owner["status"], "HOLD")
        self.assertTrue(owner["cleanup"]["complete"])

    def test_caller_fds_signals_and_subreaper_are_preserved(self):
        fd = os.open(self.root / "caller", os.O_WRONLY | os.O_CREAT, 0o600)
        previous = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM)}
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        subreaper = m.subreaper()
        fds = set(os.listdir("/proc/self/fd"))
        try:
            self.run_selected()
            os.write(fd, b"caller-still-owns-this")
            self.assertEqual(set(os.listdir("/proc/self/fd")), fds)
            self.assertEqual({s: signal.getsignal(s) for s in previous}, previous)
            self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), previous_mask)
            self.assertEqual(m.subreaper(), subreaper)
        finally:
            os.close(fd)

    def test_late_save_keeps_first_owner_and_refuses(self):
        original = m.Directory.save
        deadline = time.monotonic() + 0.7
        def delayed(directory, name, raw):
            original(directory, name, raw)
            if name == "owner.json":
                time.sleep(max(0, deadline - time.monotonic()) + 0.01)
        with patch.object(m.Directory, "save", delayed):
            with self.assertRaisesRegex(ValueError, "deadline"):
                m.run(engine_fixture(), self.root, self.report, self.root / "late", deadline,
                      self.owner, OWNER, mode="parallel")
        raw = (self.root / "late/owner.json").read_bytes()
        late = json.loads((self.root / "late/terminal-hold.json").read_bytes())
        self.assertEqual(late["status"], "HOLD")
        self.assertEqual(late["first_owner"], m.pin(raw))
        with self.assertRaisesRegex(ValueError, "late HOLD"):
            m.semantic_results(self.root / "late")

    def test_pidfd_open_first_failure_still_reaps_registered_child(self):
        original = os.pidfd_open
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        refused = False
        def fail_once(pid, *args):
            nonlocal refused
            if not refused:
                refused = True
                raise OSError(errno.EMFILE, "controlled first pidfd refusal")
            return original(pid, *args)
        with patch.object(m.os, "pidfd_open", fail_once):
            with self.assertRaisesRegex(OSError, "first pidfd refusal"):
                self.run_selected()
        owner = json.loads((self.root / "parallel/owner.json").read_bytes())
        self.assertEqual(owner["status"], "HOLD")
        self.assertTrue(owner["cleanup"]["complete"])
        self.assertTrue(owner["cleanup"]["observed_echild"])
        self.assertEqual(len(owner["direct_children"]), 1)
        reaped = {row["pid"] for row in owner["events"] if row["kind"] == "reaped"}
        self.assertTrue(set(owner["direct_children"].values()) <= reaped)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), previous_mask)

    def test_signal_before_fork_returns_cannot_unwind_parent_caller(self):
        original = os.fork
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        def signal_before_return():
            child = original()
            if child == 0:
                os.kill(os.getpid(), signal.SIGTERM)
            return child
        with patch.object(m.os, "fork", signal_before_return):
            with self.assertRaisesRegex(ValueError, "child readiness"):
                self.run_selected()
        owner = json.loads((self.root / "parallel/owner.json").read_bytes())
        self.assertEqual(owner["status"], "HOLD")
        self.assertTrue(owner["cleanup"]["complete"])
        self.assertTrue(owner["cleanup"]["observed_echild"])
        self.assertEqual(len(owner["direct_children"]), 1)
        self.assertEqual(list(owner["exit_codes"].values()), [-signal.SIGTERM])
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), previous_mask)
        self.assertTrue(self.root.is_dir())

    def test_fork_failure_restores_mask_and_closes_only_owned_fds(self):
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        descriptor = os.open(self.root / "caller", os.O_WRONLY | os.O_CREAT, 0o600)
        before = set(os.listdir("/proc/self/fd"))
        try:
            with patch.object(m.os, "fork", side_effect=OSError(errno.EAGAIN, "controlled fork refusal")):
                with self.assertRaisesRegex(OSError, "controlled fork refusal"):
                    self.run_selected()
            owner = json.loads((self.root / "parallel/owner.json").read_bytes())
            self.assertEqual(owner["status"], "HOLD")
            self.assertEqual(owner["direct_children"], {})
            self.assertTrue(owner["cleanup"]["complete"])
            self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), previous_mask)
            self.assertEqual(set(os.listdir("/proc/self/fd")), before)
            os.write(descriptor, b"caller-owned")
        finally:
            os.close(descriptor)

    def test_data_reader_rejects_failed_exit_cleanup_and_extra_group_file(self):
        self.run_selected()
        path = self.root / "parallel/owner.json"
        original = path.read_bytes()
        owner = json.loads(original)
        for key, value in (("complete", False), ("observed_echild", False),
                           ("errors", ["controlled"]), ("remaining_children", [12345])):
            altered = copy.deepcopy(owner)
            altered["cleanup"][key] = value
            path.write_bytes(m.encoded(altered))
            with self.assertRaisesRegex(ValueError, "cleanup"):
                m.semantic_results(self.root / "parallel")
        altered = copy.deepcopy(owner)
        altered["exit_codes"][next(iter(altered["exit_codes"]))] = 1
        path.write_bytes(m.encoded(altered))
        with self.assertRaisesRegex(ValueError, "exited zero"):
            m.semantic_results(self.root / "parallel")
        path.write_bytes(original)
        (self.root / "parallel/readers_a/worker-error.json").write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "worker error"):
            m.semantic_results(self.root / "parallel")

    def test_terminal_save_failure_cannot_succeed(self):
        original = m.Directory.create
        def failed(directory, name):
            if name == "terminal.json" and directory.path.name == "readers_a":
                raise OSError(errno.ENOSPC, "controlled terminal persistence refusal")
            return original(directory, name)
        with patch.object(m.Directory, "create", failed):
            with self.assertRaises(ValueError):
                self.run_selected()
        owner = json.loads((self.root / "parallel/owner.json").read_bytes())
        self.assertEqual(owner["status"], "HOLD")
        self.assertTrue(owner["cleanup"]["complete"])

    def test_existing_child_is_refused_without_signalling_it(self):
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time; time.sleep(10)"])
        try:
            with self.assertRaisesRegex(ValueError, "quiescent"):
                self.run_selected()
            self.assertIsNone(child.poll())
        finally:
            child.terminate(); child.wait(timeout=3)

    def test_existing_thread_is_refused_before_fork(self):
        event = threading.Event()
        thread = threading.Thread(target=event.wait)
        thread.start()
        try:
            with self.assertRaisesRegex(ValueError, "single-threaded"):
                self.run_selected()
        finally:
            event.set(); thread.join(timeout=1)


class AnonymousPipeControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="reader-anonymous-pipe-control-")
        self.root = Path(self.temp.name)
        self.fds_before = set(os.listdir("/proc/self/fd"))
    def tearDown(self):
        self.assertFalse(m.descendants(), "pipe control left a live or unreaped child")
        self.assertEqual(set(os.listdir("/proc/self/fd")), self.fds_before)
        self.temp.cleanup()

    def test_original_request_body_uses_real_anonymous_pipe_transport(self):
        raw = (ROOT / "frozen_batch_recipe.py").read_bytes()
        self.assertEqual(m.pin(raw), {"bytes": 10975,
            "git_blob": "e6b1974e990cf62ef11e711870b29665ee9780e2",
            "sha256": "e42165584ff50929a34f7daf8ac5f8c101e10347589b2ca1e49d574d44290637"})
        compiled = compile(raw, str(ROOT / "frozen_batch_recipe.py"), "exec", dont_inherit=True, optimize=0)
        child = self.root / "tiny-original-request-transport.py"
        child.write_text("import json,sys\nvalue=json.load(sys.stdin)\n"
                         "print(json.dumps({'custody':{'tiny':True},'result':value},sort_keys=True))\n")
        env = dict(__file__=str(child), sys=sys, Path=Path, subprocess=subprocess,
                   os=os, signal=signal, json=json,
                   receipt=lambda: {"tiny": True}, root=lambda: self.root,
                   environment=lambda inherited: dict(os.environ))
        for name in ("_encode", "_decode", "_request"):
            env[name] = types.FunctionType(code_named(compiled, name), env)
        before = m.pin(raw)
        request = {"module": "source-only-control", "name": "complete-pipe-roundtrip",
                   "input": [0, 255, 2**63 + 17, "\u03b1"]}
        audit_events = []
        original = m.ReadOnlyCalls._anonymous_pipe_fd
        def observed(descriptor):
            info = os.fstat(descriptor)
            audit_events.append((descriptor, stat.S_ISFIFO(info.st_mode),
                                 os.readlink("/proc/self/fd/" + str(descriptor)), info.st_ino))
            return original(descriptor)
        with patch.object(m.ReadOnlyCalls, "_anonymous_pipe_fd", staticmethod(observed)):
            with m.ReadOnlyCalls():
                self.assertEqual(env["_request"](request), request)
        self.assertTrue(audit_events)
        self.assertTrue(all(fifo and target == "pipe:[" + str(ino) + "]"
                            for _, fifo, target, ino in audit_events))
        self.assertEqual(m.pin((ROOT / "frozen_batch_recipe.py").read_bytes()), before)

    def test_two_owned_reader_groups_keep_actual_popen_pipe_transport(self):
        p = engine_fixture()
        def callback(group, index, output, report):
            if group in m.GROUPS and index == p.indexes(group)[0]:
                child = subprocess.Popen([sys.executable, "-I", "-B", "-c",
                    "import sys;sys.stdout.buffer.write(sys.stdin.buffer.read());sys.stderr.buffer.write(b'complete-stderr')"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    start_new_session=True)
                try:
                    stdout, stderr = child.communicate(b"complete-original-pipe-input", timeout=5)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=1)
                self.assertEqual(child.returncode, 0)
                self.assertEqual(stdout, b"complete-original-pipe-input")
                self.assertEqual(stderr, b"complete-stderr")
        result = m.run(engine_fixture(callback), self.root, {"scope": "pipe-control"},
                       self.root / "owned", time.monotonic() + 8,
                       original_owner(), OWNER, mode="parallel")
        self.assertTrue(result["cleanup"]["complete"])
        self.assertTrue(result["cleanup"]["observed_echild"])
        self.assertEqual(len(result["children"]), 2)
        self.assertTrue(all(value == 0 for value in result["exit_codes"].values()))
        self.assertEqual(len(m.semantic_results(self.root / "owned")["complete_reader_values"]), 144)

    def test_path_regular_fd_and_proc_fd_writes_remain_refused(self):
        path = self.root / "regular"
        path.write_bytes(b"unchanged-complete-source")
        descriptor = os.open(path, os.O_RDWR)
        before = m.identity(os.fstat(descriptor))
        try:
            with m.ReadOnlyCalls():
                for target in (path, descriptor, "/proc/self/fd/" + str(descriptor)):
                    with self.subTest(target=target), self.assertRaisesRegex(ValueError, "filesystem write"):
                        open(target, "wb", closefd=not isinstance(target, int))
            self.assertEqual(m.identity(os.fstat(descriptor)), before)
            self.assertEqual(path.read_bytes(), b"unchanged-complete-source")
        finally:
            os.close(descriptor)

    def test_named_fifo_and_anonymous_pipe_path_alias_remain_refused(self):
        path = self.root / "named-fifo"
        os.mkfifo(path, 0o600)
        named = os.open(path, os.O_RDWR | os.O_NONBLOCK)
        read, write = os.pipe()
        before = m.identity(os.fstat(named))
        try:
            with m.ReadOnlyCalls():
                for target in (path, named, "/proc/self/fd/" + str(named), "/proc/self/fd/" + str(write)):
                    with self.subTest(target=target), self.assertRaisesRegex(ValueError, "filesystem write"):
                        open(target, "wb", closefd=not isinstance(target, int))
            self.assertEqual(m.identity(os.fstat(named)), before)
        finally:
            os.close(named); os.close(read); os.close(write)

    def test_pipe_descriptor_replaced_by_regular_between_identity_reads_refuses(self):
        path = self.root / "outside"
        path.write_bytes(b"outside-stays-unchanged")
        regular = os.open(path, os.O_RDWR)
        read, write = os.pipe()
        before = m.identity(os.fstat(regular))
        readlink = os.readlink
        def replace(target, *args, **kwargs):
            value = readlink(target, *args, **kwargs)
            if target == "/proc/self/fd/" + str(write):
                os.dup2(regular, write)
            return value
        try:
            with patch.object(m.os, "readlink", side_effect=replace):
                with m.ReadOnlyCalls(), self.assertRaisesRegex(ValueError, "filesystem write"):
                    open(write, "wb", closefd=False)
            self.assertEqual(m.identity(os.fstat(regular)), before)
            self.assertEqual(path.read_bytes(), b"outside-stays-unchanged")
        finally:
            os.close(regular); os.close(read); os.close(write)

    def test_pipe_descriptor_replaced_by_another_pipe_refuses(self):
        first_read, first_write = os.pipe()
        second_read, second_write = os.pipe()
        readlink = os.readlink
        def replace(target, *args, **kwargs):
            value = readlink(target, *args, **kwargs)
            if target == "/proc/self/fd/" + str(first_write):
                os.dup2(second_write, first_write)
            return value
        try:
            with patch.object(m.os, "readlink", side_effect=replace):
                with m.ReadOnlyCalls(), self.assertRaisesRegex(ValueError, "filesystem write"):
                    open(first_write, "wb", closefd=False)
        finally:
            for descriptor in (first_read, first_write, second_read, second_write):
                os.close(descriptor)

    def test_missing_pipe_link_or_descriptor_error_remains_refused(self):
        read, write = os.pipe()
        try:
            for error in (OSError(errno.ENOENT, "controlled missing proc link"),
                          OSError(errno.EACCES, "controlled denied proc link")):
                with self.subTest(errno=error.errno), patch.object(m.os, "readlink", side_effect=error):
                    with m.ReadOnlyCalls(), self.assertRaisesRegex(ValueError, "filesystem write"):
                        open(write, "wb", closefd=False)
            os.close(write)
            with m.ReadOnlyCalls(), self.assertRaisesRegex(ValueError, "filesystem write"):
                open(write, "wb", closefd=False)
        finally:
            os.close(read)
            try:
                os.close(write)
            except OSError as error:
                self.assertEqual(error.errno, errno.EBADF)


if __name__ == "__main__":
    unittest.main(verbosity=2)
