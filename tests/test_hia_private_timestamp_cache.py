#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Source and lazy-fixture controls for opt-in cache derivation; no HIA runs.

The compiler's pure function is the exact embedded child source. Orchestration
fixtures explicitly simulate that child; they do not qualify a copied Python.
Separate real isolated children exercise refusal and the small lazy cache only.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import json
import marshal
import os
from pathlib import Path
import py_compile
import stat
import struct
import subprocess
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from test_hia_private_python import PrefixFixture, prepare


class CacheDerivationControls(PrefixFixture, unittest.TestCase):
    OLD_TIME = 1_700_000_000_123_456_789

    def setUp(self):
        super().setUp()
        self.compiler = {"__name__": "hia_cache_compiler_source_control"}
        exec(compile(prepare.CACHE_COMPILER, "<original-cache-compiler>", "exec"), self.compiler)
        self.counter = 0

    def fixture(self, raw=b'"new module documentation"\nVALUE = "new body"\nDEBUG = __debug__\n', *, mtime_ns=None):
        source = self.source / "lib/python3.14/derived_subject.py"
        source.write_bytes(b'"old module documentation"\nVALUE = "old body"\nDEBUG = __debug__\n')
        os.utime(source, ns=(self.OLD_TIME, self.OLD_TIME))
        caches = [Path(py_compile.compile(str(source), doraise=True, optimize=level,
            invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)) for level in (0, 1, 2)]
        source.write_bytes(raw)
        os.utime(source, ns=(self.OLD_TIME, self.OLD_TIME + 3_000_000_000 if mtime_ns is None else mtime_ns))
        old, new = self.copied()
        self.old, self.new = old, new
        self.selected = self.destination / "bin/python3.14"  # Never executed.
        self.subject = self.destination / source.relative_to(self.source)
        self.caches = [self.destination / item.relative_to(self.source) for item in caches]
        return old, new

    def output(self):
        self.counter += 1
        output = self.root / ("observation-" + str(self.counter))
        output.mkdir(mode=0o700)
        (output / "empty-cwd").mkdir(mode=0o700)
        return output

    def simulate_compiler(self, command, **kwargs):
        self.assertEqual(command, [str(self.selected), "-I", "-S", "-B", "-c", prepare.CACHE_COMPILER])
        self.assertEqual(kwargs["env"], {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"})
        self.assertGreater(kwargs["timeout"], 0)
        self.assertLessEqual(kwargs["timeout"], 120)
        request = json.loads(kwargs["input"])
        rows, total = [], 0
        for index, entry in enumerate(request["files"]):
            source = Path(request["prefix"]) / entry["source_path"]
            data = self.compiler["compile_bytes"](source.read_bytes(), str(source),
                int(source.stat().st_mtime), entry["optimization"])
            target = Path(request["staging"]) / ("%06d.derived.pyc" % index)
            prepare.write_new(target, data)
            target.chmod(0o444)
            rows.append({"cache_path": entry["cache_path"], "source_path": entry["source_path"],
                "optimization": entry["optimization"], "source_sha256": entry["source"]["sha256"],
                "source_mtime_seconds": int(source.stat().st_mtime),
                "output_name": target.name, "derived": {"kind": "file", "identity": prepare.identity(target.stat()),
                "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}})
            total += len(data)
        result = {"schema": prepare.CACHE_SCHEMA,
            "request_sha256": hashlib.sha256(kwargs["input"]).hexdigest(),
            "executable_identity": request["executable_identity"], "version": request["version"],
            "cache_tag": request["cache_tag"], "magic_hex": request["magic_hex"], "files": rows,
            "compiler_executed_generated_code": False, "derived_bytes": total}
        return subprocess.CompletedProcess(command, 0, prepare.canonical(result) + b"\n", b"")

    def derive(self, action=None, output=None):
        output = output or self.output()
        with mock.patch.object(prepare.subprocess, "run", side_effect=action or self.simulate_compiler):
            receipt = prepare.derive_timestamp_caches(self.selected, self.destination, self.old,
                self.new, output, prepare.Deadline())
        return receipt, output

    def unchanged_caches(self):
        return [(item.read_bytes(), prepare.identity(item.stat())) for item in self.caches]

    def test_new_bodies_and_all_optimization_levels_equal_public_py_compile(self):
        self.fixture()
        before_source = prepare.inventory(self.source, prepare.Deadline())
        before_private = copy.deepcopy(self.new)
        original = self.unchanged_caches()
        receipt, output = self.derive()
        self.assertEqual([row["optimization"] for row in receipt["files"]], [1, 2, 0])
        for entry in receipt["files"]:
            selected = self.destination / entry["cache_path"]
            expected = self.root / ("expected-" + str(entry["optimization"]) + ".pyc")
            py_compile.compile(str(self.subject), cfile=str(expected), dfile=str(self.subject),
                doraise=True, optimize=entry["optimization"],
                invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
            self.assertEqual(selected.read_bytes(), expected.read_bytes())
            code = marshal.loads(selected.read_bytes()[16:])
            self.assertEqual(code.co_filename, str(self.subject))
            self.assertIn("new body", code.co_consts)
            self.assertNotIn("old body", code.co_consts)
            self.assertEqual(stat.S_IMODE(selected.stat().st_mode), 0o444)
        self.assertEqual(before_source, prepare.inventory(self.source, prepare.Deadline()))
        changed = {key for key in before_private if before_private[key] != self.new[key]}
        self.assertEqual(changed, {row["cache_path"] for row in receipt["files"]})
        self.assertEqual(self.new, prepare.inventory(self.destination, prepare.Deadline(), protected=True))
        self.assertFalse(receipt["compiler_executed_generated_code"])
        self.assertFalse(receipt["installed_MCP_verified"])
        self.assertEqual(receipt["preparation_budget_seconds"], 120)
        saved_originals = {(output / "timestamp-cache-files" / ("%06d.original.pyc" % i)).read_bytes()
                           for i in range(3)}
        self.assertEqual(saved_originals, {row[0] for row in original})

    def test_nested_code_and_repeated_constants_equal_public_py_compile(self):
        raw = (
            '"module documentation"\n'
            'LABEL = "λ repeated label"\n'
            'def outer(value):\n'
            '    "nested documentation"\n'
            '    def inner():\n'
            '        return value, "λ repeated label", (17, 17, 2.5, 2.5)\n'
            '    return inner\n'
            'class Example:\n'
            '    def method(self):\n'
            '        return "λ repeated label"\n'
            'raise RuntimeError("GENERATED_CODE_MUST_NOT_RUN")\n'
        ).encode("utf-8")
        self.fixture(raw)
        receipt, _ = self.derive()
        for entry in receipt["files"]:
            expected = self.root / ("nested-expected-" + str(entry["optimization"]) + ".pyc")
            py_compile.compile(str(self.subject), cfile=str(expected), dfile=str(self.subject),
                doraise=True, optimize=entry["optimization"],
                invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
            actual = (self.destination / entry["cache_path"]).read_bytes()
            self.assertEqual(actual, expected.read_bytes())
            code = marshal.loads(actual[16:])
            pending, nested = [code], []
            while pending:
                parent = pending.pop()
                for item in parent.co_consts:
                    if isinstance(item, type(code)):
                        self.assertEqual(item.co_filename, str(self.subject))
                        nested.append(item.co_name)
                        pending.append(item)
            self.assertEqual(sorted(nested), ["Example", "inner", "method", "outer"])
        self.assertEqual({row["optimization"] for row in receipt["files"]}, {0, 1, 2})
        self.assertFalse(receipt["compiler_executed_generated_code"])

    def test_compiler_generates_code_without_executing_raising_source(self):
        self.fixture(b'raise RuntimeError("GENERATED_CODE_MUST_NOT_RUN")\n')
        receipt, _ = self.derive()
        self.assertEqual(len(receipt["files"]), 3)
        self.assertFalse(receipt["compiler_executed_generated_code"])
        self.assertTrue(all(b"GENERATED_CODE_MUST_NOT_RUN" in item.read_bytes() for item in self.caches))

    def test_actual_lazy_cache_is_accepted_without_source_fallback_for_each_level(self):
        self.fixture()
        self.derive()
        script = r'''
import importlib.machinery, importlib.util, json, pathlib, sys
source = pathlib.Path(sys.argv[1])
class CacheOnly(importlib.machinery.SourceFileLoader):
    def source_to_code(self, data, path, *, _optimize=-1):
        raise RuntimeError("SOURCE_COMPILATION_DISALLOWED")
loader = CacheOnly("private_derived_fixture", str(source))
spec = importlib.util.spec_from_file_location(loader.name, source, loader=loader)
module = importlib.util.module_from_spec(spec)
loader.exec_module(module)
print(json.dumps({"value": module.VALUE, "debug": module.DEBUG, "doc": module.__doc__,
    "isolated": sys.flags.isolated, "no_site": sys.flags.no_site,
    "no_write": sys.dont_write_bytecode, "optimization": sys.flags.optimize}))
'''
        before = self.unchanged_caches()
        for level in (0, 1, 2):
            flags = [] if level == 0 else ["-O" if level == 1 else "-OO"]
            result = subprocess.run([sys.executable, "-I", "-S", "-B", *flags, "-c", script, str(self.subject)],
                cwd=self.root, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), {"value": "new body", "debug": level == 0,
                "doc": None if level == 2 else "new module documentation", "isolated": 1,
                "no_site": 1, "no_write": True, "optimization": level})
        self.assertEqual(before, self.unchanged_caches())

    def test_header_current_caches_are_not_rewritten_or_claimed_as_recompiled(self):
        self.fixture()
        self.derive()
        plan = prepare.timestamp_cache_plan(self.destination, self.old, self.new, prepare.Deadline())
        self.assertEqual(plan["files"], [])
        self.assertEqual({row["reason"] for row in plan["retained"]}, {"header-current-not-recompiled"})

    def test_foreign_legacy_hash_and_missing_source_caches_remain_unchanged(self):
        source = self.source / "lib/python3.14/hash_subject.py"
        source.write_bytes(b"VALUE = 9\n")
        py_compile.compile(str(source), doraise=True,
            invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
        base = source.parent
        (base / "legacy.pyc").write_bytes(b"unmapped legacy")
        (base / "__pycache__/missing.cpython-123.pyc").write_bytes(b"foreign tag")
        (base / "__pycache__" / ("missing." + sys.implementation.cache_tag + ".pyc")).write_bytes(b"no source")
        old, new = self.copied()
        plan = prepare.timestamp_cache_plan(self.destination, old, new, prepare.Deadline())
        self.assertEqual(plan["files"], [])
        self.assertEqual(len(plan["retained"]), 4)
        self.assertEqual(new, prepare.inventory(self.destination, prepare.Deadline(), protected=True))

    def test_source_byte_hash_size_or_timestamp_must_equal_original_copy(self):
        self.fixture()
        for key, value in (("sha256", "0" * 64), ("bytes", 3), ("st_mtime_ns", 3)):
            with self.subTest(key=key):
                changed = copy.deepcopy(self.old)
                row = changed[str(self.subject.relative_to(self.destination))]
                (row["identity"] if key == "st_mtime_ns" else row)[key] = value
                with self.assertRaisesRegex(ValueError, "unchanged observed source copy"):
                    prepare.timestamp_cache_plan(self.destination, changed, self.new, prepare.Deadline())

    def test_timestamp_selection_does_not_trust_old_marshaled_body(self):
        source = self.source / "lib/python3.14/body_subject.py"
        source.write_bytes(b"VALUE = 1\n")
        cached = Path(py_compile.compile(str(source), doraise=True,
            invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP))
        cached.write_bytes(cached.read_bytes()[:16] + b"INVALID OLD MARSHALLED BODY")
        os.utime(source, ns=(self.OLD_TIME, self.OLD_TIME))
        old, new = self.copied()
        plan = prepare.timestamp_cache_plan(self.destination, old, new, prepare.Deadline())
        self.assertEqual(len(plan["files"]), 1)
        row = plan["files"][0]
        data = self.compiler["compile_bytes"](source.read_bytes(), str(self.destination / row["source_path"]),
            row["source_mtime_seconds"], row["optimization"])
        self.assertEqual(marshal.loads(data[16:]).co_consts, (1, None))
        self.assertNotEqual(data[16:], cached.read_bytes()[16:])

    def test_cache_entry_and_total_bounds_fail_before_compiler_dispatch(self):
        self.fixture()
        for name in ("CACHE_ENTRY_LIMIT", "CACHE_TOTAL_LIMIT", "CACHE_FILE_LIMIT"):
            with self.subTest(limit=name), mock.patch.object(prepare, name, 0):
                with mock.patch.object(prepare.subprocess, "run") as runner:
                    with self.assertRaises(ValueError):
                        prepare.derive_timestamp_caches(self.selected, self.destination, self.old,
                            self.new, self.output(), prepare.Deadline())
                    runner.assert_not_called()

    def test_wrong_receipt_or_mapping_refuses_all_private_writes(self):
        self.fixture()
        before = self.unchanged_caches()
        mutations = [lambda r: r.update(request_sha256="0" * 64),
            lambda r: r.update(compiler_executed_generated_code=True),
            lambda r: r.update(derived_bytes=True), lambda r: r.update(magic_hex="00000000"),
            lambda r: r.update(files=r["files"][:-1]),
            lambda r: r["files"][0].update(optimization=True),
            lambda r: r["files"][0].update(source_path="other.py"),
            lambda r: r["files"][0].update(output_name="../escape"),
            lambda r: r["files"][0].update(source_sha256="0" * 64),
            lambda r: r["files"][0].update(source_mtime_seconds=True),
            lambda r: r["files"][0]["derived"]["identity"].update(st_nlink=True),
            lambda r: r["files"][0].update(extra=True)]
        for index, mutate in enumerate(mutations):
            def corrupt(command, **kwargs):
                result = self.simulate_compiler(command, **kwargs)
                value = json.loads(result.stdout)
                mutate(value)
                return subprocess.CompletedProcess(command, 0, prepare.canonical(value), b"")
            with self.subTest(mutation=index), self.assertRaises(ValueError):
                self.derive(corrupt)
            self.assertEqual(before, self.unchanged_caches())

    def test_unlisted_child_output_refuses_private_writes(self):
        self.fixture()
        before = self.unchanged_caches()
        def extra(command, **kwargs):
            result = self.simulate_compiler(command, **kwargs)
            staging = Path(json.loads(kwargs["input"])["staging"])
            (staging / "undeclared.pyc").write_bytes(b"unexpected")
            return result
        with self.assertRaisesRegex(ValueError, "whitelist differs"):
            self.derive(extra)
        self.assertEqual(before, self.unchanged_caches())

    def test_wrong_generated_header_refuses_all_private_writes(self):
        self.fixture()
        before = self.unchanged_caches()
        def wrong_header(command, **kwargs):
            result = self.simulate_compiler(command, **kwargs)
            value = json.loads(result.stdout)
            row = value["files"][0]
            path = Path(json.loads(kwargs["input"])["staging"]) / row["output_name"]
            path.chmod(0o600)
            raw = b"WRNG" + path.read_bytes()[4:]
            path.write_bytes(raw)
            path.chmod(0o444)
            row["derived"].update(identity=prepare.identity(path.stat()), sha256=hashlib.sha256(raw).hexdigest())
            return subprocess.CompletedProcess(command, 0, prepare.canonical(value), b"")
        with self.assertRaisesRegex(ValueError, "header does not match"):
            self.derive(wrong_header)
        self.assertEqual(before, self.unchanged_caches())

    def test_nonzero_child_retains_original_output_and_changes_no_cache(self):
        self.fixture()
        before, output = self.unchanged_caches(), self.output()
        with self.assertRaisesRegex(ValueError, "compiler failed"):
            self.derive(lambda command, **kwargs: subprocess.CompletedProcess(command, 17, b"raw stdout", b"raw stderr"), output)
        self.assertEqual((output / "timestamp-cache-compiler.stdout").read_bytes(), b"raw stdout")
        self.assertEqual((output / "timestamp-cache-compiler.stderr").read_bytes(), b"raw stderr")
        self.assertEqual(json.loads((output / "timestamp-cache-compiler.process.json").read_bytes())["returncode"], 17)
        self.assertEqual(before, self.unchanged_caches())

    def test_timeout_retains_partial_output_and_changes_no_cache(self):
        self.fixture()
        before, output = self.unchanged_caches(), self.output()
        with self.assertRaises(subprocess.TimeoutExpired):
            self.derive(lambda command, **kwargs: (_ for _ in ()).throw(
                subprocess.TimeoutExpired(command, kwargs["timeout"], output=b"partial", stderr=b"diagnostic")), output)
        self.assertEqual((output / "timestamp-cache-compiler.stdout").read_bytes(), b"partial")
        self.assertTrue(json.loads((output / "timestamp-cache-compiler.process.json").read_bytes())["timeout"])
        self.assertEqual(before, self.unchanged_caches())

    def test_actual_unbound_interpreter_child_refuses_before_staging_outputs(self):
        self.fixture()
        output = self.output()
        plan = prepare.timestamp_cache_plan(self.destination, self.old, self.new, prepare.Deadline())
        staging = output / "stage"
        staging.mkdir(mode=0o700)
        request = {key: plan[key] for key in ("schema", "cache_tag", "magic_hex", "files")}
        request.update(prefix=str(self.destination), executable=str(self.selected),
            executable_identity=self.new["bin/python3.14"], version=sys.version,
            staging=str(staging), staging_identity=prepare.identity(staging.stat()))
        before = self.unchanged_caches()
        result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", prepare.CACHE_COMPILER],
            input=prepare.canonical(request), cwd=output / "empty-cwd",
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"not the bound isolated private interpreter", result.stderr)
        self.assertEqual(list(staging.iterdir()), [])
        self.assertEqual(before, self.unchanged_caches())

    def test_private_cache_write_failure_restores_readonly_mode(self):
        self.fixture()
        path = self.caches[0]
        row = self.new[str(path.relative_to(self.destination))]
        with mock.patch.object(prepare.os, "write", return_value=0):
            with self.assertRaisesRegex(ValueError, "short private cache write"):
                prepare.replace_timestamp_cache(path, row, b"X" * 24, prepare.Deadline())
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)

    def test_replaced_cache_inode_is_refused_before_permission_change(self):
        self.fixture()
        path = self.caches[0]
        row = self.new[str(path.relative_to(self.destination))]
        path.parent.chmod(0o700)
        path.rename(path.with_suffix(".old"))
        path.write_bytes(b"replacement file")
        path.chmod(0o444)
        path.parent.chmod(0o500)
        with self.assertRaisesRegex(ValueError, "changed before open"):
            prepare.replace_timestamp_cache(path, row, b"X" * 24, prepare.Deadline())
        self.assertEqual(path.read_bytes(), b"replacement file")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)

    def test_compilation_rejects_boolean_optimization_or_timestamp(self):
        for mtime, level in ((True, 0), (self.OLD_TIME, True), (self.OLD_TIME, 3), (self.OLD_TIME, -1)):
            with self.subTest(mtime=mtime, optimization=level), self.assertRaises(ValueError):
                self.compiler["compile_bytes"](b"VALUE = 1\n", "fixture.py", mtime, level)

    def test_cli_is_opt_in_and_the_original_budget_is_not_extended(self):
        result = {"schema": prepare.SCHEMA, "status": "PREPARED", "selected_executable": "/fixture/python", "elapsed_seconds": 1.0}
        for flag in ([], ["--derive-timestamp-pyc"]):
            with self.subTest(flag=flag), mock.patch.object(prepare, "prepare", return_value=result) as run:
                with mock.patch("sys.stdout", new=io.StringIO()):
                    prepare.main(["--output", str(self.root / "new"), *flag])
                run.assert_called_once_with(self.root / "new", derive_timestamp_pyc=bool(flag))
        self.assertEqual(prepare.BUDGET_SECONDS, 120)

    def test_opt_in_requires_isolated_no_bytecode_preparer_before_creating_output(self):
        target = self.root / "must-not-exist"
        for isolated, no_write in ((0, True), (1, False)):
            with self.subTest(isolated=isolated, no_write=no_write):
                with mock.patch.object(prepare.sys, "flags", isolated=isolated), \
                        mock.patch.object(prepare.sys, "dont_write_bytecode", no_write):
                    with self.assertRaisesRegex(ValueError, "preparer itself to run with -I -B"):
                        prepare.prepare(target, derive_timestamp_pyc=True)
                self.assertFalse(target.exists())

    def test_later_apply_refusal_keeps_all_originals_and_outer_preparation_hold(self):
        self.fixture()
        before_source = prepare.inventory(self.source, prepare.Deadline())
        original_bodies = {path.name: path.read_bytes() for path in self.caches}
        output = self.root / "partial-preparation"
        real_resolve = Path.resolve
        real_derive = prepare.derive_timestamp_caches
        real_replace = prepare.replace_timestamp_cache
        applied = []
        def source_executable(path, *args, **kwargs):
            if path == Path("/proc/self/exe"):
                return self.source / "bin/python3.14"
            return real_resolve(path, *args, **kwargs)
        def bound_derive(selected, prefix, old, new, target, deadline):
            self.selected, self.destination, self.old, self.new = selected, prefix, old, new
            return real_derive(selected, prefix, old, new, target, deadline)
        def fail_second(path, before, derived, deadline):
            saved = sorted((output / "timestamp-cache-files").glob("*.original.pyc"))
            self.assertEqual(len(saved), 3)
            self.assertEqual({item.read_bytes() for item in saved}, set(original_bodies.values()))
            self.assertTrue(all(stat.S_IMODE(item.stat().st_mode) == 0o444 for item in saved))
            if applied:
                raise ValueError("SECOND_CACHE_APPLY_REFUSED")
            result = real_replace(path, before, derived, deadline)
            applied.append(path)
            return result
        with mock.patch.object(prepare.sys, "prefix", str(self.source)), \
                mock.patch.object(prepare.sys, "base_prefix", str(self.source)), \
                mock.patch.object(prepare.sys, "flags", isolated=1), \
                mock.patch.object(prepare.sys, "dont_write_bytecode", True), \
                mock.patch.object(Path, "resolve", source_executable), \
                mock.patch.object(prepare, "probe", return_value={"shared_libpython": 0}), \
                mock.patch.object(prepare, "compare_probes"), \
                mock.patch.object(prepare, "derive_timestamp_caches", side_effect=bound_derive), \
                mock.patch.object(prepare, "replace_timestamp_cache", side_effect=fail_second), \
                mock.patch.object(prepare.subprocess, "run", side_effect=self.simulate_compiler):
            with self.assertRaisesRegex(ValueError, "SECOND_CACHE_APPLY_REFUSED"):
                prepare.prepare(output, derive_timestamp_pyc=True)
        self.assertEqual(len(applied), 1)
        self.assertNotEqual(applied[0].read_bytes(), original_bodies[applied[0].name])
        report = json.loads((output / "preparation.json").read_bytes())
        self.assertEqual(report["status"], "HOLD")
        self.assertFalse(report["installed_MCP_verified"])
        self.assertFalse(report["production_activated"])
        self.assertEqual(report["error"]["message"], "SECOND_CACHE_APPLY_REFUSED")
        self.assertFalse((output / "timestamp-cache-derivation.json").exists())
        self.assertEqual(before_source, prepare.inventory(self.source, prepare.Deadline()))
        for item in (output / "prefix/lib/python3.14/__pycache__").glob("*.pyc"):
            self.assertEqual(stat.S_IMODE(item.stat().st_mode), 0o444)
            if item != applied[0]:
                self.assertEqual(item.read_bytes(), original_bodies[item.name])

    def check_timestamp_edge(self, nanoseconds):
        from test_hia_private_python import TimestampCacheControls
        self.fixture(mtime_ns=nanoseconds)
        actual = self.subject.stat()
        self.assertNotEqual(int(actual.st_mtime), actual.st_mtime_ns // 1_000_000_000)
        receipt, _ = self.derive()
        for entry in receipt["files"]:
            expected = self.root / ("edge-" + str(entry["optimization"]) + ".pyc")
            py_compile.compile(str(self.subject), cfile=str(expected), dfile=str(self.subject),
                doraise=True, optimize=entry["optimization"],
                invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
            self.assertEqual(entry["source_mtime_seconds"], int(actual.st_mtime))
            self.assertEqual((self.destination / entry["cache_path"]).read_bytes(), expected.read_bytes())
        result = TimestampCacheControls.import_without_source_compilation(self, self.subject)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["value"], "new body")

    def test_negative_fractional_mtime_matches_actual_interpreter_timestamp(self):
        self.check_timestamp_edge(-123_456_789)

    def test_positive_float_rounding_edge_matches_actual_interpreter_timestamp(self):
        self.check_timestamp_edge(1_700_000_000_999_999_999)

    def executable_cache_fixture(self):
        copied = self.copied
        def copy_observed_modes():
            for path in self.source.rglob("*.pyc"):
                path.chmod(0o777)
            return copied()
        with mock.patch.object(self, "copied", side_effect=copy_observed_modes):
            self.fixture()
        self.assertTrue(all(stat.S_IMODE(path.stat().st_mode) == 0o555 for path in self.caches))

    def test_original_plan_still_rejects_executable_cache_before_derivation(self):
        self.executable_cache_fixture()
        before = self.unchanged_caches()
        with self.assertRaisesRegex(ValueError, "mapped bytecode cache must not be executable"):
            prepare.timestamp_cache_plan(self.destination, self.old, self.new, prepare.Deadline())
        self.assertEqual(before, self.unchanged_caches())

    def test_permission_derivation_retains_all_originals_before_any_mode_or_child(self):
        self.executable_cache_fixture()
        before_source = prepare.inventory(self.source, prepare.Deadline())
        originals = {path.relative_to(self.destination).as_posix(): path.read_bytes() for path in self.caches}
        before_private = copy.deepcopy(self.new)
        output = self.output()
        actual_restrict = prepare.restrict_cache_mode
        changed = []
        def restrict(path, before, deadline):
            request = json.loads((output / "timestamp-cache-mode-request.json").read_bytes())
            retained = json.loads((output / "timestamp-cache-mode-originals.json").read_bytes())
            self.assertEqual(len(request["files"]), 3)
            self.assertEqual(len(retained["files"]), 3)
            self.assertEqual(retained["request_sha256"], hashlib.sha256(
                (output / "timestamp-cache-mode-request.json").read_bytes()).hexdigest())
            for entry, saved in zip(request["files"], retained["files"]):
                name = entry["cache_path"]
                self.assertEqual(entry["cache_original"], self.old[name])
                self.assertEqual(entry["cache_private"], before_private[name])
                self.assertEqual((output / "timestamp-cache-mode-files" / saved["output_name"]).read_bytes(), originals[name])
            result = actual_restrict(path, before, deadline)
            changed.append(path)
            return result
        def child(command, **kwargs):
            self.assertEqual(len(changed), 3)
            self.assertTrue(all(stat.S_IMODE(path.stat().st_mode) == 0o444 for path in self.caches))
            return self.simulate_compiler(command, **kwargs)
        with mock.patch.object(prepare, "restrict_cache_mode", side_effect=restrict):
            receipt, _ = self.derive(action=child, output=output)
        self.assertEqual(receipt["mode_derivation"]["status"], "RESTRICTED_TO_NONEXECUTABLE_DATA")
        self.assertFalse(receipt["mode_derivation"]["source_prefix_modified"])
        self.assertFalse(receipt["mode_derivation"]["cache_bytes_modified"])
        for entry in receipt["mode_derivation"]["files"]:
            self.assertEqual(entry["before"]["sha256"], entry["after"]["sha256"])
            self.assertEqual(stat.S_IMODE(entry["before"]["identity"]["st_mode"]), 0o555)
            self.assertEqual(stat.S_IMODE(entry["after"]["identity"]["st_mode"]), 0o444)
        for entry in receipt["files"]:
            expected = self.root / ("mode-expected-" + str(entry["optimization"]) + ".pyc")
            py_compile.compile(str(self.subject), cfile=str(expected), dfile=str(self.subject),
                doraise=True, optimize=entry["optimization"],
                invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
            self.assertEqual((self.destination / entry["cache_path"]).read_bytes(), expected.read_bytes())
        self.assertEqual(before_source, prepare.inventory(self.source, prepare.Deadline()))
        self.assertEqual(self.new, prepare.inventory(self.destination, prepare.Deadline(), protected=True))
        self.assertEqual({name for name in before_private if before_private[name] != self.new[name]}, set(originals))

    def test_mode_original_retention_failure_changes_no_permissions(self):
        self.executable_cache_fixture()
        before = self.unchanged_caches()
        output = self.output()
        actual = prepare.retain_original_cache
        count = 0
        def fail_second(path, raw, deadline):
            nonlocal count
            count += 1
            if count == 2:
                raise OSError("MODE_ORIGINAL_STORAGE_REFUSED")
            return actual(path, raw, deadline)
        with mock.patch.object(prepare, "retain_original_cache", side_effect=fail_second), \
                mock.patch.object(prepare, "restrict_cache_mode") as chmod, \
                mock.patch.object(prepare.subprocess, "run") as child:
            with self.assertRaisesRegex(OSError, "MODE_ORIGINAL_STORAGE_REFUSED"):
                self.derive(output=output)
            chmod.assert_not_called()
            child.assert_not_called()
        self.assertEqual(before, self.unchanged_caches())
        self.assertEqual(json.loads((output / "timestamp-cache-mode-derivation.json").read_bytes())["status"], "HOLD")

    def test_later_mode_failure_keeps_all_bodies_and_outer_preparation_hold(self):
        self.executable_cache_fixture()
        before_source = prepare.inventory(self.source, prepare.Deadline())
        originals = {path.name: path.read_bytes() for path in self.caches}
        output = self.root / "partial-mode-preparation"
        actual_resolve, actual_derive, actual_restrict = Path.resolve, prepare.derive_timestamp_caches, prepare.restrict_cache_mode
        changed = []
        def source_executable(path, *args, **kwargs):
            if path == Path("/proc/self/exe"):
                return self.source / "bin/python3.14"
            return actual_resolve(path, *args, **kwargs)
        def derive(selected, prefix, old, new, target, deadline):
            self.selected, self.destination, self.old, self.new = selected, prefix, old, new
            return actual_derive(selected, prefix, old, new, target, deadline)
        def fail_second(path, before, deadline):
            retained = sorted((output / "timestamp-cache-mode-files").glob("*.original.pyc"))
            self.assertEqual(len(retained), 3)
            self.assertEqual({item.read_bytes() for item in retained}, set(originals.values()))
            if changed:
                raise ValueError("SECOND_CACHE_MODE_REFUSED")
            result = actual_restrict(path, before, deadline)
            changed.append(path)
            return result
        with mock.patch.object(prepare.sys, "prefix", str(self.source)), \
                mock.patch.object(prepare.sys, "base_prefix", str(self.source)), \
                mock.patch.object(prepare.sys, "flags", isolated=1), \
                mock.patch.object(prepare.sys, "dont_write_bytecode", True), \
                mock.patch.object(Path, "resolve", source_executable), \
                mock.patch.object(prepare, "probe", return_value={"shared_libpython": 0}), \
                mock.patch.object(prepare, "compare_probes"), \
                mock.patch.object(prepare, "derive_timestamp_caches", side_effect=derive), \
                mock.patch.object(prepare, "restrict_cache_mode", side_effect=fail_second), \
                mock.patch.object(prepare.subprocess, "run") as child:
            with self.assertRaisesRegex(ValueError, "SECOND_CACHE_MODE_REFUSED"):
                prepare.prepare(output, derive_timestamp_pyc=True)
            child.assert_not_called()
        self.assertEqual(len(changed), 1)
        self.assertEqual(json.loads((output / "preparation.json").read_bytes())["status"], "HOLD")
        partial = json.loads((output / "timestamp-cache-mode-derivation.json").read_bytes())
        self.assertEqual(partial["status"], "HOLD")
        self.assertEqual(len(partial["files"]), 1)
        self.assertEqual(len(partial["originals"]), 3)
        self.assertFalse((output / "timestamp-cache-derivation.json").exists())
        self.assertEqual(before_source, prepare.inventory(self.source, prepare.Deadline()))
        for path in (output / "prefix/lib/python3.14/__pycache__").glob("*.pyc"):
            self.assertEqual(path.read_bytes(), originals[path.name])
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444 if path in changed else 0o555)

    def test_mode_unknown_after_fchmod_is_not_promoted_or_restored_to_executable(self):
        self.executable_cache_fixture()
        output = self.output()
        actual = os.fchmod
        changed = []
        def unknown(fd, mode):
            observed = os.fstat(fd)
            if mode == 0o444 and stat.S_IMODE(observed.st_mode) == 0o555:
                actual(fd, mode)
                changed.append((observed.st_dev, observed.st_ino))
                raise OSError("MODE_OUTCOME_UNKNOWN")
            return actual(fd, mode)
        with mock.patch.object(prepare.os, "fchmod", side_effect=unknown), \
                mock.patch.object(prepare.subprocess, "run") as child:
            with self.assertRaisesRegex(OSError, "MODE_OUTCOME_UNKNOWN"):
                self.derive(output=output)
            child.assert_not_called()
        self.assertEqual(len(changed), 1)
        partial = json.loads((output / "timestamp-cache-mode-derivation.json").read_bytes())
        self.assertEqual(partial["status"], "HOLD")
        self.assertEqual(partial["files"], [])
        self.assertEqual(len(partial["originals"]), 3)
        self.assertEqual(sorted(stat.S_IMODE(path.stat().st_mode) for path in self.caches), [0o444, 0o555, 0o555])

    def test_mode_restriction_rejects_replaced_inode_before_chmod(self):
        self.executable_cache_fixture()
        path = self.caches[0]
        before = self.new[path.relative_to(self.destination).as_posix()]
        raw = path.read_bytes()
        path.parent.chmod(0o700)
        replacement = path.parent / "replacement.pyc"
        replacement.write_bytes(raw)
        replacement.chmod(0o555)
        replacement.replace(path)
        path.parent.chmod(0o500)
        observed = prepare.identity(path.stat())
        with mock.patch.object(prepare.os, "fchmod") as chmod:
            with self.assertRaisesRegex(ValueError, "cache input changed before open"):
                prepare.restrict_cache_mode(path, before, prepare.Deadline())
            chmod.assert_not_called()
        self.assertEqual(observed, prepare.identity(path.stat()))

    def test_mode_plan_refuses_unknown_header_or_changed_source_before_any_change(self):
        self.executable_cache_fixture()
        output = self.output()
        before = self.unchanged_caches()
        same_root = copy.deepcopy(self.old)
        same_root[""] = copy.deepcopy(self.new[""])
        with mock.patch.object(prepare, "restrict_cache_mode") as chmod:
            with self.assertRaisesRegex(ValueError, "distinct protected task copy"):
                prepare.restrict_timestamp_cache_modes(self.destination, same_root, self.new, output, prepare.Deadline())
            chmod.assert_not_called()
        for field, value in (("sha256", "0" * 64), ("bytes", 999)):
            changed = copy.deepcopy(self.old)
            name = self.subject.relative_to(self.destination).as_posix()
            changed[name][field] = value
            with self.subTest(field=field), mock.patch.object(prepare, "restrict_cache_mode") as chmod:
                with self.assertRaisesRegex(ValueError, "differs from its original copy"):
                    prepare.restrict_timestamp_cache_modes(self.destination, changed, self.new, output, prepare.Deadline())
                chmod.assert_not_called()
        actual = prepare.cache_bound_bytes
        def bad_header(path, row, deadline, **kwargs):
            raw = actual(path, row, deadline, **kwargs)
            return b"NONE" + raw[4:] if path.suffix == ".pyc" else raw
        with mock.patch.object(prepare, "cache_bound_bytes", side_effect=bad_header), \
                mock.patch.object(prepare, "restrict_cache_mode") as chmod:
            with self.assertRaisesRegex(ValueError, "requires current timestamp bytecode"):
                prepare.restrict_timestamp_cache_modes(self.destination, self.old, self.new, output, prepare.Deadline())
            chmod.assert_not_called()
        self.assertEqual(before, self.unchanged_caches())

    def test_mode_bounds_and_shared_deadline_precede_changes(self):
        self.executable_cache_fixture()
        output = self.output()
        before = self.unchanged_caches()
        for field, value, message in (("CACHE_ENTRY_LIMIT", 2, "mode entry bound"),
                                      ("CACHE_TOTAL_LIMIT", 1, "mode input byte bound")):
            with self.subTest(field=field), mock.patch.object(prepare, field, value), \
                    mock.patch.object(prepare, "restrict_cache_mode") as chmod:
                with self.assertRaisesRegex(ValueError, message):
                    prepare.restrict_timestamp_cache_modes(self.destination, self.old, self.new, output, prepare.Deadline())
                chmod.assert_not_called()
        expired = prepare.Deadline()
        expired.started -= 121
        with mock.patch.object(prepare, "restrict_cache_mode") as chmod:
            with self.assertRaises(TimeoutError):
                prepare.restrict_timestamp_cache_modes(self.destination, self.old, self.new, output, expired)
            chmod.assert_not_called()
        self.assertEqual(before, self.unchanged_caches())
        self.assertEqual(prepare.BUDGET_SECONDS, 120)

    def test_executable_hash_caches_are_refused_without_mode_or_body_changes(self):
        copied = self.copied
        def copy_hash_caches():
            source = self.source / "lib/python3.14/derived_subject.py"
            for level in (0, 1, 2):
                path = Path(py_compile.compile(str(source), doraise=True, optimize=level,
                    invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH))
                path.chmod(0o777)
            return copied()
        with mock.patch.object(self, "copied", side_effect=copy_hash_caches):
            self.fixture()
        before_source = prepare.inventory(self.source, prepare.Deadline())
        before = self.unchanged_caches()
        self.assertTrue(all(struct.unpack("<I", raw[4:8])[0] == 3 for raw, _ in before))
        with mock.patch.object(prepare, "restrict_cache_mode") as chmod, \
                mock.patch.object(prepare.subprocess, "run") as child:
            with self.assertRaisesRegex(ValueError, "requires current timestamp bytecode"):
                self.derive()
            chmod.assert_not_called()
            child.assert_not_called()
        self.assertEqual(before_source, prepare.inventory(self.source, prepare.Deadline()))
        self.assertEqual(before, self.unchanged_caches())

    def test_borrowed_parent_reads_all_bytes_and_keeps_owner_descriptor_open(self):
        self.fixture()
        path = self.caches[0]
        row = self.new[path.relative_to(self.destination).as_posix()]
        parent = prepare.DirectoryBinding(path.parent)
        self.addCleanup(parent.close)
        actual_read, parts = os.read, []
        def read(fd, size):
            raw = actual_read(fd, size)
            parts.append(raw)
            return raw
        with mock.patch.object(parent, "check", wraps=parent.check) as checks, \
                mock.patch.object(prepare.os, "read", side_effect=read):
            raw, seconds = prepare.cache_bound_bytes(path, row, prepare.Deadline(),
                with_timestamp=True, parent=parent)
        self.assertEqual(raw, path.read_bytes())
        self.assertEqual(b"".join(parts), raw)
        self.assertEqual(seconds, int(path.stat().st_mtime))
        self.assertEqual(checks.call_count, 2)
        self.assertEqual(prepare.identity(os.fstat(parent.fd)), parent.check())

    def test_borrowed_parent_refuses_wrong_closed_and_foreign_bindings_before_open(self):
        self.fixture()
        path = self.caches[0]
        row = self.new[path.relative_to(self.destination).as_posix()]
        other = prepare.DirectoryBinding(self.root)
        closed = prepare.DirectoryBinding(path.parent)
        closed.close()
        self.addCleanup(other.close)
        for parent in (other, closed, object()):
            with self.subTest(parent_type=type(parent).__name__), \
                    mock.patch.object(prepare.os, "open") as opened:
                with self.assertRaisesRegex(ValueError, "cache input parent binding differs"):
                    prepare.cache_bound_bytes(path, row, prepare.Deadline(), parent=parent)
                opened.assert_not_called()
        self.assertIsNotNone(other.fd)

    def test_borrowed_parent_refuses_directory_replacement_or_symlink_before_open(self):
        for symlink in (False, True):
            with self.subTest(symlink=symlink):
                directory = self.root / ("held-" + str(symlink))
                directory.mkdir(mode=0o700)
                path = directory / "cache.pyc"
                raw = b"BOUND ORIGINAL CACHE BODY\n"
                path.write_bytes(raw)
                path.chmod(0o444)
                row = {"kind": "file", "identity": prepare.identity(path.stat()),
                    "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
                parent = prepare.DirectoryBinding(directory)
                self.addCleanup(parent.close)
                moved = directory.with_name(directory.name + "-moved")
                directory.rename(moved)
                if symlink:
                    directory.symlink_to(moved, target_is_directory=True)
                else:
                    directory.mkdir(mode=0o700)
                with mock.patch.object(prepare.os, "open") as opened:
                    with self.assertRaisesRegex(ValueError, "directory object changed"):
                        prepare.cache_bound_bytes(path, row, prepare.Deadline(), parent=parent)
                    opened.assert_not_called()
                self.assertEqual((moved / path.name).read_bytes(), raw)

    def test_borrowed_parent_detects_replacement_after_actual_file_read(self):
        self.fixture()
        path = self.caches[0]
        row = self.new[path.relative_to(self.destination).as_posix()]
        parent = prepare.DirectoryBinding(path.parent)
        self.addCleanup(parent.close)
        actual_read, changed = os.read, []
        def read(fd, size):
            raw = actual_read(fd, size)
            if not changed:
                path.parent.parent.chmod(0o700)
                path.parent.rename(path.parent.with_name("moved-cache-directory"))
                path.parent.mkdir(mode=0o500)
                changed.append(True)
            return raw
        with mock.patch.object(prepare.os, "read", side_effect=read):
            with self.assertRaisesRegex(ValueError, "directory object changed"):
                prepare.cache_bound_bytes(path, row, prepare.Deadline(), parent=parent)
        self.assertEqual(changed, [True])
        self.assertIsNotNone(parent.fd)
        self.assertEqual(os.fstat(parent.fd).st_ino, parent.before["st_ino"])

    def test_borrowed_parent_preserves_inode_and_full_content_rejection(self):
        for change in ("inode", "body"):
            with self.subTest(change=change):
                directory = self.root / ("content-" + change)
                directory.mkdir(mode=0o700)
                path = directory / "cache.pyc"
                raw = b"EXACT FILE CONTENT MUST STILL BE HASHED\n"
                path.write_bytes(raw)
                path.chmod(0o444)
                row = {"kind": "file", "identity": prepare.identity(path.stat()),
                    "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
                parent = prepare.DirectoryBinding(directory)
                self.addCleanup(parent.close)
                if change == "inode":
                    replacement = directory / "replacement"
                    replacement.write_bytes(raw)
                    replacement.chmod(0o444)
                    replacement.replace(path)
                    message = "cache input changed before open"
                else:
                    path.chmod(0o644)
                    path.write_bytes(b"!" + raw[1:])
                    path.chmod(0o444)
                    row["identity"] = prepare.identity(path.stat())
                    message = "cache input bytes or file identity changed"
                with self.assertRaisesRegex(ValueError, message):
                    prepare.cache_bound_bytes(path, row, prepare.Deadline(), parent=parent)
                self.assertIsNotNone(parent.fd)

    def test_nested_cache_changes_share_only_the_live_parent_and_close_it(self):
        self.executable_cache_fixture()
        path = self.caches[0]
        before = self.new[path.relative_to(self.destination).as_posix()]
        raw = path.read_bytes()
        actual_init, actual_read = prepare.DirectoryBinding.__init__, prepare.cache_bound_bytes
        created, borrowed = [], []
        def init(parent, *args, **kwargs):
            actual_init(parent, *args, **kwargs)
            created.append(parent)
        def read(selected, row, deadline, **kwargs):
            self.assertIsNotNone(kwargs.get("parent"))
            self.assertIsNotNone(kwargs["parent"].fd)
            result = actual_read(selected, row, deadline, **kwargs)
            borrowed.append((selected, kwargs["parent"], result))
            return result
        output = self.output() / "original.pyc"
        with mock.patch.object(prepare.DirectoryBinding, "__init__", init), \
                mock.patch.object(prepare, "cache_bound_bytes", side_effect=read):
            narrowed = prepare.restrict_cache_mode(path, before, prepare.Deadline())
            saved, derived = prepare.replace_timestamp_cache(path, narrowed, raw + b"TAIL", prepare.Deadline())
            retained = prepare.retain_original_cache(output, saved, prepare.Deadline())
        self.assertEqual(len(created), 3)
        self.assertTrue(all(parent.fd is None for parent in created))
        self.assertEqual([row[1] for row in borrowed], [created[0], created[0], created[1], created[1], created[2]])
        self.assertEqual([row[2] for row in borrowed], [raw, raw, raw, raw + b"TAIL", raw])
        self.assertEqual(output.read_bytes(), raw)
        self.assertEqual(retained["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(derived["identity"]["st_ino"], before["identity"]["st_ino"])
        self.assertEqual(derived["identity"]["st_mtime_ns"], before["identity"]["st_mtime_ns"])
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)

    def test_staged_mode_and_body_evidence_is_fully_reread_with_live_bindings(self):
        self.executable_cache_fixture()
        before_source = prepare.inventory(self.source, prepare.Deadline())
        actual_read, staged = prepare.cache_bound_bytes, []
        def read(path, row, deadline, **kwargs):
            selected = path.parent.name in ("timestamp-cache-mode-files", "timestamp-cache-files")
            if selected:
                self.assertIsNotNone(kwargs.get("parent"))
                self.assertIsNotNone(kwargs["parent"].fd)
            raw = actual_read(path, row, deadline, **kwargs)
            if selected:
                self.assertEqual(raw, path.read_bytes())
                self.assertEqual(hashlib.sha256(raw).hexdigest(), row["sha256"])
                staged.append((path, kwargs["parent"], raw))
            return raw
        with mock.patch.object(prepare, "cache_bound_bytes", side_effect=read):
            receipt, _ = self.derive()
        self.assertEqual(receipt["status"], "DERIVED")
        self.assertEqual(len(staged), 18)
        self.assertTrue(all(parent.fd is None for _, parent, _ in staged))
        self.assertEqual(before_source, prepare.inventory(self.source, prepare.Deadline()))
        self.assertEqual(self.new, prepare.inventory(self.destination, prepare.Deadline(), protected=True))

    def test_borrowed_parent_keeps_deadline_and_protected_mode_guards(self):
        self.fixture()
        path = self.caches[0]
        row = self.new[path.relative_to(self.destination).as_posix()]
        parent = prepare.DirectoryBinding(path.parent)
        self.addCleanup(parent.close)
        expired = prepare.Deadline()
        expired.started -= 121
        with mock.patch.object(prepare.os, "read") as read:
            with self.assertRaises(TimeoutError):
                prepare.cache_bound_bytes(path, row, expired, parent=parent)
            read.assert_not_called()
        self.assertIsNotNone(parent.fd)
        path.parent.chmod(0o777)
        try:
            with mock.patch.object(prepare.os, "open") as opened:
                with self.assertRaisesRegex(ValueError, "owned and protected"):
                    prepare.cache_bound_bytes(path, row, prepare.Deadline(), parent=parent)
                opened.assert_not_called()
        finally:
            path.parent.chmod(0o500)
        self.assertEqual(prepare.BUDGET_SECONDS, 120)

    def test_retained_original_readback_corruption_still_refuses_success(self):
        raw = b"ALL ORIGINAL BYTES MUST BE READ BACK\n"
        path = self.output() / "original.pyc"
        actual_read = os.read
        def corrupt(fd, size):
            body = actual_read(fd, size)
            return b"!" + body[1:] if body else body
        with mock.patch.object(prepare.os, "read", side_effect=corrupt):
            with self.assertRaisesRegex(ValueError, "cache input bytes or file identity changed"):
                prepare.retain_original_cache(path, raw, prepare.Deadline())
        self.assertEqual(path.read_bytes(), raw)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)


    def test_observation_uses_the_existing_deadline_origin_without_global_state(self):
        with mock.patch.object(prepare.time, "monotonic", side_effect=[100.0, 100.25, 101.5, 102.0, 103.0]):
            first = prepare.Deadline()
            first.observation.phase("one")
            first.observation.phase("two")
            first.observation.fail(ValueError("OBSERVED_FAILURE"))
            second = prepare.Deadline()
        value = first.observation.snapshot()
        self.assertEqual(value["deadline_started_monotonic"], first.started)
        self.assertEqual(value["origin"], "Deadline.started")
        self.assertEqual(value["phases"], [
            {"name": "one", "status": "completed", "started_seconds": 0.25,
             "ended_seconds": 1.5, "elapsed_seconds": 1.25},
            {"name": "two", "status": "failed", "started_seconds": 1.5,
             "ended_seconds": 2.0, "elapsed_seconds": 0.5},
        ])
        self.assertEqual(value["failure"], {"phase": "two", "at_seconds": 2.0,
                         "type": "ValueError", "message": "OBSERVED_FAILURE"})
        self.assertTrue(all(item is None for item in value["counts"].values()))
        self.assertEqual(second.observation.snapshot()["phases"], [])
        first.observation.counts["attempted_replacements"] = 2
        self.assertIsNone(second.observation.counts["attempted_replacements"])
        with mock.patch.object(prepare.time, "monotonic", return_value=220.0):
            with self.assertRaisesRegex(TimeoutError, "fixed 120 second"):
                first.remaining()

    def test_observation_retains_first_completed_and_second_failed_apply_in_final_report(self):
        # Reuse the original real-write/second-refusal fixture and all its assertions.
        self.test_later_apply_refusal_keeps_all_originals_and_outer_preparation_hold()
        report = json.loads((self.root / "partial-preparation/preparation.json").read_bytes())
        value = report["observation"]
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(value["failure"]["phase"], "cache_apply")
        self.assertEqual(value["failure"]["message"], "SECOND_CACHE_APPLY_REFUSED")
        self.assertEqual(value["counts"], {
            "copied_items_completed": None,
            "mode_restriction_items_completed": 0,
            "planned_timestamp_items": 3,
            "compiler_reported_items": 3,
            "validated_and_backed_up_items": 3,
            "attempted_replacements": 2,
            "completed_apply_items": 1,
            "current_apply_index": 1,
        })
        self.assertTrue(value["incomplete_item_effect_is_not_inferred"])
        self.assertTrue(value["completed_apply_includes_original_equality_and_mapping_update"])
        self.assertFalse(value["qualification_granted"])
        self.assertEqual(value["phases"][-1]["name"], "cache_apply")
        self.assertEqual(value["phases"][-1]["status"], "failed")
        previous = 0.0
        for phase in value["phases"]:
            self.assertGreaterEqual(phase["started_seconds"], previous)
            self.assertGreaterEqual(phase["ended_seconds"], phase["started_seconds"])
            self.assertLessEqual(phase["ended_seconds"], report["elapsed_seconds"])
            self.assertAlmostEqual(phase["elapsed_seconds"],
                                   phase["ended_seconds"] - phase["started_seconds"])
            previous = phase["ended_seconds"]

    def test_observation_does_not_count_changed_cache_before_original_equality_guard(self):
        self.fixture()
        output, deadline = self.output(), prepare.Deadline()
        real_replace = prepare.replace_timestamp_cache
        changed = []
        def wrong_original(path, before, derived, bound_deadline):
            original, after = real_replace(path, before, derived, bound_deadline)
            changed.append((path, original, derived, before, after))
            return original + b"WRONG_ORIGINAL_RECEIPT", after
        with mock.patch.object(prepare.subprocess, "run", side_effect=self.simulate_compiler), \
                mock.patch.object(prepare, "replace_timestamp_cache", side_effect=wrong_original):
            with self.assertRaisesRegex(ValueError, "applied cache original differs"):
                prepare.derive_timestamp_caches(self.selected, self.destination, self.old,
                                                self.new, output, deadline)
        value = deadline.observation.snapshot()
        self.assertEqual(value["failure"]["phase"], "cache_apply")
        self.assertEqual(value["counts"]["attempted_replacements"], 1)
        self.assertEqual(value["counts"]["completed_apply_items"], 0)
        self.assertEqual(value["counts"]["current_apply_index"], 0)
        self.assertEqual(len(changed), 1)
        path, original, derived, before, after = changed[0]
        self.assertNotEqual(original, derived)
        self.assertEqual(path.read_bytes(), derived)
        self.assertEqual(self.new[path.relative_to(self.destination).as_posix()], before)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)
        self.assertFalse((output / "timestamp-cache-derivation.json").exists())
        self.assertTrue(value["incomplete_item_effect_is_not_inferred"])

    def test_observation_pre_replace_failure_does_not_invent_an_attempt(self):
        self.fixture()
        output, deadline = self.output(), prepare.Deadline()
        real_read = prepare.cache_bound_bytes
        before = self.unchanged_caches()
        def fail_in_apply(path, row, bound_deadline, **kwargs):
            if (deadline.observation.active is not None
                    and deadline.observation.active["name"] == "cache_apply"):
                raise TimeoutError("FIXTURE_DEADLINE_AT_APPLY_READ")
            return real_read(path, row, bound_deadline, **kwargs)
        with mock.patch.object(prepare.subprocess, "run", side_effect=self.simulate_compiler), \
                mock.patch.object(prepare, "cache_bound_bytes", side_effect=fail_in_apply), \
                mock.patch.object(prepare, "replace_timestamp_cache") as replace:
            with self.assertRaisesRegex(TimeoutError, "FIXTURE_DEADLINE_AT_APPLY_READ"):
                prepare.derive_timestamp_caches(self.selected, self.destination, self.old,
                                                self.new, output, deadline)
        replace.assert_not_called()
        value = deadline.observation.snapshot()
        self.assertEqual(value["failure"]["phase"], "cache_apply")
        self.assertEqual(value["counts"]["validated_and_backed_up_items"], 3)
        self.assertEqual(value["counts"]["attempted_replacements"], 0)
        self.assertEqual(value["counts"]["completed_apply_items"], 0)
        self.assertEqual(value["counts"]["current_apply_index"], 0)
        self.assertEqual(before, self.unchanged_caches())
        self.assertTrue(value["incomplete_item_effect_is_not_inferred"])

    def test_observation_success_counts_only_fully_guarded_mapping_updates(self):
        self.fixture()
        output, deadline = self.output(), prepare.Deadline()
        with mock.patch.object(prepare.subprocess, "run", side_effect=self.simulate_compiler):
            receipt = prepare.derive_timestamp_caches(self.selected, self.destination, self.old,
                                                      self.new, output, deadline)
        value = deadline.observation.snapshot()
        self.assertIsNone(value["failure"])
        self.assertEqual(value["counts"]["validated_and_backed_up_items"], 3)
        self.assertEqual(value["counts"]["attempted_replacements"], 3)
        self.assertEqual(value["counts"]["completed_apply_items"], len(receipt["files"]))
        self.assertIsNone(value["counts"]["current_apply_index"])
        self.assertIsNone(value["counts"]["copied_items_completed"])
        self.assertTrue(all(row["status"] == "completed" for row in value["phases"]))
        self.assertEqual(value["phases"][-1]["name"], "cache_final_guards_and_receipt")
        self.assertFalse(value["qualification_granted"])
        for row in receipt["files"]:
            self.assertEqual(self.new[row["cache_path"]], row["derived"])
        value["counts"]["completed_apply_items"] = 99
        value["phases"][-1]["name"] = "CALLER_MUTATION"
        actual = deadline.observation.snapshot()
        self.assertEqual(actual["counts"]["completed_apply_items"], 3)
        self.assertEqual(actual["phases"][-1]["name"], "cache_final_guards_and_receipt")

    def test_observation_partial_mode_count_remains_unknown_in_outer_finally(self):
        # The existing independent mode report records one completed restriction.
        # This observer does not reread it or substitute zero for an unknown count.
        self.test_later_mode_failure_keeps_all_bodies_and_outer_preparation_hold()
        report = json.loads((self.root / "partial-mode-preparation/preparation.json").read_bytes())
        value = report["observation"]
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(value["failure"]["phase"], "cache_mode_restriction")
        self.assertEqual(value["failure"]["message"], "SECOND_CACHE_MODE_REFUSED")
        self.assertTrue(all(item is None for item in value["counts"].values()))
        self.assertEqual(value["phases"][-1]["status"], "failed")
        self.assertTrue(value["unknown_counts_are_null"])
        self.assertFalse(value["qualification_granted"])


    def test_staging_scope_reuses_live_descriptor_with_all_fresh_read_checks(self):
        output = self.output()
        parent = prepare.DirectoryBinding(output)
        self.addCleanup(parent.close)
        deadline = prepare.Deadline()
        raw = b"COMPLETE ORIGINAL CACHE BODY MUST BE RETAINED\n"
        path = output / "original.pyc"
        read, writes, synced = os.read, [], []
        def observed_read(fd, size):
            value = read(fd, size)
            writes.append(value)
            return value
        real_sync = os.fsync
        def sync(fd):
            synced.append(fd)
            return real_sync(fd)
        with mock.patch.object(prepare.DirectoryBinding, "__init__", side_effect=AssertionError("unexpected directory reopen")), \
                mock.patch.object(parent, "check", wraps=parent.check) as checks, \
                mock.patch.object(prepare.os, "read", side_effect=observed_read), \
                mock.patch.object(prepare.os, "fsync", side_effect=sync):
            with prepare.retained_cache_parent(deadline, parent):
                retained = prepare.retain_original_cache(path, raw, deadline)
        self.assertEqual(checks.call_count, 4)
        self.assertEqual(b"".join(writes), raw)
        self.assertEqual(len(synced), 1)
        self.assertEqual(path.read_bytes(), raw)
        self.assertEqual(retained["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(retained["identity"], prepare.identity(path.stat()))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)
        self.assertIsNone(deadline._retained_cache_parent)
        self.assertIsNotNone(parent.fd)
        self.assertEqual(prepare.identity(os.fstat(parent.fd)), parent.check())

    def test_staging_scope_refuses_foreign_closed_nested_and_wrong_parent(self):
        first, second = self.output(), self.output()
        parent = prepare.DirectoryBinding(first)
        closed = prepare.DirectoryBinding(second)
        closed.close()
        self.addCleanup(parent.close)
        for selected in (closed, object()):
            with self.subTest(selected=type(selected).__name__):
                with self.assertRaisesRegex(ValueError, "requires a live directory binding"):
                    with prepare.retained_cache_parent(prepare.Deadline(), selected):
                        self.fail("invalid binding entered its scope")
        with self.assertRaisesRegex(ValueError, "active or foreign"):
            with prepare.retained_cache_parent(object(), parent):
                self.fail("foreign deadline entered its scope")
        deadline = prepare.Deadline()
        with prepare.retained_cache_parent(deadline, parent):
            with self.assertRaisesRegex(ValueError, "already active"):
                with prepare.retained_cache_parent(deadline, parent):
                    self.fail("nested binding entered its scope")
            with mock.patch.object(prepare.os, "open") as opened:
                with self.assertRaisesRegex(ValueError, "retained cache parent binding differs"):
                    prepare.retain_original_cache(second / "wrong.pyc", b"UNCHANGED ORIGINAL BYTES", deadline)
                opened.assert_not_called()
            self.assertIs(deadline._retained_cache_parent, parent)
        self.assertIsNone(deadline._retained_cache_parent)
        self.assertIsNotNone(parent.fd)

    def test_staging_scope_rejects_replaced_or_linked_directory_before_create(self):
        for linked in (False, True):
            directory = self.output()
            moved = directory.with_name(directory.name + "-moved")
            parent = prepare.DirectoryBinding(directory)
            self.addCleanup(parent.close)
            directory.rename(moved)
            if linked:
                directory.symlink_to(moved, target_is_directory=True)
            else:
                directory.mkdir(mode=0o700)
            deadline = prepare.Deadline()
            with self.subTest(linked=linked), prepare.retained_cache_parent(deadline, parent), \
                    mock.patch.object(prepare.os, "open") as opened:
                with self.assertRaisesRegex(ValueError, "directory object changed"):
                    prepare.retain_original_cache(directory / "original.pyc", b"EXACT ORIGINAL BODY BYTES", deadline)
                opened.assert_not_called()
            self.assertFalse((moved / "original.pyc").exists())
            self.assertIsNone(deadline._retained_cache_parent)
            self.assertIsNotNone(parent.fd)

    def test_staging_scope_readback_still_refuses_corrupt_bytes_or_replaced_directory(self):
        for changed in ("bytes", "directory"):
            directory = self.output()
            parent = prepare.DirectoryBinding(directory)
            self.addCleanup(parent.close)
            deadline, raw = prepare.Deadline(), b"THE COMPLETE RETAINED ORIGINAL MUST MATCH\n"
            path, moved = directory / "original.pyc", directory.with_name(directory.name + "-moved")
            real_read, changes = os.read, []
            def read(fd, size):
                value = real_read(fd, size)
                if value and not changes:
                    changes.append(changed)
                    if changed == "bytes":
                        return b"!" + value[1:]
                    directory.rename(moved)
                    directory.mkdir(mode=0o700)
                return value
            message = "bytes or file identity changed" if changed == "bytes" else "directory object changed"
            with self.subTest(changed=changed), mock.patch.object(prepare.os, "read", side_effect=read):
                with self.assertRaisesRegex(ValueError, message):
                    with prepare.retained_cache_parent(deadline, parent):
                        prepare.retain_original_cache(path, raw, deadline)
            retained = path if changed == "bytes" else moved / path.name
            self.assertEqual(retained.read_bytes(), raw)
            self.assertEqual(stat.S_IMODE(retained.stat().st_mode), 0o444)
            self.assertEqual(changes, [changed])
            self.assertIsNone(deadline._retained_cache_parent)
            self.assertIsNotNone(parent.fd)

    def test_staging_scope_later_failure_keeps_original_and_releases_only_the_scope(self):
        output, raw = self.output(), b"FIRST ORIGINAL BODY MUST SURVIVE A LATER REFUSAL\n"
        parent = prepare.DirectoryBinding(output)
        self.addCleanup(parent.close)
        deadline = prepare.Deadline()
        path = output / "first.pyc"
        with self.assertRaises(FileExistsError):
            with prepare.retained_cache_parent(deadline, parent):
                first = prepare.retain_original_cache(path, raw, deadline)
                prepare.retain_original_cache(path, b"OTHER ORIGINAL MUST NOT REPLACE IT", deadline)
        self.assertIsNone(deadline._retained_cache_parent)
        self.assertIsNotNone(parent.fd)
        self.assertEqual(path.read_bytes(), raw)
        self.assertEqual(prepare.identity(path.stat()), first["identity"])
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)
        after = prepare.retain_original_cache(output / "after.pyc", raw, deadline)
        self.assertEqual(after["sha256"], first["sha256"])
        self.assertIsNotNone(parent.fd)

    def test_both_backup_loops_use_their_original_outer_bindings_and_no_new_call_arguments(self):
        self.executable_cache_fixture()
        original_source = prepare.inventory(self.source, prepare.Deadline())
        created, retained, staged_reads = [], [], []
        real_init, real_retain, real_read = prepare.DirectoryBinding.__init__, prepare.retain_original_cache, prepare.cache_bound_bytes
        def init(parent, *args, **kwargs):
            real_init(parent, *args, **kwargs)
            created.append(parent)
        def retain(path, raw, deadline):
            parent = deadline._retained_cache_parent
            self.assertIs(type(parent), prepare.DirectoryBinding)
            self.assertEqual(parent.path, path.parent)
            result = real_retain(path, raw, deadline)
            self.assertIsNotNone(parent.fd)
            retained.append((path, parent, raw, result))
            return result
        def read(path, row, deadline, **kwargs):
            result = real_read(path, row, deadline, **kwargs)
            if path.parent.name in ("timestamp-cache-mode-files", "timestamp-cache-files"):
                self.assertEqual(result, path.read_bytes())
                self.assertEqual(hashlib.sha256(result).hexdigest(), row["sha256"])
                staged_reads.append((path, kwargs["parent"]))
            return result
        with mock.patch.object(prepare.DirectoryBinding, "__init__", init), \
                mock.patch.object(prepare, "retain_original_cache", side_effect=retain), \
                mock.patch.object(prepare, "cache_bound_bytes", side_effect=read):
            receipt, _ = self.derive()
        self.assertEqual(receipt["status"], "DERIVED")
        self.assertEqual(len(retained), 6)
        staging_bindings = [parent for parent in created if parent.path.name in
                            ("timestamp-cache-mode-files", "timestamp-cache-files")]
        self.assertEqual(len(staging_bindings), 2)
        self.assertEqual([item[1] for item in retained], [staging_bindings[0]] * 3 + [staging_bindings[1]] * 3)
        self.assertEqual(len(staged_reads), 18)
        self.assertTrue(all(parent.fd is None for parent in created))
        self.assertTrue(all(parent.fd is None for _, parent in staged_reads))
        self.assertEqual(original_source, prepare.inventory(self.source, prepare.Deadline()))
        self.assertEqual(self.new, prepare.inventory(self.destination, prepare.Deadline(), protected=True))

    def test_staging_scope_keeps_the_original_deadline_before_any_byte_write(self):
        output = self.output()
        parent = prepare.DirectoryBinding(output)
        self.addCleanup(parent.close)
        deadline = prepare.Deadline()
        deadline.started -= 121
        path = output / "expired.pyc"
        with mock.patch.object(prepare.os, "write") as written:
            with self.assertRaisesRegex(TimeoutError, "fixed 120 second"):
                with prepare.retained_cache_parent(deadline, parent):
                    prepare.retain_original_cache(path, b"ORIGINAL BYTES MUST NOT BE WRITTEN AFTER TIMEOUT", deadline)
            written.assert_not_called()
        self.assertEqual(path.read_bytes(), b"")
        self.assertIsNone(deadline._retained_cache_parent)
        self.assertIsNotNone(parent.fd)
        self.assertEqual(prepare.BUDGET_SECONDS, 120)

    def test_staging_scopes_are_per_deadline_and_do_not_close_another_owner(self):
        first, second = self.output(), self.output()
        one, two = prepare.DirectoryBinding(first), prepare.DirectoryBinding(second)
        self.addCleanup(one.close)
        self.addCleanup(two.close)
        d1, d2 = prepare.Deadline(), prepare.Deadline()
        with prepare.retained_cache_parent(d1, one):
            with prepare.retained_cache_parent(d2, two):
                prepare.retain_original_cache(first / "one.pyc", b"ONE COMPLETE ORIGINAL BODY", d1)
                prepare.retain_original_cache(second / "two.pyc", b"TWO COMPLETE ORIGINAL BODY", d2)
                self.assertIs(d1._retained_cache_parent, one)
                self.assertIs(d2._retained_cache_parent, two)
            self.assertIs(d1._retained_cache_parent, one)
            self.assertIsNone(d2._retained_cache_parent)
            self.assertIsNotNone(two.fd)
        self.assertIsNone(d1._retained_cache_parent)
        self.assertIsNotNone(one.fd)



    def prefix_scope_files(self, count=3):
        prefix = self.output() / "prefix"
        prefix.mkdir(mode=0o700)
        files = []
        for index in range(count):
            directory = prefix / ("p" + str(index))
            directory.mkdir(mode=0o700)
            path = directory / "subject.bin"
            raw = ("original-" + str(index)).encode()
            path.write_bytes(raw)
            path.chmod(0o444)
            row = {"kind": "file", "identity": prepare.identity(path.stat()),
                   "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
            files.append((path, row, raw))
        return prefix, files

    def test_prefix_scope_evicts_only_idle_bindings_and_never_opens_a_third_live_parent(self):
        prefix, files = self.prefix_scope_files()
        deadline = prepare.Deadline()
        with prepare.prefix_parent_bindings(prefix, deadline) as scope:
            first = scope.acquire(files[0][0].parent)
            second = scope.acquire(files[1][0].parent)
            with self.assertRaisesRegex(ValueError, "still borrowed"):
                scope.acquire(files[2][0].parent)
            self.assertEqual(len(scope.entries), 2)
            scope.release(first)
            third = scope.acquire(files[2][0].parent)
            self.assertIsNone(first.fd)
            self.assertIsNotNone(second.fd)
            self.assertEqual(len(scope.entries), 2)
            scope.release(second)
            scope.release(third)
        self.assertTrue(scope.closed)
        self.assertFalse(scope.entries)
        self.assertIsNone(second.fd)
        self.assertIsNone(third.fd)
        self.assertIsNone(deadline._prefix_parent_bindings)

    def test_prefix_scope_rejects_replaced_parent_before_a_repeated_read(self):
        prefix, files = self.prefix_scope_files(1)
        path, row, raw = files[0]
        deadline = prepare.Deadline()
        with prepare.prefix_parent_bindings(prefix, deadline):
            self.assertEqual(prepare.cache_bound_bytes(path, row, deadline), raw)
            original = path.parent
            renamed = prefix / "retained-original"
            original.rename(renamed)
            original.mkdir(mode=0o700)
            replacement = original / path.name
            replacement.write_bytes(raw)
            replacement.chmod(0o444)
            with self.assertRaisesRegex(ValueError, "directory object changed"):
                prepare.cache_bound_bytes(path, row, deadline)
        self.assertEqual((renamed / path.name).read_bytes(), raw)

    def test_prefix_scope_rejects_symlinked_parent_before_a_repeated_read(self):
        prefix, files = self.prefix_scope_files(1)
        path, row, raw = files[0]
        deadline = prepare.Deadline()
        with prepare.prefix_parent_bindings(prefix, deadline):
            self.assertEqual(prepare.cache_bound_bytes(path, row, deadline), raw)
            original = path.parent
            retained = prefix / "retained-original"
            original.rename(retained)
            original.symlink_to(retained, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "directory object changed"):
                prepare.cache_bound_bytes(path, row, deadline)

    def test_prefix_scope_detects_parent_replacement_during_the_actual_read(self):
        prefix, files = self.prefix_scope_files(1)
        path, row, raw = files[0]
        deadline = prepare.Deadline()
        original_read = os.read
        changed = []
        def read(fd, size):
            data = original_read(fd, size)
            if data and not changed:
                changed.append(True)
                path.parent.rename(prefix / "retained-original")
                path.parent.mkdir(mode=0o700)
            return data
        with prepare.prefix_parent_bindings(prefix, deadline):
            with mock.patch.object(os, "read", read):
                with self.assertRaisesRegex(ValueError, "directory object changed"):
                    prepare.cache_bound_bytes(path, row, deadline)
        self.assertEqual((prefix / "retained-original" / path.name).read_bytes(), raw)

    def test_prefix_scope_never_reuses_file_bytes_or_file_identity(self):
        prefix, files = self.prefix_scope_files(1)
        path, row, raw = files[0]
        deadline = prepare.Deadline()
        with prepare.prefix_parent_bindings(prefix, deadline):
            self.assertEqual(prepare.cache_bound_bytes(path, row, deadline), raw)
            path.chmod(0o644)
            path.write_bytes(b"changed bytes")
            path.chmod(0o444)
            with self.assertRaisesRegex(ValueError, "changed before open"):
                prepare.cache_bound_bytes(path, row, deadline)
            current = {"kind": "file", "identity": prepare.identity(path.stat()),
                       "bytes": 13, "sha256": hashlib.sha256(b"changed bytes").hexdigest()}
            self.assertEqual(prepare.cache_bound_bytes(path, current, deadline), b"changed bytes")
            wrong = copy.deepcopy(current)
            wrong["sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "bytes or file identity changed"):
                prepare.cache_bound_bytes(path, wrong, deadline)

    def test_prefix_scope_rejects_foreign_nested_closed_and_outside_scope_without_fallback(self):
        prefix, files = self.prefix_scope_files()
        path, row, _ = files[0]
        deadline, foreign = prepare.Deadline(), prepare.Deadline()
        with prepare.prefix_parent_bindings(prefix, deadline) as scope:
            with self.assertRaisesRegex(ValueError, "already active"):
                with prepare.prefix_parent_bindings(prefix, deadline):
                    pass
            foreign._prefix_parent_bindings = scope
            with self.assertRaisesRegex(ValueError, "different scope or deadline"):
                prepare.cache_bound_bytes(path, row, foreign)
            del foreign._prefix_parent_bindings
            with self.assertRaisesRegex(ValueError, "outside"):
                scope.acquire(prefix.parent)
        deadline._prefix_parent_bindings = scope
        try:
            with self.assertRaisesRegex(ValueError, "outside its active scope"):
                prepare.cache_bound_bytes(path, row, deadline)
        finally:
            deadline._prefix_parent_bindings = None

    def test_prefix_scope_keeps_original_deadline_and_closes_only_owned_descriptors_on_failure(self):
        prefix, files = self.prefix_scope_files(2)
        path, row, raw = files[0]
        deadline = prepare.Deadline()
        external = prepare.DirectoryBinding(files[1][0].parent)
        held = []
        try:
            with self.assertRaisesRegex(TimeoutError, "120 second"):
                with prepare.prefix_parent_bindings(prefix, deadline) as scope:
                    self.assertEqual(prepare.cache_bound_bytes(path, row, deadline), raw)
                    held.extend(parent for parent, _ in scope.entries.values())
                    deadline.started -= prepare.BUDGET_SECONDS + 1
                    prepare.cache_bound_bytes(path, row, deadline)
            self.assertIsNone(deadline._prefix_parent_bindings)
            self.assertTrue(all(parent.fd is None for parent in held))
            self.assertIsNotNone(external.fd)
            external.check()
            self.assertEqual(path.read_bytes(), raw)
        finally:
            external.close()

    def test_prefix_scope_rejects_parent_permission_drift_without_closing_external_owner(self):
        prefix, files = self.prefix_scope_files(1)
        path, row, raw = files[0]
        deadline = prepare.Deadline()
        with prepare.prefix_parent_bindings(prefix, deadline):
            self.assertEqual(prepare.cache_bound_bytes(path, row, deadline), raw)
            path.parent.chmod(0o722)
            try:
                with self.assertRaisesRegex(ValueError, "protected"):
                    prepare.cache_bound_bytes(path, row, deadline)
            finally:
                path.parent.chmod(0o700)

    def test_prefix_scope_releases_file_lease_when_leaf_open_fails(self):
        prefix, files = self.prefix_scope_files(1)
        path, row, _ = files[0]
        deadline = prepare.Deadline()
        original_open = os.open
        def fail(selected, flags, *args, **kwargs):
            if selected == path.name and kwargs.get("dir_fd") is not None:
                raise OSError("fixture leaf open refusal")
            return original_open(selected, flags, *args, **kwargs)
        with prepare.prefix_parent_bindings(prefix, deadline) as scope:
            with mock.patch.object(os, "open", fail):
                with self.assertRaisesRegex(OSError, "leaf open refusal"):
                    prepare.cache_bound_bytes(path, row, deadline)
            self.assertTrue(all(leases == 0 for _, leases in scope.entries.values()))
            parents = [parent for parent, _ in scope.entries.values()]
        self.assertTrue(all(parent.fd is None for parent in parents))

    def test_all_six_cache_loops_bind_only_two_parents_and_keep_original_staging_calls(self):
        self.executable_cache_fixture()
        created, peaks, retained = [], [], []
        original_init, original_acquire = prepare.PrefixParentBindings.__init__, prepare.PrefixParentBindings.acquire
        original_retain = prepare.retain_original_cache
        def init(scope, prefix, deadline):
            original_init(scope, prefix, deadline)
            created.append(scope)
        def acquire(scope, path):
            result = original_acquire(scope, path)
            peaks.append(len(scope.entries))
            self.assertLessEqual(len(scope.entries), 2)
            return result
        def retain(path, raw, deadline):
            value = original_retain(path, raw, deadline)
            retained.append((path, raw, value))
            return value
        with mock.patch.object(prepare.PrefixParentBindings, "__init__", init), \
                mock.patch.object(prepare.PrefixParentBindings, "acquire", acquire), \
                mock.patch.object(prepare, "retain_original_cache", side_effect=retain):
            receipt, output = self.derive()
        self.assertEqual(receipt["status"], "DERIVED")
        self.assertEqual(len(created), 6)
        self.assertEqual(len(retained), 6)
        self.assertEqual(max(peaks), 2)
        self.assertTrue(all(scope.closed and not scope.entries for scope in created))
        self.assertEqual({scope.prefix for scope in created}, {self.destination})
        for path, raw, saved in retained:
            self.assertEqual(path.read_bytes(), raw)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), saved["sha256"])
        self.assertEqual(len(list((output / "timestamp-cache-files").glob("*.original.pyc"))), 3)
        self.assertEqual(self.new, prepare.inventory(self.destination, prepare.Deadline(), protected=True))

    def test_new_phase_uses_new_binding_and_scope_close_refuses_an_unreturned_lease(self):
        prefix, files = self.prefix_scope_files(1)
        path, row, raw = files[0]
        deadline = prepare.Deadline()
        with prepare.prefix_parent_bindings(prefix, deadline) as first:
            self.assertEqual(prepare.cache_bound_bytes(path, row, deadline), raw)
            original = next(iter(first.entries.values()))[0]
        with prepare.prefix_parent_bindings(prefix, deadline) as second:
            self.assertEqual(prepare.cache_bound_bytes(path, row, deadline), raw)
            current = next(iter(second.entries.values()))[0]
            self.assertIsNot(original, current)
        with self.assertRaisesRegex(ValueError, "active lease"):
            with prepare.prefix_parent_bindings(prefix, deadline) as third:
                unreturned = third.acquire(path.parent)
        self.assertIsNone(unreturned.fd)
        self.assertIsNone(deadline._prefix_parent_bindings)
        self.assertTrue(third.closed)
        self.assertFalse(third.entries)

    def test_prefix_scope_reuses_two_parents_without_skipping_any_file_guard(self):
        prefix, files = self.prefix_scope_files(2)
        def measure(scoped):
            counts = dict(constructors=0, checks=0, file_opens=0, reads=0,
                          read_bytes=0, hashes=0, file_fstats=0, file_named_stats=0)
            flags = {}
            original_init, original_check = prepare.DirectoryBinding.__init__, prepare.DirectoryBinding.check
            original_open, original_read, original_fstat = os.open, os.read, os.fstat
            original_stat, original_close, original_hash = os.stat, os.close, hashlib.sha256
            def init(parent, *args, **kwargs):
                counts["constructors"] += 1
                original_init(parent, *args, **kwargs)
            def check(parent):
                counts["checks"] += 1
                return original_check(parent)
            def opened(path, mode, *args, **kwargs):
                fd = original_open(path, mode, *args, **kwargs)
                flags[fd] = not bool(mode & os.O_DIRECTORY)
                counts["file_opens"] += int(flags[fd])
                return fd
            def read(fd, size):
                raw = original_read(fd, size)
                counts["reads"] += 1
                counts["read_bytes"] += len(raw)
                return raw
            def fstat(fd):
                counts["file_fstats"] += int(flags.get(fd, False))
                return original_fstat(fd)
            def named(path, *args, **kwargs):
                counts["file_named_stats"] += int(kwargs.get("dir_fd") is not None)
                return original_stat(path, *args, **kwargs)
            def close(fd):
                flags.pop(fd, None)
                return original_close(fd)
            def digest(raw=b"", *args, **kwargs):
                counts["hashes"] += 1
                return original_hash(raw, *args, **kwargs)
            deadline = prepare.Deadline()
            with mock.patch.object(prepare.DirectoryBinding, "__init__", init), \
                    mock.patch.object(prepare.DirectoryBinding, "check", check), \
                    mock.patch.object(os, "open", opened), mock.patch.object(os, "read", read), \
                    mock.patch.object(os, "fstat", fstat), mock.patch.object(os, "stat", named), \
                    mock.patch.object(os, "close", close), mock.patch.object(hashlib, "sha256", digest):
                if scoped:
                    with prepare.prefix_parent_bindings(prefix, deadline) as scope:
                        values = [prepare.cache_bound_bytes(path, row, deadline)
                                  for _ in range(3) for path, row, _ in files]
                        self.assertEqual(len(scope.entries), 2)
                        self.assertTrue(all(parent.fd is not None and leases == 0
                                            for parent, leases in scope.entries.values()))
                else:
                    values = [prepare.cache_bound_bytes(path, row, deadline)
                              for _ in range(3) for path, row, _ in files]
            self.assertFalse(flags)
            return counts, values
        plain, before = measure(False)
        scoped, after = measure(True)
        self.assertEqual(before, after)
        self.assertEqual(after, [raw for _ in range(3) for _, _, raw in files])
        self.assertEqual((plain.pop("constructors"), scoped.pop("constructors")), (6, 2))
        self.assertEqual(plain, scoped)
        self.assertEqual(scoped, dict(checks=12, file_opens=6, reads=12,
            read_bytes=sum(len(raw) for _, _, raw in files) * 3, hashes=6,
            file_fstats=12, file_named_stats=6))


    def test_borrowed_leaf_rewinds_full_reads_without_reopen_or_close(self):
        self.fixture()
        path = self.caches[0]
        row = self.new[path.relative_to(self.destination).as_posix()]
        parent = prepare.DirectoryBinding(path.parent)
        self.addCleanup(parent.close)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                     dir_fd=parent.fd)
        self.addCleanup(os.close, fd)
        os.lseek(fd, 7, os.SEEK_SET)
        original_read, chunks = os.read, []
        def read(selected, count):
            raw = original_read(selected, count)
            self.assertEqual(selected, fd)
            chunks.append(raw)
            return raw
        with mock.patch.object(os, "open", wraps=os.open) as opened, \
                mock.patch.object(os, "read", side_effect=read), \
                mock.patch.object(parent, "check", wraps=parent.check) as checked:
            one = prepare.cache_bound_bytes(path, row, prepare.Deadline(), parent=parent, file_fd=fd)
            two, seconds = prepare.cache_bound_bytes(path, row, prepare.Deadline(),
                parent=parent, file_fd=fd, with_timestamp=True)
            opened.assert_not_called()
            self.assertEqual(checked.call_count, 4)
        self.assertEqual(one, two)
        self.assertEqual(one, path.read_bytes())
        self.assertEqual(b"".join(chunks), one + one)
        self.assertEqual(seconds, int(path.stat().st_mtime))
        self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), len(one))
        self.assertEqual(prepare.identity(os.fstat(fd)), row["identity"])
        self.assertIsNotNone(parent.fd)

    def test_borrowed_leaf_rejects_invalid_foreign_closed_or_unowned_descriptor(self):
        self.fixture()
        path = self.caches[0]
        row = self.new[path.relative_to(self.destination).as_posix()]
        parent = prepare.DirectoryBinding(path.parent)
        self.addCleanup(parent.close)
        foreign = self.root / "foreign-cache.pyc"
        foreign.write_bytes(path.read_bytes())
        foreign.chmod(0o444)
        other = os.open(foreign, os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, other)
        closed = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        os.close(closed)
        cases = ((False, parent, ValueError), (-1, parent, ValueError),
                 (object(), parent, ValueError), (other, None, ValueError),
                 (other, parent, ValueError), (closed, parent, OSError))
        for selected, directory, error in cases:
            with self.subTest(selected_type=type(selected).__name__, parent=directory is not None), \
                    mock.patch.object(os, "read") as read, mock.patch.object(os, "open") as opened:
                with self.assertRaises(error):
                    prepare.cache_bound_bytes(path, row, prepare.Deadline(), parent=directory, file_fd=selected)
                read.assert_not_called()
                opened.assert_not_called()
        self.assertEqual(os.fstat(other).st_ino, foreign.stat().st_ino)
        self.assertIsNotNone(parent.fd)

    def test_borrowed_leaf_rejects_inheritable_and_nonregular_descriptors_before_read(self):
        self.fixture()
        path = self.caches[0]
        row = self.new[path.relative_to(self.destination).as_posix()]
        parent = prepare.DirectoryBinding(path.parent)
        self.addCleanup(parent.close)
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, fd)
        os.set_inheritable(fd, True)
        try:
            with mock.patch.object(os, "read") as read:
                with self.assertRaisesRegex(ValueError, "borrowed cache file path or descriptor"):
                    prepare.cache_bound_bytes(path, row, prepare.Deadline(), parent=parent, file_fd=fd)
                read.assert_not_called()
        finally:
            os.set_inheritable(fd, False)
        pipe_in, pipe_out = os.pipe()
        self.addCleanup(os.close, pipe_in)
        self.addCleanup(os.close, pipe_out)
        os.fchmod(pipe_in, 0o444)
        fake = {"kind": "file", "identity": prepare.identity(os.fstat(pipe_in)),
                "bytes": 0, "sha256": hashlib.sha256(b"").hexdigest()}
        with mock.patch.object(os, "read") as read:
            with self.assertRaisesRegex(ValueError, "borrowed cache file path or descriptor"):
                prepare.cache_bound_bytes(path, fake, prepare.Deadline(), parent=parent, file_fd=pipe_in)
            read.assert_not_called()
        self.assertTrue(stat.S_ISFIFO(os.fstat(pipe_in).st_mode))

    def test_borrowed_leaf_rejects_replaced_or_symlink_name_even_when_fd_identity_matches(self):
        for symlink in (False, True):
            with self.subTest(symlink=symlink):
                directory = self.root / ("bound-name-" + str(symlink))
                directory.mkdir(mode=0o700)
                path = directory / "cache.pyc"
                body = b"BOUND ORIGINAL FILE BODY\n"
                path.write_bytes(body)
                path.chmod(0o444)
                directory.chmod(0o500)
                parent = prepare.DirectoryBinding(directory)
                self.addCleanup(parent.close)
                fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
                self.addCleanup(os.close, fd)
                directory.chmod(0o700)
                moved = directory / "old-cache.pyc"
                path.rename(moved)
                if symlink:
                    path.symlink_to(moved.name)
                else:
                    path.write_bytes(body)
                    path.chmod(0o444)
                directory.chmod(0o500)
                row = {"kind": "file", "identity": prepare.identity(os.fstat(fd)),
                       "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
                with mock.patch.object(os, "read") as read:
                    with self.assertRaisesRegex(ValueError, "borrowed cache file path or descriptor"):
                        prepare.cache_bound_bytes(path, row, prepare.Deadline(), parent=parent, file_fd=fd)
                    read.assert_not_called()
                self.assertEqual(os.fstat(fd).st_ino, moved.stat().st_ino)

    def test_borrowed_leaf_preserves_full_hash_and_post_read_parent_rejection(self):
        self.fixture()
        path = self.caches[0]
        row = self.new[path.relative_to(self.destination).as_posix()]
        parent = prepare.DirectoryBinding(path.parent)
        self.addCleanup(parent.close)
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, fd)
        wrong = copy.deepcopy(row)
        wrong["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "cache input bytes or file identity changed"):
            prepare.cache_bound_bytes(path, wrong, prepare.Deadline(), parent=parent, file_fd=fd)
        original_read, replaced = os.read, []
        def read(selected, count):
            raw = original_read(selected, count)
            if raw and not replaced:
                path.parent.parent.chmod(0o700)
                path.parent.rename(path.parent.with_name("moved-held-parent"))
                path.parent.mkdir(mode=0o500)
                replaced.append(True)
            return raw
        with mock.patch.object(os, "read", side_effect=read):
            with self.assertRaisesRegex(ValueError, "directory object changed"):
                prepare.cache_bound_bytes(path, row, prepare.Deadline(), parent=parent, file_fd=fd)
        self.assertEqual(replaced, [True])
        self.assertEqual(os.fstat(fd).st_ino, row["identity"]["st_ino"])

    def test_borrowed_leaf_retains_expired_deadline_and_caller_ownership(self):
        self.fixture()
        path = self.caches[0]
        row = self.new[path.relative_to(self.destination).as_posix()]
        parent = prepare.DirectoryBinding(path.parent)
        self.addCleanup(parent.close)
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, fd)
        deadline = prepare.Deadline()
        deadline.started -= 121
        with mock.patch.object(os, "read") as read:
            with self.assertRaises(TimeoutError):
                prepare.cache_bound_bytes(path, row, deadline, parent=parent, file_fd=fd)
            read.assert_not_called()
        self.assertEqual(os.fstat(fd).st_ino, row["identity"]["st_ino"])
        self.assertIsNotNone(parent.fd)

    def test_borrowed_leaf_mode_readback_failure_keeps_hold_and_closes_owner_fd(self):
        self.executable_cache_fixture()
        output = self.output()
        original_read, failed = prepare.cache_bound_bytes, []
        def refuse(path, row, deadline, **kwargs):
            if kwargs.get("file_fd") is not None and path in self.caches:
                failed.append(kwargs["file_fd"])
                raise OSError("BORROWED_MODE_READBACK_UNKNOWN")
            return original_read(path, row, deadline, **kwargs)
        with mock.patch.object(prepare, "cache_bound_bytes", side_effect=refuse), \
                mock.patch.object(prepare.subprocess, "run") as child:
            with self.assertRaisesRegex(OSError, "BORROWED_MODE_READBACK_UNKNOWN"):
                prepare.derive_timestamp_caches(self.selected, self.destination, self.old, self.new,
                    output, prepare.Deadline())
            child.assert_not_called()
        self.assertEqual(len(failed), 1)
        with self.assertRaises(OSError):
            os.fstat(failed[0])
        partial = json.loads((output / "timestamp-cache-mode-derivation.json").read_bytes())
        self.assertEqual(partial["status"], "HOLD")
        self.assertEqual(partial["files"], [])
        self.assertEqual(len(partial["originals"]), 3)
        self.assertEqual(sorted(stat.S_IMODE(p.stat().st_mode) for p in self.caches), [0o444, 0o555, 0o555])

    def test_borrowed_leaf_retention_readback_failure_keeps_original_and_closes_owner_fd(self):
        output = self.output() / "original.pyc"
        body = b"ALL ORIGINAL BYTES SURVIVE REFUSAL\n"
        original_read, held = prepare.cache_bound_bytes, []
        def refuse(path, row, deadline, **kwargs):
            self.assertEqual(path, output)
            self.assertIsNotNone(kwargs.get("file_fd"))
            self.assertEqual(stat.S_IMODE(os.fstat(kwargs["file_fd"]).st_mode), 0o444)
            held.append(kwargs["file_fd"])
            self.assertEqual(original_read(path, row, deadline, **kwargs), body)
            raise OSError("ORIGINAL_READBACK_UNKNOWN")
        with mock.patch.object(prepare, "cache_bound_bytes", side_effect=refuse):
            with self.assertRaisesRegex(OSError, "ORIGINAL_READBACK_UNKNOWN"):
                prepare.retain_original_cache(output, body, prepare.Deadline())
        self.assertEqual(len(held), 1)
        with self.assertRaises(OSError):
            os.fstat(held[0])
        self.assertEqual(output.read_bytes(), body)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o444)

    def test_borrowed_leaf_avoids_only_reopens_and_keeps_all_read_hash_sync_guards(self):
        def measure(borrowed):
            directory = self.root / ("leaf-counts-" + str(borrowed))
            directory.mkdir(mode=0o700)
            path = directory / "cache.pyc"
            body = b"WHOLE CACHE BODY MUST ALWAYS BE READ\n"
            path.write_bytes(body)
            path.chmod(0o555)
            before = {"kind": "file", "identity": prepare.identity(path.stat()),
                      "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
            directory.chmod(0o500)
            output_dir = self.root / ("leaf-output-" + str(borrowed))
            output_dir.mkdir(mode=0o700)
            output = output_dir / "original.pyc"
            counts = dict(opens=0, reads=0, read_bytes=0, hashes=0, syncs=0, fstats=0, named=0, parents=0)
            fds = set()
            actual_open, actual_close, actual_read = os.open, os.close, os.read
            actual_stat, actual_fstat, actual_sync = os.stat, os.fstat, os.fsync
            actual_hash, actual_parent, actual_bound = hashlib.sha256, prepare.DirectoryBinding.check, prepare.cache_bound_bytes
            def opened(name, flags, *args, **kwargs):
                fd = actual_open(name, flags, *args, **kwargs)
                if not flags & os.O_DIRECTORY:
                    fds.add(fd)
                    counts["opens"] += 1
                return fd
            def closed(fd):
                fds.discard(fd)
                return actual_close(fd)
            def read(fd, size):
                raw = actual_read(fd, size)
                counts["reads"] += 1
                counts["read_bytes"] += len(raw)
                return raw
            def fstat(fd):
                counts["fstats"] += int(fd in fds)
                return actual_fstat(fd)
            def named(name, *args, **kwargs):
                counts["named"] += int(kwargs.get("dir_fd") is not None)
                return actual_stat(name, *args, **kwargs)
            def sync(fd):
                counts["syncs"] += 1
                return actual_sync(fd)
            def digest(raw=b"", *args, **kwargs):
                counts["hashes"] += 1
                return actual_hash(raw, *args, **kwargs)
            def parent(binding):
                counts["parents"] += 1
                return actual_parent(binding)
            def bound(selected, row, deadline, **kwargs):
                if not borrowed:
                    kwargs.pop("file_fd", None)
                return actual_bound(selected, row, deadline, **kwargs)
            with mock.patch.object(os, "open", side_effect=opened), mock.patch.object(os, "close", side_effect=closed), \
                    mock.patch.object(os, "read", side_effect=read), mock.patch.object(os, "stat", side_effect=named), \
                    mock.patch.object(os, "fstat", side_effect=fstat), mock.patch.object(os, "fsync", side_effect=sync), \
                    mock.patch.object(hashlib, "sha256", side_effect=digest), \
                    mock.patch.object(prepare.DirectoryBinding, "check", parent), \
                    mock.patch.object(prepare, "cache_bound_bytes", side_effect=bound):
                narrowed = prepare.restrict_cache_mode(path, before, prepare.Deadline())
                saved, changed = prepare.replace_timestamp_cache(path, narrowed, body + b"NEW", prepare.Deadline())
                retained = prepare.retain_original_cache(output, saved, prepare.Deadline())
            self.assertFalse(fds)
            self.assertEqual(path.read_bytes(), body + b"NEW")
            self.assertEqual(output.read_bytes(), body)
            self.assertEqual(retained["sha256"], hashlib.sha256(body).hexdigest())
            self.assertEqual(stat.S_IMODE(changed["identity"]["st_mode"]), 0o444)
            return counts
        plain, borrowed = measure(False), measure(True)
        self.assertEqual((plain.pop("opens"), borrowed.pop("opens")), (9, 6))
        self.assertEqual(borrowed.pop("named"), plain.pop("named") + 3)
        self.assertEqual(plain, borrowed)
        self.assertEqual(borrowed["reads"], 10)
        self.assertEqual(borrowed["syncs"], 3)
        self.assertEqual(borrowed["hashes"], 7)


class ModeLeafScopeControls(PrefixFixture, unittest.TestCase):
    """Tiny inert file controls for a phase-owned leaf; no child is launched."""

    def mode_file(self, label="mode"):
        prefix = self.root / label
        prefix.mkdir(mode=0o700)
        path = prefix / "cache.pyc"
        body = b"COMPLETE INERT CACHE BODY; NEVER IMPORTED\n"
        path.write_bytes(body)
        path.chmod(0o555)
        row = {"kind": "file", "identity": prepare.identity(path.stat()),
               "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
        prefix.chmod(0o500)
        return prefix, path, row, body

    def mode_inputs(self, label):
        source, private = self.root / (label + "-source"), self.root / (label + "-private")
        source.mkdir(mode=0o700)
        subject = source / "subject.py"
        subject.write_bytes(b"# Inert source bytes, never executed.\n")
        caches = source / "__pycache__"
        caches.mkdir(mode=0o700)
        body = importlib.util.MAGIC_NUMBER + struct.pack("<III", 0, 1, subject.stat().st_size) + b"INERT BODY"
        for tail in ("", ".opt-1", ".opt-2"):
            path = caches / ("subject." + sys.implementation.cache_tag + tail + ".pyc")
            path.write_bytes(body)
            path.chmod(0o555)
        old, new = prepare.copy_prefix(source, private, prepare.Deadline())
        output = self.root / (label + "-evidence")
        output.mkdir(mode=0o700)
        return source, private, old, new, output

    def test_phase_scope_removes_one_open_close_per_item_without_fewer_reads_or_syncs(self):
        def measure(enabled, label):
            source, prefix, old, new, output = self.mode_inputs(label)
            counts = {name: 0 for name in ("opens", "closes", "reads", "read_bytes", "hashes",
                "syncs", "fstats", "named", "parents", "bound_reads")}
            fds, owned = set(), []
            real_open, real_close, real_read = os.open, os.close, os.read
            real_fstat, real_stat, real_sync = os.fstat, os.stat, os.fsync
            real_hash, real_parent = hashlib.sha256, prepare.DirectoryBinding.check
            real_bound, real_scope = prepare.cache_bound_bytes, prepare.owned_mode_cache_file

            def opened(name, flags, *args, **kwargs):
                fd = real_open(name, flags, *args, **kwargs)
                if not flags & os.O_DIRECTORY and os.fspath(name).endswith((".py", ".pyc")):
                    fds.add(fd)
                    counts["opens"] += 1
                return fd

            def closed(fd):
                if fd in fds:
                    counts["closes"] += 1
                    fds.remove(fd)
                return real_close(fd)

            def read(fd, size):
                raw = real_read(fd, size)
                if fd in fds:
                    counts["reads"] += 1
                    counts["read_bytes"] += len(raw)
                return raw

            def fstat(fd):
                counts["fstats"] += int(fd in fds)
                return real_fstat(fd)

            def named(name, *args, **kwargs):
                counts["named"] += int(kwargs.get("dir_fd") is not None)
                return real_stat(name, *args, **kwargs)

            def sync(fd):
                counts["syncs"] += int(fd in fds)
                return real_sync(fd)

            def digest(raw=b"", *args, **kwargs):
                counts["hashes"] += 1
                return real_hash(raw, *args, **kwargs)

            def parent(binding):
                counts["parents"] += 1
                return real_parent(binding)

            def bound(path, row, deadline, **kwargs):
                result = real_bound(path, row, deadline, **kwargs)
                counts["bound_reads"] += 1
                leaf = getattr(deadline, "_mode_cache_file_owner", None)
                if leaf is not None:
                    owned.append((leaf, leaf.fd, kwargs.get("file_fd"), result))
                return result

            selected_scope = real_scope if enabled else lambda *args: prepare.nullcontext(None)
            with mock.patch.object(os, "open", side_effect=opened), mock.patch.object(os, "close", side_effect=closed), \
                    mock.patch.object(os, "read", side_effect=read), mock.patch.object(os, "fstat", side_effect=fstat), \
                    mock.patch.object(os, "stat", side_effect=named), mock.patch.object(os, "fsync", side_effect=sync), \
                    mock.patch.object(hashlib, "sha256", side_effect=digest), \
                    mock.patch.object(prepare.DirectoryBinding, "check", parent), \
                    mock.patch.object(prepare, "cache_bound_bytes", side_effect=bound), \
                    mock.patch.object(prepare, "owned_mode_cache_file", side_effect=selected_scope), \
                    mock.patch.object(prepare.subprocess, "run") as child:
                result = prepare.restrict_timestamp_cache_modes(prefix, old, new, output, prepare.Deadline())
                child.assert_not_called()
            self.assertEqual(result["status"], "RESTRICTED_TO_NONEXECUTABLE_DATA")
            self.assertEqual(len(result["files"]), 3)
            self.assertFalse(fds)
            self.assertEqual(old, prepare.inventory(source, prepare.Deadline()))
            self.assertEqual(new, prepare.inventory(prefix, prepare.Deadline(), protected=True))
            if enabled:
                self.assertEqual(len(owned), 6)
                for first, last in zip(owned[::2], owned[1::2]):
                    self.assertIs(first[0], last[0])
                    self.assertEqual(first[1], last[1])
                    self.assertIsNone(first[2])
                    self.assertEqual(last[2], first[1])
                    self.assertEqual(first[3], last[3])
                    self.assertTrue(first[0].closed)
                    self.assertIsNone(first[0].fd)
            else:
                self.assertEqual(owned, [])
            return counts

        legacy, scoped = measure(False, "legacy"), measure(True, "scoped")
        self.assertEqual((legacy.pop("opens"), scoped.pop("opens")), (27, 24))
        self.assertEqual((legacy.pop("closes"), scoped.pop("closes")), (27, 24))
        self.assertEqual(legacy, scoped)
        self.assertEqual(scoped["bound_reads"], 27)
        self.assertEqual(scoped["syncs"], 6)

    def test_invalid_row_is_refused_before_first_leaf_open_in_the_new_scope(self):
        prefix, path, row, body = self.mode_file()
        invalid = {**row, "foreign": "not admitted"}
        opened, real_open = [], os.open
        def observe(name, flags, *args, **kwargs):
            if not flags & os.O_DIRECTORY:
                opened.append(name)
            return real_open(name, flags, *args, **kwargs)
        deadline = prepare.Deadline()
        with prepare.prefix_parent_bindings(prefix, deadline), \
                mock.patch.object(os, "open", side_effect=observe), mock.patch.object(os, "fchmod") as chmod:
            with self.assertRaisesRegex(ValueError, "cache input must be an owned protected bounded regular file"):
                prepare.restrict_cache_mode(path, invalid, deadline)
            chmod.assert_not_called()
            self.assertIsNone(getattr(deadline, "_mode_cache_file_owner", None))
        self.assertEqual(opened, [])
        self.assertEqual(path.read_bytes(), body)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o555)

    def test_first_hash_refusal_closes_the_owned_leaf_without_any_mode_write(self):
        prefix, path, row, body = self.mode_file()
        invalid = {**row, "sha256": "0" * 64}
        fds, closed, real_open, real_close = [], [], os.open, os.close
        def opened(name, flags, *args, **kwargs):
            fd = real_open(name, flags, *args, **kwargs)
            if not flags & os.O_DIRECTORY:
                fds.append(fd)
            return fd
        def close(fd):
            closed.append(fd)
            return real_close(fd)
        deadline = prepare.Deadline()
        with prepare.prefix_parent_bindings(prefix, deadline), \
                mock.patch.object(os, "open", side_effect=opened), \
                mock.patch.object(os, "close", side_effect=close), mock.patch.object(os, "fchmod") as chmod:
            with self.assertRaisesRegex(ValueError, "cache input bytes or file identity changed"):
                prepare.restrict_cache_mode(path, invalid, deadline)
            chmod.assert_not_called()
            self.assertIsNone(getattr(deadline, "_mode_cache_file_owner", None))
        self.assertEqual(len(fds), 1)
        self.assertEqual(closed.count(fds[0]), 1)
        with self.assertRaises(OSError):
            os.fstat(fds[0])
        self.assertEqual(path.read_bytes(), body)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o555)

    def test_fstat_and_hash_exceptions_after_adopt_close_once_before_wrapper_return(self):
        for stage in ("fstat", "hash"):
            with self.subTest(stage=stage):
                prefix, path, row, body = self.mode_file(stage)
                deadline, held, closed = prepare.Deadline(), [], []
                real_fstat, real_hash, real_close = os.fstat, hashlib.sha256, os.close
                def failed_fd():
                    owner = getattr(deadline, "_mode_cache_file_owner", None)
                    if owner is not None and owner.fd is not None:
                        held.append((owner, owner.fd))
                        raise OSError("OWNED_INITIAL_" + stage.upper())
                def fstat(fd):
                    owner = getattr(deadline, "_mode_cache_file_owner", None)
                    if stage == "fstat" and owner is not None and owner.fd == fd:
                        failed_fd()
                    return real_fstat(fd)
                def digest(raw=b"", *args, **kwargs):
                    if stage == "hash":
                        failed_fd()
                    return real_hash(raw, *args, **kwargs)
                def close(fd):
                    closed.append(fd)
                    return real_close(fd)
                with prepare.prefix_parent_bindings(prefix, deadline), \
                        mock.patch.object(os, "fstat", side_effect=fstat), \
                        mock.patch.object(hashlib, "sha256", side_effect=digest), \
                        mock.patch.object(os, "close", side_effect=close), mock.patch.object(os, "fchmod") as chmod:
                    with self.assertRaisesRegex(OSError, "OWNED_INITIAL_" + stage.upper()):
                        prepare.restrict_cache_mode(path, row, deadline)
                    chmod.assert_not_called()
                    self.assertIsNone(deadline._mode_cache_file_owner)
                self.assertEqual(len(held), 1)
                self.assertEqual(closed.count(held[0][1]), 1)
                self.assertTrue(held[0][0].closed)
                with self.assertRaises(OSError):
                    os.fstat(held[0][1])
                self.assertEqual(path.read_bytes(), body)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o555)

    def test_leaf_replacement_after_the_first_read_cannot_change_the_borrowed_inode(self):
        prefix, path, row, body = self.mode_file()
        original_read, held = prepare.cache_bound_bytes, []
        def replace_after_read(selected, before, deadline, **kwargs):
            raw = original_read(selected, before, deadline, **kwargs)
            if kwargs.get("file_fd") is None:
                held.append(deadline._mode_cache_file_owner.fd)
                prefix.chmod(0o700)
                replacement = prefix / "replacement.pyc"
                replacement.write_bytes(body)
                replacement.chmod(0o555)
                self.assertNotEqual((replacement.stat().st_dev, replacement.stat().st_ino),
                                    (row["identity"]["st_dev"], row["identity"]["st_ino"]))
                replacement.replace(path)
                prefix.chmod(0o500)
            return raw
        deadline = prepare.Deadline()
        with prepare.prefix_parent_bindings(prefix, deadline), \
                mock.patch.object(prepare, "cache_bound_bytes", side_effect=replace_after_read), \
                mock.patch.object(os, "fchmod") as chmod:
            with self.assertRaisesRegex(ValueError, "private cache changed before mode restriction"):
                prepare.restrict_cache_mode(path, row, deadline)
            chmod.assert_not_called()
        self.assertEqual(len(held), 1)
        with self.assertRaises(OSError):
            os.fstat(held[0])
        self.assertEqual(path.read_bytes(), body)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o555)

    def test_failed_final_read_preserves_hold_originals_and_one_restricted_mode(self):
        source, prefix, old, new, output = self.mode_inputs("partial")
        real_read, held = prepare.cache_bound_bytes, []
        def refused(path, row, deadline, **kwargs):
            if kwargs.get("file_fd") is not None and getattr(deadline, "_mode_cache_file_owner", None) is not None:
                owner = deadline._mode_cache_file_owner
                self.assertEqual(owner.fd, kwargs["file_fd"])
                held.append((owner, owner.fd))
                raise OSError("OWNED_FINAL_READ_UNKNOWN")
            return real_read(path, row, deadline, **kwargs)
        deadline = prepare.Deadline()
        with mock.patch.object(prepare, "cache_bound_bytes", side_effect=refused), \
                mock.patch.object(prepare.subprocess, "run") as child:
            with self.assertRaisesRegex(OSError, "OWNED_FINAL_READ_UNKNOWN"):
                prepare.restrict_timestamp_cache_modes(prefix, old, new, output, deadline)
            child.assert_not_called()
        report = json.loads((output / "timestamp-cache-mode-derivation.json").read_bytes())
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(report["files"], [])
        self.assertEqual(len(report["originals"]), 3)
        self.assertEqual(len(held), 1)
        self.assertTrue(held[0][0].closed)
        self.assertIsNone(held[0][0].fd)
        with self.assertRaises(OSError):
            os.fstat(held[0][1])
        self.assertEqual(sorted(stat.S_IMODE(p.stat().st_mode) for p in (prefix / "__pycache__").iterdir()),
                         [0o444, 0o555, 0o555])
        self.assertEqual(old, prepare.inventory(source, prepare.Deadline()))

    def test_nested_owner_is_refused_without_closing_the_outer_leaf(self):
        prefix, path, row, body = self.mode_file()
        deadline = prepare.Deadline()
        with prepare.prefix_parent_bindings(prefix, deadline):
            parent, scope = prepare.take_cache_parent(path, deadline)
            try:
                with prepare.owned_mode_cache_file(path, row, deadline, parent) as owner:
                    self.assertEqual(prepare.cache_bound_bytes(path, row, deadline, parent=parent), body)
                    fd = owner.fd
                    with self.assertRaisesRegex(ValueError, "scopes cannot nest"):
                        with prepare.owned_mode_cache_file(path, row, deadline, parent):
                            self.fail("nested scope entered")
                    self.assertIs(deadline._mode_cache_file_owner, owner)
                    self.assertEqual(owner.borrowed(), fd)
                    self.assertEqual(prepare.identity(os.fstat(fd)), row["identity"])
                self.assertTrue(owner.closed)
                self.assertIsNone(owner.fd)
                with self.assertRaises(OSError):
                    os.fstat(fd)
            finally:
                prepare.release_cache_parent(parent, scope)

    def test_caller_cannot_replace_borrowed_fd_even_with_a_same_inode_duplicate(self):
        prefix, path, row, body = self.mode_file()
        deadline, duplicate = prepare.Deadline(), None
        try:
            with prepare.prefix_parent_bindings(prefix, deadline):
                parent, scope = prepare.take_cache_parent(path, deadline)
                try:
                    with prepare.owned_mode_cache_file(path, row, deadline, parent) as owner:
                        self.assertEqual(prepare.cache_bound_bytes(path, row, deadline, parent=parent), body)
                        fd = owner.fd
                        duplicate = os.dup(fd)
                        os.set_inheritable(duplicate, False)
                        with self.assertRaises(AttributeError):
                            owner.fd = duplicate
                        with mock.patch.object(os, "read") as read:
                            with self.assertRaisesRegex(ValueError, "owned cache mode leaf descriptor differs"):
                                prepare.cache_bound_bytes(path, row, deadline, parent=parent, file_fd=duplicate)
                            read.assert_not_called()
                        self.assertEqual(owner.borrowed(), fd)
                    with self.assertRaises(OSError):
                        os.fstat(fd)
                    self.assertEqual(prepare.identity(os.fstat(duplicate)), row["identity"])
                finally:
                    prepare.release_cache_parent(parent, scope)
        finally:
            if duplicate is not None:
                os.close(duplicate)

    def test_scope_slot_replacement_refuses_success_and_closes_only_its_original_fd(self):
        prefix, path, row, body = self.mode_file()
        deadline = prepare.Deadline()
        with prepare.prefix_parent_bindings(prefix, deadline):
            parent, scope = prepare.take_cache_parent(path, deadline)
            try:
                with self.assertRaisesRegex(ValueError, "owned cache mode leaf owner changed"):
                    with prepare.owned_mode_cache_file(path, row, deadline, parent) as owner:
                        self.assertEqual(prepare.cache_bound_bytes(path, row, deadline, parent=parent), body)
                        fd = owner.fd
                        deadline._mode_cache_file_owner = object()
                self.assertTrue(owner.closed)
                self.assertIsNone(owner.fd)
                self.assertIsNone(deadline._mode_cache_file_owner)
                with self.assertRaises(OSError):
                    os.fstat(fd)
            finally:
                prepare.release_cache_parent(parent, scope)

    def test_wrong_parent_lease_or_foreign_phase_is_refused_before_leaf_open(self):
        prefix, path, row, body = self.mode_file()
        deadline = prepare.Deadline()
        with prepare.prefix_parent_bindings(prefix, deadline):
            parent, scope = prepare.take_cache_parent(path, deadline)
            prepare.release_cache_parent(parent, scope)
            with mock.patch.object(os, "open") as opened:
                with self.assertRaisesRegex(ValueError, "scope or parent changed"):
                    with prepare.owned_mode_cache_file(path, row, deadline, parent):
                        self.fail("unleased parent entered")
                opened.assert_not_called()
            self.assertIsNotNone(parent.fd)
            self.assertIsNone(deadline._mode_cache_file_owner)
            other = prepare.Deadline()
            other._prefix_parent_bindings = scope
            with mock.patch.object(os, "open") as opened:
                with self.assertRaisesRegex(ValueError, "requires its original prefix phase"):
                    with prepare.owned_mode_cache_file(path, row, other, parent):
                        self.fail("foreign phase entered")
                opened.assert_not_called()
            self.assertFalse(scope.closed)

    def test_first_read_interruption_closes_scope_without_chmod_or_clearing_parent_owner(self):
        prefix, path, row, body = self.mode_file()
        deadline, held = prepare.Deadline(), []
        real_read = os.read
        def interrupted(fd, size):
            owner = getattr(deadline, "_mode_cache_file_owner", None)
            if owner is not None and fd == owner.fd:
                held.append((owner, fd))
                raise TimeoutError("OWNED_INITIAL_READ_INTERRUPTED")
            return real_read(fd, size)
        with prepare.prefix_parent_bindings(prefix, deadline) as outer, \
                mock.patch.object(os, "read", side_effect=interrupted), mock.patch.object(os, "fchmod") as chmod:
            with self.assertRaisesRegex(TimeoutError, "OWNED_INITIAL_READ_INTERRUPTED"):
                prepare.restrict_cache_mode(path, row, deadline)
            chmod.assert_not_called()
            self.assertIs(deadline._prefix_parent_bindings, outer)
            self.assertFalse(outer.closed)
            self.assertIsNone(deadline._mode_cache_file_owner)
        self.assertEqual(len(held), 1)
        self.assertTrue(held[0][0].closed)
        with self.assertRaises(OSError):
            os.fstat(held[0][1])
        self.assertEqual(path.read_bytes(), body)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o555)


class CacheReadAccumulationControls(PrefixFixture, unittest.TestCase):
    """Real file bytes and read faults; no compiler or copied Python entry."""
    def fixture(self, name, body):
        directory = self.root / name
        directory.mkdir(mode=0o700)
        path = directory / "cache.pyc"
        path.write_bytes(body)
        path.chmod(0o444)
        row = {"kind": "file", "identity": prepare.identity(path.stat()),
               "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
        return path, row

    def test_complete_single_fragmented_and_multichunk_reads_keep_eof_and_timestamp(self):
        for name, body, fragment in (
                ("empty", b"", None),
                ("single", b"ONE COMPLETE CACHE BODY\n", None),
                ("fragmented", b"WHOLE ORIGINAL BYTES\n" * 19, 7),
                ("multichunk", b"A" * (1 << 20) + b"FINAL ORIGINAL TAIL", None)):
            with self.subTest(name=name):
                path, row = self.fixture(name, body)
                parent = prepare.DirectoryBinding(path.parent)
                self.addCleanup(parent.close)
                original_read, reads = os.read, []
                deadline = prepare.Deadline()
                def read(fd, size):
                    total = sum(len(part) for _, part in reads)
                    self.assertEqual(size, min(1 << 20, len(body) + 1 - total))
                    part = original_read(fd, size if fragment is None else min(size, fragment))
                    reads.append((size, part))
                    return part
                with mock.patch.object(prepare.os, "read", side_effect=read), \
                        mock.patch.object(parent, "check", wraps=parent.check) as checks, \
                        mock.patch.object(deadline, "remaining", wraps=deadline.remaining) as remaining:
                    result, seconds = prepare.cache_bound_bytes(
                        path, row, deadline, parent=parent, with_timestamp=True)
                self.assertIs(type(result), bytes)
                self.assertEqual(result, body)
                self.assertEqual(b"".join(part for _, part in reads), body)
                self.assertEqual(reads[-1][1], b"")
                self.assertEqual(remaining.call_count, len(reads))
                self.assertEqual(checks.call_count, 2)
                self.assertEqual(seconds, int(path.stat().st_mtime))
                self.assertEqual(prepare.identity(os.fstat(parent.fd)), parent.check())

    def test_declared_length_shorter_or_longer_than_original_never_admits_partial_bytes(self):
        for difference in (-1, 1):
            with self.subTest(difference=difference):
                body = b"EXACT FULL CACHE CONTENT MUST MATCH\n"
                path, row = self.fixture("length-" + str(difference), body)
                row["bytes"] += difference
                with self.assertRaisesRegex(ValueError, "cache input bytes or file identity changed"):
                    prepare.cache_bound_bytes(path, row, prepare.Deadline())
                self.assertEqual(path.read_bytes(), body)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)

    def test_late_chunk_corruption_is_hashed_after_all_original_reads(self):
        body = b"A" * (1 << 20) + b"TAIL THAT MUST ALSO BE HASHED"
        path, row = self.fixture("corrupt-tail", body)
        original_read, chunks = os.read, []
        def read(fd, size):
            part = original_read(fd, size)
            chunks.append(part)
            if len(chunks) == 2 and part:
                return b"!" + part[1:]
            return part
        with mock.patch.object(prepare.os, "read", side_effect=read):
            with self.assertRaisesRegex(ValueError, "cache input bytes or file identity changed"):
                prepare.cache_bound_bytes(path, row, prepare.Deadline())
        self.assertEqual(b"".join(chunks), body)
        self.assertEqual(chunks[-1], b"")
        self.assertEqual(path.read_bytes(), body)

    def test_second_read_error_is_not_retried_and_only_owned_leaf_is_closed(self):
        for borrowed in (False, True):
            with self.subTest(borrowed=borrowed):
                path, row = self.fixture("read-error-" + str(borrowed), b"COMPLETE ORIGINAL READ\n")
                parent = prepare.DirectoryBinding(path.parent)
                self.addCleanup(parent.close)
                fd = (os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                      if borrowed else None)
                if fd is not None:
                    self.addCleanup(os.close, fd)
                original_read, seen = os.read, []
                failure = OSError("ORIGINAL_SECOND_READ_FAILURE")
                def read(selected, size):
                    seen.append(selected)
                    if len(seen) == 2:
                        raise failure
                    return original_read(selected, size)
                with mock.patch.object(prepare.os, "read", side_effect=read):
                    with self.assertRaises(OSError) as refused:
                        prepare.cache_bound_bytes(path, row, prepare.Deadline(),
                                                  parent=parent, file_fd=fd)
                self.assertIs(refused.exception, failure)
                self.assertEqual(len(seen), 2)
                if borrowed:
                    self.assertEqual(os.fstat(fd).st_ino, row["identity"]["st_ino"])
                else:
                    with self.assertRaises(OSError):
                        os.fstat(seen[0])
                self.assertEqual(prepare.identity(os.fstat(parent.fd)), parent.check())

    def test_repeated_reads_recheck_changed_original_instead_of_reusing_body(self):
        body = b"FIRST ORIGINAL CACHE BODY\n"
        changed = b"OTHER ORIGINAL CACHE BODY\n"
        self.assertEqual(len(body), len(changed))
        path, row = self.fixture("fresh-body", body)
        parent = prepare.DirectoryBinding(path.parent)
        self.addCleanup(parent.close)
        self.assertEqual(prepare.cache_bound_bytes(path, row, prepare.Deadline(), parent=parent), body)
        path.chmod(0o644)
        path.write_bytes(changed)
        later = row["identity"]["st_mtime_ns"] + 1_000_000_000
        os.utime(path, ns=(later, later))
        path.chmod(0o444)
        with self.assertRaisesRegex(ValueError, "cache input changed before open"):
            prepare.cache_bound_bytes(path, row, prepare.Deadline(), parent=parent)
        row["identity"] = prepare.identity(path.stat())
        with self.assertRaisesRegex(ValueError, "cache input bytes or file identity changed"):
            prepare.cache_bound_bytes(path, row, prepare.Deadline(), parent=parent)
        row["sha256"] = hashlib.sha256(changed).hexdigest()
        self.assertEqual(prepare.cache_bound_bytes(path, row, prepare.Deadline(), parent=parent), changed)

    def test_retained_original_tail_refusal_keeps_full_synced_readonly_evidence(self):
        directory = self.root / "retention-tail"
        directory.mkdir(mode=0o700)
        path = directory / "original.pyc"
        body = b"A" * (1 << 20) + b"ORIGINAL RETAINED TAIL"
        original_read, reads = os.read, []
        original_sync, syncs = os.fsync, []
        def read(fd, size):
            part = original_read(fd, size)
            reads.append((fd, part))
            return b"!" + part[1:] if len(reads) == 2 and part else part
        def sync(fd):
            syncs.append(fd)
            return original_sync(fd)
        with mock.patch.object(prepare.os, "read", side_effect=read), \
                mock.patch.object(prepare.os, "fsync", side_effect=sync):
            with self.assertRaisesRegex(ValueError, "cache input bytes or file identity changed"):
                prepare.retain_original_cache(path, body, prepare.Deadline())
        self.assertEqual(len(syncs), 1)
        self.assertTrue(all(fd == syncs[0] for fd, _ in reads))
        self.assertEqual(b"".join(part for _, part in reads), body)
        self.assertEqual(reads[-1][1], b"")
        self.assertEqual(path.read_bytes(), body)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)
        with self.assertRaises(OSError):
            os.fstat(syncs[0])



class CacheCompilerReadControls(PrefixFixture, unittest.TestCase):
    """Inert read controls for the exact embedded compiler; never call its run()."""

    def setUp(self):
        super().setUp()
        self.compiler = {"__name__": "hia_cache_compiler_read_control"}
        exec(compile(prepare.CACHE_COMPILER, "<original-cache-compiler-read-control>", "exec"), self.compiler)

    def readable(self, name, body=b"INERT ORIGINAL INPUT\n"):
        path = self.root / name
        path.write_bytes(body)
        path.chmod(0o444)
        return path, {"kind": "file", "identity": prepare.identity(path.stat(follow_symlinks=False)),
                      "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}, body

    def fast_interpreter(self):
        # Use the real interpreter. Other versions exercise the real fallback.
        return sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 14)

    def test_live_component_trace_equals_original_resolver_for_ordinary_input(self):
        path, row, body = self.readable("ordinary-compiler-input")
        original_lstat, original_resolve = os.lstat, Path.resolve
        expected, observed, resolutions = [], [], []
        def record(target):
            def lstat(name, *args, **kwargs):
                target.append((os.fspath(name), args, dict(kwargs)))
                return original_lstat(name, *args, **kwargs)
            return lstat
        with mock.patch.object(os, "lstat", side_effect=record(expected)):
            self.assertEqual(original_resolve(path, strict=True), path)
        def resolve(selected, *args, **kwargs):
            resolutions.append((selected, args, kwargs))
            return original_resolve(selected, *args, **kwargs)
        with mock.patch.object(os, "lstat", side_effect=record(observed)), \
                mock.patch.object(Path, "resolve", resolve):
            self.assertEqual(self.compiler["read_bound"](path, row), body)
        self.assertEqual(observed, expected)
        self.assertEqual(len(resolutions), 0 if self.fast_interpreter() else 1)
        self.assertTrue(expected, "the control must observe live path components")

    def test_first_lstat_error_is_not_retried_or_replaced_by_a_later_success(self):
        path, row, _ = self.readable("transient-compiler-input")
        original_lstat, original_resolve = os.lstat, Path.resolve
        sentinel = PermissionError(13, "FIRST_COMPILER_COMPONENT_REFUSED", str(path))
        attempts, resolutions = [], []
        def lstat(name, *args, **kwargs):
            if os.fspath(name) == str(path):
                attempts.append(name)
                if len(attempts) == 1:
                    raise sentinel
            return original_lstat(name, *args, **kwargs)
        def resolve(selected, *args, **kwargs):
            resolutions.append(selected)
            return original_resolve(selected, *args, **kwargs)
        with mock.patch.object(os, "lstat", side_effect=lstat), \
                mock.patch.object(Path, "resolve", resolve), \
                mock.patch.object(os, "open", wraps=os.open) as opened, \
                self.assertRaises(PermissionError) as caught:
            self.compiler["read_bound"](path, row)
        self.assertIs(caught.exception, sentinel)
        self.assertEqual(len(attempts), 1)
        self.assertEqual(len(resolutions), 0 if self.fast_interpreter() else 1)
        opened.assert_not_called()

    def test_missing_non_directory_and_loop_keep_original_strict_failures(self):
        file_path, _, _ = self.readable("non-directory-compiler-ancestor")
        loop = self.root / "compiler-loop"
        loop.symlink_to(loop.name)
        cases = (self.root / "missing-compiler-input", file_path / "child", loop)
        original_resolve = Path.resolve
        for path in cases:
            with self.subTest(path=path.name):
                with self.assertRaises((OSError, RuntimeError)) as original:
                    original_resolve(path, strict=True)
                resolutions = []
                def resolve(selected, *args, **kwargs):
                    resolutions.append(selected)
                    return original_resolve(selected, *args, **kwargs)
                with mock.patch.object(Path, "resolve", resolve), \
                        self.assertRaises(type(original.exception)) as observed:
                    self.compiler["canonical_input_path"](path)
                self.assertEqual(getattr(observed.exception, "errno", None),
                                 getattr(original.exception, "errno", None))
                self.assertEqual(getattr(observed.exception, "filename", None),
                                 getattr(original.exception, "filename", None))
                self.assertEqual(len(resolutions),
                    1 if path == loop or not self.fast_interpreter() else 0)
        fifo = self.root / "compiler-special-final"
        os.mkfifo(fifo)
        fifo.chmod(0o444)
        row = {"identity": prepare.identity(fifo.stat(follow_symlinks=False)), "bytes": 0,
               "sha256": hashlib.sha256(b"").hexdigest()}
        with mock.patch.object(os, "read", wraps=os.read) as read, \
                self.assertRaisesRegex(ValueError, "protected bound file"):
            self.compiler["read_bound"](fifo, row)
        read.assert_not_called()

    def test_links_root_double_root_parent_relative_and_subclass_use_full_resolver(self):
        path, _, _ = self.readable("compiler-fallback-input")
        link = self.root / "compiler-input-alias"
        link.symlink_to(path.name)
        extra = self.root / "compiler-extra"
        extra.mkdir()
        class DifferentPath(type(path)):
            pass
        cases = (link, Path("/"), Path("//" + str(path).lstrip("/")),
                 extra / ".." / path.name, Path(os.path.relpath(path)), DifferentPath(path))
        original_resolve = Path.resolve
        for selected in cases:
            with self.subTest(path=selected, path_type=type(selected).__name__):
                expected = original_resolve(selected, strict=True) == selected
                resolutions = []
                def resolve(item, *args, **kwargs):
                    resolutions.append((item, args, kwargs))
                    return original_resolve(item, *args, **kwargs)
                with mock.patch.object(Path, "resolve", resolve):
                    self.assertIs(self.compiler["canonical_input_path"](selected), expected)
                self.assertEqual(resolutions, [(selected, (), {"strict": True})])

    def test_complete_single_fragmented_and_multichunk_reads_keep_eof_and_timestamp(self):
        cases = (("single", b"UNCHANGED SINGLE CHUNK\n", None),
                 ("fragmented", b"FULL FRAGMENTED ORIGINAL\n" * 19, 13),
                 ("multiple", b"A" * (1 << 20) + b"FULL TAIL\n", None))
        for name, body, fragment in cases:
            with self.subTest(name=name):
                path, row, _ = self.readable("compiler-read-" + name, body)
                original_read, calls, chunks = os.read, [], []
                def read(descriptor, count):
                    part = original_read(descriptor, count if fragment is None else min(count, fragment))
                    calls.append((count, len(part)))
                    chunks.append(part)
                    return part
                with mock.patch.object(os, "read", side_effect=read):
                    raw, seconds = self.compiler["read_bound"](path, row, with_timestamp=True)
                self.assertEqual(raw, body)
                self.assertIs(type(raw), bytes)
                self.assertEqual(seconds, int(path.stat(follow_symlinks=False).st_mtime))
                position = 0
                for requested, returned in calls:
                    self.assertEqual(requested, min(1 << 20, len(body) + 1 - position))
                    position += returned
                self.assertEqual(position, len(body))
                self.assertEqual(calls[-1][1], 0, "complete EOF must still be observed")
                self.assertEqual(sum(bool(chunk) for chunk in chunks),
                    1 if name == "single" else 2 if name == "multiple" else (len(body) + 12) // 13)
                if name == "single":
                    self.assertIs(raw, chunks[0], "the immutable original chunk should be reused")

    def test_wrong_lengths_and_corrupted_late_chunk_never_admit_partial_input(self):
        path, row, body = self.readable("compiler-wrong-length", b"WHOLE ORIGINAL INPUT\n")
        for difference in (-1, 1):
            with self.subTest(difference=difference), \
                    self.assertRaisesRegex(ValueError, "compiler input changed while read"):
                self.compiler["read_bound"](path, {**row, "bytes": len(body) + difference})
        path, row, body = self.readable("compiler-corrupt-late", b"A" * (1 << 20) + b"ORIGINAL TAIL")
        original_read, chunks, altered = os.read, [], []
        def read(descriptor, count):
            part = original_read(descriptor, count)
            chunks.append(len(part))
            if part and len(chunks) == 2:
                altered.append(True)
                return bytes([part[0] ^ 1]) + part[1:]
            return part
        with mock.patch.object(os, "read", side_effect=read), \
                self.assertRaisesRegex(ValueError, "compiler input changed while read"):
            self.compiler["read_bound"](path, row)
        self.assertEqual(altered, [True])
        self.assertEqual(chunks, [1 << 20, len(body) - (1 << 20), 0])
        self.assertEqual(path.read_bytes(), body, "the actual original file remains unchanged")

    def test_second_read_error_propagates_once_and_closes_its_original_descriptor(self):
        path, row, _ = self.readable("compiler-read-error", b"A" * (1 << 20) + b"UNREAD ORIGINAL TAIL")
        original_read, original_open, original_close = os.read, os.open, os.close
        sentinel = OSError(5, "SECOND_COMPILER_READ_REFUSED")
        opened, closed, attempts = [], [], []
        def open_file(name, *args, **kwargs):
            descriptor = original_open(name, *args, **kwargs)
            opened.append(descriptor)
            return descriptor
        def read(descriptor, count):
            attempts.append((descriptor, count))
            if len(attempts) == 2:
                raise sentinel
            return original_read(descriptor, count)
        def close(descriptor):
            closed.append(descriptor)
            return original_close(descriptor)
        with mock.patch.object(os, "open", side_effect=open_file), \
                mock.patch.object(os, "read", side_effect=read), \
                mock.patch.object(os, "close", side_effect=close), \
                self.assertRaises(OSError) as caught:
            self.compiler["read_bound"](path, row)
        self.assertIs(caught.exception, sentinel)
        self.assertEqual(len(opened), 1)
        self.assertEqual(closed, opened)
        self.assertEqual(len(attempts), 2)
        self.assertEqual({descriptor for descriptor, _ in attempts}, set(opened))
        with self.assertRaises(OSError):
            os.fstat(opened[0])

    def test_next_read_rechecks_changed_bytes_and_a_live_ancestor_alias(self):
        path, row, body = self.readable("compiler-next-read")
        self.assertEqual(self.compiler["read_bound"](path, row), body)
        path.chmod(0o600)
        changed_body = b"X" * len(body)
        path.write_bytes(changed_body)
        path.chmod(0o444)
        # Separate the metadata and content refusals without depending on the
        # filesystem clock advancing between the original read and this write.
        old_mtime_ns = row["identity"]["st_mtime_ns"]
        os.utime(path, ns=(old_mtime_ns, old_mtime_ns + 2_000_000_000))
        self.assertNotEqual(path.stat(follow_symlinks=False).st_mtime_ns, old_mtime_ns)
        with mock.patch.object(os, "read", wraps=os.read) as read, \
                self.assertRaisesRegex(ValueError, "protected bound file"):
            self.compiler["read_bound"](path, row)
        read.assert_not_called()
        # Bind the actual new metadata while retaining the original content
        # digest. A fresh complete read must still reject the changed bytes.
        current_row = dict(row, identity=prepare.identity(path.stat(follow_symlinks=False)))
        original_read = os.read
        chunks = []
        def record_read(descriptor, count):
            chunk = original_read(descriptor, count)
            chunks.append(chunk)
            return chunk
        with mock.patch.object(os, "read", side_effect=record_read), \
                self.assertRaisesRegex(ValueError, "compiler input changed while read"):
            self.compiler["read_bound"](path, current_row)
        self.assertTrue(chunks)
        self.assertEqual(chunks[-1], b"")
        self.assertEqual(b"".join(chunks), changed_body)
        parent = self.root / "compiler-live-parent"
        parent.mkdir()
        child = parent / "input"
        child.write_bytes(b"INERT LIVE ANCESTOR\n")
        child.chmod(0o444)
        child_row = {"kind": "file", "identity": prepare.identity(child.stat(follow_symlinks=False)),
                     "bytes": child.stat().st_size, "sha256": hashlib.sha256(child.read_bytes()).hexdigest()}
        self.assertEqual(self.compiler["read_bound"](child, child_row), b"INERT LIVE ANCESTOR\n")
        moved = self.root / "compiler-moved-parent"
        parent.rename(moved)
        parent.symlink_to(moved, target_is_directory=True)
        with mock.patch.object(os, "open", wraps=os.open) as opened, \
                self.assertRaisesRegex(ValueError, "compiler input path is not canonical"):
            self.compiler["read_bound"](child, child_row)
        opened.assert_not_called()
        self.assertEqual((moved / "input").read_bytes(), b"INERT LIVE ANCESTOR\n")




if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    raise SystemExit(0 if result.wasSuccessful() and result.testsRun > 0 and not result.skipped else 1)
