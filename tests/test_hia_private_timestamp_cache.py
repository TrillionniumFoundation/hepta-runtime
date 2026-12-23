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


if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    raise SystemExit(0 if result.wasSuccessful() and result.testsRun > 0 and not result.skipped else 1)
