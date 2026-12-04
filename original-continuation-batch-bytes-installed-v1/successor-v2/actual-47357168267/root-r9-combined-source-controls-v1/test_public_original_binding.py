"""Source controls using both whole pinned original pipeline modules.

Only their public binding, original export and original admission functions run.
Small physical evidence fixtures replace native/Rust producers; no workload,
compiler, native case, historical PASS or complete pipeline is claimed here.
"""
from __future__ import annotations

import argparse
import ast
import copy
from contextlib import ExitStack
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import sys
import tempfile
import types
import unittest

HERE = Path(__file__).resolve().parent
WORK = HERE.parent
parser = argparse.ArgumentParser()
parser.add_argument("--implementation", type=Path, required=True)
args = parser.parse_args()
IMPL = args.implementation.absolute()
SOURCE = WORK / "runtime-bytes-root-review/before"
REFERENCE = WORK / "runtime-r9-filesystem-callback-product-v1/reference"
sys.path.insert(0, str(SOURCE / ".github/scripts"))
sys.path.insert(0, str(IMPL))
import hia_native_view_public_pipeline_profile as public
import hia_native_view_public_original_profile as original
import hia_native_view_fixture_profile as view
import hia_native_prepare as preparation
import test_hia_native_view_fixture_profile as view_controls
from test_hia_shell_process_observer_pipeline import original_transport_primitives


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def require(value, message):
    if not value:
        raise ValueError(message)


def exact(left, right, message):
    require(view.encoded(left) == view.encoded(right), message)


class PhysicalEvidence:
    def __init__(self, output):
        self.output = Path(output)
        self.artifact_sha256 = {}
        self.artifacts = {}

    def read(self, name):
        raw = view.read_file(self.output, name)[0]
        self.artifact_sha256[name] = digest(raw)
        self.artifacts[name] = {"path": name, **view.pin(raw)}
        return raw


class Fixture(unittest.TestCase):
    def setUp(self):
        self.owner = tempfile.TemporaryDirectory(prefix="hia-public-original-controls-")
        self.addCleanup(self.owner.cleanup)
        self.root = Path(self.owner.name).resolve()
        self.source, self.output, self.private = (self.root / name for name in ("source", "output", "view"))
        self.source.mkdir()
        self.output.mkdir(mode=0o700)
        for name in view_controls.fixture_files():
            target = self.source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((SOURCE / name).read_bytes())
            target.chmod(0o644)
        for name in (public.PIPELINE, original.SOURCE):
            (self.source / name).write_bytes((REFERENCE / Path(name).name).read_bytes())
        self.inventory = preparation.snapshot(self.source)
        self.selection = view.Selection(self.source, self.private, self.inventory, create=True)
        self.saved_modules = {}
        self.saved_path = sys.path[:]
        self.addCleanup(self.restore_modules)
        self.native = {"source_control_only": True, "artifact_sha256": {}, "artifacts": [], "source_sha256": {}}
        controls = view_controls.controls_from_original(public.CASE)
        self.reader = types.SimpleNamespace(
            PUBLIC_CONTROLS=controls, sha=digest, compact=lambda value: view.encoded(value)[:-1],
            mcp=types.SimpleNamespace(Evidence=PhysicalEvidence),
            public_native_evidence=lambda *_a: copy.deepcopy(self.native))
        self.selection.readers[public.CASE] = self.reader
        helper = view_controls.FixtureProfileControls("runTest")
        helper.selection, helper.output = self.selection, self.output
        helper.parent = {"source_sha256": {name: row["sha256"] for name, row in self.inventory.items()}, "checks": []}
        _name, self.baseline, _native, _reader = helper.make_completed(public.CASE)
        row = self.baseline["checks"][0]
        row["summary"]["native_evidence_sha256"] = digest(self.reader.compact(self.native))
        stdout = view.encoded(row["summary"])
        (self.output / (public.CASE + ".stdout")).write_bytes(stdout)
        row.update(stdout_bytes=len(stdout), stdout_sha256=digest(stdout))
        self.baseline.update(status="NATIVE_COMPONENTS_PASS", phase="awaiting_original_rust_comparison",
                             rust_comparison_status="PENDING")
        raw = view.encoded({"source_control_only": True})
        (self.output / "runtime-mcp").mkdir()
        (self.output / "runtime-mcp/result.json").write_bytes(raw)
        self.native_value = {"artifact_sha256": {"runtime-mcp/result.json": digest(raw)}}
        evidence = self.module("hia_native_runtime_mcp_evidence")
        evidence.__dict__.update(Evidence=PhysicalEvidence, compact=lambda value: view.encoded(value)[:-1],
            decode=json.loads, exact=exact, finite=lambda value, limit: 0 <= value <= limit,
            execution_origin=lambda _value: {"runtime_root": str(self.source), "corpus_root": str(self.output / "runtime-mcp")},
            owned=lambda root, name: Path(root) / name, require=require, sha=digest,
            qualification_evidence=lambda *_args: copy.deepcopy(self.native_value))
        dependency = self.module("hia_native_runtime_mcp_original")
        dependency.__dict__.update(CLEARED=(), RUSTC_SHA="a" * 64, workdir_reference=lambda *_a: None)
        dependency = self.module("hia_native_runtime_mcp_reference")
        dependency.qualification_reference = lambda *_a: None
        self.module("hia_native_runtime_mcp_fixtures")
        dependency = self.module("hia_native_view_search_public_qualification")
        dependency.public_native_evidence = lambda *_a: {"source_control_literal": True}
        dependency = self.module("hia_native_view_regex_search_public_qualification")
        def refuse_legacy(*_a):
            raise ValueError("original unselected regex consumer was reached")
        dependency.qualification_evidence = refuse_legacy
        self.public_module = self.load(public.MODULE, self.source / public.PIPELINE)
        self.public_original = self.public_module.native_binding
        primitives = original_transport_primitives()
        self.p = self.module("hia_native_pipeline")
        self.p.__dict__.update({name: primitives[name] for name in
            ("relative_path", "owned", "read_json", "verify_files", "verify_directories", "file_identity", "inventory", "digest", "SHA256")})
        self.q = self.module("qualify_hia_runtime_native")
        self.q.ROOT = self.source
        self.q.json_bytes = view.encoded
        self.q.save_report = lambda path, value: Path(path).write_bytes(view.encoded(value))
        self.q.process_summary = lambda name, raw: json.loads(raw)
        raw = (SOURCE / "scripts/hia_native_pipeline.py").read_bytes()
        node = next(item for item in ast.parse(raw).body if isinstance(item, ast.FunctionDef) and item.name == "validate_check")
        namespace = dict(primitives, math=math, q=self.q)
        exec(compile(ast.Module(body=[node], type_ignores=[]), str(SOURCE / "scripts/hia_native_pipeline.py"), "exec"), namespace)
        self.p.validate_check = namespace["validate_check"]
        self.r = self.module("compare_hia_runtime_rust")
        self.r.storage_pipeline = types.SimpleNamespace(KEYS=("source_control_storage",))
        self.r.result_qualification = types.SimpleNamespace(KEYS=("binary32_json", "typed_result_json", "request_result"))
        self.r.PARALLEL_RUST_RECIPES = {}
        self.r.RUST_RECIPE_DEPENDENCIES = {}
        self.r.RUST_PROCESS_DEADLINES = {}
        self.r.VIEW_SEARCH_ORIGINAL_CHECKS = ()
        self.r.VIEW_REGEX_SEARCH_ORIGINAL_CHECKS = ()
        self.r.original_process_attribution = lambda report, keys: {}
        self.r.completed_test_summary = lambda output, report, name: next(
            (row, row["summary"]) for row in report["checks"] if row["name"] == name)
        for name in ("hia_native_request_context_reference", "hia_native_result_publication_reference", "hia_native_request_scope_reference"):
            self.module(name)
        self.pipeline = self.load(original.MODULE, self.source / original.SOURCE)
        self.r.RECIPES = {key: None for keys in self.pipeline.GROUPS.values() for key in keys}
        self.original_export, self.original_admit = self.pipeline.export, self.pipeline.admit_shard
        self.native_sha, self.invocation = "b" * 64, "public-source-control-only"
        self.native_seal = dict(zip(("files", "directories"), self.p.inventory(self.output)))
        self.destination = self.root / "export"

    def module(self, name):
        if name not in self.saved_modules:
            self.saved_modules[name] = sys.modules.get(name)
        result = types.ModuleType(name)
        sys.modules[name] = result
        return result

    def load(self, name, path):
        self.module(name)
        spec = importlib.util.spec_from_file_location(name, path)
        result = importlib.util.module_from_spec(spec)
        sys.modules[name] = result
        spec.loader.exec_module(result)
        return result

    def restore_modules(self):
        sys.path[:] = self.saved_path
        for name, value in self.saved_modules.items():
            if value is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = value

    def consumer(self):
        return public.Binding(self.selection, self.output)

    def invoke(self, report=None, **kwargs):
        return self.public_module.native_binding(self.source, self.output,
            self.baseline if report is None else report, self.r.completed_test_summary, **kwargs)

    def report(self):
        part = copy.deepcopy(self.baseline)
        version = "rustc 1.95.0\nrelease: 1.95.0\ncommit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860\n"
        name = self.pipeline.version_name("batch")
        stdout = version.encode()
        for suffix, raw in (("stdout", stdout), ("stderr", b"")):
            (self.output / (name + "." + suffix)).write_bytes(raw)
        row = dict(name=name, command=["/source-control/rustc", "--version", "--verbose"],
            phase="original_rust_comparison", exit_code=0, timed_out=False, start_error=None,
            timeout_seconds=15, elapsed_seconds=0.01, stdout_bytes=len(stdout), stdout_sha256=digest(stdout),
            stderr_bytes=0, stderr_sha256=digest(b""))
        part["checks"].append(row)
        keys = self.pipeline.groups()["batch"]
        part.update(status="ORIGINAL_SHARD_PASS", phase="original_shard_complete", rust_comparison_status="PARTIAL",
            original_rust_comparisons={name: {"source_control_only": True} for name in keys},
            original_shard=self.pipeline.shard_binding("batch", self.native_sha, self.invocation),
            rust_parallel_receipts={}, rust_recipe_processes={name: [] for name in keys}, rust_recipe_shared_processes={},
            original_shard_elapsed_seconds=0.02, original_shard_finished_at="2026-12-04T00:00:00+00:00",
            rust_compiler=dict(invocation_path="/source-control/rustc", resolved_path="/source-control/rustc",
                               invocation_executable_sha256="a" * 64, version=version))
        self.q.save_report(self.output / "result.json", part)
        return part

    def export(self):
        part = self.report()
        before = view.encoded(part)
        with self.consumer() as consumer:
            self.invoke()
            with original.Binding(self.pipeline, consumer, ["shard", "--group", "batch"]) as bound:
                result = self.pipeline.export(self.output, self.destination, self.native_seal, part)
                bound.require_output()
        self.assertEqual(view.encoded(part), before)
        self.assertIs(self.pipeline.export, self.original_export)
        self.assertIs(self.pipeline.admit_shard, self.original_admit)
        self.assertIs(self.public_module.native_binding, self.public_original)
        return result, part

    def admit(self, expected=None):
        seal_path = self.destination / self.pipeline.SHARD_SEAL
        return self.pipeline.admit_shard(self.destination / "data", seal_path,
            self.destination / self.pipeline.SHARD_REPORT, self.baseline, self.native_sha,
            self.invocation, "batch", self.p.digest(seal_path) if expected is None else expected,
            native_files=self.native_seal["files"], exact=True)

    def rewrite_receipt(self, mutate):
        name = original.TRANSPORT + "/batch.json"
        path = self.destination / "data" / name
        raw = path.read_bytes()
        value = json.loads(raw)
        changed = mutate(value)
        raw = changed if type(changed) is bytes else view.encoded(value)
        path.chmod(0o600)
        path.write_bytes(raw)
        path.chmod(0o400)
        seal_path = self.destination / self.pipeline.SHARD_SEAL
        seal = self.p.read_json(seal_path)
        seal["files"][name] = dict(view.pin(raw), mode=0o400)
        self.q.save_report(seal_path, seal)


class PublicBindingControls(Fixture):
    def test_each_original_public_positional_default_is_owned(self):
        with self.consumer() as consumer:
            for name in public.FUNCTION_KEYWORDS:
                function = consumer.original if name == "native_binding" else getattr(self.public_module, name)
                saved = function.__defaults__
                with self.subTest(function=name):
                    function.__defaults__ = (None,)
                    try:
                        with self.assertRaisesRegex(ValueError, "original function|pipeline function changed"):
                            self.invoke()
                    finally:
                        function.__defaults__ = saved

    def test_each_original_public_keyword_default_is_owned(self):
        with self.consumer() as consumer:
            for name in public.FUNCTION_KEYWORDS:
                function = consumer.original if name == "native_binding" else getattr(self.public_module, name)
                saved = function.__kwdefaults__
                with self.subTest(function=name):
                    function.__kwdefaults__ = {"unexpected": None}
                    try:
                        with self.assertRaisesRegex(ValueError, "original function|function defaults changed"):
                            self.invoke()
                    finally:
                        function.__kwdefaults__ = saved

    def test_default_mutation_is_refused_at_normal_and_exception_exit(self):
        for primary in (None, RuntimeError("first original failure")):
            consumer = self.consumer()
            consumer.__enter__()
            function = self.public_module.native_fixture_evidence
            saved = function.__kwdefaults__
            function.__kwdefaults__ = dict(saved, create=True)
            try:
                if primary is None:
                    with self.assertRaisesRegex(ValueError, "function defaults changed"):
                        consumer.__exit__(None, None, None)
                else:
                    self.assertIs(consumer.__exit__(type(primary), primary, None), False)
                    self.assertTrue(any("function defaults changed" in note for note in primary.__notes__))
                self.assertIs(self.public_module.native_binding, self.public_original)
            finally:
                function.__kwdefaults__ = saved

    def test_original_function_reproduces_unselected_consumer_then_owned_binding_qualifies(self):
        with self.assertRaisesRegex(ValueError, "unselected regex consumer"):
            self.invoke()
        before = view.encoded(self.baseline)
        with self.consumer() as consumer:
            result, origin = self.invoke()
            qualified = self.selection.qualified(public.CASE, self.output, self.baseline, self.r.completed_test_summary)
            self.assertEqual(result["view_regex_search_public"], qualified)
            self.assertEqual(origin["runtime_root"], str(self.source))
            receipt = json.loads(consumer.receipt_bytes())
            self.assertEqual(len(receipt["calls"]), 1)
            self.assertIs(receipt["calls"][0]["precomputed_regex_compared"], False)
        self.assertEqual(view.encoded(self.baseline), before)
        self.assertIs(self.public_module.native_binding, self.public_original)

    def test_precomputed_complete_regex_is_compared_and_wrong_value_refused(self):
        with self.consumer() as consumer:
            qualified = self.selection.qualified(public.CASE, self.output, self.baseline, self.r.completed_test_summary)
            self.invoke(regex=qualified)
            with self.assertRaisesRegex(ValueError, "precomputed public evidence differs"):
                self.invoke(regex={"forged": True})
            self.assertEqual(len(json.loads(consumer.receipt_bytes())["calls"]), 1)

    def test_no_call_receipt_and_expired_consumer_refuse(self):
        with self.consumer() as consumer:
            escaped = self.public_module.native_binding
            with self.assertRaisesRegex(ValueError, "no actual original public binding"):
                consumer.receipt_bytes()
        with self.assertRaisesRegex(ValueError, "outside its owned context"):
            escaped(self.source, self.output, self.baseline, self.r.completed_test_summary)

    def test_replaced_public_function_is_not_restored_over_foreign_owner(self):
        consumer = self.consumer()
        consumer.__enter__()
        foreign = lambda *_a, **_k: None
        self.public_module.native_binding = foreign
        with self.assertRaisesRegex(ValueError, "namespace ownership changed"):
            consumer.__exit__(None, None, None)
        self.assertIs(self.public_module.native_binding, foreign)

    def test_original_function_code_and_source_inventory_are_checked(self):
        self.public_original.__code__ = (lambda *_a, **_k: None).__code__
        with self.assertRaisesRegex(ValueError, "complete original function"):
            self.consumer().__enter__()

    def test_existing_primary_error_survives_public_owner_failure(self):
        primary = RuntimeError("original first failure")
        with self.assertRaisesRegex(RuntimeError, "original first failure") as caught:
            with self.consumer():
                self.public_module.extra = object()
                raise primary
        self.assertIs(caught.exception, primary)
        self.assertTrue(any("ownership also refused" in note for note in primary.__notes__))


class OriginalShardControls(Fixture):
    def test_changed_original_default_argument_refuses_before_entry(self):
        self.pipeline.view_original_retirement.__kwdefaults__ = {"create": True}
        with self.consumer() as consumer:
            with self.assertRaisesRegex(ValueError, "function defaults changed"):
                original.Binding(self.pipeline, consumer, ["prepare"]).__enter__()

    def test_whole_original_export_and_admit_seal_the_separate_receipt(self):
        digest_value, part = self.export()
        with self.consumer() as consumer:
            with original.Binding(self.pipeline, consumer, ["collect"]) as bound:
                seal, actual = self.admit(digest_value)
                self.assertEqual(actual, part)
                self.assertIn(original.TRANSPORT + "/batch.json", seal["files"])
                self.assertEqual(set(bound.admitted), {"batch"})
        self.assertIs(self.pipeline.export, self.original_export)
        self.assertIs(self.pipeline.admit_shard, self.original_admit)

    def test_original_reader_refusal_precedes_new_receipt_reader(self):
        self.export()
        with self.consumer() as consumer:
            with original.Binding(self.pipeline, consumer, ["collect"]) as bound:
                bound._validate = lambda *_a: self.fail("receipt reader ran before the original refusal")
                with self.assertRaisesRegex(ValueError, "successful workflow job SHA256"):
                    self.admit("0" * 64)

    def test_rehashed_public_value_change_is_refused(self):
        self.export()
        self.rewrite_receipt(lambda value: value["consumer"]["calls"][0]["complete_qualified_value"].update(sha256="0" * 64))
        with self.consumer() as consumer, original.Binding(self.pipeline, consumer, ["collect"]):
            with self.assertRaisesRegex(ValueError, "complete selected native consumer"):
                self.admit()

    def test_rehashed_foreign_original_report_is_refused(self):
        self.export()
        self.rewrite_receipt(lambda value: value["original_report"].update(sha256="0" * 64))
        with self.consumer() as consumer, original.Binding(self.pipeline, consumer, ["collect"]):
            with self.assertRaisesRegex(ValueError, "another original report or source"):
                self.admit()

    def test_rehashed_scope_promotion_is_refused(self):
        self.export()
        self.rewrite_receipt(lambda value: value["consumer"].update(whole_pipeline_qualified=True))
        with self.consumer() as consumer, original.Binding(self.pipeline, consumer, ["collect"]):
            with self.assertRaisesRegex(ValueError, "source, implementation or scope"):
                self.admit()

    def test_rehashed_empty_calls_are_refused(self):
        self.export()
        self.rewrite_receipt(lambda value: value["consumer"].update(calls=[]))
        with self.consumer() as consumer, original.Binding(self.pipeline, consumer, ["collect"]):
            with self.assertRaisesRegex(ValueError, "no actual original public call"):
                self.admit()

    def test_rehashed_non_boolean_argument_observation_is_refused(self):
        self.export()
        self.rewrite_receipt(lambda value: value["consumer"]["calls"][0].update(native_argument_supplied=1))
        with self.consumer() as consumer, original.Binding(self.pipeline, consumer, ["collect"]):
            with self.assertRaisesRegex(ValueError, "argument observations are malformed"):
                self.admit()

    def test_rehashed_unknown_and_duplicate_receipt_fields_are_refused(self):
        self.export()
        self.rewrite_receipt(lambda value: b'{"schema":"duplicate",' + view.encoded(value)[1:])
        with self.consumer() as consumer, original.Binding(self.pipeline, consumer, ["collect"]):
            with self.assertRaisesRegex(ValueError, "duplicate"):
                self.admit()

    def test_missing_receipt_is_refused_by_unchanged_original_inventory(self):
        self.export()
        (self.destination / "data" / original.TRANSPORT / "batch.json").unlink()
        with self.consumer() as consumer, original.Binding(self.pipeline, consumer, ["collect"]):
            with self.assertRaises((ValueError, FileNotFoundError)):
                self.admit()

    def test_one_shard_cannot_claim_complete_collection(self):
        self.export()
        with self.consumer() as consumer, original.Binding(self.pipeline, consumer, ["collect"]) as bound:
            self.admit()
            with self.assertRaisesRegex(ValueError, "collection omitted"):
                bound.require_output()

    def test_expired_original_export_cannot_write(self):
        with self.consumer() as consumer:
            with original.Binding(self.pipeline, consumer, ["shard", "--group", "batch"]):
                escaped = self.pipeline.export
            with self.assertRaisesRegex(ValueError, "unexpected or repeated"):
                escaped(self.output, self.destination, self.native_seal, {})
        self.assertFalse(self.destination.exists())
        self.assertFalse((self.output / original.TRANSPORT).exists())

    def test_foreign_original_owner_is_not_overwritten_on_exit(self):
        with self.consumer() as consumer:
            bound = original.Binding(self.pipeline, consumer, ["prepare"])
            bound.__enter__()
            foreign = lambda *_a, **_k: None
            self.pipeline.export = foreign
            with self.assertRaisesRegex(ValueError, "namespace ownership changed"):
                bound.__exit__(None, None, None)
            self.assertIs(self.pipeline.export, foreign)
            self.assertIs(self.pipeline.admit_shard, self.original_admit)

    def test_first_exception_survives_original_restoration_failure(self):
        primary = RuntimeError("original entry failed first")
        with self.consumer() as consumer:
            with self.assertRaisesRegex(RuntimeError, "original entry failed first") as caught:
                with original.Binding(self.pipeline, consumer, ["prepare"]):
                    self.pipeline.extra = object()
                    raise primary
            self.assertIs(caught.exception, primary)
            self.assertTrue(any("restoration also refused" in note for note in primary.__notes__))

    def test_prepare_cannot_publish_a_shard_and_context_cannot_be_reused(self):
        with self.consumer() as consumer:
            bound = original.Binding(self.pipeline, consumer, ["prepare"])
            with bound:
                with self.assertRaisesRegex(ValueError, "unexpected or repeated"):
                    self.pipeline.export(self.output, self.destination, self.native_seal, {})
                bound.require_output()
            with self.assertRaisesRegex(ValueError, "single-use"):
                bound.__enter__()


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=2)
