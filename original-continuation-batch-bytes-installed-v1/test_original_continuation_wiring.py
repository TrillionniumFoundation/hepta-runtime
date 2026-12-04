"""Explicit continuation wiring controls; native/Rust workloads are never run."""
from __future__ import annotations
import ast
import copy
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
BEFORE = HERE.parent / "runtime-bytes-root-review/before"
sys.path.insert(0, str(BEFORE / ".github/scripts"))
sys.path.insert(0, str(HERE))
import hia_native_original_continuation as target
import batch_continuation_profile as batch
import continuation_identity as c
import test_continuation_profile as support

ENTRY = (BEFORE / target.ENTRY_PATH).read_bytes()
AUTHORITY = c.unique((HERE / "authority.json").read_bytes())


def actual_function(name, namespace):
    tree = ast.parse(ENTRY)
    node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
    program = ast.Module(body=[ast.ImportFrom(module="__future__", names=[ast.alias(name="annotations")], level=0), node],
                         type_ignores=[])
    ast.fix_missing_locations(program)
    exec(compile(program, str(BEFORE / target.ENTRY_PATH), "exec", dont_inherit=True), namespace)
    return namespace[name]


def capsule():
    env, jobs, name = support.api_fixture()
    raw = c.encoded(jobs)
    value = {"schema": "hepta.runtime.actual-continuation-job.v1",
        "identity": c.verify_current_api(jobs, env, env["GITHUB_SHA"], name),
        "complete_jobs_api": c.pin(raw), "request_seconds": 0.01,
        "request_budget_seconds": 15, "execution_qualified": False}
    return value, raw


def context(*, group="batch", report=b'{"status":"ORIGINAL_SHARD_PASS"}\n'):
    current, api = capsule()
    implementations = {"fixed-unit-file": c.pin(b"original bytes")}
    source, output = Path("/tmp/fixed-unit-source"), Path("/tmp/fixed-unit-output")
    origin = {"native_invocation": AUTHORITY["native_invocation"], "actual_unit_fixture": True}
    value = {"schema": target.CONTEXT_SCHEMA, "group": group, "source": str(source),
        "output": str(output), "origin": origin, "native_invocation": AUTHORITY["native_invocation"],
        "implementation": implementations, "current_job": current, "current_jobs_api": api.decode(),
        "profile_receipt": c.pin(b"complete profile receipt"), "native_files": AUTHORITY["native_files"],
        "original_report": c.pin(report), "original_entry": target.ENTRY_PIN,
        "original_comparison": target.COMPARISON_PIN, "recipe_budget_seconds": 180,
        "original_values_modified": False, "native_gate_reexecuted": False, "old_failure_relabelled": False}
    args = dict(group=group, source=source, output=output, authority=AUTHORITY,
                origin=origin, implementations=implementations, report=report)
    return value, args


class ContextControls(unittest.TestCase):
    def test_complete_two_identity_capsule_preserves_environment(self):
        value, args = context()
        before = dict(os.environ)
        self.assertEqual(target.verify_context(c.encoded(value), **args), value)
        self.assertEqual(dict(os.environ), before)
        self.assertNotEqual(value["native_invocation"], value["current_job"]["identity"]["invocation"])

    def test_each_provenance_domain_and_budget_must_match(self):
        value, args = context()
        for field, changed in (("group", "bytes"), ("native_invocation", "0-1"),
                              ("source", "/elsewhere"), ("output", "/elsewhere"),
                              ("recipe_budget_seconds", 181), ("implementation", {}),
                              ("native_files", {}), ("origin", {}), ("original_entry", {}),
                              ("original_comparison", {}), ("original_report", {})):
            with self.subTest(field=field), self.assertRaises((ValueError, KeyError)):
                target.verify_context(c.encoded(dict(value, **{field: changed})), **args)

    def test_reuse_flags_and_unknown_fields_refuse(self):
        value, args = context()
        for key in ("original_values_modified", "native_gate_reexecuted", "old_failure_relabelled"):
            with self.subTest(field=key), self.assertRaises(ValueError):
                target.verify_context(c.encoded(dict(value, **{key: True})), **args)
        with self.assertRaises(ValueError):
            target.verify_context(c.encoded(dict(value, ignored_field=True)), **args)

    def test_raw_api_change_and_same_producer_identity_refuse(self):
        value, args = context()
        damaged = copy.deepcopy(value)
        damaged["current_jobs_api"] += " "
        with self.assertRaises(ValueError):
            target.verify_context(c.encoded(damaged), **args)
        damaged = copy.deepcopy(value)
        damaged["current_job"]["identity"]["invocation"] = value["native_invocation"]
        with self.assertRaises(ValueError):
            target.verify_context(c.encoded(damaged), **args)

    def test_actual_request_outcome_cannot_be_promoted_or_renewed(self):
        value, args = context()
        for key, change in (("execution_qualified", True), ("request_budget_seconds", 16),
                            ("request_seconds", 15), ("request_seconds", -1)):
            changed = copy.deepcopy(value)
            changed["current_job"][key] = change
            with self.subTest(key=key), self.assertRaises(ValueError):
                target.verify_context(c.encoded(changed), **args)

    def test_whole_actual_original_function_source_position_is_bound(self):
        namespace = {"__file__": str(BEFORE / target.ENTRY_PATH), "Path": Path}
        fn = actual_function("shard_binding", namespace)
        module = types.ModuleType("unit")
        module.__dict__.update(namespace)
        # Function globals must be the actual admitted module dictionary.
        module.shard_binding = types.FunctionType(fn.__code__, module.__dict__)
        self.assertIs(target.original_function(module, ENTRY, "shard_binding"), module.shard_binding)
        module.shard_binding.__code__ = module.shard_binding.__code__.replace(co_filename="foreign.py")
        with self.assertRaises(ValueError):
            target.original_function(module, ENTRY, "shard_binding")

    def test_complete_dispatcher_inverse_and_all_other_functions_unchanged(self):
        original = (HERE / "original/.github/scripts/hia_native_observer_pipeline.py").read_bytes()
        revised = (HERE / "hia_native_observer_pipeline.py").read_bytes()
        edits = c.unique((HERE / "dispatcher-exact-diff.json").read_bytes())["edits"]
        recovered = revised
        for row in reversed(edits):
            self.assertEqual(recovered.count(row["after"].encode()), 1)
            recovered = recovered.replace(row["after"].encode(), row["before"].encode())
        self.assertEqual(recovered, original)
        old = {n.name: ast.get_source_segment(original.decode(), n)
               for n in ast.parse(original).body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
        new = {n.name: ast.get_source_segment(revised.decode(), n)
               for n in ast.parse(revised).body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
        self.assertEqual(set(old), set(new))
        self.assertEqual({k: v for k, v in old.items() if k != "main"},
                         {k: v for k, v in new.items() if k != "main"})


class ReceiptControls(unittest.TestCase):
    def setUp(self):
        self.owned = tempfile.TemporaryDirectory(prefix="hia-continuation-receipts-")
        self.addCleanup(self.owned.cleanup)
        self.output = Path(self.owned.name).resolve()

    def test_create_only_receipt_exact_bytes_and_mode(self):
        raw = b'{"separate":"complete"}\n'
        target.write_receipt(self.output, target.BATCH_CONTEXT, raw)
        path = self.output / target.BATCH_CONTEXT
        self.assertEqual(c.held_read(path), raw)
        self.assertEqual(path.stat().st_mode & 0o777, 0o400)
        with self.assertRaises(FileExistsError):
            target.write_receipt(self.output, target.BATCH_CONTEXT, b"overwrite")
        self.assertEqual(path.read_bytes(), raw)

    def test_receipt_directory_symlink_never_writes_outside(self):
        outside = self.output / "outside"
        outside.mkdir(mode=0o751)
        (self.output / target.DIRECTORY).symlink_to(outside, target_is_directory=True)
        with self.assertRaises((ValueError, OSError)):
            target.write_receipt(self.output, target.BATCH_CONTEXT, b"forbidden")
        self.assertEqual(list(outside.iterdir()), [])
        self.assertEqual(outside.stat().st_mode & 0o777, 0o751)

    def test_unknown_member_and_path_refuse(self):
        (self.output / target.DIRECTORY).mkdir()
        (self.output / target.DIRECTORY / "unknown").write_bytes(b"kept")
        with self.assertRaises(ValueError):
            target.write_receipt(self.output, target.BATCH_CONTEXT, b"forbidden")
        with self.assertRaises(ValueError):
            target.write_receipt(self.output, "../escape", b"forbidden")

    def test_original_export_remains_exact_and_inventories_complete_new_receipts(self):
        report = {"status": "ORIGINAL_SHARD_PASS", "original_shard": {"group": "batch"}}
        target.write_receipt(self.output, target.BATCH_CONTEXT, b"actual independent context")
        (self.output / "native.txt").write_bytes(b"immutable")
        def inventory(folder, excluded=()):
            files, directories = {}, []
            for path in sorted(Path(folder).rglob("*")):
                name = str(path.relative_to(folder))
                if path.is_dir():
                    directories.append(name)
                elif name not in excluded:
                    raw = c.held_read(path)
                    files[name] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                                   "mode": path.stat().st_mode & 0o777}
            return files, directories
        native = inventory(self.output)[0]["native.txt"]
        verified = []
        p = types.SimpleNamespace(verify_files=lambda out, files: verified.append((out, files)),
            inventory=inventory, relative_path=lambda name: Path(name),
            owned=lambda root, name: Path(root) / name,
            digest=lambda p: hashlib.sha256(Path(p).read_bytes()).hexdigest())
        q = types.SimpleNamespace(save_report=lambda p, value: Path(p).write_bytes(c.encoded(value)))
        ns = {"Path": Path, "shutil": shutil, "p": p, "q": q,
              "NATIVE_SEAL": "original-native.json", "SHARD_REPORT": "original-shard-report.json",
              "SHARD_SEAL": "original-shard.json"}
        export = actual_function("export", ns)
        destination = self.output / "temporary-destination"
        # The actual exporter forbids a destination inside the data being
        # inventoried; use a different owned sibling as the original CLI does.
        destination = Path(self.owned.name).with_name(Path(self.owned.name).name + "-export")
        self.addCleanup(lambda: shutil.rmtree(destination, ignore_errors=True))
        export(self.output, destination, {"files": {"native.txt": native}, "directories": []}, report)
        self.assertEqual(set(p.name for p in destination.iterdir()),
                         {"data", "original-shard-report.json", "original-shard.json"})
        seal = c.unique((destination / "original-shard.json").read_bytes())
        self.assertEqual(set(seal["files"]), {target.BATCH_CONTEXT})
        self.assertEqual((destination / "data" / target.BATCH_CONTEXT).read_bytes(), b"actual independent context")
        self.assertEqual((self.output / "native.txt").read_bytes(), b"immutable")
        self.assertEqual(len(verified), 1)


class WiringControls(unittest.TestCase):
    def setUp(self):
        self.owned = tempfile.TemporaryDirectory(prefix="hia-original-wiring-")
        self.addCleanup(self.owned.cleanup)
        self.output = Path(self.owned.name).resolve()
        self.events = []
        self.entry = types.ModuleType("fixed-original-entry")
        self.entry.r = types.SimpleNamespace()
        self.entry.p = types.SimpleNamespace()
        self.entry.q = types.SimpleNamespace()
        self.binding = target.Binding.__new__(target.Binding)
        b = self.binding
        b.entry, b.source, b.output = self.entry, self.output / "source", self.output
        b.action, b.group, b.authority = "shard", "batch", AUTHORITY
        b.native_admitted = b.active = b.exported = b.complete = False
        b.batch_selection = b.public_binding = None
        b.contexts, b.admitted, b.receipt_pins, b.wrappers = ExitStack(), {}, {}, {}
        b.original = {
            "admit_native": lambda *_a, **_k: self.events.append("original-native") or ({}, {}),
            "admit_shard": lambda *_a, **_k: ({}, {}),
            "export": lambda *_a, **_k: self.events.append("original-export"),
        }
        b.original_check = lambda *_a: self.events.append("original-check")
        b.implementations = {}
        b.implementation = lambda: {}
        b.entry_raw = b"entry"
        b.comparison_raw = b"comparison"
        b.verify_implementation = self.ownership
        for name, value in b.original.items():
            setattr(self.entry, name, value)
        self.entry.r.check_input_pins = b.original_check

    def ownership(self):
        for name, expected in self.binding.wrappers.items():
            obj = self.entry.r if name == "check_input_pins" else self.entry
            c.require(getattr(obj, name) is expected, "unit owned alias changed: " + name)

    def admit(self, *, exact=True):
        return self.entry.admit_native(self.output, Path("/compiler"),
            AUTHORITY["native_files"]["original-native.json"]["sha256"],
            AUTHORITY["native_invocation"], exact=exact)

    def test_original_native_admission_precedes_lazy_selection(self):
        b = self.binding
        def activate(_report):
            self.assertTrue(b.native_admitted)
            self.events.append("profile-activation")
            b.active = True
        b.activate = activate
        with b:
            self.admit()
            self.entry.r.check_input_pins(self.output, {})
            b.complete = True
        self.assertEqual(self.events, ["original-native", "profile-activation", "original-check"])

    def test_failed_original_admission_never_activates_or_creates_files(self):
        b = self.binding
        b.original["admit_native"] = mock.Mock(side_effect=ValueError("original refusal"))
        b.activate = mock.Mock(side_effect=AssertionError("must not select"))
        with self.assertRaisesRegex(ValueError, "original refusal"):
            with b:
                self.admit()
        self.assertFalse(b.native_admitted)
        b.activate.assert_not_called()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_reader_before_original_admission_refuses(self):
        with self.assertRaisesRegex(ValueError, "admission must precede"):
            with self.binding:
                self.entry.r.check_input_pins(self.output, {})

    def test_aggregate_requires_all_eight_original_admissions(self):
        b = self.binding
        b.action, b.group, b.native_admitted = "collect", None, True
        self.entry.groups = lambda: dict.fromkeys(("batch", "bytes", "config", "state",
                                                  "system", "json", "services", "storage"))
        with self.assertRaisesRegex(ValueError, "all eight"):
            with b:
                b.activate({})

    def test_export_before_real_complete_original_result_refuses(self):
        with self.assertRaisesRegex(ValueError, "completed selected original"):
            with self.binding:
                self.entry.export(self.output, self.output / "out", {}, {"status": "RUNNING"})
        self.assertNotIn("original-export", self.events)

    def test_readonly_aggregate_cannot_export_an_original_shard(self):
        self.binding.action, self.binding.group = "collect", None
        with self.assertRaises(ValueError):
            with self.binding:
                self.entry.export(self.output, self.output / "out", {}, {"status": "ORIGINAL_SHARD_PASS"})

    def test_native_invocation_and_native_seal_are_still_exact(self):
        for changed in ("invocation", "seal", "output"):
            with self.subTest(changed=changed):
                b = self.binding
                b.native_admitted = False
                with self.assertRaises(ValueError):
                    with b:
                        self.entry.admit_native(self.output if changed != "output" else self.output / "wrong",
                            Path("/compiler"),
                            "0" * 64 if changed == "seal" else AUTHORITY["native_files"]["original-native.json"]["sha256"],
                            "wrong" if changed == "invocation" else AUTHORITY["native_invocation"], exact=True)

    def test_all_owned_aliases_restore_after_first_failure(self):
        class First(ValueError):
            def add_note(self, note):
                raise AssertionError("override must not run")
        first = First("actual first business refusal")
        with self.assertRaises(First) as caught:
            with self.binding:
                self.entry.r.check_input_pins = lambda *_a: None
                raise first
        self.assertIs(caught.exception, first)
        self.assertTrue(first.__notes__)
        for name, value in self.binding.original.items():
            self.assertIs(getattr(self.entry, name), value)
        self.assertIs(self.entry.r.check_input_pins, self.binding.original_check)

    def test_entry_verification_failure_restores_every_alias(self):
        self.binding.verify_implementation = mock.Mock(side_effect=ValueError("late entry refusal"))
        with self.assertRaisesRegex(ValueError, "late entry refusal"):
            self.binding.__enter__()
        for name, value in self.binding.original.items():
            self.assertIs(getattr(self.entry, name), value)
        self.assertIs(self.entry.r.check_input_pins, self.binding.original_check)

    def test_missing_output_completion_cannot_return_success(self):
        with self.assertRaisesRegex(ValueError, "completed output"):
            with self.binding:
                pass

    def test_actual_original_shard_statement_order_is_preserved(self):
        events = []
        report = {"checks": [], "source_sha256": {}, "original_rust_comparisons": {}}
        def native(*_args, **kwargs):
            events.append("native-exact" if kwargs["exact"] else "native-recheck")
            return {"original": "seal"}, report
        def checks(_out, _report):
            events.append("check")
        def recipes(_out, result, _rustc, **kwargs):
            events.append("recipes")
            result["original_rust_comparisons"] = {"actual-fixture-recipe": {}}
        q = types.SimpleNamespace(save_report=lambda *_a: events.append("report"),
                                  sha=lambda *_a: "same")
        r = types.SimpleNamespace(check_input_pins=checks, executable=lambda name: Path(name),
                                  run_rust_recipes=recipes)
        ns = {"Path": Path, "copy": copy, "time": __import__("time"),
            "datetime": __import__("datetime").datetime, "timezone": __import__("datetime").timezone,
            "q": q, "r": r, "admit_native": native,
            "shard_binding": lambda *_a: {"group": "batch"},
            "compiler_record": lambda *_a: {"invocation_executable_sha256": "same"},
            "groups": lambda: {"batch": ("actual-fixture-recipe",)},
            "export": lambda *_a: events.append("export") or "abc",
            "fail": lambda *_a: self.fail("unexpected actual original shard failure")}
        fn = actual_function("shard", ns)
        result = fn(self.output, Path("/compiler"), "0" * 64, "producer", "batch",
                    self.output / "export", "/rustc")
        self.assertEqual(result["status"], "ORIGINAL_SHARD_PASS")
        self.assertEqual([e for e in events if e != "report"],
            ["native-exact", "check", "recipes", "check", "native-recheck", "export"])


class SelectionClosureControls(unittest.TestCase):
    def test_complete_document_domain_is_derived_and_no_original_success_is_inherited(self):
        selection = batch.Selection.__new__(batch.Selection)
        selection.c = c
        selection.originals = support.originals()
        selection.identity_raw = (HERE / "continuation_identity.py").read_bytes()
        selection.authority_raw = (HERE / "authority.json").read_bytes()
        selection.authority_pin = c.pin(selection.authority_raw)
        selection.profile_raw = (HERE / "batch_continuation_profile.py").read_bytes()
        selection.profile_pin = c.pin(selection.profile_raw)
        selection.proof = {"fixed-proof": b"strictly data only"}
        selection.current, selection.current_api = capsule()
        selection.source, selection.output = Path("/unit/source"), Path("/unit/output")
        selection.origin = {"native_invocation": AUTHORITY["native_invocation"]}
        selection.expected_job_name = selection.current["identity"]["job_name"]
        document, members = selection.document({"native_files": AUTHORITY["native_files"]})
        expected = {"continuation_identity.py", "authority.json", "batch_continuation_profile.py",
                    "current-job.json", "current-jobs-api.json", "proof--fixed-proof",
                    *(row["member"] for row in document["function_successors"]),
                    *(wrapper for _, wrapper in batch.ROLES.values())}
        self.assertEqual(set(members), expected)
        self.assertEqual(set(document["members"]), expected)
        self.assertFalse(document["original_recipe_success_inherited"])
        self.assertFalse(document["old_same_run_consumer_claimed_pass"])
        self.assertEqual(document["original_recipe_budget_seconds"], 180)
        self.assertEqual(len(document["function_successors"]), 5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
