# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source-only controls for declared original aggregate mutation epochs.

The real three frozen nested mutator code objects operate on private physical
files. Their full native/Rust evidence domains are not re-executed or claimed.
Protocol controls use explicitly synthetic reports/readers. Original FS.verify,
complete byte reads and physical identity transition checks execute unchanged.
"""
from pathlib import Path
import ast
import contextlib
import io
from contextlib import contextmanager
import copy
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).absolute().parent))
import hia_native_aggregate_mutation_profile as p

DATA = Path(os.environ.get("AGGREGATE_EPOCH_DATA", str(Path(__file__).resolve().parents[2]))).resolve(strict=True)
_TEMP_EVIDENCE = None if "AGGREGATE_EPOCH_EVIDENCE" in os.environ else tempfile.TemporaryDirectory(prefix="aggregate-epoch-source-controls-")
EVIDENCE = Path(os.environ.get("AGGREGATE_EPOCH_EVIDENCE", _TEMP_EVIDENCE.name if _TEMP_EVIDENCE else "")).resolve(strict=True)
SOURCE_PINS = {'scripts/compare_hia_runtime_rust.py': {'bytes': 199224, 'sha256': 'c4fea83804820a9627d525e623dcd78216ddd1df329ff3fbe86037283b609386', 'git_blob': 'ece45fb8dc961397c394270e1f3328618e51f328'}, 'scripts/hia_native_rust_pipeline.py': {'bytes': 51789, 'sha256': 'fd8077ee6406caaea16ee5be5b8275c54390500239db388d0b41b3bdb5635dbd', 'git_blob': '2e719ae0470debd3d147e9dc86d70f8db5b4b046'}, 'tests/hia_native/check_result_value_evidence.py': {'bytes': 5690, 'sha256': '2f63a33190a0ac71e69fd2a897a7a6aacc799acd6eb8e369d90f905530528180', 'git_blob': 'fe15b944ea7790b77c1fceb010c5fc071700298c'}, 'tests/hia_native/check_public_registry_evidence.py': {'bytes': 7512, 'sha256': 'fe4949a8cb9b433a2f4d0ed0882b078278d18570f023200841dd632e7b95a934', 'git_blob': '1bd51101871cc09afefcfcf63a18f0b86f0c7156'}, 'scripts/check_result_storage_evidence.py': {'bytes': 17602, 'sha256': '34c935517aa1012e5b2953ded98fdf1eb92ccfe3e7abea78e6a638aaa6779525', 'git_blob': '54ab4bdbfb1ecffed49843bc09019a9569c5287f'}, 'scripts/hia_native_result_storage_pipeline.py': {'bytes': 20764, 'sha256': '9628fb42ea88466cbc758a318d3aef59d7a2b980ebe7da0b645408bfab394b27', 'git_blob': 'e3ac5e4351ce6f3d7624e6e08bf9063cbeaed2e0'}, 'scripts/result_value_registry.py': {'bytes': 5088, 'sha256': 'cd919cd9f9e6ef1fde8de7ed5c13daaff47c7dcd2e76b453c8509144d369735a', 'git_blob': '8c5d51ffa05df9c91f2c5b1002ff9692232174c0'}, 'tests/hia_native/result_reference/request_result.rs': {'bytes': 7965, 'sha256': '62b1026bc8505d588818a060684ee3d6912f7deac832c8d00895254dbe8d19c1', 'git_blob': 'f43d0d8e447bf9f1930b4c81f7c1228bcdd225dc'}, 'native/public_tool_dispatch.hepta': {'bytes': 205797, 'sha256': '0c5d6aa6f14cee254bfe8a0ec01114153587b9789a05845a1cd0037e2cb9caf4', 'git_blob': '5130b31b165c5a2155f23e767a76a28770fb2c4a'}, 'native/request_storage_json.hepta': {'bytes': 116787, 'sha256': '3dca192460879ca124649f17bfa753f8aabf76a734b0560e9096f1c723007128', 'git_blob': 'e86f686d54d3bd6e9e30bd5c9211e37af486576c'}}


def check(value, message="private test validator"):
    if not value:
        raise ValueError(message)


def cell(value):
    return (lambda: value).__closure__[0]


def nested_code(raw, name):
    main = next(c for c in compile(raw, "<search>", "exec").co_consts
                if type(c) is types.CodeType and c.co_name == "main")
    return next(c for c in main.co_consts
                if type(c) is types.CodeType and c.co_name == name)


def save(name, value):
    path = EVIDENCE / name
    with path.open("xb") as stream:
        stream.write(p.encoded(value))


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="epoch-", dir=EVIDENCE)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        self.output = self.root / "output"
        self.source.mkdir()
        self.output.mkdir()
        manifest = SOURCE_PINS
        if (DATA / "manifest.json").exists():
            self.assertEqual(json.loads((DATA / "manifest.json").read_bytes()), manifest)
        for name in manifest:
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            raw = (DATA / name).read_bytes()
            self.assertEqual(p.pin(raw), manifest[name])
            path.write_bytes(raw)
            path.chmod(0o644)
        self.inventory = p.preparation.snapshot(self.source)
        self.before = p.capture_source(self.source, self.inventory)

    def physical_selection(self):
        # Synthetic complete closure, unchanged real FS Selection.verify.
        selection = object.__new__(p.filesystem.Selection)
        selection.source = self.source
        selection.private = self.root / "filesystem-private"
        shutil.copytree(self.source, selection.private)
        for directory in (selection.private, *[x for x in selection.private.rglob('*') if x.is_dir()]):
            directory.chmod(0o700)
        selection.expected = copy.deepcopy(self.inventory)
        selection.successors = {}
        selection.selected_inventory = copy.deepcopy(self.inventory)
        selection.implementation = Path(p.filesystem.__file__).read_bytes()
        selection.description = {"schema": "source-control-synthetic-private-closure"}
        receipt = selection.private / p.filesystem.RECEIPT
        receipt.write_bytes(p.filesystem.encoded(selection.description))
        receipt.chmod(0o400)
        selection.files, selection.directories = p.filesystem._namespace(selection.private)
        selection.source_files = p.filesystem._identities(self.source, self.inventory)
        selection.verify()
        return selection

    def actual_mutator(self, ordinal):
        stage = p.STAGES[ordinal]
        path = self.source / stage["source"]
        raw = path.read_bytes()
        checker = self.source / stage["checker"]
        whole = compile(checker.read_bytes(), str(checker), "exec", dont_inherit=True)
        main = next(c for c in whole.co_consts if type(c) is types.CodeType and c.co_name == "main")
        name = "mutate" if ordinal == 2 else "reject"
        code = next(c for c in main.co_consts if type(c) is types.CodeType and c.co_name == name)
        controls, report = [], {"controls": []}
        baseline = {"source_sha256": p.pin(raw)["sha256"]}
        def valid(*_args, **_kwargs):
            check(path.read_bytes() == raw, "real source byte mutation")
            return baseline
        for folder in ("build", "native", "original", "processes"):
            (self.root / folder).mkdir(exist_ok=True)
        restore = self.output / "mutation"
        restore.mkdir(exist_ok=True)
        (restore / "restoration").mkdir(exist_ok=True)
        env = {
            "Path": Path, "stat": stat, "controls": controls,
            "regular": lambda q: Path(q).read_bytes(), "read": lambda q: Path(q).read_bytes(),
            "require": check, "root": self.source, "output": self.output,
            "report": {}, "before": baseline, "completed": lambda *a: None,
            "original_evidence": valid, "build": self.root / "build",
            "native": self.root / "native", "original": self.root / "original",
            "processes": self.root / "processes",
            "encoded": p.encoded, "sha": lambda b: hashlib.sha256(b).hexdigest(),
            "__name__": "source_control_actual_mutator",
        }
        if ordinal == 2:
            env.update(output=restore, report=report,
                save=lambda: (restore / "result.json").write_bytes(p.encoded(report)))
        fn = types.FunctionType(code, env, name,
            (None,) if ordinal == 0 else None,
            tuple(cell(env[key]) for key in code.co_freevars) or None)
        if ordinal == 1:
            fn.__kwdefaults__ = {"updates": None, "changed_report": None}
        if ordinal == 0:
            fn("original-function-custody", valid, {path: raw + b"\n// test damage\n"})
        elif ordinal == 1:
            fn("changed-executed-HIA-source", updates={path: raw + b"\n"})
        else:
            fn("native-source-byte", [(path, lambda b: b + b"\n")], valid)
        self.assertEqual(path.read_bytes(), raw)
        return {"checker": p.pin(checker.read_bytes()), "source": stage["source"],
            "actual_code_name": code.co_qualname, "actual_code_filename": code.co_filename,
            "actual_code_firstlineno": code.co_firstlineno,
            "code_object_taken_from_full_original_compilation": True,
            "full_original_business_domain_executed": False,
            "actual_mutator_rows": report["controls"] if ordinal == 2 else controls}

    @contextmanager
    def modules(self):
        storage = types.ModuleType("hia_native_result_storage_pipeline")
        rust = types.ModuleType("compare_hia_runtime_rust")
        pipeline = types.ModuleType("hia_native_rust_pipeline")
        specs = ((storage, "scripts/hia_native_result_storage_pipeline.py", p.STORAGE_FUNCTIONS),
            (rust, "scripts/compare_hia_runtime_rust.py", p.RUST_FUNCTIONS),
            (pipeline, "scripts/hia_native_rust_pipeline.py", ("collect", "main")))
        for mod, name, wanted in specs:
            mod.__file__ = str(self.source / name)
            mod.ROOT = self.source
            codes = p.compiled_functions((self.source / name).read_bytes(), mod.__file__)
            for item in wanted:
                setattr(mod, item, types.FunctionType(codes[item], mod.__dict__, item))
        rust.storage_pipeline = storage
        pipeline.r = rust
        previous = {mod.__name__: sys.modules.get(mod.__name__) for mod, _, _ in specs}
        for mod, _, _ in specs:
            sys.modules[mod.__name__] = mod
        try:
            yield pipeline, rust, storage
        finally:
            for mod, _, _ in specs:
                if previous[mod.__name__] is None:
                    sys.modules.pop(mod.__name__, None)
                else:
                    sys.modules[mod.__name__] = previous[mod.__name__]

    def binding(self, pipeline):
        selections = []
        for cls in (p.filesystem.Selection, p.view.Selection, p.batch.Selection):
            item = object.__new__(cls)
            item.source = self.source
            item.expected = copy.deepcopy(self.inventory)
            item.source_files = {name: p.legacy(row) for name, row in self.before.items()}
            selections.append(item)
        return p.Binding(pipeline, self.source, self.output, self.inventory,
            ["collect", "--output", str(self.output)], tuple(selections))

    def synthetic_report(self):
        report = {"status": "PASS", "phase": "complete", "checks": [],
            "original_rust_comparisons": {"synthetic": {"test_only": True}}}
        commands = {}
        for stage in p.STAGES:
            cmd = ["/actual/python3", "-I", "-B", str(self.source / stage["checker"]), "--unchanged"]
            commands[stage["key"]] = cmd
            result = {"status": "PASS",
                "rejected" if stage["key"] == "result-storage" else "rejections": stage["rejections"]}
            out = p.encoded(result)
            paths = {stage["input"]: b'{"synthetic":true}\n',
                stage["result"]: p.encoded(result),
                stage["check"] + ".stdout": out, stage["check"] + ".stderr": b""}
            for name, raw in paths.items():
                path = self.output / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
            row = {"name": stage["check"], "command": cmd,
                "phase": "original_rust_comparison", "timeout_seconds": 180,
                "exit_code": 0, "timed_out": False, "start_error": None,
                "elapsed_seconds": 0.01, "stdout_bytes": len(out), "stderr_bytes": 0,
                "stdout_sha256": p.pin(out)["sha256"], "stderr_sha256": p.pin(b"")["sha256"]}
            report["checks"].append(row)
            report[stage["field"]] = {"source_control_synthetic_reader": stage["key"]}
        self.commands = commands
        return report

    @contextmanager
    def synthetic_readers(self):
        with mock.patch.object(p, "selected_command",
                side_effect=lambda _r, stage, _s, _o: self.commands[stage["key"]]), \
             mock.patch.object(p, "selected_evidence",
                side_effect=lambda _r, stage, _s, _o, report: report[stage["field"]]):
            yield

    def receipt_fixture(self):
        report = self.synthetic_report()
        root = self.output / p.TRANSPORT
        p.filesystem._make_private(root, {})
        retained, before = {}, self.before
        with self.synthetic_readers():
            for i, stage in enumerate(p.STAGES):
                self.actual_mutator(i)
                after = p.capture_source(self.source, self.inventory)
                value = {"schema": p.PROFILE, "status": "OBSERVED_RESTORED_SOURCE", "ordinal": i,
                    "stage": stage, "before": before, "after": after,
                    "changed_source_identities": p.validate_transition(before, after, stage["source"]),
                    "all_source_bytes_and_modes_restored": True,
                    "control": p.observed_control(None, stage, self.source, self.output, report),
                    "bounded_scope_elapsed_ns": 1,
                    "elapsed_scope_includes_original_reader_and_full_source_readback": True}
                raw = p.write_new(root, p.receipt_name(i), value)
                retained[p.receipt_name(i)] = raw
                before = after
            (self.output / "result.json").write_bytes(p.encoded(report))
            def complete_main():
                sys.stdout.write(p.control_stdout(report).decode("utf-8"))
                return 0
            status, _destination = p.capture_original_main(complete_main, self.output)
            self.assertEqual(status, 0)
            captured, captured_meta = p.read_captured(self.output, report)
            implementations = p.implementation_identity(Path(p.__file__).parent)
            arguments = ["collect", "--output", str(self.output)]
            index = {"schema": p.PROFILE, "source_root": str(self.source), "output_root": str(self.output),
                "source_inventory": self.inventory, "implementations": implementations,
                "arguments": arguments, "original_result": p.pin(p.encoded(report)),
                "original_stdout": p.pin(captured), "original_stdout_capture": p.pin(captured_meta),
                "stages": list(retained), "stage_files": {k: p.pin(v) for k, v in retained.items()},
                "original_command_and_assertions_unchanged": True, "historical_pass_relabelled": False,
                "source_time_fields_accepted_only_after_exact_successful_controls": True,
                "original_selection_verify_functions_unchanged": True,
                "all_non_time_source_identity_fields_preserved": True,
                "new_native_calls": 0, "new_rust_processes": 0}
            p.write_new(root, p.INDEX, index)
        return report, implementations, arguments

    def admit(self, fixture):
        report, implementations, arguments = fixture
        with self.synthetic_readers():
            return p.admit(self.output, self.source, self.inventory, None,
                implementations, arguments, report)

    def rewrite(self, path, transform):
        value = json.loads(path.read_bytes())
        transform(value)
        path.chmod(0o600)
        path.write_bytes(p.encoded(value))
        path.chmod(0o400)


class ActualMutationControls(Fixture):
    def prove(self, ordinal):
        selection = self.physical_selection()
        detail = self.actual_mutator(ordinal)
        after = p.capture_source(self.source, self.inventory)
        with self.assertRaisesRegex(ValueError, "original source member identity changed"):
            selection.verify()
        changed = p.validate_transition(self.before, after, p.STAGES[ordinal]["source"])
        self.assertEqual(changed, [p.STAGES[ordinal]["source"]])
        selection.source_files = {name: p.legacy(row) for name, row in after.items()}
        selection.verify()
        save("actual-mutator-" + str(ordinal) + ".json",
            {"scope": "unchanged nested mutator plus unchanged FS.verify; no native/Rust",
             "before": self.before, "after": after, "changed": changed, "mutator": detail,
             "old_guard_rejected": True, "new_scope_transition_accepted": True,
             "original_guard_after_transition_passed": True})

    def test_original_result_value_write_restore_and_original_guard(self):
        self.prove(0)

    def test_original_public_registry_write_restore_and_original_guard(self):
        self.prove(1)

    def test_original_storage_write_restore_and_original_guard(self):
        self.prove(2)

    def test_other_source_time_change_rejected(self):
        self.actual_mutator(1)
        after = p.capture_source(self.source, self.inventory)
        with self.assertRaisesRegex(ValueError, "undeclared"):
            p.validate_transition(self.before, after, p.STAGES[0]["source"])

    def test_identical_bytes_replaced_inode_rejected(self):
        name = p.STAGES[0]["source"]
        path = self.source / name
        other = path.with_name("replacement.tmp")
        other.write_bytes(path.read_bytes())
        other.chmod(stat.S_IMODE(path.stat().st_mode))
        os.replace(other, path)
        after = p.capture_source(self.source, self.inventory)
        with self.assertRaisesRegex(ValueError, "non-time"):
            p.validate_transition(self.before, after, name)

    def test_declared_source_unrestored_bytes_rejected(self):
        path = self.source / p.STAGES[0]["source"]
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "bytes or mode"):
            p.capture_source(self.source, self.inventory)

    def test_declared_source_unrestored_mode_rejected(self):
        (self.source / p.STAGES[0]["source"]).chmod(0o600)
        with self.assertRaisesRegex(ValueError, "bytes or mode"):
            p.capture_source(self.source, self.inventory)

    def test_complete_extra_namespace_rejected(self):
        (self.source / "scripts/extra.py").write_bytes(b"# extra\n")
        with self.assertRaisesRegex(ValueError, "namespace"):
            p.capture_source(self.source, self.inventory)

    def test_hardlink_and_symlink_rejected(self):
        path = self.source / p.STAGES[0]["source"]
        alias = self.root / "alias"
        os.link(path, alias)
        with self.assertRaises(ValueError):
            p.capture_source(self.source, self.inventory)
        alias.unlink()
        raw = path.read_bytes()
        path.unlink()
        alias.write_bytes(raw)
        path.symlink_to(alias)
        with self.assertRaises((ValueError, OSError)):
            p.capture_source(self.source, self.inventory)

    def test_all_seven_non_time_fields_rejected(self):
        name = p.STAGES[0]["source"]
        for at in range(7):
            with self.subTest(field=p.FIELDS[at]):
                after = copy.deepcopy(self.before)
                row = list(after[name])
                row[at] += 1
                after[name] = row
                with self.assertRaisesRegex(ValueError, "non-time"):
                    p.validate_transition(self.before, after, name)

    def test_incomplete_or_boolean_identity_rejected(self):
        name = p.STAGES[0]["source"]
        for row in (list(self.before[name][:-1]), [True, *self.before[name][1:]]):
            after = dict(self.before, **{name: row})
            with self.assertRaisesRegex(ValueError, "nine-field"):
                p.validate_transition(self.before, after, name)
        with self.assertRaisesRegex(ValueError, "namespace"):
            p.validate_transition(self.before, {}, name)


class FrozenCallerControls(Fixture):
    def test_whole_frozen_original_code_and_configuration_bind(self):
        with self.modules() as (pipeline, _rust, _storage):
            binding = self.binding(pipeline)
            binding._owner()
            self.assertEqual(binding.configuration["MAX_RECEIPT_BYTES"], 64 << 20)
            self.assertEqual(len(binding.support_functions), 11)

    def test_changed_checker_even_with_rehashed_inventory_rejected(self):
        name = p.STAGES[0]["checker"]
        path = self.source / name
        path.write_bytes(path.read_bytes() + b"\n")
        self.inventory = p.preparation.snapshot(self.source)
        with self.modules() as (pipeline, _rust, _storage):
            with self.assertRaisesRegex(ValueError, "frozen checker"):
                self.binding(pipeline)

    def test_changed_original_control_code_filename_rejected(self):
        with self.modules() as (pipeline, rust, _storage):
            fn = rust.run_result_values_controls
            fn.__code__ = fn.__code__.replace(co_filename="/unadmitted/same.py")
            with self.assertRaisesRegex(ValueError, "code identity"):
                self.binding(pipeline)

    def test_changed_original_control_code_line_rejected(self):
        with self.modules() as (pipeline, rust, _storage):
            fn = rust.run_result_values_controls
            fn.__code__ = fn.__code__.replace(co_firstlineno=fn.__code__.co_firstlineno + 1)
            with self.assertRaisesRegex(ValueError, "code identity"):
                self.binding(pipeline)

    def test_changed_control_defaults_rejected(self):
        with self.modules() as (pipeline, rust, _storage):
            rust.run_result_values_controls.__defaults__ = (None,)
            with self.assertRaisesRegex(ValueError, "defaults"):
                self.binding(pipeline)

    def test_changed_collect_code_rejected(self):
        with self.modules() as (pipeline, _rust, _storage):
            pipeline.collect.__code__ = pipeline.collect.__code__.replace(co_filename="/other/collect.py")
            with self.assertRaisesRegex(ValueError, "code identity"):
                self.binding(pipeline)

    def test_changed_storage_module_ownership_rejected(self):
        with self.modules() as (pipeline, _rust, storage):
            sys.modules[storage.__name__] = types.ModuleType(storage.__name__)
            with self.assertRaisesRegex(ValueError, "storage control owner"):
                self.binding(pipeline)

    def test_late_command_builder_code_rejected(self):
        with self.modules() as (pipeline, rust, _storage):
            binding = self.binding(pipeline)
            fn = rust.result_values_control_command
            fn.__code__ = fn.__code__.replace(co_filename="/late/command.py")
            with self.assertRaisesRegex(ValueError, "reader or command"):
                binding._owner()

    def test_late_fixed_scope_configuration_rejected(self):
        with self.modules() as (pipeline, _rust, _storage):
            binding = self.binding(pipeline)
            old = p.STAGES[0]["source"]
            try:
                p.STAGES[0]["source"] = p.STAGES[1]["source"]
                with self.assertRaisesRegex(ValueError, "configuration"):
                    binding._owner()
            finally:
                p.STAGES[0]["source"] = old

    def test_unknown_or_out_of_order_call_rejected_before_effect(self):
        with self.modules() as (pipeline, _rust, _storage):
            binding = self.binding(pipeline)
            binding.active = True
            with self.assertRaisesRegex(ValueError, "out-of-order"):
                binding._call(1, self.output, {}, None)
            binding.active = False
            wrapped = binding._wrapper(0)
            with self.assertRaisesRegex(ValueError, "unexpected"):
                wrapped(self.output, {})
            self.assertIsInstance(binding.first_error, ValueError)
            self.assertFalse(binding.records)

    def test_foreign_caller_rejected_before_effect(self):
        with self.modules() as (pipeline, _rust, _storage):
            binding = self.binding(pipeline)
            binding.active = True
            wrapped = binding._wrapper(0)
            with self.assertRaisesRegex(ValueError, "unchanged original aggregate"):
                wrapped(self.output, {"status": "RUNNING", "phase": "original_rust_comparison"})
            self.assertIsInstance(binding.first_error, ValueError)
            self.assertFalse(binding.records)


class ReceiptControls(Fixture):
    def test_complete_three_stage_receipt_reopens_full_data(self):
        fixture = self.receipt_fixture()
        index = self.admit(fixture)
        self.assertEqual(len(index["stages"]), 3)
        save("synthetic-complete-receipt.json", {
            "scope": "data protocol; explicitly synthetic original reader/report values",
            "index": index, "native_or_rust_executed": False})

    def test_partial_three_stage_namespace_rejected(self):
        fixture = self.receipt_fixture()
        (self.output / p.TRANSPORT / p.receipt_name(2)).unlink()
        with self.assertRaisesRegex(ValueError, "namespace"):
            self.admit(fixture)

    def test_additional_namespace_rejected(self):
        fixture = self.receipt_fixture()
        (self.output / p.TRANSPORT / "unexpected").write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "namespace"):
            self.admit(fixture)

    def test_changed_stage_full_pin_rejected(self):
        fixture = self.receipt_fixture()
        path = self.output / p.TRANSPORT / p.receipt_name(0)
        self.rewrite(path, lambda v: v.update(bounded_scope_elapsed_ns=2))
        with self.assertRaisesRegex(ValueError, "receipt changed"):
            self.admit(fixture)

    def test_rehashed_stage_non_time_and_chain_rejected(self):
        fixture = self.receipt_fixture()
        root = self.output / p.TRANSPORT
        path = root / p.receipt_name(1)
        name = p.STAGES[1]["source"]
        def change(value):
            value["before"][name][1] += 1
            value["after"][name][1] += 1
        self.rewrite(path, change)
        self.rewrite(root / p.INDEX,
            lambda v: v["stage_files"].update({p.receipt_name(1): p.pin(path.read_bytes())}))
        with self.assertRaisesRegex(ValueError, "chain"):
            self.admit(fixture)

    def test_changed_implementation_source_inventory_command_rejected(self):
        fixture = self.receipt_fixture()
        for position in (0, 1, 2):
            report, implementation, arguments = copy.deepcopy(fixture)
            if position == 0:
                implementation["hia_native_prepare.py"]["bytes"] += 1
            elif position == 1:
                arguments.append("--unexecuted")
            else:
                report["status"] = "HOLD"
            with self.subTest(position=position), self.assertRaises(ValueError):
                self.admit((report, implementation, arguments))

    def test_original_process_bad_status_deadline_or_command_rejected(self):
        report = self.synthetic_report()
        stage = p.STAGES[0]
        bad = [("exit_code", 1), ("exit_code", True), ("timed_out", True),
            ("start_error", "missing"), ("timeout_seconds", 181),
            ("elapsed_seconds", 180.001), ("elapsed_seconds", float("nan")),
            ("elapsed_seconds", -1), ("command", ["foreign"]), ("phase", "foreign")]
        with self.synthetic_readers():
            for field, value in bad:
                changed = copy.deepcopy(report)
                changed["checks"][0][field] = value
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    p.observed_control(None, stage, self.source, self.output, changed)

    def test_original_stream_mutation_or_missing_reader_value_rejected(self):
        report = self.synthetic_report()
        stage = p.STAGES[0]
        out = self.output / (stage["check"] + ".stdout")
        with self.synthetic_readers():
            out.write_bytes(out.read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "streams"):
                p.observed_control(None, stage, self.source, self.output, report)
        report = self.synthetic_report()
        with mock.patch.object(p, "selected_command", return_value=self.commands[stage["key"]]), \
             mock.patch.object(p, "selected_evidence", return_value={"wrong": True}):
            with self.assertRaisesRegex(ValueError, "reader result"):
                p.observed_control(None, stage, self.source, self.output, report)

    def test_duplicate_original_process_completion_rejected(self):
        report = self.synthetic_report()
        report["checks"].append(copy.deepcopy(report["checks"][0]))
        with self.synthetic_readers(), self.assertRaisesRegex(ValueError, "duplicated"):
            p.observed_control(None, p.STAGES[0], self.source, self.output, report)

    def test_final_stage_or_index_mutation_during_admission_rejected(self):
        fixture = self.receipt_fixture()
        path = self.output / p.TRANSPORT / p.receipt_name(2)
        original = p.capture_source
        def late(*a):
            answer = original(*a)
            self.rewrite(path, lambda v: v.update(bounded_scope_elapsed_ns=99))
            return answer
        with mock.patch.object(p, "capture_source", side_effect=late), \
             self.assertRaisesRegex(ValueError, "member changed during admission"):
            self.admit(fixture)

    def test_receipt_mode_and_canonical_bytes_rejected(self):
        fixture = self.receipt_fixture()
        path = self.output / p.TRANSPORT / p.INDEX
        path.chmod(0o600)
        with self.assertRaisesRegex(ValueError, "mode"):
            self.admit(fixture)
        path.write_bytes(json.dumps(json.loads(path.read_bytes()), indent=2).encode())
        path.chmod(0o400)
        with self.assertRaisesRegex(ValueError, "canonical"):
            self.admit(fixture)

    def test_first_business_error_survives_owner_error_and_override(self):
        class Primary(RuntimeError):
            def add_note(self, _value):
                raise AssertionError("virtual add_note must not execute")
        primary = Primary("original failure")
        binding = object.__new__(p.Binding)
        binding.lock = __import__("threading").RLock()
        binding.first_error = primary
        binding.finished = False
        binding.active = True
        binding.rust = types.SimpleNamespace()
        original = lambda: None
        wrapper = lambda: None
        binding.rust.control = wrapper
        binding.wrappers = {"control": wrapper}
        binding.originals = {"control": original}
        binding._owner = mock.Mock(side_effect=ValueError("secondary owner"))
        self.assertFalse(binding.__exit__(Primary, primary, None))
        self.assertIs(binding.rust.control, original)
        self.assertFalse(binding.active)
        self.assertIn("secondary owner", primary.__notes__[0])

    def test_foreign_alias_is_not_overwritten_on_exit(self):
        binding = object.__new__(p.Binding)
        binding.lock = __import__("threading").RLock()
        binding.first_error = None
        binding.active = True
        foreign, wrapper, original = object(), object(), object()
        binding.rust = types.SimpleNamespace(control=foreign)
        binding.wrappers = {"control": wrapper}
        binding.originals = {"control": original}
        binding._owner = mock.Mock(side_effect=ValueError("namespace ownership changed"))
        with self.assertRaisesRegex(ValueError, "namespace ownership"):
            binding.__exit__(None, None, None)
        self.assertIs(binding.rust.control, foreign)
        self.assertFalse(binding.active)


class CaptureAndDispatcherControls(Fixture):
    def publication(self, destination):
        binding = object.__new__(p.Binding)
        binding.active = False
        binding.finished = True
        binding.published = False
        binding.first_error = None
        binding.original_stdout = destination
        binding.output = self.output
        binding.root = self.output / p.TRANSPORT
        binding.records = {p.receipt_name(i): (binding.root / p.receipt_name(i)).read_bytes()
                           for i in range(3)}
        return binding

    def test_regular_owned_file_has_real_fileno_and_does_not_publish(self):
        sink = io.StringIO()
        def main():
            self.assertTrue(stat.S_ISREG(os.fstat(sys.stdout.fileno()).st_mode))
            print("complete original unicode: \u03b1")
            return 0
        with contextlib.redirect_stdout(sink):
            code, target = p.capture_original_main(main, self.output)
            self.assertEqual(code, 0)
            self.assertIs(target, sink)
        self.assertEqual(sink.getvalue(), "")
        raw = (self.output / p.TRANSPORT / p.STDOUT).read_bytes()
        self.assertEqual(raw, "complete original unicode: \u03b1\n".encode())
        meta = json.loads((self.output / p.TRANSPORT / p.STDOUT_META).read_bytes())
        self.assertTrue(meta["complete_stdout"])
        self.assertFalse(meta["success_published"])

    def test_complete_admit_precedes_exact_original_success_publication(self):
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink):
            fixture = self.receipt_fixture()
            binding = self.publication(sink)
            binding.finished = False
            with self.assertRaisesRegex(ValueError, "complete successful"):
                binding.publish_stdout()
            self.assertEqual(sink.getvalue(), "")
            self.admit(fixture)
            binding.finished = True
            binding.publish_stdout()
            self.assertEqual(sink.getvalue().encode(), p.control_stdout(fixture[0]))
            with self.assertRaisesRegex(ValueError, "complete successful"):
                binding.publish_stdout()

    def test_original_main_failure_preserves_full_stdout_and_error_object(self):
        error = RuntimeError("actual original main failed")
        sink = io.StringIO()
        def main():
            print("complete original diagnostic")
            raise error
        with contextlib.redirect_stdout(sink):
            with self.assertRaises(RuntimeError) as caught:
                p.capture_original_main(main, self.output)
            self.assertIs(caught.exception, error)
        self.assertEqual(sink.getvalue(), "")
        self.assertEqual((self.output / p.TRANSPORT / p.STDOUT).read_bytes(),
                         b"complete original diagnostic\n")
        meta = json.loads((self.output / p.TRANSPORT / p.STDOUT_META).read_bytes())
        self.assertEqual(meta["status"], "HOLD")
        self.assertTrue(meta["complete_stdout"])
        self.assertFalse(meta["success_published"])

    def test_nonzero_original_main_keeps_full_stdout_and_refuses(self):
        sink = io.StringIO()
        def main():
            print("actual main nonzero")
            return 1
        with contextlib.redirect_stdout(sink), self.assertRaisesRegex(ValueError, "did not succeed"):
            p.capture_original_main(main, self.output)
        self.assertEqual(sink.getvalue(), "")
        self.assertEqual((self.output / p.TRANSPORT / p.STDOUT).read_bytes(), b"actual main nonzero\n")

    def test_admission_failure_does_not_publish_original_success(self):
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink):
            fixture = self.receipt_fixture()
            path = self.output / p.TRANSPORT / p.receipt_name(0)
            self.rewrite(path, lambda v: v.update(bounded_scope_elapsed_ns=123))
            with self.assertRaisesRegex(ValueError, "receipt changed"):
                self.admit(fixture)
        self.assertEqual(sink.getvalue(), "")
        self.assertEqual((self.output / p.TRANSPORT / p.STDOUT).read_bytes(),
                         p.control_stdout(fixture[0]))

    def test_actual_64_mib_boundary_refuses_incomplete_stream(self):
        sink = io.StringIO()
        def main():
            sys.stdout.write("x" * (64 << 20))
            sys.stdout.write("!")
            return 0
        with contextlib.redirect_stdout(sink), self.assertRaises(OverflowError):
            p.capture_original_main(main, self.output)
        path = self.output / p.TRANSPORT / p.STDOUT
        self.assertEqual(path.stat().st_size, 64 << 20)
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),
                         hashlib.sha256(b"x" * (64 << 20)).hexdigest())
        meta = json.loads((self.output / p.TRANSPORT / p.STDOUT_META).read_bytes())
        self.assertEqual(meta["rejected_write_bytes"], 1)
        self.assertFalse(meta["complete_stdout"])
        self.assertEqual(meta["status"], "HOLD")
        self.assertEqual(sink.getvalue(), "")

    def test_unaccounted_fileno_write_is_rejected(self):
        sink = io.StringIO()
        def main():
            os.write(sys.stdout.fileno(), b"not written through original Python print")
            return 0
        with contextlib.redirect_stdout(sink), self.assertRaisesRegex(ValueError, "bypassed"):
            p.capture_original_main(main, self.output)
        self.assertEqual(sink.getvalue(), "")
        private = self.output.with_name(self.output.name + ".aggregate-stdout-private")
        self.assertEqual((private / p.STDOUT).read_bytes(),
                         b"not written through original Python print")

    def test_changed_stdout_after_admit_cannot_publish(self):
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink):
            fixture = self.receipt_fixture()
            self.admit(fixture)
            binding = self.publication(sink)
            path = self.output / p.TRANSPORT / p.STDOUT
            path.chmod(0o600);path.write_bytes(path.read_bytes() + b"\n");path.chmod(0o400)
            with self.assertRaisesRegex(ValueError, "stdout differs"):
                binding.publish_stdout()
        self.assertEqual(sink.getvalue(), "")

    def test_foreign_or_short_publication_destination_refused(self):
        fixture = self.receipt_fixture()
        sink = io.StringIO()
        binding = self.publication(sink)
        with self.assertRaisesRegex(ValueError, "destination changed"):
            binding.publish_stdout()
        class Short(io.StringIO):
            def write(self, text):
                return len(text) - 1
        short = Short()
        binding.original_stdout = short
        with contextlib.redirect_stdout(short), self.assertRaisesRegex(ValueError, "truncated"):
            binding.publish_stdout()
        self.assertFalse(binding.published)
        class Noop(io.StringIO):
            def write(self, text):
                return None
        noop = Noop()
        binding.original_stdout = noop
        with contextlib.redirect_stdout(noop), self.assertRaisesRegex(ValueError, "truncated"):
            binding.publish_stdout()
        self.assertEqual(noop.getvalue(), "")
        self.assertFalse(binding.published)

    def test_first_error_and_cause_preserved_through_outer_guard(self):
        class First(RuntimeError):
            def add_note(self, _):
                raise RuntimeError("virtual add_note")
        first = First("first original control failure")
        cause = OSError("original reason")
        first.__cause__ = cause
        current = ValueError("old profile cleanup failure")
        def final_guard():
            raise ValueError("final identity failure")
        with self.assertRaises(First) as caught:
            p.preserve_failure(first, current, final_guard)
        self.assertIs(caught.exception, first)
        self.assertIs(first.__cause__, cause)
        self.assertIn("final identity failure", first.__notes__[0])

    def test_late_source_time_change_is_still_rejected_after_context_exit(self):
        with self.modules() as (pipeline, _rust, _storage):
            binding = self.binding(pipeline)
            binding.current = self.before
            self.actual_mutator(1)
            with self.assertRaisesRegex(ValueError, "after all profile contexts"):
                binding.final_source_guard(None, lambda: None)

    def test_exact_original_main_only_prints_final_collect_summary(self):
        raw = (self.source / "scripts/hia_native_rust_pipeline.py").read_text()
        module = ast.parse(raw)
        main = next(n for n in module.body if isinstance(n, ast.FunctionDef) and n.name == "main")
        collect = next(n for n in module.body if isinstance(n, ast.FunctionDef) and n.name == "collect")
        prints = [n for n in ast.walk(main) if isinstance(n, ast.Call)
                  and isinstance(n.func, ast.Name) and n.func.id == "print"]
        self.assertEqual(len(prints), 1)
        self.assertEqual(ast.get_source_segment(raw, prints[0]),
                         "print(json.dumps(result, sort_keys=True))")
        self.assertFalse(any(isinstance(n, ast.Attribute) and n.attr in
                            ("fileno", "buffer", "stdout") for n in ast.walk(main)))
        returns = [n for n in ast.walk(collect) if isinstance(n, ast.Return)]
        self.assertEqual(len(returns), 1)
        self.assertEqual({k.value for k in returns[0].value.keys},
                         {"status", "recipes", "checks", "whole_runtime_replaced"})

    def test_dispatcher_flag_gates_held_collect_and_capture_after_bind(self):
        raw = (Path(p.__file__).parent / "hia_native_observer_pipeline.py").read_text()
        node = next(n for n in ast.parse(raw).body
                    if isinstance(n, ast.FunctionDef) and n.name == "main")
        text = ast.get_source_segment(raw, node)
        self.assertIn('arguments[0] == "collect"', text)
        self.assertIn("args.batch_fixture_profile and args.view_public_profile", text)
        self.assertLess(text.index("real_os_binding.selection.bind_original(entry.r)"),
                        text.index("mutation_epochs.Binding("))
        self.assertLess(text.index("mutation_epochs.Binding("), text.index("aggregate_binding.capture_main()"))
        self.assertLess(text.index("chosen.require_output()"), text.index("aggregate_complete = True"))
        self.assertLess(text.index("aggregate_binding.final_source_guard("),
                        text.index("aggregate_binding.publish_stdout()"))
        self.assertIn("result = entry.main() if aggregate_binding is None", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
