"""Inert filesystem/provenance controls; synthetic rows never qualify native work."""
from __future__ import annotations
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = Path(__file__).absolute().parent


def module(path, name):
    value = types.ModuleType(name)
    value.__file__ = str(path)
    sys.modules[name] = value
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), value.__dict__)
    return value


h = module(HERE.parent / "reference/run_cost_source_gate.py", "word_io_source")
a = module(HERE / "author_word_slots.py", "word_io_author")
base = module(HERE.parent / "reference/author_component_slots.py", "word_io_baseline")
capture = module(HERE.parent / "reference/capture_word_contract.py", "word_io_capture")
capsule_reader = module(HERE.parent / "reference/run_original_capsule.py", "word_io_original_capsule")


class WordSlotIOControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="word-slot-inert-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.sequence = 0

    def file(self, value, mode=0o400, path=None):
        self.sequence += 1
        path = path or self.root / ("input-" + str(self.sequence))
        raw = value if type(value) is bytes else h.pretty(value)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        path.chmod(mode)
        return {"path": str(path), **h.pin(raw)}

    def observation(self, report=None, selector="phase", value="word_launcher"):
        report = report or self.file({"inert": "never actual producer evidence"})
        completion = {"status": "PASS", selector: value, "report": report["path"],
                      **{k: report[k] for k in ("bytes", "sha256")}}
        stdout = (json.dumps(completion, sort_keys=True) + "\n").encode()
        streams = {name: {"offset": 0, "eof": True, "size": len(raw), "next_offset": len(raw),
                         "text": raw.decode(), "bytes_hex": raw.hex()}
                   for name, raw in (("stdout", stdout), ("stderr", b""))}
        state = {"state": "succeeded", "exit_code": 0, "cancelled": False, "timed_out": False,
                 "output_complete": True, "output_durable": True, "terminal_publication_confirmed": True,
                 "job_id": "inert-one-job", "log_bytes": {n: {"seen": r["size"], "stored": r["size"]}
                 for n, r in streams.items()}, "log_synced": {n: True for n in streams},
                 "log_truncated": {n: False for n in streams}, "log_errors": {n: None for n in streams}}
        return report, state, {"job_id": state["job_id"], **streams}

    def terminal(self, fixture, selector="phase", value="word_launcher"):
        report, state, read = fixture
        return a.terminal(h, h.Inputs(), {"terminal": self.file(state), "terminal_read": self.file(read)},
                          report, selector, value)

    def test_native_phase_and_source_kind_completions_bind_exactly(self):
        for key, value in (("phase", "word_launcher"), ("kind", "word_source")):
            fixture = self.observation(selector=key, value=value)
            self.assertEqual(self.terminal(fixture, key, value), fixture[1])

    def test_kind_phase_interchange_and_wrong_completion_are_refused(self):
        fixture = self.observation(selector="kind", value="word_source")
        for key, value in (("phase", "word_source"), ("kind", "file_resource")):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "not this selected report"):
                self.terminal(fixture, key, value)

    def test_another_job_or_report_locator_cannot_be_substituted(self):
        report, state, read = self.observation()
        read["job_id"] = "inert-other-success"
        with self.assertRaisesRegex(ValueError, "job differ"):
            self.terminal((report, state, read))
        for key, value in (("path", "/other/REPORT.json"), ("bytes", 123), ("sha256", "f" * 64)):
            fixture = self.observation(); fixture[0][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "not this selected report"):
                self.terminal(fixture)

    def test_partial_cursors_hex_or_text_are_refused(self):
        for key, value in (("offset", 1), ("offset", False), ("eof", False), ("next_offset", 1),
                           ("size", -1), ("bytes_hex", "00"), ("text", "changed")):
            fixture = self.observation(); fixture[2]["stdout"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.terminal(fixture)

    def test_failed_cancelled_boolean_or_incomplete_terminal_is_refused(self):
        for key, value in (("state", "running"), ("exit_code", 1), ("exit_code", False),
                           ("cancelled", True), ("timed_out", True), ("output_complete", False),
                           ("output_durable", False), ("terminal_publication_confirmed", False)):
            fixture = self.observation(); fixture[1][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "terminal differs"):
                self.terminal(fixture)

    def test_terminal_retention_and_stderr_are_checked(self):
        for field, value in (("log_synced", False), ("log_truncated", True), ("log_errors", "lost")):
            fixture = self.observation(); fixture[1][field]["stdout"] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "retention differ"):
                self.terminal(fixture)
        fixture = self.observation(); fixture[1]["log_bytes"]["stdout"]["stored"] -= 1
        with self.assertRaisesRegex(ValueError, "retention differ"):
            self.terminal(fixture)
        fixture = self.observation(); fixture[2]["stderr"] = {
            "offset": 0, "eof": True, "size": 1, "next_offset": 1, "text": "x", "bytes_hex": "78"}
        fixture[1]["log_bytes"]["stderr"] = {"seen": 1, "stored": 1}
        with self.assertRaisesRegex(ValueError, "not this selected report"):
            self.terminal(fixture)

    def plan(self, kind):
        return {"schema": a.PLAN_SCHEMA, "kind": kind, "inputs": {}, "generated": {},
                "predecessors": {n: {} for n in a.KINDS[kind]["predecessors"]},
                "slots": {n: {} for n in a.KINDS[kind]["slots"]},
                "contracts": {n: {} for n in a.KINDS[kind]["contracts"]}, "output": "/inert/new"}

    def test_three_operations_have_exact_five_outputs_and_closed_predecessors(self):
        self.assertEqual(set.union(*(r["outputs"] for r in a.KINDS.values())), {
            "WORD_READ_SET_INPUTS.json", "WORD_LAUNCHER_INSTALL_FIXTURES.json", "WORD_CAPSULE_INPUTS.json",
            "WORD_READ_WORKER_INPUTS.json", "WORD_READ_WORKER_ORIGINAL_FIXTURES.json"})
        for kind in a.KINDS:
            self.assertEqual(a.check_plan(self.plan(kind)), a.KINDS[kind])
            for name in ("predecessors", "slots", "contracts"):
                plan = self.plan(kind); plan[name]["unexpected"] = {}
                with self.subTest(kind=kind, name=name), self.assertRaisesRegex(ValueError, "closed word"):
                    a.check_plan(plan)

    def test_absent_future_reader_is_refused_before_any_projection(self):
        a.enabled("word_set")
        with mock.patch.object(a, "WORD_INSTALL_PIN", None):
            with self.assertRaisesRegex(ValueError, "not independently frozen"):
                a.enabled("word_capsule")
        with mock.patch.object(a, "WORD_CAPSULE_PIN", None):
            with self.assertRaisesRegex(ValueError, "not independently frozen"):
                a.enabled("worker")

    def test_original_capsule_preservation_is_read_without_invented_aliases(self):
        for phase_name in ("capsule", "word_capsule"):
            with self.subTest(phase=phase_name):
                folder = self.root / phase_name
                products = folder / "products"
                products.mkdir(parents=True)
                build = self.file({"inert": "not native qualification"}, path=products / "BUILD.json")
                preservation = {}
                self.assertIsNone(capsule_reader.preserve_originals(
                    h, h.Inputs(), folder, products, preservation, None))
                self.assertTrue((folder / "BUILD.json.original").is_file())
                self.assertFalse((folder / "BUILD.original.json").exists())
                driver = self.file(b"# inert driver\n", path=folder / "DRIVER.py")
                package_map = self.file({"inert_map": True})
                context = {"package_map": package_map["path"]}
                config = self.file({"context": context}, path=folder / "INPUTS.original.json")
                phase = {"phase": phase_name, "files": {n: self.file({"slot": n})
                         for n in a.PHASE_SLOTS[phase_name]}}
                generated = phase["files"]["GENERATED_PROGRAMS.json"]
                slots = {n: {"data": row} for n, row in phase["files"].items()
                         if n != "GENERATED_PROGRAMS.json"}
                identity = {"commit": "a" * 40, "tree": "b" * 40}
                source_rows = {"core": h.pin(b"inert"), "runtime": h.pin(b"inert")}
                report = {"schema": "hepta.audit.declared-native-read-original-component.v1",
                    "status": "PASS", "phase": phase_name, "core": h.CORE, "runtime": identity,
                    "source_rows": source_rows, "source_files": {"core": 0, "runtime": 0},
                    "package_map": {k: package_map[k] for k in ("bytes", "sha256")},
                    "original_outer_seconds": 150, "cleanup_seconds": 3,
                    "native_execution_observed": True, "observed_native_call_count": 31,
                    "complete_source_unchanged": True, "evidence_errors": [],
                    "binding": {k: config[k] for k in ("bytes", "sha256")}, "build": build,
                    "commands": [{"inert": True}]}
                report.update({k + "_after": True for k in
                    ("independent-inputs", "component-directories", "core-source", "runtime-source")})
                report.update({k: False for k in ("native_qualification_inherited", "live_executed",
                    "whole_worker_release_qualified", "release_qualified")})
                row = self.file(report, path=folder / "REPORT.json")
                _row, state, read = self.observation(row, value=phase_name)
                selected = {"report": row, "terminal": self.file(state), "terminal_read": self.file(read)}
                def admit():
                    with mock.patch.object(h, "admit", return_value=(context, None, None, {}, {}, phase)):
                        return a.admit_record(h, h.Inputs(), selected, phase_name,
                            {k: driver[k] for k in ("bytes", "sha256")}, context, {}, {}, identity,
                            source_rows, generated, slots, self.root / "uncreated")
                self.assertEqual(admit()["build_value"], {"inert": "not native qualification"})
                (folder / "BUILD.json.original").rename(folder / "BUILD.original.json")
                with self.assertRaises(FileNotFoundError):
                    admit()

    def slot(self, changes=None):
        folder = self.root / ("word-author-" + str(self.sequence))
        outputs = {n: self.file({"inert": n}, path=folder / n) for n in a.WORD_SET_SLOTS}
        identity = {"commit": "a" * 40, "tree": "b" * 40}
        rows = {"core": h.pin(b"inert Core"), "runtime": h.pin(b"inert Runtime")}
        sources = {"author_word_slots.py": h.pin(Path(a.__file__).read_bytes()),
                   "word_slot_model.py": a.MODEL_PIN}
        report = {"schema": a.SCHEMA, "status": "PASS", "kind": "word_set", "core": h.CORE,
                  "runtime": identity, "source_rows": rows, "author_sources": sources,
                  "reader_sources": a.reader_bindings(), "complete_source_unchanged": True,
                  "evidence_errors": [], "native_executed": False, "project_producer_executed": False,
                  "original_native_budgets_changed": False, "whole_worker_release_qualified": False,
                  "outputs": outputs, **{k + "_after": True for k in
                    ("independent-inputs", "core-source", "runtime-source", "installed-directories")}}
        report.update(changes or {})
        name = "WORD_READ_SET_INPUTS.json"
        selected = {"data": outputs[name], "author_report": self.file(report, path=folder / "REPORT.json")}
        return selected, identity, rows, sources

    def test_paired_output_author_is_captured_in_full(self):
        selected, identity, rows, sources = self.slot()
        inputs = h.Inputs()
        raw, report = a.word_slot(h, inputs, selected, "WORD_READ_SET_INPUTS.json", identity, rows, sources)
        self.assertEqual(h.decode(raw), {"inert": "WORD_READ_SET_INPUTS.json"})
        self.assertTrue(all(row["path"] in inputs.captured for row in report["outputs"].values()))
        inputs.recheck()

    def test_mixed_source_author_reader_or_unclosed_word_slot_is_refused(self):
        for key, value in (("kind", "worker"), ("runtime", {}), ("reader_sources", {}),
                           ("author_sources", {}), ("evidence_errors", ["lost"]),
                           ("complete_source_unchanged", False), ("installed-directories_after", False),
                           ("native_executed", True), ("whole_worker_release_qualified", True)):
            selected, identity, rows, sources = self.slot({key: value})
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "completed word author"):
                a.word_slot(h, h.Inputs(), selected, "WORD_READ_SET_INPUTS.json", identity, rows, sources)

    def test_word_manifest_and_fixture_cannot_come_from_different_authors(self):
        same = {name: {"author_report": {"path": "/inert/REPORT.json", **h.pin(b"inert")}}
                for name in a.WORD_SET_SLOTS}
        a.paired_slots(same)
        same["WORD_LAUNCHER_INSTALL_FIXTURES.json"]["author_report"]["path"] = "/another/REPORT.json"
        with self.assertRaisesRegex(ValueError, "one actual author"):
            a.paired_slots(same)

    def test_phase_slot_membership_and_complete_locator_are_bound(self):
        generated = self.file(b"inert generated data")
        slots = {name: {"data": self.file({"inert": name})} for name in a.BASE_SLOTS | a.WORD_SET_SLOTS
                 | {"WORD_CAPSULE_INPUTS.json"}}
        for name, members in a.PHASE_SLOTS.items():
            phase = {"phase": name, "files": {n: generated if n == "GENERATED_PROGRAMS.json"
                       else slots[n]["data"] for n in members}}
            a.phase_slots(h, phase, generated, slots)
            changed = copy.deepcopy(phase); changed["files"]["extra"] = generated
            with self.assertRaisesRegex(ValueError, "closed actual phase"):
                a.phase_slots(h, changed, generated, slots)
            changed = copy.deepcopy(phase); changed["files"]["GENERATED_PROGRAMS.json"]["path"] = "/inert/elsewhere"
            with self.assertRaisesRegex(ValueError, "different actual slot"):
                a.phase_slots(h, changed, generated, slots)

    def installation(self):
        root = self.root / ("installed-" + str(self.sequence)); root.mkdir(mode=0o700)
        manifest = {}
        for i in range(27):
            name = "member-" + str(i)
            mode = 0o500 if i == 26 else 0o400
            row = self.file(("inert bytes " + name).encode(), mode, root / name)
            manifest[name] = {**{k: row[k] for k in ("bytes", "sha256")}, "mode": format(mode, "04o"),
                              "kind": "ELF" if mode == 0o500 else "data"}
        root.chmod(0o500)
        return root, manifest

    def test_all_27_installed_modes_and_directory_identity_are_retained(self):
        root, manifest = self.installation(); inputs = h.Inputs(); records = []
        files = a.installed_members(h, base, inputs, root, manifest, records)
        self.assertEqual(set(files), set(manifest))
        self.assertEqual(records, [(root, (h.stamp(root.stat()), sorted(manifest)))])
        inputs.recheck()

    def test_extra_missing_or_escaped_installed_member_is_refused(self):
        root, manifest = self.installation(); root.chmod(0o700)
        self.file(b"unselected", path=root / "extra"); root.chmod(0o500)
        with self.assertRaisesRegex(ValueError, "membership differs"):
            a.installed_members(h, base, h.Inputs(), root, manifest, [])
        root, manifest = self.installation(); manifest["../escape"] = manifest.pop("member-0")
        with self.assertRaisesRegex(ValueError, "27-member"):
            a.installed_members(h, base, h.Inputs(), root, manifest, [])
        root, manifest = self.installation(); manifest.pop("member-0")
        with self.assertRaisesRegex(ValueError, "27-member"):
            a.installed_members(h, base, h.Inputs(), root, manifest, [])

    def test_installed_mode_change_and_postcapture_mutation_are_refused(self):
        root, manifest = self.installation(); member = root / "member-0"; member.chmod(0o500)
        with self.assertRaisesRegex(ValueError, "mode differs"):
            a.installed_members(h, base, h.Inputs(), root, manifest, [])
        root, manifest = self.installation(); inputs = h.Inputs()
        a.installed_members(h, base, inputs, root, manifest, [])
        member = root / "member-0"; member.chmod(0o600); member.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            inputs.recheck()

    def test_installed_symlink_or_hardlink_is_refused(self):
        for symbolic in (True, False):
            root, manifest = self.installation(); root.chmod(0o700)
            member = root / "member-0"; other = self.root / ("original-" + str(self.sequence))
            member.rename(other)
            if symbolic: member.symlink_to(other)
            else: os.link(other, member)
            root.chmod(0o500)
            with self.subTest(symbolic=symbolic), self.assertRaises((ValueError, OSError)):
                a.installed_members(h, base, h.Inputs(), root, manifest, [])

    def test_fixed_reader_is_checked_before_evaluation(self):
        row = self.file(b"VALUE = 42\n")
        pin = {k: row[k] for k in ("bytes", "sha256")}
        self.assertEqual(a.fixed_module(row["path"], pin, "inert_word_fixed").VALUE, 42)
        for wrong in (None, {**pin, "sha256": "f" * 64}):
            with self.assertRaises(ValueError):
                a.fixed_module(row["path"], wrong, "inert_word_wrong")
        symlink = self.root / "linked-reader"; symlink.symlink_to(row["path"])
        with self.assertRaises(OSError):
            a.fixed_module(symlink, pin, "inert_word_symlink")
        os.link(row["path"], self.root / "hard-reader")
        with self.assertRaises(ValueError):
            a.fixed_module(row["path"], pin, "inert_word_hardlink")

    def contract_fixture(self, changes=None):
        folder = self.root / ("contract-" + str(self.sequence)); folder.mkdir()
        runtime = folder / "inert-runtime"; runtime.mkdir()
        spec = capture.KINDS["word_source"]
        logical = h.LOGICAL + spec["source"]
        repository_path = h.PACKAGE + logical
        raw = (HERE.parent / "reference" / spec["source"]).read_bytes()
        self.file(raw, path=runtime / repository_path)
        driver = Path(capture.__file__).read_bytes()
        self.file(driver, path=folder / "DRIVER.py")
        map_row = self.file({"inert": "never a real package map"})
        context = {"runtime_root": str(runtime), "core_root": str(folder / "inert-core"),
                   "package_map": map_row["path"], "phase_inputs": "/inert/phase", "phase_inputs_sha256": "0" * 64}
        phase = {"phase": "word_launcher", "files": {"inert": True}}
        cr = {"inert": h.pin(b"inert Core")}
        rr = {repository_path: spec["source_pin"]}
        rows = {"core": h.pin(b"inert Core rows"), "runtime": h.pin(b"inert Runtime rows")}
        identity = {"commit": "a" * 40, "tree": "b" * 40}
        config_row = self.file({"inert_config": True})
        contract = self.file({"inert_contract": "not supplied to any native producer"},
                             path=folder / spec["output"])
        report = {"schema": "hepta.audit.native-read-word-contract-source.v1", "status": "PASS",
                  "kind": "word_source", "phase": spec["phase"], "core": h.CORE, "runtime": identity,
                  "source_rows": rows, "source_files": {"core": len(cr), "runtime": len(rr)},
                  "package_map": {k: map_row[k] for k in ("bytes", "sha256")},
                  "input": {k: config_row[k] for k in ("bytes", "sha256")},
                  "complete_source_unchanged": True, "evidence_errors": [],
                  **{k + "_after": True for k in ("loaded-source", "formal-source", "independent-inputs", "core-source", "runtime-source")},
                  **{k: False for k in ("native_executed", "builder_executed", "future_slot_module_imported", "release_qualified")},
                  "entry": capture.ENTRY_PIN, "context_source": capture.CONTEXT_PIN,
                  "selected_module": h.MODULE + spec["module"],
                  "function_source": {"logical_path": logical, "repository_path": repository_path, **spec["source_pin"]},
                  "function_name": spec["function"], "function_expression": spec["function_pin"],
                  "source_function_calls": 1, "expected_original_source_reads": None, "contract": contract}
        report.update(changes or {})
        report_row = self.file(report, path=folder / "REPORT.json")
        _r, state, read = self.observation(report_row, "kind", "word_source")
        selected = {"report": report_row, "terminal": self.file(state), "terminal_read": self.file(read), "inputs": config_row}
        admitted = (context, Path(context["core_root"]), runtime, cr, rr, phase)
        args = (h, capture, h.Inputs(), selected, "word_source", {"context": context, "phase": phase},
                cr, rr, identity, rows, self.root / "inert-new-output")
        return args, admitted

    def contract(self, fixture):
        args, admitted = fixture
        # Only the admission boundary is replaced by explicit inert rows. The
        # complete pinned source, exact original AST, H completion, and capture
        # report validation execute unchanged; no captured function is called.
        with mock.patch.object(h, "admit", return_value=admitted):
            return a.source_contract(*args)

    def test_original_contract_full_source_and_kind_report_are_read(self):
        fixture = self.contract_fixture()
        result, retained = self.contract(fixture)
        self.assertEqual(result, {"inert_contract": "not supplied to any native producer"})
        self.assertEqual(retained["report"], fixture[0][3]["report"])
        fixture[0][2].recheck()

    def test_wrong_contract_source_scope_or_function_is_refused(self):
        for key, value in (("kind", "file_resource"), ("phase", "word_capsule"), ("runtime", {}),
                ("input", {}), ("entry", {}), ("context_source", {}), ("function_source", {}),
                ("function_name", "another_function"), ("function_expression", {}),
                ("source_function_calls", True), ("source_function_calls", 2),
                ("loaded-source_after", False), ("formal-source_after", False),
                ("future_slot_module_imported", True), ("builder_executed", True),
                ("complete_source_unchanged", False), ("release_qualified", True)):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "contract observation differs"):
                self.contract(self.contract_fixture({key: value}))

    def test_contract_cannot_substitute_another_input_or_phase(self):
        fixture = self.contract_fixture()
        fixture[0][3]["inputs"] = self.file({"inert_config": "changed"})
        with self.assertRaisesRegex(ValueError, "contract observation differs"):
            self.contract(fixture)
        fixture = self.contract_fixture()
        different = copy.deepcopy(fixture[1][-1]); different["phase"] = "word_capsule"
        admitted = (*fixture[1][:-1], different)
        with self.assertRaisesRegex(ValueError, "different actual predecessor"):
            self.contract((fixture[0], admitted))


if __name__ == "__main__":
    unittest.main(verbosity=2)
