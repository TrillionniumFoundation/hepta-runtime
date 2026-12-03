"""Control the optional same-endpoint sequence without claiming native execution.

Synthetic reports isolate source/parent admission and the shared work deadline.
The existing Agent and loaded-observer suites own actual protocol/pipe controls.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


def module(name):
    path = Path(__file__).with_name(name + ".py")
    specification = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(specification)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), result.__dict__)
    return result


physical = module("hia_current_native_physical")
agent_reader = module("hia_current_native_agent")
RUNTIME, HEPTA = "a" * 40, "b" * 40


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


class SelectionControls(unittest.TestCase):
    def test_original_default_does_not_select_additional_stages_or_a_new_budget(self):
        self.assertFalse(physical.agent_selection(SimpleNamespace(
            fresh_agent_codex=None, fresh_agent_model=None, work_seconds=None)))

    def test_selected_stages_require_all_three_explicit_inputs(self):
        complete = {"fresh_agent_codex": Path("/private/codex"),
                    "fresh_agent_model": "selected-model", "work_seconds": 54000}
        self.assertTrue(physical.agent_selection(SimpleNamespace(**complete)))
        for name, value in (("fresh_agent_codex", None), ("fresh_agent_model", None),
                            ("fresh_agent_model", " "), ("work_seconds", None),
                            ("work_seconds", 0), ("work_seconds", -1),
                            ("work_seconds", True), ("work_seconds", 54000.0)):
            with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                physical.agent_selection(SimpleNamespace(**{**complete, name: value}))


class SameEndpointControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hia-physical-sequence-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.runtime, self.source, self.output = (self.root / name for name in ("runtime", "hepta", "output"))
        for directory in (self.runtime, self.source, self.output):
            directory.mkdir()
        self.args = SimpleNamespace(expected_runtime_source=RUNTIME,
            fresh_agent_codex=Path("/private/codex"), fresh_agent_model="selected-model")
        self.sources = {"runtime": {"commit": RUNTIME, "tree": "c" * 40},
                        "hepta": {"commit": HEPTA, "tree": "d" * 40}}
        self.admission = {"schema": "hepta.runtime.current-native-source-admission.v1",
            "status": "ADMITTED", "runtime_source": self.sources["runtime"],
            "hepta_source": {**self.sources["hepta"], "catalog_sha256": "e" * 64},
            "qualification_executed": False}
        self.parents = {}
        for name in ("acceptance", "lifecycle"):
            path = self.output / (name + ".json")
            raw = json.dumps({"synthetic_parent": name}).encode()
            path.write_bytes(raw)
            self.parents[name] = {"path": str(path), **pin(raw)}
        self.environment = {"SSH_AUTH_SOCK": "/owned/unchanged/ssh.sock"}
        self.now, self.deadline = 100.0, 160.0
        self.calls, self.records, self.readers = [], [], []
        self.after_capture = lambda label, report: None

    def exact_reader(self, root, commit, filename):
        self.readers.append((root, commit, filename))
        self.assertEqual((root, commit, filename),
            (self.runtime, RUNTIME, "hia_current_native_agent.py"))
        return agent_reader

    def capture(self, command, output, label, *, cwd, env, timeout):
        self.calls.append({"command": command, "output": output, "label": label,
                           "cwd": cwd, "env": env, "timeout": timeout})
        self.now += 10
        folder = self.output / label
        folder.mkdir()
        if label == "fresh-agent":
            value = {"schema": "hepta.runtime.current-native-fresh-agent.v1", "status": "PASS",
                "cleanup_errors": [], "sources": self.sources,
                "source_admission": self.admission, "parent": self.parents["acceptance"]}
        else:
            raw = (self.output / "fresh-agent/report.json").read_bytes()
            value = {"schema": "hepta.runtime.current-native-agent-loaded.v1", "status": "PASS",
                "cleanup_errors": [], "product_runtime": RUNTIME, "product_hepta": HEPTA,
                "observer_source": RUNTIME, "second_model_turn": False,
                "source_admission": self.admission,
                "parent": {"path": str(self.output / "fresh-agent/report.json"), **pin(raw)},
                "claims": {"agent_candidate_live_loaded_memory_bytes_proved": True}}
        value = copy.deepcopy(value)
        self.after_capture(label, value)
        (folder / "report.json").write_text(json.dumps(value, allow_nan=False) + "\n")

    def run_stages(self):
        with patch.object(physical.time, "monotonic", lambda: self.now), \
                patch.object(physical, "exact_module", self.exact_reader):
            return physical.run_agent_stages(self.args, runtime=self.runtime, source=self.source,
                output=self.output, sources=self.sources, source_admission=self.admission,
                parent_result=self.parents, consumer=SimpleNamespace(capture_owned=self.capture),
                environment=self.environment, record=lambda: self.records.append(self.now),
                deadline=self.deadline)

    def test_success_keeps_same_endpoint_sources_and_decreasing_original_work_budget(self):
        result = self.run_stages()
        self.assertEqual([row["label"] for row in self.calls], ["fresh-agent", "agent-loaded"])
        self.assertEqual([row["timeout"] for row in self.calls], [60, 50])
        self.assertEqual(len(self.records), 2)
        for row in self.calls:
            self.assertIs(row["env"], self.environment)
            self.assertEqual(row["cwd"], self.runtime)
            args = list(map(str, row["command"]))
            self.assertEqual(args[args.index("--expected-runtime-source") + 1], RUNTIME)
            self.assertEqual(args[args.index("--expected-hepta-source") + 1], HEPTA)
        first = list(map(str, self.calls[0]["command"]))
        self.assertEqual(first[first.index("--parent-report-sha256") + 1],
                         self.parents["acceptance"]["sha256"])
        second = list(map(str, self.calls[1]["command"]))
        self.assertEqual(second[second.index("--agent-report-sha256") + 1],
                         result["fresh-agent"]["sha256"])
        for name, expected in result.items():
            self.assertEqual(expected, {"path": str(self.output / name / "report.json"),
                **pin((self.output / name / "report.json").read_bytes())})

    def test_expired_original_deadline_refuses_even_the_first_launch(self):
        self.deadline = self.now
        with self.assertRaisesRegex(ValueError, "shared work deadline expired"):
            self.run_stages()
        self.assertEqual(self.calls, [])
        self.assertEqual(len(self.records), 1)

    def test_first_stage_consuming_remaining_budget_cannot_reset_it_for_loaded_observer(self):
        self.deadline = self.now + 10
        with self.assertRaisesRegex(ValueError, "shared work deadline expired"):
            self.run_stages()
        self.assertEqual([row["label"] for row in self.calls], ["fresh-agent"])
        self.assertEqual(self.calls[0]["timeout"], 10)

    def test_changed_original_parent_before_launch_refuses_without_any_child(self):
        Path(self.parents["lifecycle"]["path"]).write_bytes(b"changed original parent")
        with self.assertRaisesRegex(ValueError, "parent changed before"):
            self.run_stages()
        self.assertEqual(self.calls, [])

    def test_changed_lifecycle_during_agent_refuses_before_loaded_observer(self):
        self.after_capture = lambda label, report: Path(self.parents["lifecycle"]["path"]).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "parent changed during"):
            self.run_stages()
        self.assertEqual([row["label"] for row in self.calls], ["fresh-agent"])

    def test_failed_original_capture_preserves_receipt_and_cannot_launch_successor(self):
        def failed(label, report):
            raise InterruptedError("original child interrupted")
        self.after_capture = failed
        with self.assertRaisesRegex(InterruptedError, "original child interrupted"):
            self.run_stages()
        self.assertEqual(len(self.records), 1)
        self.assertEqual([row["label"] for row in self.calls], ["fresh-agent"])

    def test_foreign_source_parent_or_admission_prevents_loaded_observer(self):
        for field in ("schema", "sources", "parent", "source_admission", "status", "cleanup_errors", "error"):
            with self.subTest(field=field):
                temporary = self.output / "fresh-agent"
                if temporary.exists():
                    (temporary / "report.json").unlink()
                    temporary.rmdir()
                self.now, self.calls = 100, []
                def change(label, report):
                    report[field] = "different"
                self.after_capture = change
                with self.assertRaises(ValueError):
                    self.run_stages()
                self.assertEqual([row["label"] for row in self.calls], ["fresh-agent"])

    def test_loaded_parent_or_scope_substitution_cannot_qualify(self):
        for field in ("schema", "product_runtime", "product_hepta", "observer_source", "source_admission", "parent",
                      "second_model_turn", "claims", "status", "cleanup_errors", "error"):
            with self.subTest(field=field):
                for label in ("fresh-agent", "agent-loaded"):
                    folder = self.output / label
                    if folder.exists():
                        (folder / "report.json").unlink()
                        folder.rmdir()
                self.now, self.calls = 100, []
                def change(label, report):
                    if label == "agent-loaded":
                        report[field] = {} if field == "claims" else "different"
                self.after_capture = change
                with self.assertRaises(ValueError):
                    self.run_stages()
                self.assertEqual([row["label"] for row in self.calls], ["fresh-agent", "agent-loaded"])

    def test_loaded_observer_cannot_replace_the_already_completed_agent_parent(self):
        def change(label, report):
            if label == "agent-loaded":
                (self.output / "fresh-agent/report.json").write_bytes(b"replacement")
        self.after_capture = change
        with self.assertRaisesRegex(ValueError, "parent changed during"):
            self.run_stages()


if __name__ == "__main__":
    unittest.main()
