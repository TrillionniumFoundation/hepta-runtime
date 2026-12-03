# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact exporter retarget/inverse and final output deadline controls."""
from pathlib import Path
import ast, copy, hashlib, json, sys, types, unittest
ROOT = Path(__file__).resolve().parent
OLD = (ROOT / "original_build_exact_delta.py").read_text()
NEW = (ROOT / "build_exact_delta.py").read_text()
EDITS = json.loads((ROOT / "author-edits.json").read_text())

class RetargetControls(unittest.TestCase):
    def test_exact_thirteen_identity_edits_and_whole_inverse(self):
        self.assertEqual(hashlib.sha256(OLD.encode()).hexdigest(),
                         "5805dfd74caf489d4b3e30ed066229ab7e29e5126a46642bf6678040d6825b72")
        self.assertEqual(len(EDITS), 13)
        value = OLD
        for edit in EDITS:
            self.assertEqual(value.count(edit["before"]), 1)
            value = value.replace(edit["before"], edit["after"])
        self.assertEqual(value, NEW)
        for edit in reversed(EDITS):
            self.assertEqual(value.count(edit["after"]), 1)
            value = value.replace(edit["after"], edit["before"])
        self.assertEqual(value, OLD)
        old = {node.name: ast.dump(node, include_attributes=False) for node in ast.parse(OLD).body
               if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name != "main"}
        new = {node.name: ast.dump(node, include_attributes=False) for node in ast.parse(NEW).body
               if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name != "main"}
        self.assertEqual(old, new)

    def tail(self, now):
        function = next(node for node in ast.parse(NEW).body if isinstance(node, ast.FunctionDef) and node.name == "main")
        tail = copy.deepcopy(function)
        tail.body = tail.body[-2:]
        self.assertIsInstance(tail.body[0], ast.If)
        self.assertIsInstance(tail.body[1], ast.Return)
        module = ast.fix_missing_locations(ast.Module(body=[tail], type_ignores=[]))
        saved = []
        report = {"status": "EXACT_GIT_DELTA_OBJECTS_BOUND_TO_ACTUAL_CI_SOURCE"}
        scope = {"time": types.SimpleNamespace(monotonic=lambda: now), "deadline": 180.0,
            "report": report, "ROOT": Path("/owned/control"), "first": b"original complete report",
            "durable": lambda path, raw: saved.append((str(path), raw)),
            "pin": lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
            "save": lambda: saved.append(("report", dict(report)))}
        exec(compile(module, "<actual-final-output-tail>", "exec"), scope)
        return scope["main"](), report, saved

    def test_timely_output_preserves_exact_success(self):
        code, report, saved = self.tail(179.999)
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], "EXACT_GIT_DELTA_OBJECTS_BOUND_TO_ACTUAL_CI_SOURCE")
        self.assertEqual(saved, [])

    def test_late_output_preserves_original_report_and_returns_hold(self):
        code, report, saved = self.tail(180.001)
        self.assertEqual(code, 1)
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(saved[0], ("/owned/control/report-before-late-output.json", b"original complete report"))
        self.assertEqual(saved[1][1]["status"], "HOLD")

if __name__ == "__main__":
    unittest.main()
