#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Create and retain two actual object-only local comparisons. No SSH or target execution."""
import argparse
from copy import deepcopy
from pathlib import Path
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import feedback as f

PREVIEW = HERE.parent / "hia_plan_mcp"


class Controls(unittest.TestCase):
    def test_ambiguous_json_rejected(self):
        for data in (b'{"a":1,"a":1}', b'{"x":NaN}', b'{"x":1e900}', b"[]"):
            with self.subTest(data=data), self.assertRaises(ValueError):
                f.parse(data)
        with self.assertRaises(ValueError):
            f.same({"ok": 0}, {"ok": False}, "typed comparison")

    def test_no_synthetic_success(self):
        for raw in (b"", b"{}\n", b"{}\n{}\n"):
            with self.subTest(raw=raw), self.assertRaises((ValueError, KeyError)):
                f.Journal(raw, f.MCP, False)
        with self.assertRaises(ValueError):
            f.text_section(b"\x7fELF" + bytes(100))


def retained_controls(root, output):
    class Trials(unittest.TestCase):
        @classmethod
        def setUpClass(cls):
            f.require(sys.flags.isolated and sys.dont_write_bytecode, "use -I -B")
            f.require(not output.is_relative_to(root) and not output.is_relative_to(f.ROOT),
                      "use an external private output")
            f.plan.check_pair(root, observe_default_worker=True, capacity_v97_m3=True)
            cls.client = f.load_client(root)
            output.mkdir(mode=0o700)
            source = PREVIEW / "branches.hepta"
            source_text = source.read_bytes().decode()
            baseline = subprocess.check_output([sys.executable, "-I", "-S", "-B",
                root / "tools/hia_plan_text.py", "template", source], timeout=120)
            (output / "before.hiamachine").write_bytes(baseline)
            (output / "after.hiamachine").write_bytes((PREVIEW / "branches.hiamachine").read_bytes())
            workload = {"schema": "hepta.hia.agent.workload.v1",
                        "cases": [{"function": "choose", "arguments": [5, flag],
                                   "expected": {"status": "returned", "values": [value]}}
                                  for flag, value in ((True, 6), (False, 12))],
                        "warmup_iterations": 0, "repetitions": 1}
            (output / "cases.json").write_bytes(f.wire(workload) + b"\n")
            handshake = [{"id": 0, "method": "initialize", "params": {"protocolVersion": "2025-11-25",
                          "clientInfo": {"name": "feedback", "version": "1"}, "capabilities": {}}},
                         {"method": "notifications/initialized", "params": {}}]
            cls.raw, cls.reviewed = {}, {}
            for label in ("before", "after"):
                sidecar = output / (label + ".hiamachine")
                preview = output / (label + ".preview.json")
                arguments = {"source": source_text, "sidecar": sidecar.read_text(),
                             "core_path": "/functions/1/blocks/2/ops/1"}
                req = {"id": 1, "method": "tools/call",
                       "params": {"name": "hia_v5_check", "arguments": arguments}}
                data = b"".join(f.wire(dict(r, jsonrpc="2.0")) + b"\n" for r in [*handshake, req])
                replies = subprocess.check_output([sys.executable, "-I", "-S", "-B",
                    PREVIEW / "preview.py", "--checkout", root], input=data, timeout=160)
                (output / (label + ".preview.jsonl")).write_bytes(replies)
                init, checked = [f.parse(row) for row in replies.splitlines()]
                f.require(init["result"]["serverInfo"]["name"] == "hia-v5-plan-review"
                          and checked["id"] == 1 and checked["result"]["isError"] is False, "preview failed")
                response = checked["result"]["structuredContent"]
                f.same(response, f.parse(checked["result"]["content"][0]["text"]), "preview forms")
                preview.write_bytes(f.wire(response) + b"\n")
                folder = output / label
                subprocess.run([sys.executable, "-I", "-B", f.plan.__file__, "--hepta-root", root,
                    "--capacity-v97-m3", "--local-domain", "--campaign-id", "feedback-" + label,
                    "--source", source, "--workload", output / "cases.json", "--plan-text", sidecar,
                    "--plan-preview", preview, "--output", folder], check=True, timeout=150)
                raw = (folder / "report.json").read_bytes(), (folder / "calls.jsonl").read_bytes()
                cls.raw[label] = raw
                cls.reviewed[label] = f.review(root, cls.client, *raw)
            cli = subprocess.check_output([sys.executable, "-I", "-B", HERE / "feedback.py",
                "--hepta-root", root, "--before", output / "before", "--after", output / "after"], timeout=180)
            (output / "feedback.json").write_bytes(cli)
            cls.feedback = f.parse(cli)

        def test_two_real_reviews(self):
            f.same(self.feedback, f.compare(self.reviewed["before"], self.reviewed["after"]), "CLI replay")
            self.assertEqual(self.feedback["after_minus_before"]["machine_text_bytes"], -8)
            self.assertIsNone(self.feedback["before_vs_after_latency"])
            self.assertIsNone(self.feedback["selected"])
            for row in self.feedback["trials"].values():
                self.assertEqual(row["mode"], f.LOCAL)
                self.assertEqual(set(row["tools_called"]), f.CHECKED)
                self.assertIsNone(row["tools_list_sha256"])
                self.assertIsNone(row["evaluation"])

        def test_originals_and_controls_remain_distinct(self):
            a, b = self.reviewed["before"], self.reviewed["after"]
            for key in ("source_sha256", "workload_sha256", "core_sha256", "canonical"):
                different = deepcopy(b)
                different[0][key] = None
                with self.subTest(key=key), self.assertRaises(ValueError):
                    f.compare(a, different)
            for key in ("campaign", "context"):
                different = deepcopy(b)
                different[1][key] = a[1][key]
                with self.subTest(key=key), self.assertRaises(ValueError):
                    f.compare(a, different)
            with self.assertRaisesRegex(ValueError, "distinct plans"):
                f.compare(a, a)
            with self.assertRaisesRegex(ValueError, "runtime echo"):
                f.compare(a, b, echo=b)
            with self.assertRaisesRegex(ValueError, "missing existing"):
                f.compare(a, b, evaluated=b)

        def test_unconfirmed_crossed_and_changed_calls(self):
            report, raw = self.raw["after"]
            records = [f.parse(row) for row in raw.splitlines()]
            self.assertEqual(records[0]["tool"], "hia_describe")
            for key, wrong in (("request_id", "r-" + "0" * 64), ("status", "accepted")):
                changed = deepcopy(records)
                changed[1]["response"][key] = wrong
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, "domain reply"):
                    f.Journal(b"".join(f.wire(row) + b"\n" for row in changed), f.LOCAL, False)
            with self.assertRaisesRegex(ValueError, "terminal"):
                f.Journal(b"".join(f.wire(row) + b"\n" for row in records[:-1]), f.LOCAL, False)
            with self.assertRaisesRegex(ValueError, "tools/list"):
                f.Journal(raw, f.MCP, False)
            with self.assertRaises(ValueError):
                f.review(root, self.client, report, self.raw["before"][1])
            records[1]["sequence"] = True
            with self.assertRaisesRegex(ValueError, "response binding"):
                f.Journal(b"".join(f.wire(row) + b"\n" for row in records), f.LOCAL, False)

        def test_changed_report_cannot_override_object_or_measurement(self):
            report, raw = self.raw["after"]
            altered = f.parse(report)
            altered["plan_text"]["result"]["machine_text_bytes"] -= 1
            with self.assertRaisesRegex(ValueError, "preview differs"):
                f.review(root, self.client, f.wire(altered), raw)
            altered = f.parse(report)
            altered["plan_text"]["result"]["limits"]["text"] = 1
            with self.assertRaisesRegex(ValueError, "budget"):
                f.review(root, self.client, f.wire(altered), raw)
            altered = f.parse(report)
            altered["comparison"]["planned"]["object_bytes"] -= 1
            with self.assertRaisesRegex(ValueError, "report differs"):
                f.review(root, self.client, f.wire(altered), raw)
            with self.assertRaisesRegex(ValueError, "operations"):
                f.review(root, self.client, report, raw, evaluation=True)

    return Trials


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument("--hepta-root", type=Path)
    parser.add_argument("--output", type=Path)
    args, remaining = parser.parse_known_args()
    if bool(args.hepta_root) != bool(args.output):
        parser.error("both --hepta-root and a fresh --output are required for the local trials")
    if args.hepta_root:
        Trials = retained_controls(args.hepta_root.resolve(strict=True), args.output.resolve())
    unittest.main(argv=[sys.argv[0], *remaining])
