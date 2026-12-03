#!/usr/bin/env python3
"""Exercise explicit original-fixture errno inputs and their evidence binding.

Nonzero inputs are sensitivity controls for this test transport. They do not
extend the native shell owner's declared zero-errno compatibility case.
"""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import sys
import traceback

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "scripts"))
import hia_native_shell_process_evidence as evidence
import hia_native_shell_process_qualification as runner


def require(value, message):
    if not value:
        raise ValueError(message)


def run(executable: Path, expected_sha256: str, output: Path) -> dict:
    output.mkdir(parents=True, exist_ok=False)
    before = runner.pin(executable)
    require(before["sha256"] == expected_sha256, "original executable differs from admitted build")
    module = runner.cases_module(ROOT / "tests/hia_native/shell_process_cases.py")
    base = next(row for row in module.specs() if row["name"] == "all_overlong_path_fresh_errno_zero")
    require(type(base.get("fixture_poll_errno")) is int and base["fixture_poll_errno"] == 0
            and base["spawn_errno"] == 0, "registered zero-errno case changed")
    report = {"schema": "hepta.runtime.shell-original-errno-controls.v1", "status": "RUNNING",
              "executable": before, "original_case": base, "controls": [],
              "original_owner_bodies_changed": False, "native_production_domain_extended": False}
    try:
        baseline = None
        for value in (0, 11, 13):
            case = copy.deepcopy(base)
            case["fixture_poll_errno"] = value
            prepared = module.prepare(case, output / f"input-{value}")
            result = runner.run_original(prepared, executable)
            folder = Path(prepared["directory"]) / "original"
            receipt = json.loads((folder / "process.json").read_bytes())
            events = json.loads((folder / "events.json").read_bytes())
            raw = (folder / "stdout.jsonl").read_bytes()
            require(result["status"] == "PASS" and receipt["exit_code"] == 0
                    and receipt["exception"] is None and not receipt["timed_out"]
                    and receipt["cleanup"] == [], "original control failed or needed containment")
            evidence.original_events(raw, events, receipt, prepared)
            require(evidence.controls(receipt, prepared, module, original=True)
                    == (folder / "stdin.jsonl").read_bytes(), "delivered errno input differs")
            foreground = [row for row in events if row["event"] == "foreground"]
            require(len(foreground) == 1 and foreground[0]["ok"] is False
                    and foreground[0]["os_error_from_message"] == value,
                    "original owner did not preserve the selected libc errno")
            report["controls"].append({"name": f"actual-original-errno-{value}", "status": "PASS",
                                       "process": runner.pin(folder / "process.json"),
                                       "observed_errno": foreground[0]["os_error_from_message"]})
            if value == 0:
                baseline = (prepared, receipt, events)

        for label, value in (("bool", False), ("negative", -1), ("too-large", 4096),
                             ("null", None), ("string", "0")):
            case = copy.deepcopy(base)
            case["fixture_poll_errno"] = value
            prepared = module.prepare(case, output / ("invalid-" + label))
            runner.run_original(prepared, executable)
            folder = Path(prepared["directory"]) / "original"
            receipt = json.loads((folder / "process.json").read_bytes())
            require(evidence.controls(receipt, prepared, module, original=True)
                    == (folder / "stdin.jsonl").read_bytes(), "delivered invalid errno input differs")
            require(receipt["exit_code"] == 1 and not receipt["timed_out"]
                    and receipt["exception"] is None and receipt["cleanup"] == []
                    and (folder / "stdout.jsonl").read_bytes() == b""
                    and b"fixture_poll_errno must be an integer in 0..4095" in (folder / "stderr").read_bytes(),
                    "invalid fixture input was accepted or failed outside admission")
            report["controls"].append({"name": "reject-input-" + label, "status": "PASS",
                                       "process": runner.pin(folder / "process.json")})

        require(baseline is not None, "zero-errno control is missing")
        prepared, receipt, original = baseline
        for label, value in (("bool", False), ("changed", 11), ("null", None), ("missing", None)):
            events = copy.deepcopy(original)
            if label == "missing":
                events[0].pop("fixture_poll_errno")
            else:
                events[0]["fixture_poll_errno"] = value
            raw = b"".join((json.dumps(row, separators=(",", ":")) + "\n").encode() for row in events)
            try:
                evidence.original_events(raw, events, receipt, prepared)
            except evidence.EvidenceError:
                pass
            else:
                raise ValueError("coherent original announcement change was admitted: " + label)
            report["controls"].append({"name": "reject-announcement-" + label, "status": "PASS"})
        require(runner.pin(executable) == before, "original executable changed during controls")
        require(len(report["controls"]) == 12, "fixture controls are incomplete")
        report["status"] = "PASS"
    except BaseException as exc:
        report["status"] = "FAIL"
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    runner.json_write(output / "result.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--oracle-executable", type=Path, required=True)
    parser.add_argument("--expected-oracle-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = run(args.oracle_executable.resolve(strict=True), args.expected_oracle_sha256, args.output)
    print(json.dumps({"status": report["status"], "controls": len(report["controls"]),
                      "error": report.get("error"), "report": str(args.output / "result.json")}))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
