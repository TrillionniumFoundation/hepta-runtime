#!/usr/bin/env python3
"""Independent expected results for source-bound maintenance requirements.

Private case bytes are never sent to the model or installed in a candidate
source root. The worker sees one input, not the expected result. Every original
request/output/deadline remains in the private evidence directory. These are
finite behavior checks, not a proof for all executions or HIA machine code.
"""
from __future__ import annotations
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import time

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("maintenance_oracle_adapter", _HERE / "hia_maintenance_adapter.py")
a = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(a)


class OracleController:
    def __init__(self, private_path, expected_sha256, worker, worker_sha256, python, python_sha256):
        self.private_path = Path(private_path).resolve(strict=True)
        self.private_raw = a.ordinary(self.private_path)
        a.require(a.digest(self.private_raw) == a.hexsha(expected_sha256), "private oracle registration changed")
        self.private = a.strict_json(self.private_raw)
        a.require(self.private.get("schema") == "hepta.runtime.maintenance-private-oracles.v1",
                  "unknown private oracle schema")
        self.worker, self.python = Path(worker).resolve(strict=True), Path(python).resolve(strict=True)
        self.worker_raw = a.ordinary(self.worker)
        self.component_paths = [_HERE / "hia_maintenance_adapter.py", _HERE / "hia_maintenance_isolation.py",
                                Path(__file__).resolve()]
        self.components = {str(path): a.digest(a.ordinary(path)) for path in self.component_paths}
        self.python_sha256 = a.hexsha(python_sha256)
        a.require(a.digest(self.worker_raw) == a.hexsha(worker_sha256), "oracle observer source changed")
        a.require(a.digest(a.ordinary(self.python, 512 << 20)) == self.python_sha256,
                  "oracle Python executable changed")
        self.oracle_sha256 = a.digest({"cases_sha256": expected_sha256, "worker_sha256": worker_sha256,
                                      "controller_components": {Path(path).name: digest for path, digest in self.components.items()},
                                      "python_sha256": self.python_sha256})

    def unchanged(self):
        a.require(a.ordinary(self.private_path) == self.private_raw
                  and a.ordinary(self.worker) == self.worker_raw
                  and a.digest(a.ordinary(self.python, 512 << 20)) == self.python_sha256,
                  "private oracle or execution component changed")
        a.require({str(path): a.digest(a.ordinary(path)) for path in self.component_paths} == self.components,
                  "independent oracle controller components changed")

    def cases(self, task_id, phase):
        a.require(phase in ("public", "qualification", "use"), "unregistered oracle phase")
        entry = self.private["tasks"][task_id]
        rows = entry["public"] if phase == "public" else entry["use"] if phase == "use" else entry["public"] + entry["hidden"]
        a.require(type(rows) is list and rows and len(rows) <= 32, "private oracle case inventory missing")
        a.require(len({row["id"] for row in rows}) == len(rows), "duplicate oracle case")
        return entry["family"], copy.deepcopy(rows)

    @staticmethod
    def admits(observation, expected):
        if observation.get("phase") != "invoke" or type(observation.get("accepted")) is not bool:
            return False
        if observation["accepted"] != expected["accepted"]:
            return False
        if expected["accepted"]:
            return observation.get("exception") is None and observation.get("value") == expected["value"]
        error = observation.get("exception")
        if type(error) is not dict:
            return False
        if "exception_code" in expected and error.get("code") != expected["exception_code"]:
            return False
        if "exception_type" in expected and error.get("type") != expected["exception_type"]:
            return False
        for field in ("message_bytes", "message_sha256"):
            if field in expected and error.get(field) != expected[field]:
                return False
        return True

    def run(self, task_id, source, inventory, output, *, phase, authority_sha256, deadline_unix_ns):
        source, output = Path(source).resolve(strict=True), Path(output)
        self.unchanged()
        source_sha = a.verify_inventory(source, inventory)
        family, cases = self.cases(task_id, phase)
        output.mkdir(parents=True, exist_ok=False, mode=0o700)
        started = time.monotonic_ns()
        observations, complete, passed, terminated = [], True, True, True
        for index, case in enumerate(cases):
            remaining = (deadline_unix_ns - time.time_ns()) / 1e9
            if remaining <= 0:
                complete = passed = False
                observations.append({"case_id": case["id"], "status": "NOT_STARTED", "reason": "original cell deadline exhausted"})
                continue
            folder = output / ("case-%02d" % index)
            scratch = output / ("scratch-%02d" % index)
            scratch.mkdir(mode=0o700)
            request = {"source": str(source), "scratch": str(scratch), "family": family, "case": case["input"]}
            env = {"PATH": os.defpath, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                   "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(scratch)}
            call, stdout, stderr = a.run_owned([self.python, "-I", "-B", self.worker], cwd=scratch,
                stdin=a.encoded(request), output=folder, timeout_s=min(case["timeout_s"], remaining),
                memory_bytes=512 << 20, maximum_output=2 << 20, env=env, mediate_signals=True)
            observation = None
            control_error = None
            try:
                if call["status"] == "RETURNED" and call["returncode"] == 0 and not stderr:
                    observation = a.strict_json(stdout)
                    a.require(observation.get("schema") == "hepta.runtime.maintenance-call-observation.v1",
                              "callable observation schema changed")
                    if observation.get("phase") in ("guard", "import"):
                        complete = False
                else:
                    # An actually terminated liveness failure is a failed
                    # functional case, not a successful refusal. A missing
                    # result cannot be used to authorize a version.
                    control_error = call.get("error", {"returncode": call.get("returncode")})
            except (ValueError, TypeError, KeyError) as error:
                complete = False
                control_error = {"type": type(error).__name__, "message": str(error)}
            success = observation is not None and self.admits(observation, case["expected"])
            passed = passed and success
            terminated = terminated and call["termination_confirmed"]
            if not call["termination_confirmed"]:
                complete = False
            observations.append({"case_id": case["id"], "passed": success,
                "observation": observation, "control_error": control_error,
                "call_receipt_sha256": a.digest(a.ordinary(folder / "receipt.json")),
                "request_sha256": a.digest(a.encoded(request)), "wall_ns": call["wall_ns"],
                "termination_confirmed": call["termination_confirmed"]})
        self.unchanged()
        a.verify_inventory(source, inventory)
        result = {"schema": "hepta.runtime.maintenance-oracle-result.v1", "task_id": task_id,
                  "authority_sha256": a.hexsha(authority_sha256), "source_sha256": source_sha,
                  "oracle_sha256": self.oracle_sha256, "phase": phase,
                  "planned_cases": len(cases), "complete": complete,
                  "passed": passed and complete and terminated,
                  "termination_confirmed": terminated, "observations": observations,
                  "wall_ns": time.monotonic_ns() - started, "money": None,
                  "all_program_semantics_proved": False, "hia_machine_refinement_proved": False}
        a.save_new(output / "oracle-result.json", result)
        return result


def public_feedback(result):
    a.require(result.get("phase") == "public", "hidden oracle feedback cannot enter a model context")
    return {"phase": "public", "complete": result["complete"], "passed": result["passed"],
            "cases": [{"id": row["case_id"], "passed": row.get("passed", False),
                       "observation": ({key: row["observation"].get(key) for key in
                           ("phase", "accepted", "value", "exception", "module_sha256")}
                           if row.get("observation") is not None else None),
                       "control_error": row.get("control_error")}
                      for row in result["observations"]],
            "independent_hidden_cases_disclosed": False}
