# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare pinned vulnerable and revised owner metadata; no native/model calls."""
import ast
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import tempfile
import time

ROOT = Path(__file__).resolve().parent
ORIGINAL_SHA = "ba0f71be5295bb5027aa0ec4f56f875159cc089c6707c514fac81cddba3d0b4e"


def load(path):
    source = path.read_bytes()
    tree = ast.parse(source)
    nodes = [n for n in tree.body if isinstance(n, (ast.ClassDef, ast.FunctionDef))]
    scope = {"json": json, "sha256": sha256, "sqlite3": sqlite3}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), scope)
    return scope["SnapshotOwner"], scope["wire"], sha256(source).hexdigest()


def evaluate(path):
    Owner, wire, source_sha = load(path)
    observations = {}
    original = {"generation": 0, "epoch": 0, "artifact": {"sha256": "parent"},
                "byte_length": 8, "state": "ready", "reservation": None,
                "pending_stage": None}

    def operation(owner, key, request, phase="complete", reply=None):
        owner.db.execute("INSERT INTO operations VALUES(?,?,?,?,?)", (
            key, sha256(wire(request)).hexdigest(), phase, wire(request).decode(),
            None if reply is None else wire(reply).decode()))

    def capture(call):
        try:
            return {"value": call()}
        except Exception as exc:
            return {"error": getattr(exc, "code", type(exc).__name__), "message": str(exc)}

    with tempfile.TemporaryDirectory(prefix="wsp-owner-regressions-") as folder:
        sequence = 0

        def owner_with(head, callback=None):
            nonlocal sequence
            sequence += 1
            owner = Owner(Path(folder) / (str(sequence) + ".sqlite3"), None,
                          quality_validator=callback)
            owner.db.execute("INSERT INTO head VALUES(1,?)", (wire(head).decode(),))
            return owner

        for field, value, label in [("generation", False, "boolean_generation"),
                                    ("generation", 0.0, "float_generation"),
                                    ("epoch", False, "boolean_epoch")]:
            expected = {**original, field: value}
            assert expected == original and wire(expected) != wire(original)
            owner = owner_with(original)
            result = capture(lambda: owner._begin("typed", {"expected": expected}, expected, "ready"))
            count = owner.db.execute("SELECT count(*) FROM operations").fetchone()[0]
            observations["begin_" + label] = {**result, "operations": count,
                "pass": result.get("error") == "E_WSP_STALE" and count == 0
                        and wire(owner.inspect()) == wire(original)}
            owner.close()

        for value, label in [(False, "boolean_generation"), (0.0, "float_generation")]:
            owner = owner_with(original)
            owner._begin("finish", {"action": "metadata-only"}, original, "ready")
            changed = {**original, "reservation": "finish", "generation": value}
            owner.db.execute("UPDATE head SET body=?", (wire(changed).decode(),))
            result = capture(lambda: owner._finish("finish", original, {"status": "metadata-only"}))
            phase = owner.db.execute("SELECT phase FROM operations").fetchone()[0]
            observations["finish_" + label] = {**result, "phase": phase,
                "pass": result.get("error") == "E_WSP_RESERVATION" and phase == "intent"
                        and wire(owner.inspect()) == wire(changed)}
            owner.close()

        expected = {**original, "generation": 1, "epoch": 1,
                    "artifact": {"sha256": "candidate"}, "state": "quality_pending",
                    "pending_stage": "stage"}
        artifact = {"sha256": "decision"}
        request = {"action": "decide", "expected": expected, "decision_artifact": artifact}
        reply = {"status": "quality_accepted", "persisted": True}
        decision = {"accepted": True, "evaluation_complete": True,
                    "candidate_sha256": "candidate", "parent_sha256": "parent"}

        for mode in ["completed_before_read", "completed_before_callback",
                     "conflict_before_callback", "intent_before_callback",
                     "unknown_before_callback", "invalid_key_before_callback"]:
            counts = {"reads": 0, "callbacks": 0}

            def validator(_raw):
                counts["callbacks"] += 1
                raise RuntimeError("external validator unavailable")

            def read(_ref):
                counts["reads"] += 1
                if mode != "completed_before_callback":
                    raise RuntimeError("external artifact service unavailable")
                return b"{}"

            owner = owner_with(expected, validator)
            owner.read = read
            key = "decision"
            stored_request, phase = request, "complete"
            if mode.startswith("conflict"):
                stored_request = {**request, "decision_artifact": {"sha256": "other"}}
            if mode.startswith("intent"):
                phase = "intent"
            if mode.startswith("unknown"):
                phase = "unknown"
            if mode.startswith("invalid"):
                key = ""
            else:
                operation(owner, key, stored_request, phase, reply if phase == "complete" else None)
            result = capture(lambda: owner.decide(key, expected, artifact))
            if mode.startswith("completed"):
                correct = result.get("value") == reply
            else:
                code = "E_WSP_REQUEST_CONFLICT" if mode.startswith("conflict") else (
                    "E_WSP_REQUEST" if mode.startswith("invalid") else "E_WSP_UNKNOWN")
                correct = result.get("error") == code
            observations[mode] = {**result, **counts,
                                  "pass": correct and counts == {"reads": 0, "callbacks": 0}}
            owner.close()

        for mode in ["new_decision", "race_complete", "race_conflict", "race_intent"]:
            counts = {"reads": 0, "callbacks": 0}
            owner = owner_with(expected)
            operation(owner, "stage", {"action": "stage"}, reply={"parent": original})

            def read(_ref):
                counts["reads"] += 1
                return b"{}"

            def validator(_raw):
                counts["callbacks"] += 1
                if mode != "new_decision":
                    # A second connection models a concurrent process completing
                    # the key after optimistic replay lookup and before _begin.
                    other = Owner(owner.db.execute("PRAGMA database_list").fetchone()[2],
                                  None, quality_validator=None)
                    body = request if mode != "race_conflict" else {**request, "different": True}
                    phase = "intent" if mode == "race_intent" else "complete"
                    operation(other, "decision", body, phase, reply if phase == "complete" else None)
                    other.close()
                return decision

            owner.read, owner.quality_validator = read, validator
            result = capture(lambda: owner.decide("decision", expected, artifact))
            if mode == "new_decision":
                h = result.get("value", {}).get("head", {})
                correct = h.get("state") == "ready" and h.get("epoch") == 2
            elif mode == "race_complete":
                correct = result.get("value") == reply
            else:
                correct = result.get("error") == (
                    "E_WSP_REQUEST_CONFLICT" if mode == "race_conflict" else "E_WSP_UNKNOWN")
            observations[mode] = {**result, **counts,
                                  "pass": correct and counts == {"reads": 1, "callbacks": 1}}
            owner.close()

    return {"source_sha256": source_sha, "native_invocations": 0, "model_forward_calls": 0,
            "passed": sum(x["pass"] for x in observations.values()),
            "total": len(observations), "checks": observations}


def main():
    started = time.monotonic()
    cpu = time.process_time()
    original = evaluate(ROOT / "original_owner_pinned.py")
    assert original["source_sha256"] == ORIGINAL_SHA
    revised = evaluate(ROOT / "wsp_parameter_owner.py")
    required_failures = {"begin_boolean_generation", "begin_float_generation", "begin_boolean_epoch",
                         "finish_boolean_generation", "finish_float_generation",
                         "completed_before_read", "completed_before_callback",
                         "conflict_before_callback", "intent_before_callback",
                         "unknown_before_callback", "invalid_key_before_callback"}
    assert {k for k, v in original["checks"].items() if not v["pass"]} == required_failures
    assert revised["passed"] == revised["total"]
    result = {"schema": "hepta.wsp.owner-integrity-regressions.v2",
              "original_commit": "a9e2e73e9f62448eba2c7d000c42d11d5e6be436",
              "original": original, "revised": revised,
              "cpu_seconds": time.process_time() - cpu,
              "wall_seconds": time.monotonic() - started,
              "native_execution_claim": False}
    target = ROOT / "METADATA_REGRESSIONS.json"
    with target.open("x") as output:
        json.dump(result, output, indent=2, sort_keys=True)
        output.write("\n")
    print(json.dumps({"result": str(target), "original_passed": original["passed"],
                      "revised_passed": revised["passed"], "total": revised["total"],
                      "cpu_seconds": result["cpu_seconds"], "wall_seconds": result["wall_seconds"]}))


if __name__ == "__main__":
    main()
