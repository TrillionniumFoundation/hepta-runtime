# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run a proof-required local Worker scene with no Rust or SSH transport.

Use the dependencies and full clean checkout in README.md, then run
python -I -B experiments/hia_pair_observation/worker_scene.py --hepta-root "$HEPTA_ROOT"
from the Runtime root. Every call launches the paired Python Worker against
one private temporary store. Only this fixed workload is exposed.
"""
import argparse
from collections import Counter
from functools import partial
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from observe import CANDIDATE, REVISIONS, discovery, require
from check_hia_source_pair import _decode, _wire

TOOLS = frozenset("hia_describe hia_read hia_artifact hia_context hia_candidate hia_inspect "
                  "hia_verify hia_emit hia_evaluate hia_adopt hia_slot_status hia_rollback".split())


def worker(hepta, state, pins, tool, arguments):
    require(tool in TOOLS, "unexpected tool")
    profile = {"schema": "hepta.runtime.local-worker-scene.v1", "installation": pins}
    request = {"schema": "hia-agent-worker-request-v1", "tool": tool, "arguments": arguments,
               "profile_sha256": sha256(_wire(profile)).hexdigest(),
               "catalog_sha256": pins["catalog_sha256"]}
    request["request_sha256"] = sha256(_wire(request)).hexdigest()
    command = [sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
               "--state-root", state, "--request-json-stdin"]
    for key in ("worker", "backend", "catalog"):
        command.extend(["--expected-" + key + "-sha256", pins[key + "_sha256"]])
    proc = subprocess.run(command, cwd=hepta, input=_wire(request), capture_output=True, timeout=90)
    require(proc.returncode == 0, tool + " failed: " + proc.stderr.decode("utf-8", "replace")[:4096])
    report = _decode(proc.stdout)
    response = report.pop("response")
    expected = {"schema": "hia-agent-worker-report-v1", "tool": tool, "complete": True,
                "request_sha256": request["request_sha256"], "profile_sha256": request["profile_sha256"], **pins}
    require(_wire(report) == _wire(expected), tool + " Worker report differs from request or installation")
    return response


def run(session, scratch, revision=CANDIDATE):
    from tools.hia_agent_native_qualification import add_assembly_v2, exhaustive_u8_workload
    from experiments.hia_agent_plan_comparison.compare import measure_image

    client = session.client
    objective = {"schema": "hepta.hia.agent.objective.v1", "metric": "artifact_bytes",
                 "required_claims": ["core_admission", "behavior_equivalence", "encoding_check",
                                     "lowering_refinement"],
                 "allow_unchanged": True, "min_improvement_ratio": 0.0}
    session.freeze(exhaustive_u8_workload())
    # Keep both subjects inside the independently modeled 64-operation fragment.
    baseline = session.import_program(add_assembly_v2(redundant_additions=8), format="hia-asm.v2")
    session.freeze(exhaustive_u8_workload(), baseline=baseline, objective=objective)
    candidate = session.import_program(add_assembly_v2(optimized=True), format="hia-asm.v2")
    view = client.result("hia_inspect", session.arguments(mutable=False, program=baseline, view="summary"))
    session.read_json(view["view_artifact"])
    admitted = session.verify(baseline)
    equivalent = session.verify(candidate, base=baseline, claims=["core_admission", "behavior_equivalence"])
    require([row["status"] for row in admitted["checks"] + equivalent["checks"]] == ["proved"] * 3,
            "Core checks failed")
    first = session.emit(baseline, receipts=[admitted["verification_receipt"]])
    second = session.emit(candidate, receipts=[equivalent["verification_receipt"]])
    # This pinned helper consumes only Session tools, reads back both shared
    # images, and checks independent Core / object / ELF evidence bindings.
    base, _ = measure_image(session, baseline, first, scratch / "baseline.so")
    proposal, checks = measure_image(session, candidate, second, scratch / "candidate.so")
    encoding, refinement = checks
    partial_checks = [equivalent["verification_receipt"], encoding]
    complete_checks = partial_checks + [refinement]
    no_proof = client.call("hia_evaluate", session.arguments(
        baseline_artifact=first["native_artifact"], candidate_artifact=second["native_artifact"],
        build_receipt=second["build_receipt"], verification_receipts=partial_checks), expected_status="rejected")
    require(no_proof["error"]["code"] == "E_HIA_CLAIM_REQUIRED"
            and "lowering_refinement" in no_proof["error"]["message"], "missing evaluation gate")
    evaluated = session.evaluate(first, second, receipts=complete_checks)
    measurements = session.read_json(evaluated["measurements"])
    ledger = session.read_json(evaluated["full_cost_ledger"])
    require(evaluated["outcome"] in {"improved", "unchanged"} and evaluated["termination_confirmed"]
            and evaluated["planned_workload_complete"] and measurements["metric"] == "artifact_bytes"
            and int(measurements["baseline_value"]) == base["shared_bytes"]
            and int(measurements["candidate_value"]) == proposal["shared_bytes"]
            and ledger["net_optimization_benefit_proved"] is False, "unexpected evaluation")
    for role, image in (("baseline", base), ("candidate", proposal)):
        report = measurements["native_runs"][role]["normal"]["report"]
        require(report["artifact_sha256"] == image["image_sha256"] and report["complete"]
                and report["completed_cases"] == len(report["observations"]) == 256
                and all(row["mismatch"] is False and row["status"] == "returned"
                        and row["values"] == [(x + 7) % 256] for x, row in enumerate(report["observations"])),
                role + " native results differ")
    slot = "local/proof-required"
    fields = {"target_slot": slot, "expected_current": {"generation": "0", "epoch": "0"},
              "candidate_artifact": second["native_artifact"], "evaluation_receipt": evaluated["evaluation_receipt"]}
    denied = client.call("hia_adopt", session.arguments(**fields, verification_receipts=partial_checks),
                         expected_status="rejected")
    untouched = client.result("hia_slot_status", session.arguments(context=False, target_slot=slot))
    require(denied["error"]["code"] == "E_HIA_CLAIM_REQUIRED" and "lowering_refinement" in denied["error"]["message"]
            and untouched["present"] is False, "missing adoption gate")
    adopted = client.result("hia_adopt", session.arguments(**fields, verification_receipts=complete_checks))
    active = client.result("hia_slot_status", session.arguments(context=False, target_slot=slot))
    require(active["current"] == adopted["current"] == {"generation": "1", "epoch": "1"}
            and active["active_artifact"] == second["native_artifact"], "candidate identity differs")
    rolled = client.result("hia_rollback", session.arguments(
        target_slot=slot, expected_current=active["current"], retained_generation=adopted["previous"]["generation"],
        reason="restore local baseline"))
    restored = client.result("hia_slot_status", session.arguments(context=False, target_slot=slot))
    require(restored["current"] == rolled["current"] == {"generation": "0", "epoch": "2"}
            and restored["active_artifact"] == first["native_artifact"], "baseline identity differs")
    counts = Counter(row["tool"] for row in client.records)
    require(set(counts) == TOOLS, "incomplete tool coverage")
    return {"schema": "hepta.runtime.local-worker-scene.v1", "candidate_source": revision,
            "scope": "one_local_worker_process_per_tool_call", "installation": session.manifest["installation"],
            "source_format": "hia-asm.v2", "objective": objective, "metric_outcome": evaluated["outcome"],
            "baseline": base, "candidate": proposal, "native_cases_each": 256,
            "baseline_core_sha256": baseline["sha256"], "candidate_core_sha256": candidate["sha256"],
            "without_candidate_refinement": {"evaluation": no_proof["error"]["code"],
                "adoption": denied["error"]["code"], "slot_present": untouched["present"]},
            "adopted": active["current"], "restored": restored["current"],
            "net_benefit_proved": ledger["net_optimization_benefit_proved"],
            "scene_calls": len(client.records), "tool_calls": counts,
            "rust_to_worker_execution_observed": False, "production_activated": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", choices=tuple(REVISIONS), default=CANDIDATE)
    parser.add_argument("--hepta-root", type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode, "run with python -I -B")
    hepta = args.hepta_root.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="hia-proof-required-") as name:
        scratch = Path(name)
        pins = discovery(hepta, scratch / "pair", args.revision)["default_worker_installation"]
        sys.path.insert(0, str(hepta))
        from tools.hia_agent_native_qualification import Session, ToolClient
        client = ToolClient(partial(worker, hepta, scratch / "state", pins))
        session = Session(client, prefix="local-proof")
        require(session.manifest["installation"] == pins, "unexpected installation")
        result = run(session, scratch, args.revision)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
