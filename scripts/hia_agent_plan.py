#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Inspect HIA v2 source or compare one explicit v5 plan with canonical lowering.

The agent supplies all choices. The default comparison emits objects only.
--evaluate explicitly requests linked shared images and workload execution.
No path calls adopt, modifies a slot or chooses a winning plan.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_hia_source_pair import check_pair
from hia_current_module_core_ci import require, snapshot
from sync_hia_catalog import _invalid_constant, _unique_object
from hia_mcp_catalog import verify_native

V5 = "hepta.hia.agent.machine-plan.v5"


def read_json(path):
    value = json.loads(snapshot(path)[0], object_pairs_hook=_unique_object,
                       parse_constant=_invalid_constant)
    require(type(value) is dict, "expected a JSON object")
    return value


def example_plan(core_sha256):
    # An explicit assignment for the example's two overlapping u8 live ranges.
    return {"schema": V5, "core_sha256": core_sha256, "block_order": {},
            "function_order": ["transform"], "function_alignment": 1,
            "scratch_registers": {"r10": "r10", "r11": "r11"},
            "instruction_selection": {"move_immediate": "mov32_if_exact",
                                      "alu_immediate": "imm8_if_exact", "scalar_select": "branch"},
            "value_registers": {"transform": {"x": "r8", "increment": "r9"}}}


def proved(session, result, program, claim, subject):
    checks = result["checks"]
    require(result["candidate"] == program and len(checks) == 1 and checks[0]["claim"] == claim
            and checks[0]["status"] == "proved" and checks[0]["global_safety_proved"] is False
            and checks[0]["execution_authority_granted"] is False
            and result["subject"] == subject
            and all(checks[0]["subject"].get(k) == v for k, v in subject.items())
            and checks[0]["subject"]["context"] == session.context
            and checks[0]["subject"]["candidate"] == program
            and checks[0]["subject"]["candidate_core_sha256"] == program["sha256"]
            and checks[0]["checker"]["installation"] == session.manifest["installation"],
            "missing or mismatched scoped proof for " + claim)
    return result["verification_receipt"]


def compare(session, program, plan, *, evaluate, cases, metric, manifest):
    require(plan.get("schema") == V5 and plan.get("core_sha256") == program["sha256"],
            "explicit v5 plan must name this inspected Core")
    core = proved(session, session.verify(program), program, "core_admission", {"kind": "core"})
    ref = session.artifact(plan)
    subject = {"kind": "agent_machine_plan", "plan_profile": session.profiles["plan"],
               "backend_profile": session.backend, "plan": ref}
    checked = session.verify(program, claims=["lowering_refinement"], subject=subject)
    proof = proved(session, checked, program, "lowering_refinement", subject)
    evidence = session.read_json(checked["checks"][0]["evidence_artifact"])
    require(evidence["plan"] == plan
            and evidence["core_sha256"] == program["sha256"]
            and evidence["implicit_optimizer_used"] is False,
            "plan evidence differs from the explicit input")
    kind = "shared" if evaluate else "object"
    variants = {
        "canonical": {"kind": "canonical", "lowering_profile": session.profiles["lowering"]},
        "planned": {"kind": "agent_plan", "plan_profile": session.profiles["plan"],
                    "plan": ref, "verification_receipt": proof},
    }
    result = {"plan": plan, "plan_receipt": proof, "evaluation": None}
    builds = {}
    for label, codegen in variants.items():
        build = session.emit(program, kind=kind, codegen=codegen, receipts=[core])
        receipt = session.read_json(build["build_receipt"])
        require(build["codegen_backend"] == "hia-direct" and build["candidate"] == program
                and build["llvm_codegen_used"] is False and build["external_assembler_used"] is False
                and build["linker_used"] is evaluate and build["native_execution_observed"] is False
                and build["adopted"] is False and receipt["context"] == session.context
                and receipt["installation"] == session.manifest["installation"]
                and receipt["core_sha256"] == program["sha256"] and receipt["output_kind"] == kind
                and receipt["native_artifact"] == build["native_artifact"]
                and receipt["codegen"] == codegen
                and receipt["machine_plan"] == (plan if label == "planned" else None),
                "unexpected direct build for " + label)
        obj = session.read(receipt["object_artifact"])
        digest = sha256(obj).hexdigest()
        require(obj.startswith(b"\x7fELF\x02\x01") and digest == receipt["object_sha256"]
                and digest == evidence[label + "_object_sha256"]
                and (evaluate or digest == build["native_artifact"]["sha256"]),
                "object differs from checked plan evidence for " + label)
        native = {"kind": "native_artifact", "backend_profile": session.backend,
                  "native_artifact": build["native_artifact"], "build_receipt": build["build_receipt"]}
        encoded = proved(session, session.encoding(program, build), program, "encoding_check", native)
        builds[label] = build
        result[label] = {"build": build, "encoding_receipt": encoded,
                         "frame_bytes": evidence[label + "_frame_bytes"],
                         "object_bytes": len(obj), "object_sha256": digest,
                         "artifact_bytes": len(session.read(build["native_artifact"])) if evaluate else len(obj)}
    if evaluate:
        outcome = session.evaluate(builds["canonical"], builds["planned"],
                                   receipts=[core, result["planned"]["encoding_receipt"]])
        data = session.read_json(outcome["measurements"])
        costs = session.read_json(outcome["full_cost_ledger"])
        require(outcome["adopted"] is False and outcome["report_complete"] is True
                and outcome["termination_confirmed"] is True and outcome["planned_workload_complete"] is True
                and data["context"] == session.context and data["planned_cases"] == cases
                and data["planned_workload_complete"] is True and len(data["observations"]) == cases
                and data["metric"] == metric and data["outcome"] == outcome["outcome"]
                and data["workload"] == manifest["workload"] and data["objective"] == manifest["objective"]
                and costs["context"] == session.context and costs["net_optimization_benefit_proved"] is False
                and outcome["outcome"] in ("improved", "unchanged", "regressed"),
                "incomplete or incorrect workload comparison")
        for role, label in (("baseline", "canonical"), ("candidate", "planned")):
            observed = (str(result[label]["artifact_bytes"]) if metric == "artifact_bytes"
                        else data["native_runs"][role]["total_native_ns"])
            require(data[role + "_artifact"] == outcome[role + "_artifact"] == builds[label]["native_artifact"]
                    and data[role + "_value"] == observed,
                    "measurement does not match the emitted image or workload")
        result["evaluation"] = outcome
        result["measurement"] = {k: data[k] for k in ("metric", "baseline_value", "candidate_value",
            "measurement_scope", "native_correctness_scope", "planned_cases", "outcome")}
        result["cost_summary"] = {k: v for k, v in costs.items() if k != "entries"}
    return result


def run(session, pair, source, workload, plan, *, example, evaluate, metric):
    require(session.catalog_sha256 == pair["catalog_sha256"]
            and session.manifest["installation"] == pair["default_worker_installation"],
            "this client requires the selected default direct worker")
    discovery = session.client.result("hia_describe", {"section": "plans",
                                      "observation_key": session.prefix + "/plans"})
    profile = session.read_json(discovery["resources"][0])
    require(discovery["manifest"] == session.discovery["manifest"]
            and discovery["catalog_sha256"] == session.catalog_sha256
            and discovery["observation_key"] == session.prefix + "/plans"
            and V5 in profile["supported_schemas"] and profile["automatic_layout_search"] is False
            and profile["unchecked_bytes"] is False, "explicit v5 plan profile unavailable")
    objective = {"schema": "hepta.hia.agent.objective.v1", "metric": metric,
                 "required_claims": ["core_admission", "encoding_check"],
                 "allow_unchanged": True, "min_improvement_ratio": 0.0}
    context = session.freeze(workload, objective=objective)
    manifest = session.read_json(context["manifest"])
    program = session.import_program(source, format="hia-asm.v2")
    view = session.client.result("hia_inspect", session.arguments(mutable=False,
                                 program=program, view="summary"))
    summary = session.read_json(view["view_artifact"])
    require(summary["program_sha256"] == program["sha256"] and summary["ok"] is True
            and session.read_json(manifest["workload"]) == workload
            and session.read_json(manifest["objective"]) == objective
            and context["manifest"]["sha256"] == session.context["sha256"]
            and manifest["installation"] == session.manifest["installation"],
            "inspected program or context identity mismatch")
    result = {"context": session.context, "target": manifest["target_observation"], "objective": objective,
              "core": summary, "plan_schema": profile["plan_schema"], "cases": len(workload["cases"]),
              "adopted": False, "net_optimization_benefit_proved": False, "global_safety_proved": False}
    if example:
        plan = example_plan(program["sha256"])
    if plan is not None:
        result["comparison"] = compare(session, program, plan, evaluate=evaluate, cases=result["cases"],
                                       metric=metric, manifest=manifest)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta-root", type=Path, required=True)
    parser.add_argument("--campaign-id", required=True)
    parser.add_argument("--output", type=Path, required=True, help="new private result directory")
    route = parser.add_mutually_exclusive_group(required=True)
    route.add_argument("--local-domain", action="store_true", help="temporary in-process worker, no MCP")
    route.add_argument("--runtime", type=Path, help="reviewed hepta-runtime executable for stdio MCP")
    parser.add_argument("--runtime-config", type=Path)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--example", action="store_true")
    inputs.add_argument("--source", type=Path, help="hia-asm.v2 source, requires --workload")
    parser.add_argument("--workload", type=Path)
    parser.add_argument("--plan", type=Path, help="explicit v5 JSON, omit to inspect custom source only")
    parser.add_argument("--evaluate", action="store_true", help="link and execute both workload subjects")
    parser.add_argument("--metric", choices=("artifact_bytes", "latency_ns"), default="artifact_bytes",
                        help="freeze this objective before the first build")
    args = parser.parse_args(argv)
    if bool(args.runtime) != bool(args.runtime_config):
        parser.error("--runtime and --runtime-config must be supplied together")
    if (args.example and (args.workload or args.plan)) or (args.source and not args.workload):
        parser.error("select --example or provide --source and --workload together")
    if args.evaluate and not (args.example or args.plan):
        parser.error("--evaluate requires a plan")
    if args.metric == "latency_ns" and not args.evaluate:
        parser.error("latency_ns requires --evaluate")
    root = args.hepta_root.resolve(strict=True)
    if args.output.resolve().is_relative_to(root):
        parser.error("--output must be outside the reviewed Hepta checkout")
    pair = check_pair(root, observe_default_worker=True)
    sys.path.insert(0, str(root))
    from tools.hia_agent_native_qualification import (
        MCPStdio, Session, ToolClient, add_assembly_v2, campaign_binding, exhaustive_u8_workload, json_bytes)
    binding = campaign_binding(args.campaign_id)
    source = add_assembly_v2(optimized=True) if args.example else snapshot(args.source)[0].decode("utf-8")
    workload = exhaustive_u8_workload() if args.example else read_json(args.workload)
    plan = read_json(args.plan) if args.plan else None
    args.output.mkdir(mode=0o700)
    with ExitStack() as stack:
        stream = stack.enter_context((args.output / "calls.jsonl").open("xb"))

        def journal(event):
            stream.write(json_bytes(event) + b"\n")
            stream.flush()
            os.fsync(stream.fileno())

        if args.local_domain:
            from hepta.hia_agent_service import HIAAgentService
            state = stack.enter_context(tempfile.TemporaryDirectory(prefix="hia-plan-"))
            owner = HIAAgentService(Path(state))
            stack.callback(owner.close)
            mode = "temporary_local_domain"
        else:
            command = [str(args.runtime.resolve(strict=True)), "mcp", "--runtime-config",
                       str(args.runtime_config.resolve(strict=True))]
            owner = stack.enter_context(MCPStdio(command))
            tools = verify_native(owner.list_tools())
            journal({"phase": "tools/list", "tools": tools})
            mode = "runtime_stdio_mcp"
        session = Session(ToolClient(owner.call, journal=journal), prefix=binding["request_prefix"])
        report = run(session, pair, source, workload, plan, example=args.example,
                     evaluate=args.evaluate, metric=args.metric)
        report.update(schema="hepta.runtime.agent-plan-comparison.v1", mode=mode,
                      source_check=pair, campaign_id=args.campaign_id)
        with (args.output / "report.json").open("xb") as output:
            output.write(json_bytes(report) + b"\n")
        print(json.dumps({"mode": mode, "core_sha256": report["core"]["program_sha256"],
                          "report": str(args.output / "report.json")}))


if __name__ == "__main__":
    main()
