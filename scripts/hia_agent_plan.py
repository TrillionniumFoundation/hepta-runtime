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
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_hia_source_pair import ROOT, check_pair, selected_pair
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


class Preview(NamedTuple):
    plan: dict
    object_bytes: bytes
    response_sha256: str
    result: dict


def checked_sidecar(pair, source, workload, sidecar_path, preview_path):
    """Replay a successful hia_v5_check. The saved reply grants no authority."""
    from hepta.hia_agent_assembly import declared_assembly_header
    from tools.hia_plan_text import build

    raw = source.encode("utf-8")
    require(len(raw) <= 32768 and declared_assembly_header(raw) == "hia-asm.v2"
            and workload.get("schema") == "hepta.hia.agent.workload.v1",
            "preview comparison requires bounded v2 source and a scalar v1 workload")
    data = snapshot(sidecar_path, 131072)[0]
    envelope, identity = snapshot(preview_path, 512 * 1024)
    preview = json.loads(envelope, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
    require(type(preview) is dict and set(preview) == {
                "schema", "ok", "hepta", "executed", "published", "deployment_authority", "result"}
            and preview["schema"] == "hepta.hia.machine-preview.v1" and preview["ok"] is True
            and preview["hepta"] == pair["hepta_source_sha"]
            and preview["executed"] is preview["published"] is preview["deployment_authority"] is False
            and type(preview["result"]) is dict, "expected a non-executing v97 M3 preview")
    chosen = preview["result"]
    require(chosen.get("source_sha256") == sha256(raw).hexdigest()
            and chosen.get("sidecar_sha256") == sha256(data).hexdigest()
            and chosen.get("borrowed_exports") == [], "stale or non-scalar preview inputs")
    # The comparison host re-reads neither file. Replay budgets, register
    # lifetimes, the Core binding and canonical emission on these exact bytes.
    obj, meta = build(raw, data)
    mapping = meta["mapping"]
    plan = meta["machine_plan"]
    require(meta["canonical_object_bytes_equal"] is True and not meta["borrowed_exports"]
            and plan["schema"] == V5 and plan["core_sha256"] == mapping["core_sha256"]
            and mapping["object_sha256"] == sha256(obj).hexdigest()
            and len(json.dumps(plan, ensure_ascii=False, separators=(",", ":"))) <= 65536,
            "preview replay requires an inline scalar v5 plan and matching object")
    fields = ("source_sha256", "canonical_source_sha256", "core_sha256", "object_sha256",
              "machine_plan_sha256", "object_bytes", "machine_text_bytes", "machine_text_sha256",
              "node_count", "all_machine_bytes_mapped", "backend_refinement_proved", "target", "profile")
    expected = {key: mapping[key] for key in fields}
    expected.update({key: meta[key] for key in ("sidecar_sha256", "limits", "canonical_object_bytes_equal",
                                               "borrowed_exports", "caller_owns_allocation_validity")})
    expected["frames"] = {name: frame["planned_frame_bytes"] for name, frame in meta["frames"].items()}
    if "node" in chosen:
        node = chosen["node"]
        require(type(node) is dict, "preview node must be a mapped instruction")
        matches = [item for item in mapping["nodes"] if item["path"] == node.get("path")]
        require(len(matches) == 1 and matches[0]["status"] == "mapped", "preview node is unavailable")
        expected["node"] = matches[0]
    # Match the entire projection, including absent/extra fields and JSON
    # boolean versus numeric values, independently of whitespace or key order.
    require(json.dumps(chosen, sort_keys=True, allow_nan=False)
            == json.dumps(expected, sort_keys=True, allow_nan=False), "preview differs from replay")
    return Preview(plan, obj, identity["sha256"], expected)


def match_preview(preview, receipt, obj):
    require(receipt["foreign_buffer_exports"] == [] and obj == preview.object_bytes
            and receipt["native_build"]["machine_plan_sha256"] == preview.result["machine_plan_sha256"],
            "Worker object or plan differs from preview replay")


def compare(session, program, plan, *, evaluate, cases, metric, manifest, preview=None):
    require(plan.get("schema") == V5 and plan.get("core_sha256") == program["sha256"],
            "explicit v5 plan must name this inspected Core")
    if preview is not None:
        require(not evaluate and plan == preview.plan, "preview comparison requires the exact object plan")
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
    if preview is not None:
        require(evidence["planned_object_sha256"] == preview.result["object_sha256"],
                "Worker plan evidence differs from preview replay")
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
        if preview is not None and label == "planned":
            match_preview(preview, receipt, obj)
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


def m3_source_context(session, pair, root, *, evaluate):
    """Bind the development source pair to issued direct-Worker resources.

    Source selection grants no module producer. Check existing discovery
    references before freeze, without dispatching an extra request or
    changing a campaign's original keys.
    """
    selected = selected_pair(ROOT, False, capacity_v97_m3=True)
    require(pair["hepta_source_sha"] == selected["hepta_source_sha"]
            and pair["catalog_sha256"] == selected["catalog_sha256"]
            and pair["default_worker_observed"] is True
            and pair["default_worker_installation"] == selected["default_worker_installation"],
            "capacity-v97-m3 source or observed installation changed")
    raw, identity = snapshot(root / "docs" / "HIA_LANGUAGE_REGISTRY.json")
    require(identity["sha256"] == selected["language_registry_sha256"],
            "capacity-v97-m3 source registry changed")
    # Worker publishes the registry as compact JSON, but the support document
    # and tool catalog are stored verbatim. None of these pins is interchangeable.
    registry = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
    wire = json.dumps(registry, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")
    expected = {"tool_catalog": pair["catalog_sha256"],
                "language_registry": sha256(wire).hexdigest(),
                "self_hosting_core_support": selected["selfhost_support_sha256"]}
    manifest = session.manifest
    require(manifest["catalog_sha256"] == pair["catalog_sha256"]
            and all(manifest["resources"][key]["sha256"] == digest for key, digest in expected.items()),
            "capacity-v97-m3 discovery resource differs from selected source")
    active = manifest["selected_capabilities"]
    compiler, backend = active["compiler"], active["backend"]
    require(active["registry_sha256"] == registry["registry_sha256"]
            and type(active["frontend"]["source_formats"]) is list
            and "hia-asm.v2" in active["frontend"]["source_formats"]
            and compiler["backend"] == "hia-direct" and compiler["producer"] is None
            and backend["profile"] == manifest["profiles"]["backend"] == session.backend
            and backend["target"] == backend["machine_plan_target"] == "x86_64-unknown-linux-gnu"
            and type(backend["machine_plan_schemas"]) is list and V5 in backend["machine_plan_schemas"]
            and type(backend["output_kinds"]) is list
            and ("shared" if evaluate else "object") in backend["output_kinds"],
            "capacity-v97-m3 requires the direct Worker with explicit v5 plans")
    return {"source_pair": "capacity-v97-m3", "manifest": session.discovery["manifest"],
            "resources": expected, "registry_sha256": registry["registry_sha256"],
            "language_registry_file_sha256": identity["sha256"],
            "compiler_backend": compiler["backend"], "module_producer_selected": False}


def run(session, pair, source, workload, plan, *, example, evaluate, metric, m3_root=None, preview=None):
    require(session.catalog_sha256 == pair["catalog_sha256"]
            and session.manifest["installation"] == pair["default_worker_installation"],
            "this client requires the selected default direct worker")
    if m3_root is not None:
        context_pins = m3_source_context(session, pair, m3_root, evaluate=evaluate)
    discovery = session.client.result("hia_describe", {"section": "plans",
                                      "observation_key": session.prefix + "/plans"})
    if m3_root is not None:
        plan_ref = session.manifest["profile_manifests"]["plan"]
        require(discovery["resources"][:1] == [plan_ref]
                and plan_ref["sha256"] == session.manifest["profiles"]["plan"]["sha256"],
                "capacity-v97-m3 plan reference differs from the issued profile")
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
    if m3_root is not None:
        result["source_context"] = context_pins
    if example:
        plan = example_plan(program["sha256"])
    if plan is not None:
        result["comparison"] = compare(session, program, plan, evaluate=evaluate, cases=result["cases"],
                                       metric=metric, manifest=manifest, preview=preview)
        if preview is not None:
            result["plan_text"] = {"preview_sha256": preview.response_sha256, "result": preview.result,
                                   "worker_object_bytes_equal": True}
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--hepta-root", type=Path, required=True)
    parser.add_argument("--capacity-v97-m3", action="store_true",
                        help="use the pinned v97 M3 source tree with its ordinary direct Worker")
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
    plans = parser.add_mutually_exclusive_group()
    plans.add_argument("--plan", type=Path, help="explicit v5 JSON, omit plans to inspect custom source only")
    plans.add_argument("--plan-text", type=Path, help="scalar hia-machine.v1 sidecar from hia_v5_check")
    parser.add_argument("--plan-preview", type=Path, help="the complete hia_v5_check structuredContent")
    parser.add_argument("--evaluate", action="store_true", help="link and execute both workload subjects")
    parser.add_argument("--metric", choices=("artifact_bytes", "latency_ns"), default="artifact_bytes",
                        help="freeze this objective before the first build")
    args = parser.parse_args(argv)
    if bool(args.runtime) != bool(args.runtime_config):
        parser.error("--runtime and --runtime-config must be supplied together")
    if (args.example and (args.workload or args.plan)) or (args.source and not args.workload):
        parser.error("select --example or provide --source and --workload together")
    if bool(args.plan_text) != bool(args.plan_preview):
        parser.error("--plan-text and --plan-preview must be supplied together")
    if args.plan_text and (not args.capacity_v97_m3 or args.example or args.evaluate):
        parser.error("--plan-text requires --capacity-v97-m3, custom source and object-only comparison")
    if args.evaluate and not (args.example or args.plan):
        parser.error("--evaluate requires a plan")
    if args.metric == "latency_ns" and not args.evaluate:
        parser.error("latency_ns requires --evaluate")
    root = args.hepta_root.resolve(strict=True)
    if args.output.resolve().is_relative_to(root):
        parser.error("--output must be outside the reviewed Hepta checkout")
    pair = check_pair(root, observe_default_worker=True, capacity_v97_m3=args.capacity_v97_m3)
    sys.path.insert(0, str(root))
    from tools.hia_agent_native_qualification import (
        MCPStdio, Session, ToolClient, add_assembly_v2, campaign_binding, exhaustive_u8_workload, json_bytes)
    binding = campaign_binding(args.campaign_id)
    source = (add_assembly_v2(optimized=True) if args.example else
              snapshot(args.source, 32768 if args.plan_text else 8 << 20)[0].decode("utf-8"))
    workload = exhaustive_u8_workload() if args.example else read_json(args.workload)
    plan = read_json(args.plan) if args.plan else None
    preview = None
    if args.plan_text:
        preview = checked_sidecar(pair, source, workload, args.plan_text, args.plan_preview)
        plan = preview.plan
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
                     evaluate=args.evaluate, metric=args.metric,
                     m3_root=root if args.capacity_v97_m3 else None, preview=preview)
        report.update(schema="hepta.runtime.agent-plan-comparison.v1", mode=mode,
                      source_check=pair, campaign_id=args.campaign_id)
        with (args.output / "report.json").open("xb") as output:
            output.write(json_bytes(report) + b"\n")
        print(json.dumps({"mode": mode, "core_sha256": report["core"]["program_sha256"],
                          "report": str(args.output / "report.json")}))


if __name__ == "__main__":
    main()
