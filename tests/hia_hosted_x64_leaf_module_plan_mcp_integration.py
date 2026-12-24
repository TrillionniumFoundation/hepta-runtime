#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual ordinary MCP x64 explicit register-plan object, never target execution."""
from __future__ import annotations
from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

# Reuse the exact reviewed original disposable SSH and source custody. No
# alternate shell/keys/transport, and no private default config fallback.
spec=importlib.util.spec_from_file_location("hosted_module_mcp_harness",
    Path(__file__).resolve().with_name("hia_hosted_scalar_module_mcp_integration.py"))
common=importlib.util.module_from_spec(spec)
sys.modules[spec.name]=common
spec.loader.exec_module(common)

PROFILE="hepta.hia.program.x86_64-scalar-leaf-module-hosted.v1"
PLAN_SCHEMA="hepta.hia.agent.x86_64.scalar-leaf-module-plan.v1"
FIELD="hosted_x64_scalar_leaf_module_plan_profile"
VALIDATION_FIELD="hosted_x64_scalar_leaf_module_validation_profile"
VALIDATION="hepta.hia.x86_64-scalar-leaf-module-supplied-object-semantics.v1"
KIND="explicit_x64_scalar_leaf_module_plan"
OBJECT="ed3f100935a1bf8327c65cb24e47cea66e032a93883511855116ee1e29477326"
ROWS=((PROFILE,"x86_64-unknown-linux-gnu","ELF64",OBJECT),)
require=common.require


def scene(transport,session,row,source,journal,support,output):
    profile,triple,fmt,object_sha=row
    producer=session.manifest["selected_capabilities"]["compiler"]["producer"]
    require(producer["profile"]==profile and producer["target"]==triple and producer["format"]==fmt
            and producer["plan_schema"]==PLAN_SCHEMA and producer["codegen_kind"]==KIND
            and producer[VALIDATION_FIELD]==VALIDATION
            and producer["mandatory_supplied_object_validation_before_service_publication"] is True,
            "MCP discovery did not select the exact explicit x64 plan")
    example=session.read_json(session.manifest["resources"]["examples"])
    session.freeze({**example["workload"],"entry":"hia_region_fold"},objective=example["objective"],
                   budget={"max_native_wall_ms":60000})
    candidate=session.import_program(source,format="hia-asm.v1")
    proof=session.verify(candidate)
    require(proof[FIELD]==profile and proof["target_triple"]==triple and proof["object_format"]==fmt
            and VALIDATION_FIELD not in proof
            and [check["claim"] for check in proof["checks"]]==["core_admission"]
            and [check["status"] for check in proof["checks"]]==["proved"]
            and proof["checks"][0]["execution_authority_granted"] is False,
            "MCP Core-only verification differs")
    plan={"schema":PLAN_SCHEMA,"profile":PROFILE,"core_sha256":common.sha(session.read(candidate)),
          "functions":{"hia_region_fold":[{"op":"lea64","dst":"rax","base":"rdi","index":"rsi"},{"op":"ret"}],
                       "hia_region_byte":[{"op":"lea32","dst":"rax","base":"rdi","index":"rsi"},
                                          {"op":"zext8","dst":"rax","src":"rax"},{"op":"ret"}]}}
    plan_ref=session.artifact(plan)
    codegen={"kind":KIND,"plan_profile":session.profiles["plan"],"plan":plan_ref}
    arguments=session.arguments(candidate=candidate,backend_profile=session.backend,output_kind="object",
                                codegen=codegen,verification_receipts=[proof["verification_receipt"]])
    reply=session.client.call("hia_emit",arguments)
    result=reply["result"]
    require(result[FIELD]==PROFILE and result[VALIDATION_FIELD]==VALIDATION
            and result["target_triple"]==triple and result["object_format"]==fmt and result["codegen_backend"]=="hia-direct"
            and all(result[k] is False for k in ("linker_used","native_execution_observed","adopted",
                                                 "llvm_codegen_used","external_assembler_used"))
            and not any(k in result for k in ("hosted_scalar_object_profile","hosted_scalar_module_object_profile",
                "hosted_scalar_module_object_validation_profile","hosted_scalar_object_owner_profile","hosted_scalar_object_proof_profile")),
            "x64 object result introduced different selection or authority")
    data=session.read(result["native_artifact"])
    receipt=session.read_json(result["build_receipt"])
    report=receipt["native_build"]["producer_receipt"]["supplied_object_validation"]
    require(common.sha(data)==object_sha==receipt["native_build"]["artifact_sha256"]==report["object_binding"]["object_sha256"]
            and receipt["codegen"]==codegen and receipt["machine_plan"]==plan
            and receipt["native_build"]["machine_plan_sha256"]==hashlib.sha256(json.dumps(plan,sort_keys=True,separators=(",",":")).encode()).hexdigest(),
            "retained actual Core, plan, object or receipt differs")
    require(report["profile"]==VALIDATION and report["ok"] is True and report["status"]=="smt_validated_not_executed"
            and report["scope"]["execution_authorized"] is False and report["object_binding"]["text_bytes"]==12
            and set(report["entries"])==set(plan["functions"]),"all-entry actual supplied-object proof differs")
    for entry in report["entries"].values():
        require([o["result"] for o in entry["obligations"]]==["sat","unsat","unsat"],"per-entry proof obligation differs")
    (output/"object").write_bytes(data)
    support.write_json(output/"build-receipt.json",receipt)
    before=support.job_ids(transport,journal)
    native=session.arguments(candidate=candidate,base_program=None,validation_profile=session.profiles["validation"],
        claims=["lowering_refinement"],subject={"kind":"native_artifact","backend_profile":session.backend,
        "native_artifact":result["native_artifact"],"build_receipt":result["build_receipt"]})
    old=session.arguments(candidate=candidate,backend_profile=session.backend,output_kind="object",
        codegen={"kind":"canonical","lowering_profile":session.profiles["lowering"]},verification_receipts=[proof["verification_receipt"]])
    missing=session.arguments(candidate=candidate,backend_profile=session.backend,output_kind="object",
        codegen=codegen,verification_receipts=[])
    for tool,args in (("hia_verify",native),("hia_emit",old),("hia_emit",missing),
        ("hia_slot_status",{"catalog_sha256":arguments["catalog_sha256"],"request_key":"refused-x64-slot","target_slot":"unavailable"})):
        rejected=session.client.call(tool,args,expected_status="rejected")
        require(rejected["error"]["code"]=="E_HIA_X64_LEAF_MODULE_PLAN","provider did not refuse unsupported x64 authority")
    require(support.job_ids(transport,journal)==before,"scope refusal launched a Worker")
    # Actually send a refutable second public symbol, not an invalid envelope.
    wrong=deepcopy(plan)
    wrong["functions"]["hia_region_byte"][0]={"op":"imm32","dst":"rax","value":1}
    wrong_ref=session.artifact(wrong)
    rejected_args=session.arguments(candidate=candidate,backend_profile=session.backend,output_kind="object",
        codegen={**codegen,"plan":wrong_ref},verification_receipts=[proof["verification_receipt"]])
    refused=session.client.call("hia_emit",rejected_args,expected_status="rejected")
    require(refused["error"]["code"]=="E_HIA_X64_LEAF_MODULE_PLAN" and "result" not in refused,"bad second symbol was accepted")
    after=support.job_ids(transport,journal)
    require(session.client.call("hia_emit",rejected_args,expected_status="rejected")==refused,
            "same-key original proof failure differs")
    require(session.client.call("hia_emit",arguments)==reply,"same-key success differs")
    require(support.job_ids(transport,journal)==after,"replay launched a replacement Worker")
    return {"arguments":arguments,"reply":reply,"jobs_before_restart":after,
            "object_sha256":object_sha,"proof":proof,"all_public_exports":sorted(report["entries"]),
            "wrong_plan_refusal":refused,"source_profile":PROFILE}


if __name__=="__main__":
    common.main(producer_rows=ROWS,worker_selector="--hosted-x64-scalar-leaf-module-plan-profile",
                profile_field=FIELD,effective_field="hosted_x64_scalar_leaf_module_plan",scene_runner=scene,
                lane_prefix="hosted-x64-leaf-plan")
