# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One explicit u8 register-plan comparison using only the public HIA client."""
from hashlib import sha256


DELIVERY = "selfhost-scalar-leaf-v1"
EXECUTION = "selfhost-scalar-leaf-execution-v1"
SOURCE = ("4c4a232a4f9c3b4f8e96c73aac22d465ddb0b1524dd2ae63b8694c2cf7ae030f",
          "68fc6ae9b25097f377131a04781c5e1a57513bbcab9a8bffcf45a95e3c86ef3a")
CORE = ("db02da380243edcb751e382535cb112cf6253ad96cef3bd68e7ae1117e9ebdde",
        "15b7e8c1950533938b6a977c3e5a5378a814886bb8f21aea2f04cff25397d1a7")


def require(value, label):
    if not value:
        raise ValueError(label)


def run(session, *, target_slot):
    from tools.hia_agent_native_qualification import add_assembly_v2, exhaustive_u8_workload, json_bytes

    backend = session.read_json(session.manifest["profile_manifests"]["backend"])
    require(backend["delivery_profile"] == DELIVERY and backend["execution_profile"] == EXECUTION
            and backend["evaluate_supported"] and backend["adopt_supported"], "HIA leaf selection")
    sources = [add_assembly_v2(optimized=True, redundant_additions=i) for i in (1, 0)]
    require(tuple(sha256(s.encode()).hexdigest() for s in sources) == SOURCE, "author inputs changed")
    registers = [{"x": "r8", "increment": "r9", "initial_answer": "rdx", "zero": "r8", "answer": "r9"},
                 {"x": "r8", "increment": "r9", "answer": "rdx"}]
    plans = [{"schema": "hepta.hia.scalar-leaf-plan.v1", "profile": "hepta.hia.pure-u8-sysv-leaf.x86_64.v1",
              "core_sha256": pin, "value_registers": mapping} for pin, mapping in zip(CORE, registers)]
    session.freeze(exhaustive_u8_workload(), budget={"max_total_wall_ms": 120000})
    baseline = session.import_program(sources[0], format="hia-asm.v2")
    cost = session.artifact({"schema": "hepta.hia.agent.cost-policy.v1", "external_costs_complete": False,
        "external_costs": {"model_tokens": None, "model_wall_ns": None, "discovery_wall_ns": None},
        "expected_invocations": "3"})
    objective = {"schema": "hepta.hia.agent.objective.v1", "metric": "artifact_bytes",
        "required_claims": ["core_admission", "behavior_equivalence", "lowering_refinement"],
        "allow_unchanged": True, "min_improvement_ratio": 0.0, "require_net_benefit": False}
    session.freeze(exhaustive_u8_workload(), baseline=baseline, objective=objective,
                   budget={"max_total_wall_ms": 120000, "cost_policy": cost})
    candidate = session.import_program(sources[1], format="hia-asm.v2")
    view = session.client.result("hia_inspect", session.arguments(mutable=False, program=baseline, view="summary"))
    session.read_json(view["view_artifact"])
    first = session.verify(baseline)
    second = session.verify(candidate, base=baseline, claims=["core_admission", "behavior_equivalence"])
    require(all(c["status"] == "proved" for c in first["checks"] + second["checks"]), "Core verification")
    builds = []
    for program, plan, admitted in zip((baseline, candidate), plans, (first, second)):
        build = session.emit(program, receipts=[admitted["verification_receipt"]],
            codegen={"kind": "explicit_scalar_leaf", "plan_profile": session.profiles["plan"],
                     "plan": session.artifact(plan)})
        require(build["codegen_backend"] == "hia-selfhost" and build["selfhost_delivery_profile"] == DELIVERY,
                "unexpected producer")
        builds.append(build)
    base_build, next_build = builds
    refined = session.verify(candidate, subject={"kind": "native_artifact", "backend_profile": session.backend,
        "native_artifact": next_build["native_artifact"], "build_receipt": next_build["build_receipt"]},
        claims=["lowering_refinement"])
    check, = refined["checks"]
    require(check["status"] == "proved" and check["checker"]["method"] ==
            "independent_selfhost_scalar_leaf_validation", "native proof")
    receipts = [second["verification_receipt"], refined["verification_receipt"]]
    evaluation = session.evaluate(base_build, next_build, receipts=receipts)
    require(evaluation["selfhost_execution_profile"] == EXECUTION and evaluation["planned_workload_complete"]
            and evaluation["outcome"] in ("improved", "unchanged"), "actual u8 comparison")
    action = dict(target_slot=target_slot, expected_current={"generation": "0", "epoch": "0"},
                  candidate_artifact=next_build["native_artifact"],
                  evaluation_receipt=evaluation["evaluation_receipt"], verification_receipts=receipts)
    adopted = session.client.result("hia_adopt", session.arguments(**action))
    stale = session.client.call("hia_adopt", session.arguments(**action), expected_status="rejected")
    require(stale["error"]["code"] == "E_HIA_GENERATION_STALE", "generation control")
    rolled = session.client.result("hia_rollback", session.arguments(target_slot=target_slot,
        expected_current=adopted["current"], retained_generation="0", reason="restore private leaf baseline"))
    slot = session.client.result("hia_slot_status", session.arguments(context=False, target_slot=target_slot))
    require(slot["present"] and slot["current"] == rolled["current"] == {"generation": "0", "epoch": "2"}
            and slot["active_artifact"] == base_build["native_artifact"], "retained slot")
    records = []
    for build, plan in zip(builds, plans):
        record = session.read_json(build["build_receipt"])
        native = record["native_build"]
        claims = native["producer_receipt"]["claims"]
        require(record["machine_plan"] == plan and native["machine_plan_sha256"] == sha256(json_bytes(plan)).hexdigest()
                and claims["native_instruction_and_elf_bytes"] and not claims["python_emitter_used"], "plan binding")
        records.append(record)
    measured = session.read_json(evaluation["measurements"])
    ledger = session.read_json(evaluation["full_cost_ledger"])
    require(ledger["future_execution_count"] == "3" and not ledger["full_search_cost_complete"]
            and not ledger["net_optimization_benefit_proved"] and int(ledger["native_child_wall_ns"]) > 0,
            "incomplete search costs")
    for label in ("baseline", "candidate"):
        trial = measured["native_runs"][label]["normal"]
        observed = trial["report"]
        require(trial["status"] == "returned" and observed["completed_cases"] == 256
                and observed["abi_probe_calls"] == 1024 and observed["full_rax_observed"]
                and observed["loaded_before"] == observed["loaded_after"] and observed["core_dump_disabled"]
                and observed["loaded_before"]["exact_live_executable_bytes_observed"]
                and observed["validation"]["status"] == "smt_validated" and len(trial["execution_queries"]) == 5,
                "loaded machine observations")
        require(len(observed["observations"]) == 256, "domain")
        for row in observed["observations"]:
            require(not row["mismatch"] and len(row["abi_probe_rax"]) == 4 and
                    all(int(x) == row["values"][0] < 256 for x in row["abi_probe_rax"]), "full RAX")
    return dict(source_format="hia-asm.v2", baseline=baseline, candidate=candidate, plans=plans,
                baseline_build=base_build, candidate_build=next_build, retained_builds=records,
                refinement=refined, evaluation=evaluation, adoption=adopted, stale_adoption=stale,
                rollback=rolled, slot_status=slot, measurements=measured, full_cost_ledger=ledger)
