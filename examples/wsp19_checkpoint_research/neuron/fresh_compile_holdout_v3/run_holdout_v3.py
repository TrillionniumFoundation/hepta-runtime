"""Frozen five-arm known-law holdout using exact sparse parameter transport.

No fit, solve, retraining or parameter selection runs in this process. Original
compiled-QP profile failures remain labelled diagnostic observations. A failed
positive-margin qualification blocks fresh schedule generation.
"""
from pathlib import Path
from fractions import Fraction as F
import argparse
import contextlib
import datetime
import gzip
import importlib
import io
import json
import os
import platform
import sys
import tempfile
import time
import traceback

for _variable in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS"):
    os.environ[_variable] = "1"

from apply_weight_program import apply_program, canonical, check_schema, sha
from fetch_source_bundle import materialize
import legacy_holdout as legacy

HERE = Path(__file__).resolve().parent
save = legacy.save


def numeric_environment(np, scipy):
    streams = {}
    for name, function in (("numpy_config", np.show_config), ("scipy_config", scipy.show_config)):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            function()
        streams[name] = stream.getvalue()
    return dict(python=sys.version, numpy=np.__version__, scipy=scipy.__version__,
        platform=platform.platform(), machine=platform.machine(), configs=streams,
        threads={key: os.environ.get(key) for key in
                 ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_CORETYPE")})


def load_candidates(root, protocol, output):
    source = root / "fit53_historical/value_edit"
    data = gzip.decompress((source / "inputs/fit_53_A.json.gz").read_bytes())
    if sha(data) != protocol["candidates"]["A_raw_sha256"]:
        raise ValueError("baseline original raw identity differs")
    base = json.loads(data)
    check_schema(base)
    if base["schema"] != "joint-policy-v1" or base["head_dimensions"] != [85, 48, 4] or base["family"] != "renewal":
        raise ValueError("baseline exported actor schema differs")
    if sha(canonical(base).encode()) != protocol["candidates"]["A_canonical_sha256"]:
        raise ValueError("baseline canonical identity differs")
    patch_bytes = (HERE / "PATCH_PROGRAMS.json").read_bytes()
    if sha(patch_bytes) != protocol["candidates"]["patch_programs_sha256"]:
        raise ValueError("frozen sparse weight programs differ")
    programs = json.loads(patch_bytes)
    if programs["baseline_raw_sha256"] != sha(data):
        raise ValueError("patch original input binding differs")
    models = {"A": base}
    receipts = {"A": dict(raw_sha256=sha(data), canonical_sha256=sha(canonical(base).encode()),
                          changed_binary64_words=0, schema_checked=True)}
    for arm in protocol["candidates"]["arms"][1:]:
        program = programs["programs"][arm]
        if program["result_canonical_sha256"] != protocol["candidates"]["expected_serialized_sha256"][arm]:
            raise ValueError("candidate protocol and program identity disagree: " + arm)
        models[arm], receipts[arm] = apply_program(base, program)
    save(output / "EXACT_WEIGHT_TRANSPORT.json", dict(programs_sha256=sha(patch_bytes),
        identities=receipts, no_solver_or_training=True, all_arms_exact=True))
    return models, receipts


def qualify_compiled_arm(arm, model, receipt, Actor, worlds, compile_module, minimum_margin):
    import numpy as np
    from task_graph import backward_values
    actor = Actor(model)
    records, margins = [], []
    target_mismatches = old_protected_mismatches = current_protected_mismatches = 0
    all_current_value_matches = True
    for world in worlds:
        scores = np.asarray([actor.predict(world["public"], state)["q"] for state in world["states"]])
        if not np.isfinite(scores).all():
            raise ArithmeticError("nonfinite compiled actor scores")
        selected = np.argmax(np.where(world["masks"], scores, -np.inf), axis=1).astype(np.int64)
        target = world["target"]
        bad = np.flatnonzero(selected != target)
        old_protected = target == world["frozen_actions"]
        old_bad = int(np.count_nonzero(old_protected & (selected != world["frozen_actions"])))
        current_bad = int(np.count_nonzero(old_protected & (selected != world["baseline_actions"])))
        target_mismatches += len(bad)
        old_protected_mismatches += old_bad
        current_protected_mismatches += current_bad
        for index, mask in enumerate(world["masks"]):
            chosen = int(target[index])
            for competitor in map(int, np.flatnonzero(mask)):
                if competitor != chosen and (chosen not in compile_module.audit.TERMINAL
                                              or competitor not in compile_module.audit.TERMINAL):
                    margins.append(F(float(scores[index, chosen])) - F(float(scores[index, competitor])))
        local = [world["action_map"][i].index(int(action)) for i, action in enumerate(selected)]
        baseline_local = [world["action_map"][i].index(int(action))
                          for i, action in enumerate(world["baseline_actions"])]
        evaluations = {}
        for law, point in world["points"].items():
            raw = world["raw"][law]
            values = compile_module.follow.value_report(point, raw, local, baseline_local, world["action_map"])
            prior = world["old_results"]["results"]["fixed_learned_interval"]["arms"]["direct_ridge/learned_head"]["evaluations"][law]["guarded"]
            order = list(range(len(selected)))
            actual_values = backward_values(order, selected, raw["terminal_rewards"], raw["edges"])
            target_values = backward_values(order, target, raw["terminal_rewards"], raw["edges"])
            current_match = bool(np.array_equal(actual_values.view(np.uint64), target_values.view(np.uint64)))
            all_current_value_matches &= current_match
            evaluations[law] = dict(
                current_profile_values_equal_target=current_match,
                current_profile_value_sha256=sha(actual_values.tobytes()),
                current_profile_target_value_sha256=sha(target_values.tobytes()),
                current_rationalized_value_sha256=values["exact_value_sha256"],
                previous_rationalized_value_sha256=prior["exact_value_sha256"],
                previous_rationalized_value_hash_match=values["exact_value_sha256"] == prior["exact_value_sha256"],
                previous_float_root_match=values["original_float_root_utility"] == prior["original_float_root_utility"],
                current_profile_root_utility=values["original_float_root_utility"],
                current_profile_root_delta=values["original_float_root_delta"],
                current_profile_negative_count_at_1e_10=values["original_float_negative_count_at_1e_10"])
        records.append(dict(world_id=world["public"]["id"], states=len(selected),
            target_action_mismatches=len(bad), old_protected_action_mismatches=old_bad,
            current_baseline_protected_action_mismatches=current_bad,
            baseline_actual_vs_checked_action_mismatches=world["baseline_arithmetic_action_mismatches"],
            selected_actions_sha256=sha(selected.tobytes()), target_actions_sha256=sha(target.tobytes()),
            mismatch_examples=[dict(state=int(i), target=int(target[i]), actual=int(selected[i])) for i in bad[:10]],
            evaluations=evaluations))
    if len(margins) != 1500:
        raise ValueError("old editable comparison support differs")
    exact_minimum = min(margins)
    margin_pass = minimum_margin is None or exact_minimum >= minimum_margin
    admitted = (target_mismatches == 0 and old_protected_mismatches == 0
                and current_protected_mismatches == 0 and all_current_value_matches
                and receipt["exact_cap_squared_check"] is True
                and receipt["changed_binary64_words"] == 98 and margin_pass)
    return dict(arm=arm, admissible_on_current_profile=bool(admitted),
        role="qualified_candidate" if admitted else "inadmissible_diagnostic_arm",
        checkpoint_canonical_sha256=receipt["result_canonical_sha256"],
        original_complete_numpy_forward=True, states=sum(w["states"] for w in records),
        target_action_mismatches=target_mismatches, old_protected_action_mismatches=old_protected_mismatches,
        current_baseline_protected_action_mismatches=current_protected_mismatches,
        exact_cap_squared_check=receipt["exact_cap_squared_check"], changed_binary64_words=receipt["changed_binary64_words"],
        editable_comparisons=len(margins), actual_editable_margin_min=float(exact_minimum),
        actual_editable_margin_min_exact=str(exact_minimum),
        required_actual_margin=None if minimum_margin is None else str(minimum_margin),
        actual_margin_passed=bool(margin_pass), current_profile_values_equal_target=all_current_value_matches,
        prior_exact_value_hashes_are_diagnostic=True, worlds=records)


def old_qualification(root, protocol, models, receipts, output):
    sys.path.insert(0, str(root / "guard_weight_compile"))
    compile_module = importlib.import_module("run_compile")
    audit = compile_module.audit
    ctx = audit.p.load_context(audit.SOURCE / "vendor/frozen_joint")
    Actor = compile_module.actual_policy_class(ctx)
    previous = json.loads((root / "robust_law_followup/RESULTS.json").read_text())
    exposed = json.loads((root / "fresh_law_audit/FRESH_SCHEDULES.json").read_text())
    by_id = {item["public"]["id"]: item["public"] for item in exposed}
    worlds = [compile_module.prepare_world(ctx, Actor, models["A"], by_id[row["world_id"]], row)
              for row in previous["worlds"]]
    if len(worlds) != 2 or sum(len(w["states"]) for w in worlds) != 1004:
        raise ValueError("old1004 state support differs")
    report = {}
    for arm in ("compiled_qp", "positive_margin_qp"):
        minimum = F(protocol["candidates"]["positive_margin_actual_minimum"]) if arm == "positive_margin_qp" else None
        report[arm] = qualify_compiled_arm(arm, models[arm], receipts[arm], Actor, worlds, compile_module, minimum)
    save(output / "OLD_1004_FORWARD_QUALIFICATION.json", report)
    if not report["positive_margin_qp"]["admissible_on_current_profile"]:
        raise RuntimeError("presealed positive-margin program failed old1004 forward/margin/cap; no new schedules generated")
    train = legacy.read_gzip(audit.SOURCE / "inputs/fit_53_TRAIN_PUBLICS.json.gz")
    return ctx, Actor, audit, exposed, train, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-commit", default="01487bc6076a23e72d5a447d37a15752ef4efe8b")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    start_cpu, start_wall = time.process_time(), time.perf_counter()
    protocol_bytes = (HERE / "PROTOCOL_V3_FROZEN.json").read_bytes()
    protocol = json.loads(protocol_bytes)
    stage = "environment_and_source_binding"
    try:
        import numpy as np
        import scipy
        actual = dict(python=f"{sys.version_info.major}.{sys.version_info.minor}", numpy=np.__version__, scipy=scipy.__version__)
        save(args.output / "RUN_STARTED.json", dict(protocol_sha256=sha(protocol_bytes),
            runner_sha256=sha(Path(__file__).read_bytes()), utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            environment=actual, amended_v3=True, original_v1_v2_remain_failed=True,
            no_new_schedule_generated=True, no_optimizer_or_training_in_cloud=True))
        if actual != protocol["execution"]["environment"]:
            raise RuntimeError("frozen environment versions differ")
        if args.runtime_commit != protocol["source_binding"]["frozen_research_commit"]:
            raise ValueError("frozen historical research binding differs")
        if sha((HERE / "legacy_holdout.py").read_bytes()) != protocol["source_binding"]["legacy_holdout_source"]["sha256"]:
            raise ValueError("unchanged schedule/evaluation source differs")
        if sha((HERE / "POSITIVE_MARGIN_PROVENANCE.json").read_bytes()) != protocol["candidates"]["positive_margin_provenance_sha256"]:
            raise ValueError("positive-margin prior seal binding differs")
        save(args.output / "NUMERIC_ENVIRONMENT.json", numeric_environment(np, scipy))
        def check_budget():
            if time.perf_counter() - start_wall > protocol["execution"]["total_work_wall_limit_seconds"]:
                raise TimeoutError("frozen cloud wall budget exceeded")
        with tempfile.TemporaryDirectory(prefix="hepta_fit53_v3_private_", dir="/tmp") as temporary:
            root = Path(temporary) / "neuron"
            stage = "public_source_fetch"
            sources = materialize(protocol, args.runtime_commit, root)
            save(args.output / "PUBLIC_SOURCE_BINDING.json", sources)
            stage = "exact_sparse_weight_transport"
            models, receipts = load_candidates(root, protocol, args.output)
            stage = "old1004_actual_forward_margin_cap"
            ctx, Actor, audit, exposed, train, qualification = old_qualification(root, protocol, models, receipts, args.output)
            check_budget()
            seal = dict(protocol_sha256=sha(protocol_bytes), identities=receipts,
                qualification={arm: {k: v for k, v in record.items() if k != "worlds"} for arm, record in qualification.items()},
                frozen_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                before_new_schedule_generation=True, original_four_arm_bits_unchanged=True,
                positive_margin_presealed_on_old1004=True, no_new_test_results_used=True)
            seal_sha = save(args.output / "CANDIDATES_FROZEN.json", seal)
            stage = "new_schedule_generation"
            schedules = legacy.generate_schedules(protocol, ctx, train, exposed, audit)
            schedules_sha = save(args.output / "FRESH_SCHEDULES.json", schedules)
            stage = "new_schedule_evaluation"
            rows = []
            for item in schedules:
                check_budget()
                row = legacy.evaluate_world(ctx, Actor, models, item["public"], item["split"], audit, protocol)
                rows.append(row)
                save(args.output / "worlds" / (item["split"] + "_" + item["public"]["id"].rsplit("/", 1)[1] + ".json"), row)
                print(json.dumps(dict(stage="world_complete", id=row["world_id"], states=row["full_states"])), flush=True)
            if len(rows) != 32:
                raise ArithmeticError("incomplete fixed32 evaluation")
            summary = dict(status="complete_v3_all32_five_arms_two_laws", protocol_sha256=sha(protocol_bytes),
                original_v1_v2_status="failed_qualification_not_claimed_successful", schedules_sha256=schedules_sha,
                candidate_seal_sha256=seal_sha, aggregate=legacy.aggregate(rows, protocol),
                compiled_arm_qualification=seal["qualification"], total_cpu_seconds=time.process_time()-start_cpu,
                total_wall_seconds=time.perf_counter()-start_wall, scope=protocol["scope"],
                full_checkpoint_upload=False, public_derived_sparse_programs_used=True)
            save(args.output / "RESULTS.json", summary)
            print(json.dumps(dict(stage="complete_v3", wall_seconds=summary["total_wall_seconds"])), flush=True)
    except BaseException as error:
        save(args.output / "FAILURE.json", dict(status="incomplete_fail_closed", stage=stage,
            error_type=type(error).__name__, message=str(error), traceback=traceback.format_exc(),
            protocol_sha256=sha(protocol_bytes), no_parameter_repair_or_retuning=True,
            total_wall_seconds=time.perf_counter()-start_wall))
        raise


if __name__ == "__main__":
    main()
