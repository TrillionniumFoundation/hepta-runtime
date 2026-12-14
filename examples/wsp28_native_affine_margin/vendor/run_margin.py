"""One fixed-oldguard margin LP and exact post-serialization certificates.

Only the two already exposed old1004 worlds are loaded. The sole LP maximizes
a common editable-comparison margin, without choosing or changing a policy.
"""
from pathlib import Path
from fractions import Fraction as F
import argparse
import copy
import datetime
import gzip
import hashlib
import json
import platform
import sys
import time
import traceback
import numpy as np
import scipy
from scipy.optimize import linprog
import certificate as cert

HERE = Path(__file__).resolve().parent
EDITABLE = (1, 2, 3)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")


def fixed_terminal_checks(worlds):
    checked, violations = 0, []
    for wi, world in enumerate(worlds):
        for si, (scores, ids, target) in enumerate(zip(
                world["base_scores"], world["action_map"], world["target"])):
            target = int(target)
            if target not in ids:
                raise ValueError("oldguard target is not legal")
            for other in ids:
                if target == other or target in EDITABLE or other in EDITABLE:
                    continue
                checked += 1
                if not cert.tie_rule_pass(target, other, scores[target], scores[other]):
                    violations.append(dict(world=wi, state=si, target=target, competitor=other))
    return dict(comparisons=checked, violations=len(violations),
                examples=violations[:20], pass_original_tie_rule=not violations)


def affine_problem(worlds, theta, compile_ref):
    A, _, strict, metas, terms, fixed = compile_ref.constraints(worlds, theta, F(0))
    A = np.asarray(A, dtype=np.float64).reshape(-1, 147)
    if not np.isfinite(A).all() or len(terms) != len(A) or len(metas) != len(A):
        raise ValueError("invalid editable affine comparison system")
    rhs = []
    for row, meta, term in zip(A, metas, terms):
        wi, si, target, other = (int(meta[k]) for k in ("world", "state", "target", "competitor"))
        world, h = worlds[wi], worlds[wi]["H"][si]
        if target != int(world["target"][si]) or other not in world["action_map"][si] or target == other:
            raise ValueError("row is not a fixed oldguard legal comparison")
        if target not in EDITABLE and other not in EDITABLE:
            raise ValueError("fixed terminal comparison incorrectly receives t")
        th, terminal_target, terminal_other, ta, co, st = term
        if ta != target or co != other or bool(st) != (target > other) or meta["strict"] != st:
            raise ValueError("term/action/tie identity mismatch")
        if np.asarray(th).tobytes() != np.asarray(h).tobytes():
            raise ValueError("term feature identity mismatch")
        if F(terminal_target) != F(float(world["base_scores"][si, target])) or F(terminal_other) != F(float(world["base_scores"][si, other])):
            raise ValueError("term fixed-score identity mismatch")
        expected = np.zeros(147)
        if other in EDITABLE:
            expected[(other-1)*49:other*49] += h
        if target in EDITABLE:
            expected[(target-1)*49:target*49] -= h
        if expected.tobytes() != row.tobytes():
            raise ValueError("coefficient direction or row alignment differs")
        rhs.append(compile_ref.exact_rhs(term, theta, F(0)))
    rows, width = cert.exact_rows(A, width=147)
    nearest_rhs = np.asarray([float(x) for x in rhs])
    if not np.isfinite(nearest_rhs).all():
        raise ValueError("nonfinite numerical LP RHS")
    return A, rows, rhs, nearest_rhs, metas, dict(
        editable_comparisons=len(A), strict_tie_comparisons=int(strict.sum()),
        weak_tie_comparisons=len(A)-int(strict.sum()), fixed_terminal_comparisons=fixed,
        exact_row_width=width, A_sha256=sha(A.tobytes()),
        exact_rhs_sha256=cert.digest([str(x) for x in rhs]),
        numerical_rhs_sha256=sha(nearest_rhs.tobytes()), row_metadata_sha256=cert.digest(metas),
        t_coefficient="1 on every editable comparison; absent from fixed terminals",
        numerical_rhs_rounding="nearest binary64; certificates use exact_rhs(term,theta,0)")


def sole_solve(A, b, protocol):
    if len(A) == 0:
        return np.zeros(147), None, dict(status="vacuous_analytic_solution", success=True,
            scientific_lp_calls=0, represented_t=1.0, no_constraints_optimum_exact="1")
    cpu, wall = time.process_time(), time.perf_counter()
    work = float(F(protocol["work_box"]))
    result = linprog(np.r_[np.zeros(147), -1.], A_ub=np.c_[A, np.ones(len(A))], b_ub=b,
        bounds=[(-work, work)]*147+[(0., 1.)], method="highs", options=protocol["solver_options"])
    x = result.x
    valid = x is not None and np.asarray(x).shape == (148,) and np.isfinite(x).all()
    marginal = result.get("ineqlin")
    marginal = None if marginal is None else marginal.get("marginals")
    record = dict(status=int(result.status), success=bool(result.success), message=str(result.message),
        iterations=None if result.nit is None else int(result.nit),
        objective=None if result.fun is None else float(result.fun),
        numeric_candidate_available=x is not None, finite_candidate_accepted_for_validation=bool(valid),
        represented_t=None if not valid else float(x[-1]), scientific_lp_calls=1,
        cpu_seconds=time.process_time()-cpu, wall_seconds=time.perf_counter()-wall,
        no_retry=True, no_repair=True, numerical_status_is_not_certificate=True)
    if valid:
        residual = A @ x[:147] + x[-1] - b
        record["maximum_numerical_row_violation"] = float(max(0., np.max(residual)))
        record["maximum_numerical_work_box_violation"] = float(max(0., np.max(abs(x[:147]))-work))
    return None if not valid else np.asarray(x[:147]), marginal, record


def serialize_candidate(increment, base, theta, ctx, follow, private):
    if increment.shape != (147,) or not np.isfinite(increment).all():
        raise ValueError("invalid LP increment")
    updated = theta.copy()
    updated[:3] += increment.reshape(3, 49)
    if not np.isfinite(updated).all():
        raise ValueError("nonfinite serialized head")
    model = copy.deepcopy(base)
    model["network"]["w2"], model["network"]["b2"] = updated[:, :48].tolist(), updated[:, 48].tolist()
    encoded = follow.canonical(model).encode()
    path = private/"CANDIDATE.json.gz"
    with path.open("xb") as stream:
        stream.write(gzip.compress(encoded, mtime=0))
    reloaded = json.loads(gzip.decompress(path.read_bytes()))
    recovered = ctx.head(reloaded)
    if not np.array_equal(recovered.view(np.uint64), updated.view(np.uint64)):
        raise ValueError("serialization changed head words")
    outside = copy.deepcopy(reloaded)
    outside["network"]["w2"], outside["network"]["b2"] = base["network"]["w2"], base["network"]["b2"]
    if outside != base or not np.array_equal(recovered[3].view(np.uint64), theta[3].view(np.uint64)):
        raise ValueError("candidate changed non-Q data or Belief row")
    actual = cert.actual_delta(theta[:3].ravel(), recovered[:3].ravel())
    return reloaded, actual, dict(candidate_canonical_sha256=sha(encoded),
        private_checkpoint_gzip_sha256=sha(path.read_bytes()), serialization_roundtrip_exact=True,
        outside_support_unchanged=True, belief_row_unchanged=True,
        changed_words=int(np.count_nonzero(recovered.view(np.uint64)!=theta.view(np.uint64))),
        actual_delta_linf_exact=str(max(map(abs, actual))),
        actual_delta_squared_exact=str(sum((x*x for x in actual), F(0))))


def original_validation(model, worlds, ActualPolicy, follow, actual_margin):
    policy, records, passed = ActualPolicy(model), [], True
    for world in worlds:
        decisions, gaps, tie_failures, fixed_changed = [], [], 0, 0
        for si, (state, mask, target, ids) in enumerate(zip(
                world["states"], world["masks"], world["target"], world["action_map"])):
            target = int(target)
            scores = np.asarray(policy.predict(world["public"], state)["q"])
            if scores.shape != (6,) or not np.isfinite(scores).all():
                raise ValueError("nonfinite or invalid complete-forward score vector")
            decisions.append(int(np.argmax(np.where(mask, scores, -np.inf))))
            for other in ids:
                if other == target:
                    continue
                tie_failures += not cert.tie_rule_pass(target, other, scores[target], scores[other])
                if target in EDITABLE or other in EDITABLE:
                    gaps.append(F(float(scores[target]))-F(float(scores[other])))
            for action in (0, 4, 5):
                fixed_changed += int(np.float64(scores[action]).view(np.uint64) !=
                                     np.float64(world["base_scores"][si, action]).view(np.uint64))
        mismatches = [i for i, (a,b) in enumerate(zip(decisions, world["target"])) if a != b]
        baseline = [world["action_map"][i].index(int(a)) for i,a in enumerate(world["baseline_actions"])]
        local = [world["action_map"][i].index(a) for i,a in enumerate(decisions)]
        values = {law: follow.value_report(point, world["raw"][law], local, baseline, world["action_map"])
                  for law, point in world["points"].items()}
        if not mismatches:
            for law, value in values.items():
                if value["exact_value_sha256"] != world["oldguard_values"][law]["exact_value_sha256"]:
                    raise ValueError("matching oldguard actions changed exact point-law values")
        minimum = min(gaps) if gaps else None
        margin_pass = minimum is None or minimum >= actual_margin
        retention = all(value["all_state_negative_count"] == 0 for value in values.values())
        okay = not mismatches and not tie_failures and not fixed_changed and margin_pass and retention
        passed &= okay
        records.append(dict(world_id=world["public"]["id"], states=len(decisions),
            target_action_mismatches=len(mismatches), mismatch_examples=mismatches[:20],
            original_tie_rule_failures=int(tie_failures), fixed_terminal_word_changes=fixed_changed,
            actual_editable_margin_exact=None if minimum is None else str(minimum),
            actual_margin_gate_exact=str(actual_margin), actual_margin_gate_pass=margin_pass,
            actual_action_sha256=sha(np.asarray(decisions, dtype=np.int64).tobytes()),
            target_action_sha256=sha(world["target"].tobytes()), evaluations=values,
            exact_two_law_all_state_retention=retention, all_execution_gates_pass=bool(okay)))
    return dict(full_original_numpy_forward=True, states=sum(len(w["states"]) for w in worlds),
                all_execution_gates_pass=bool(passed), worlds=records)


def run(args, progress):
    cpu, wall = time.process_time(), time.perf_counter()
    protocol_bytes = (HERE/"PROTOCOL_FROZEN.json").read_bytes()
    protocol = json.loads(protocol_bytes)
    for name, expected in protocol["code_sha256"].items():
        if sha((HERE/name).read_bytes()) != expected:
            raise ValueError("scientific source identity differs: "+name)
    if sha((HERE/"CERTIFICATE_QUALIFICATION.json").read_bytes()) != protocol["qualification_sha256"]:
        raise ValueError("synthetic certificate qualification differs")
    if list(sys.version_info[:2]) != protocol["python_major_minor"] or np.__version__ != protocol["numpy"] or scipy.__version__ != protocol["scipy"]:
        raise ValueError("frozen interpreter/numeric versions differ")
    root, binding = args.research_root.resolve(), protocol["source_binding"]
    for name, expected in binding["research_files"].items():
        if sha((root/name).read_bytes()) != expected:
            raise ValueError("research source differs: "+name)
    historical = root/"fit53_historical/value_edit"
    for name, expected in binding["historical_files"].items():
        if sha((historical/name).read_bytes()) != expected:
            raise ValueError("historical source differs: "+name)
    write(args.output/"RUN_STARTED.json", dict(schema="wsp26-fixed-policy-margin-run-v1",
        protocol_sha256=sha(protocol_bytes), utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        python=sys.version, platform=platform.platform(), numpy=np.__version__, scipy=scipy.__version__,
        source_identities_verified=True, new_worlds=False, new_holdout=False, production_adoption=False))
    sys.path.insert(0, str(root/"guard_weight_compile"))
    import run_compile as compile_ref
    follow, audit = compile_ref.follow, compile_ref.audit
    original_bytes = (historical/"inputs/fit_53_A.json.gz").read_bytes()
    base = json.loads(gzip.decompress(original_bytes))
    if sha(follow.canonical(base).encode()) != protocol["baseline_canonical_sha256"]:
        raise ValueError("complete original parent identity differs")
    ctx = audit.p.load_context(historical/"vendor/frozen_joint")
    ActualPolicy = compile_ref.actual_policy_class(ctx)
    schedules = {x["public"]["id"]:x["public"] for x in json.loads((root/"fresh_law_audit/FRESH_SCHEDULES.json").read_text())}
    previous = json.loads((root/"robust_law_followup/RESULTS.json").read_text())
    progress["stage"] = "prepare_only_old1004_fixed_oldguard"
    worlds = [compile_ref.prepare_world(ctx, ActualPolicy, base, schedules[row["world_id"]], row)
              for row in previous["worlds"]]
    if len(worlds) != 2 or {w["public"]["id"] for w in worlds} != set(protocol["world_ids"]):
        raise ValueError("old-world identity or count differs")
    if sum(len(w["states"]) for w in worlds) != 1004 or any(w["baseline_arithmetic_action_mismatches"] for w in worlds):
        raise ValueError("old1004 state or baseline arithmetic qualification differs")
    oldguard_records = []
    for world in worlds:
        if set(world["points"]) != {"learned", "independent"}:
            raise ValueError("known point-law identities differ")
        if follow.canonical(world["states"][0]) != follow.canonical(ctx.initial(world["public"])):
            raise ValueError("root state identity differs")
        baseline = [world["action_map"][i].index(int(a)) for i,a in enumerate(world["baseline_actions"])]
        target = [world["action_map"][i].index(int(a)) for i,a in enumerate(world["target"])]
        world["oldguard_values"] = {}
        for law, graph in world["points"].items():
            value = follow.value_report(graph, world["raw"][law], target, baseline, world["action_map"])
            previous_value = world["old_results"]["results"]["fixed_learned_interval"]["arms"]["direct_ridge/learned_head"]["evaluations"][law]["guarded"]
            if value["exact_value_sha256"] != previous_value["exact_value_sha256"] or value["all_state_negative_count"] != 0:
                raise ValueError("fixed oldguard exact value/retention identity differs")
            world["oldguard_values"][law] = value
        oldguard_records.append(dict(world_id=world["public"]["id"], states=len(world["states"]),
            fixed_target_action_sha256=sha(world["target"].tobytes()),
            features_sha256=sha(world["H"].tobytes()),
            known_graph_sha256={law:follow.graph_digest(g) for law,g in world["points"].items()},
            evaluations=world["oldguard_values"]))
    fixed = fixed_terminal_checks(worlds)
    write(args.output/"FIXED_PRECHECK.json", dict(fixed_terminals=fixed,
        fixed_oldguard_values=oldguard_records, alternate_policy_search=False))
    if not fixed["pass_original_tie_rule"]:
        return dict(schema="wsp26-fixed-policy-margin-result-v1", status="fixed_terminal_incompatible",
            protocol_sha256=sha(protocol_bytes), scientific_lp_calls=0,
            fixed_terminal_policy_impossibility=True, original_tie_rule=fixed,
            affine_margin_certificate=None, source_model_unchanged=True,
            new_holdout=False, production_adoption=False)
    theta = ctx.head(base)
    A, rows, rhs, b, metas, setup = affine_problem(worlds, theta[:3], compile_ref)
    setup.update(states=1004, baseline_canonical_sha256=protocol["baseline_canonical_sha256"],
        target_box_exact=protocol["target_box"], numerical_work_box_exact=protocol["work_box"],
        objective="maximize capped common editable margin of the one fixed oldguard policy")
    write(args.output/"PROBLEM.json", setup)
    progress["stage"] = "sole_30_second_fixed_policy_linprog"
    progress["scientific_lp_calls"] = int(len(A) != 0)
    increment, marginals, search = sole_solve(A, b, protocol)
    write(args.output/"SEARCH.json", search)
    y, dual_record = cert.normalized_marginals(marginals, len(A))
    candidate, actual, validation = None, None, None
    if increment is not None:
        progress["stage"] = "serialize_actual_candidate_without_repair"
        model, actual, candidate = serialize_candidate(increment, base, theta, ctx, follow, args.private_output)
    progress["stage"] = "exact_affine_margin_certificate"
    proof = cert.certify(rows, 147, rhs, actual, F(protocol["target_box"]), F(protocol["required_margin"]), y)
    proof["dual_extraction"] = dual_record
    proof["problem_identity"] = {k:setup[k] for k in ("A_sha256", "exact_rhs_sha256", "row_metadata_sha256")}
    if proof["lower"].get("minimum_row") is not None:
        proof["minimum_row_identity"] = metas[proof["lower"]["minimum_row"]]
    witness = dict(schema="wsp26-private-exact-certificate-witness-v1",
        protocol_sha256=sha(protocol_bytes), problem_identity=proof["problem_identity"],
        actual_delta=None if actual is None else [str(x) for x in actual],
        normalized_y=None if y is None else [str(x) for x in y])
    write(args.private_output/"EXACT_WITNESS.json", witness)
    proof["private_witness_sha256"] = sha((args.private_output/"EXACT_WITNESS.json").read_bytes())
    write(args.output/"EXACT_CERTIFICATE.json", proof)
    if candidate is not None:
        progress["stage"] = "original_complete_numpy_forward_and_two_known_laws"
        validation = original_validation(model, worlds, ActualPolicy, follow, F(protocol["actual_margin_gate"]))
        candidate["earlier_frobenius_cap_pass"] = F(candidate["actual_delta_squared_exact"]) <= F(protocol["earlier_frobenius_cap"])**2
        candidate["all_requested_gates_pass"] = bool(proof["required_margin_proved"] and
            candidate["earlier_frobenius_cap_pass"] and validation["all_execution_gates_pass"])
    if (historical/"inputs/fit_53_A.json.gz").read_bytes() != original_bytes:
        raise ValueError("source model changed")
    return dict(schema="wsp26-fixed-policy-margin-result-v1", status="completed_fixed_policy_question",
        protocol_sha256=sha(protocol_bytes), scientific_lp_calls=search["scientific_lp_calls"],
        problem=setup, search=search, affine_margin_certificate=proof,
        candidate=candidate, actual_full_forward=validation, fixed_oldguard_values=oldguard_records,
        fixed_terminal_precheck=fixed, source_model_unchanged=True,
        new_holdout=False, new_worlds=False, alternate_policy_search=False,
        prior_milp_repeated=False, unknown_law_coverage=False, production_adoption=False,
        global_ndu_optimality_claim=False, exact_margin_scope="fixed oldguard and stored affine features only",
        total_cpu_seconds=time.process_time()-cpu, total_wall_seconds=time.perf_counter()-wall)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--research-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--private-output", type=Path, required=True)
    args = parser.parse_args()
    output, private = args.output.resolve(), args.private_output.resolve()
    repository = next((p for p in HERE.parents if (p/".git").exists()), None)
    if output.exists() or private.exists() or private.is_relative_to(output) or output.is_relative_to(private):
        raise ValueError("fresh separate public and private outputs are required")
    if private.is_relative_to(HERE) or (repository is not None and private.is_relative_to(repository)):
        raise ValueError("private model/witness output must be outside the public source repository")
    args.output, args.private_output = output, private
    output.mkdir(parents=True, exist_ok=False)
    private.mkdir(parents=True, exist_ok=False)
    progress = dict(stage="source_binding", scientific_lp_calls=0)
    try:
        report = run(args, progress)
        write(output/"RESULTS.json", report)
        files = {p.name:dict(bytes=p.stat().st_size, sha256=sha(p.read_bytes()))
                 for p in sorted(output.iterdir()) if p.is_file()}
        write(output/"MANIFEST.json", dict(schema="wsp26-public-run-manifest-v1", files=files,
            protocol_sha256=report["protocol_sha256"], full_private_artifacts_excluded=True))
        write(output/"COMPLETE.json", dict(status="complete", protocol_sha256=report["protocol_sha256"],
            results_sha256=sha((output/"RESULTS.json").read_bytes()),
            manifest_sha256=sha((output/"MANIFEST.json").read_bytes()),
            scientific_lp_calls=report["scientific_lp_calls"]))
        print(json.dumps(dict(status=report["status"], scientific_lp_calls=report["scientific_lp_calls"],
            required_margin_proved=None if report["affine_margin_certificate"] is None else
                report["affine_margin_certificate"]["required_margin_proved"])), flush=True)
    except BaseException as error:
        write(output/"FAILURE.json", dict(status="failed_closed", **progress,
            error_type=type(error).__name__, message=str(error), traceback=traceback.format_exc(),
            protocol_sha256=sha((HERE/"PROTOCOL_FROZEN.json").read_bytes()),
            source_not_repaired=True, run_not_automatically_repeated=True))
        raise


if __name__ == "__main__":
    main()

