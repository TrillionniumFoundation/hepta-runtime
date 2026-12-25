# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Checked historical bytes -> complete legal benchmark path evidence.

No Actor, training, new world, or sampling runs here. Frozen benchmark outcome
atoms are supported scenarios, not observed production outcomes.
"""
from collections import defaultdict
from copy import deepcopy
from fractions import Fraction as F
import gzip
from hashlib import sha256
import json
from pathlib import Path
import sys
import types

from recursive_contract import Q, canonical, digest, validate_path, evaluate

HISTORICAL_PROTOCOL_SHA = "0a89f908bb809a3ddf77e00e4389ce689ec4da902ef3d6b80332aae296d8357a"
PARENT_SHA = "f51f30195db1ed5d3fe5cc9903889ae67948ae2c33e58be3a71048ff49ee0033"
CANDIDATE_SHA = "77a540587db8bd91398e10c8cbf82a6931eb6fc63052a4b20f1c0ac8e7b60cb0"


def pin(raw):
    return {"bytes":len(raw), "sha256":sha256(raw).hexdigest()}


def read(path, expected=None):
    raw = path.read_bytes()
    if expected is not None and any(pin(raw)[key] != expected[key] for key in ("bytes", "sha256")):
        raise ValueError("historical input hash mismatch: " + str(path))
    return raw


def load(raw):
    return json.loads(raw)


def quantize(value):
    """One nearest ties-even conversion from the original exact rational."""
    value = F(value) * Q
    q, r = divmod(abs(value.numerator), value.denominator)
    q += (2 * r > value.denominator or (2 * r == value.denominator and q % 2 == 1))
    return -q if value < 0 else q


def utility_contract(profile):
    return {k:profile[k] for k in ("objective", "coefficient", "units", "preference")}


def unit_control(path):
    answer = deepcopy(path)
    answer["coefficient_digest"] = digest({"original_coefficient_digest":path["coefficient_digest"],
        "control":"unit discount on every event; checks gross-terminal/fee decomposition"})
    for event in answer["events"]:
        event["discount_q32"] = Q
    return answer


def build_bundle(*, archive, recovered, profile):
    archive, recovered = Path(archive), Path(recovered)
    if (profile["world_name"] != "development_000" or profile["law_names"] != ["learned", "independent"]
            or profile["model_names"] != ["e6", "target_012"] or profile["production_adoption"] is not False
            or profile["terminal_evidence_kind"] != "finite benchmark law atom, not an observed production outcome"):
        raise ValueError("the frozen first-world engineering study is required")
    protocol_raw = read(archive / "code/QP_PROTOCOL_V3.json")
    if sha256(protocol_raw).hexdigest() != HISTORICAL_PROTOCOL_SHA:
        raise ValueError("unregistered historical protocol")
    protocol = load(protocol_raw)
    dataset_raw = read(archive / "resource/DATASET.json", protocol["dataset"])
    dataset = load(dataset_raw)
    case = dataset["cases"][0]
    if case["name"] != profile["world_name"] or case["start"] != 0:
        raise ValueError("historical first-world identity changed")
    recovery_raw = read(recovered / "RESULT.json")
    recovery = load(recovery_raw)
    if recovery["completed"] is not True:
        raise ValueError("incomplete original world reconstruction")
    recovered_dataset_raw = read(recovered / "DATASET.json", recovery["dataset"])
    recovered_case = load(recovered_dataset_raw)["cases"][0]
    for key in set(case) - {"world"}:
        if canonical(case[key]) != canonical(recovered_case[key]):
            raise ValueError("recovered first world identity differs outside compression metadata")
    world_gzip = read(recovered / recovered_case["world"]["file"], recovered_case["world"])
    world_raw = gzip.decompress(world_gzip)
    if pin(world_raw) != case["world_compact"]:
        raise ValueError("reconstructed world differs from the original compact bytes")
    world = load(world_raw)
    if world["public"] != case["public"] or len(world["states"]) != case["states"]:
        raise ValueError("world/public/state identity differs")
    completed_raw = read(archive / "runs/qp_actual_v3/EVALUATION_COMPLETE.json")
    completed = load(completed_raw)
    if completed["all_batches_complete"] is not True or completed["worlds"] != 177:
        raise ValueError("historical full Actor evaluation incomplete")
    record = completed["records"][0]
    if record["file"] != "evaluation/development_000.json.gz":
        raise ValueError("evaluation order differs")
    evaluated_raw = read(archive / "runs/qp_actual_v3" / record["file"], record)
    evaluated = load(gzip.decompress(evaluated_raw))
    if evaluated["name"] != case["name"] or evaluated["states"] != case["states"]:
        raise ValueError("full Actor evidence belongs to another world")
    barrier_raw = read(archive / "runs/qp_actual_v3/TENTATIVE_BARRIER.json")
    target = [x for x in load(barrier_raw)["candidates"] if x["id"] == "target_012"]
    if len(target) != 1:
        raise ValueError("unique target012 lineage required")
    target = target[0]
    candidate_all_actions = read(archive / "runs/qp_actual_v3" / target["actions"]["file"], target["actions"])
    candidate_model = read(archive / "runs/qp_actual_v3" / target["model"]["file"], target["model"])
    manifest_raw = read(archive / "materials/MATERIALS_MANIFEST.json", protocol["materials_manifest"])
    manifest = load(manifest_raw)
    source_raw = {name:read(archive / "materials/evaluator" / name, manifest["evaluator/" + name])
                  for name in ("value_core.py", "exact_graph.py")}
    modules = {}
    previous = sys.modules.get("value_core")
    try:
        for name in ("value_core", "exact_graph"):
            module = types.ModuleType(name)
            module.__file__ = str(archive / "materials/evaluator" / (name + ".py"))
            if name == "value_core":
                sys.modules[name] = module
            exec(compile(source_raw[name + ".py"], module.__file__, "exec"), module.__dict__)
            modules[name] = module
    finally:
        if previous is None:
            sys.modules.pop("value_core", None)
        else:
            sys.modules["value_core"] = previous
    core, graph = modules["value_core"], modules["exact_graph"]
    model_identity = {"e6":PARENT_SHA, "target_012":CANDIDATE_SHA}
    bundle = {"schema":"hepta.wsp.frozen-recursive-path-evidence.v1",
        "scope":profile["scope"], "profile_sha256":digest(profile),
        "utility_contract_sha256":digest(utility_contract(profile)),
        "source_pins":{"historical_protocol":pin(protocol_raw), "historical_dataset":pin(dataset_raw),
            "recovery_receipt":pin(recovery_raw), "recovered_dataset":pin(recovered_dataset_raw),
            "world_compact":pin(world_raw), "recovered_world_gzip":pin(world_gzip),
            "historical_evaluation":pin(evaluated_raw), "historical_completion":pin(completed_raw),
            "historical_barrier":pin(barrier_raw), "candidate_actions":pin(candidate_all_actions),
            "candidate_checkpoint":pin(candidate_model), "evaluator_manifest":pin(manifest_raw),
            "evaluation_sources":{name:pin(raw) for name,raw in source_raw.items()}},
        "world_name":case["name"], "models":{}, "new_worlds":0, "model_forwards":0,
        "gradient_steps":0, "production_applied":False, "population_coverage_verified":False,
        "general_stochastic_FBSDE_claim":False,
        "terminal_evidence_kind":profile["terminal_evidence_kind"]}
    laws = {}
    for law_name in profile["law_names"]:
        posterior = [F(v) for v in world["raw_laws"][law_name]["posterior"]]
        law = graph.posterior_canonical(core.parse_law(world["raw_laws"][law_name], world["states"], world["masks"]), posterior)
        laws[law_name] = law, posterior
    for model_name in profile["model_names"]:
        action_sha = evaluated["actions"][model_name]
        action_record = evaluated["unique_actions"][action_sha]
        actions = bytes.fromhex(action_record["hex"])
        if pin(actions) != {k:action_record[k] for k in ("bytes", "sha256")}:
            raise ValueError("full Actor action bytes mismatch")
        if model_name == "e6" and pin(actions) != case["parent_actions"]:
            raise ValueError("parent Actor evidence mismatch")
        if model_name == "target_012" and actions != candidate_all_actions[:case["states"]]:
            raise ValueError("target Actor full-state actions mismatch")
        if not all(0 <= a < 6 and world["masks"][i][a] for i, a in enumerate(actions)):
            raise ValueError("frozen Actor selected an illegal action")
        groups = {}
        for law_name, (law, posterior) in laws.items():
            original = graph.complete_pmf(law, posterior, actions, set())
            old = evaluated["laws"][law_name][model_name]
            old_pmf = {F(row["payoff"]):F(row["mass"]) for row in old["pmf"]}
            if (original["payoff"] != old_pmf or original["mean"] != F(old["value"])
                    or original["calls"] != F(old["calls"])):
                raise ValueError("original complete PMF replay disagrees with frozen Actor report")
            paths, rebuilt_pmf = [], defaultdict(F)
            episode = {"world_compact":pin(world_raw), "law":law_name,
                       "actions":pin(actions), "parameter_sha256":model_identity[model_name]}
            def visit(index, mass, steps, accumulated_fee):
                if len(steps) >= profile["maximum_events"]:
                    raise ValueError("complete path exceeds declared horizon")
                action = actions[index]
                if action not in (0, 4, 5):
                    for probability, child, fee in law["edges"][index][action]:
                        if probability > 0:
                            step = dict(state=index, action=action, child=child,
                                        probability=str(probability), fee=str(fee))
                            visit(child, mass * probability, steps + [step], accumulated_fee + fee)
                    return
                correct = posterior[index] if action == 5 else 1 - posterior[index]
                atoms = [(0, F(1))] if action == 0 else [(1, correct), (-1, 1 - correct)]
                for gross, probability in atoms:
                    if probability <= 0:
                        continue
                    terminal = {"kind":profile["terminal_evidence_kind"], "episode":episode,
                        "state":index, "action":action, "gross_payment":gross,
                        "conditional_mass":str(probability), "posterior":str(posterior[index]),
                        "accumulated_fee_is_excluded":True}
                    events = []
                    for j, step in enumerate(steps):
                        events.append(dict(sequence=j + 1,
                            event_digest=digest({"episode":episode, "sequence":j + 1, "transition":step}),
                            preference_digest=digest(profile["preference"]), instant_q32=quantize(-F(step["fee"])),
                            discount_q32=profile["coefficient"]["continuation_discount_q32"]))
                    events.append(dict(sequence=len(events) + 1,
                        event_digest=digest({"episode":episode, "sequence":len(events) + 1, "terminal":terminal}),
                        preference_digest=digest(profile["preference"]), instant_q32=0,
                        discount_q32=profile["coefficient"]["terminal_discount_q32"]))
                    path = dict(objective_digest=digest(profile["objective"]), episode_digest=digest(episode),
                        coefficient_digest=digest(profile["coefficient"]), units_digest=digest(profile["units"]),
                        terminal_outcome_digest=digest(terminal), terminal_q32=gross * Q,
                        lower_q32=profile["units"]["lower_q32"], upper_q32=profile["units"]["upper_q32"], events=events)
                    validate_path(path)
                    path_mass, net = mass * probability, F(gross) - accumulated_fee
                    unit = evaluate(unit_control(path))
                    error_bound = F(len(steps), 2 * Q)
                    error = F(unit["values_q32"][0], Q) - net
                    if unit["projection_count"] != 0 or abs(error) > error_bound:
                        raise ValueError("unit-discount fee decomposition or conversion bound failed")
                    paths.append({"probability":str(path_mass), "path":path, "episode":episode,
                        "transitions":steps, "terminal_support":terminal,
                        "original_net_payoff":str(net), "unit_discount_error":str(error),
                        "unit_discount_conversion_bound":str(error_bound)})
                    rebuilt_pmf[net] += path_mass
                    if len(paths) > profile["path_cap_per_model_law"]:
                        raise ValueError("complete path cap exceeded; no truncation permitted")
            visit(0, F(1), [], F(0))
            if dict(rebuilt_pmf) != original["payoff"] or sum(F(p["probability"]) for p in paths) != 1:
                raise ValueError("terminal path enumeration did not reproduce the whole PMF")
            calls = sum((F(p["probability"]) * len(p["path"]["events"]) for p in paths), F(0))
            if calls != original["calls"]:
                raise ValueError("complete path event count differs from original Actor calls")
            groups[law_name] = {"paths":paths, "path_count":len(paths), "probability_mass":"1",
                "original_net_mean":str(original["mean"]), "original_calls":str(calls),
                "original_pmf_sha256":digest(old["pmf"]), "all_legal":True,
                "complete_original_pmf_reproduced":True, "terminal_gross_not_net":True}
        bundle["models"][model_identity[model_name]] = {"name":model_name, "actions":pin(actions), "laws":groups}
    bundle["original_evaluator_counts"] = dict(core.COUNTS)
    return bundle
