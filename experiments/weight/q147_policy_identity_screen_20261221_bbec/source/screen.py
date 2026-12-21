"""One authorized screen. No fitting, Actor.predict, law preparation or DP."""
import argparse
import contextlib
import struct
import sys
import time
import traceback
from pathlib import Path
from screen_io import checked, need, obj, pin, read_bound, read_obj, save, write_once
from screen_adapter import HeadOnly, nonq_identity, require_profile
from screen_cases import load_case
from screen_compare import GlobalNoopBarrier, compare_case

HERE = Path(__file__).resolve().parents[1]


class Run:
    def __init__(self, destination):
        self.output = Path(destination)
        self.costs = []
        self.adapter = None
        self.phase = "preflight"
        self.case_id = None
        self.arm = None

    @contextlib.contextmanager
    def stage(self, name):
        self.phase = name
        cpu, wall, success = time.process_time(), time.monotonic(), False
        try:
            yield
            success = True
        finally:
            self.costs.append({"stage": name, "completed": success,
                               "CPU_seconds": time.process_time() - cpu,
                               "wall_seconds": time.monotonic() - wall})

    def snapshot(self):
        counts = {} if self.adapter is None else dict(self.adapter.ledger.counts)
        return {"costs": self.costs, "original_head_counters": counts,
                "reserved_head_rows_upper_bound": 0 if self.adapter is None else self.adapter.reserved_rows,
                "full_Actor_predict": 0, "DP": 0, "law_preparation": 0, "fit": 0,
                "candidate_generation": 0, "Fresh64": 0, "production_writes": 0}

    def execute_head(self, model, saved):
        need(self.adapter.reserved_rows + len(saved["H"]) <= 230952, "head row budget")
        try:
            return self.adapter.head(model, saved["H"], saved["parent"], saved["masks"])
        except Exception as exc:
            trace = exc.__traceback__
            while trace:
                frame = trace.tb_frame
                if frame.f_code is self.adapter.runtime.head.__func__.__code__:
                    local = frame.f_locals
                    report = {"case_id": self.case_id, "arm": self.arm,
                              "line": trace.tb_lineno, "last_loop_index": local.get("i"),
                              "partial_array_is_not_a_validated_output": True,
                              "attempted_rows_bounded_by_reservation": True}
                    if "forward" in local:
                        report["partial_forward"] = write_once(
                            self.output / "FAILED_HEAD_PARTIAL.f64le", local["forward"].tobytes())
                    save(self.output / "FAILED_HEAD_CONTEXT.json", report)
                    break
                trace = trace.tb_next
            raise


def verify_approval(review_path):
    review = read_obj(review_path)
    need(review["status"] == "APPROVED_FOR_SINGLE_RUN", "separate root approval")
    for key, filename in (("source_freeze", "SOURCE_FROZEN.json"),
                          ("protocol", "PROTOCOL_FROZEN.json"),
                          ("inputs", "INPUTS_FROZEN.json"),
                          ("qualification", "SYNTHETIC_QUALIFICATION.json")):
        checked(HERE / filename, review[key])
    need(review["CPU_limit_seconds"] == 120 and review["wall_limit_seconds"] == 180,
         "unchanged budget")
    return review


def initialize(run):
    with run.stage("all_frozen_source_and_input_bytes"):
        frozen = read_obj(HERE / "SOURCE_FROZEN.json")
        for record in frozen["files"]:
            read_bound(HERE, record)
        inputs = read_obj(HERE / "INPUTS_FROZEN.json")
        for record in inputs["files"]:
            read_bound(HERE, record)
        need(len(inputs["cases"]) == 177 and
             sum(c["states"] for c in inputs["cases"]) == 76984,
             "original whole finite-graph extent")
        need([c["ordinal"] for c in inputs["cases"]] == list(range(177)), "case ordinal identity")
        need([c["id"] for c in inputs["endpoints"]] == ["endpoint_01", "endpoint_02"],
             "no adaptive endpoint substitution")
    with run.stage("profile_and_model_binding"):
        import numpy as np
        import torch
        torch.set_num_threads(1)
        parent = obj(read_bound(HERE, inputs["models"]["parent"]))
        models = {"e6": obj(read_bound(HERE, inputs["models"]["e6"]))}
        run.adapter = HeadOnly(np, HERE / "dependencies", parent)
        profile = run.adapter.modules["common"].readonly_profile(np, torch)
        save(run.output / "CURRENT_NUMERIC_PROFILE.json", profile)
        expected_profile = obj(read_bound(HERE, inputs["profile"]))
        require_profile(profile, expected_profile)
        identity = {"e6": nonq_identity(models["e6"], parent)}
        for entry in inputs["endpoints"]:
            name = entry["id"]
            models[name] = obj(read_bound(HERE, entry["model"]))
            identity[name] = nonq_identity(models[name], parent)
            values = [x for row, b in zip(models[name]["network"]["w2"][:3],
                                         models[name]["network"]["b2"][:3]) for x in [*row, b]]
            stored = b"".join(struct.pack("<f", x) for x in values)
            need(stored == read_bound(HERE, entry["Q147_words"]), "actual endpoint F32 words")
            need(all(struct.pack("<d", x) == struct.pack("<d", struct.unpack("<f", stored[i*4:i*4+4])[0])
                     for i, x in enumerate(values)), "literal Q147 equals stored F32 decoded to F64")
            guard = obj(read_bound(HERE, entry["guard"]))["report"]
            need(guard["all_original_constraint_checks_including_radius"] == 46686 and
                 guard["original_guard_pass"] and guard["original_parent_R4_pass"] and
                 guard["outer_box_passed"] and not guard["old_failed_indices"] and
                 not guard["new_failed_indices"], "saved upstream gate identity")
        save(run.output / "MODEL_IDENTITIES.json", identity)
    with run.stage("saved_cases_no_new_inference"):
        cases = {rec["case_id"]: load_case(np, HERE, rec, inputs["models"]["parent"]["sha256"])
                 for rec in inputs["cases"]}
    return np, inputs, models, cases


def inherit_binding(inputs, endpoint, comparisons, noop_pin):
    need(len(comparisons) == 177 and all(x["actions_changed"] == 0 for x in comparisons),
         "no partial-world value inheritance")
    return {"schema": "hepta.q147.policy-identity.inherited-values.v1",
            "endpoint": endpoint, "source": "inherited_from_e6", "new_DP_evaluations": 0,
            "finite_cached_graph_only": True, "real_owner_accumulated_charge_paths_covered": False,
            "all177_noop": noop_pin, "NDU_adoption": False, "original_profile": inputs["profile"],
            "endpoint_model": next(e["model"] for e in inputs["endpoints"] if e["id"] == endpoint),
            "baseline_models": inputs["models"],
            "cases": [{"case_id": c["case_id"], "world": c["world"],
                       "e6_actions": c["e6_ACTIONS.u8"], "values_paths": c["VALUES_PATHS_EXACT.json.gz"],
                       "value_fields": ["values.e6.independent", "values.e6.learned"],
                       "path_fields": ["paths.e6.independent", "paths.e6.learned"]}
                      for c in inputs["cases"]]}


def scientific_screen(run):
    np, inputs, models, cases = initialize(run)
    barrier = GlobalNoopBarrier([c["case_id"] for c in inputs["cases"]])
    noop_results = []
    run.arm = "e6"
    for rec in inputs["cases"]:
        ident = run.case_id = rec["case_id"]
        with run.stage("e6_noop_head/" + ident):
            actual, actions = run.execute_head(models["e6"], cases[ident])
        with run.stage("e6_noop_compare_store/" + ident):
            comparison = compare_case(np, run.output / "e6_noop" / ident, ident,
                                      actual, actions, cases[ident], noop=True)
            noop_results.append(comparison)
            barrier.record(ident, comparison["full50_word_mismatches"] == 0,
                           comparison["actions_changed"] == 0)
    barrier.admit_endpoint()
    noop_pin = save(run.output / "E6_NOOP_ALL177.json", {
        "status": "ALL177_FULL50_AND_ACTIONS_BYTE_EQUAL", "cases": noop_results,
        "states": 76984, "new_full_Actor": 0, "all_previously_exposed": True})
    endpoints = []
    for entry in inputs["endpoints"]:
        run.arm = entry["id"]
        barrier.admit_endpoint()
        comparisons = []
        for rec in inputs["cases"]:
            ident = run.case_id = rec["case_id"]
            with run.stage(run.arm + "_head/" + ident):
                actual, actions = run.execute_head(models[run.arm], cases[ident])
            with run.stage(run.arm + "_compare_store/" + ident):
                comparisons.append(compare_case(np, run.output / run.arm / ident, ident,
                                                actual, actions, cases[ident], noop=False))
        changed = sum(c["actions_changed"] for c in comparisons)
        result = {"id": run.arm, "model": entry["model"], "cases": comparisons,
                  "changed_states": changed,
                  "changed_worlds": sum(c["actions_changed"] != 0 for c in comparisons),
                  "changed_roots": sum(c["root_action_changed"] for c in comparisons),
                  "full50_word_mismatches": sum(c["full50_word_mismatches"] for c in comparisons),
                  "status": "POLICY_CHANGED_REQUIRES_NEW_PROTOCOL" if changed else "POLICY_IDENTICAL_ALL177",
                  "candidate_law_policy_DP_evaluations_omitted_by_identity": 0 if changed else 354,
                  "NDU_adoption": False}
        if not changed:
            result["inherited_values"] = save(run.output / run.arm / "INHERITED_VALUE_BINDING.json",
                                               inherit_binding(inputs, run.arm, comparisons, noop_pin))
        save(run.output / run.arm / "POLICY_COMPARISON.json", result)
        endpoints.append(result)
    return {"schema": "hepta.q147.policy-identity.result.v1", "status": "COMPLETED_FIXED_ENDPOINT_SCREEN",
            "all177_noop": noop_pin, "endpoints": endpoints, "states_per_arm": 76984,
            "all_worlds_previously_exposed": True, "finite_cached_graph_only": True,
            "real_owner_accumulated_charge_paths_covered": False,
            "price_and_amortization_bound": False, "new_quality_adoption": False,
            "no_DP_walltime_savings_measured": True}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--review", required=True)
    parser.add_argument("--out", default=str(HERE / "run_v1"))
    args = parser.parse_args()
    output = Path(args.out).resolve()
    need(output == HERE / "run_v1", "one fixed output directory")
    need(Path(args.review).resolve() == HERE / "ROOT_REVIEW.json", "installed root review")
    output.mkdir(exist_ok=False)
    run = Run(output)
    cpu, wall = time.process_time(), time.monotonic()
    save(output / "STARTED.json", {"schema": "hepta.q147.policy-identity.started.v1",
                                   "review": pin(Path(args.review).read_bytes()),
                                   "one_attempt_no_retry": True})
    code = 0
    try:
        verify_approval(args.review)
        result = scientific_screen(run)
        result["execution"] = run.snapshot()
        result["CPU_since_main_seconds"] = time.process_time() - cpu
        result["wall_since_main_seconds"] = time.monotonic() - wall
        save(output / "RESULT.json", result)
    except BaseException as exc:
        code = 1
        save(output / "FAILED.json", {
            "status": "FAILED_PRESERVED_NO_RETRY", "phase": run.phase,
            "case_id": run.case_id, "arm": run.arm, "error_type": type(exc).__name__,
            "error": str(exc), "traceback": traceback.format_exc(), "execution": run.snapshot(),
            "CPU_since_main_seconds": time.process_time() - cpu,
            "wall_since_main_seconds": time.monotonic() - wall})
        traceback.print_exc()
    files = [{"relative_path": str(path.relative_to(output)), **pin(path.read_bytes())}
             for path in sorted(output.rglob("*")) if path.is_file()]
    save(output / "OUTPUT_MANIFEST.json", {"files": files, "exit_code": code,
                                          "whole_call_outer_receipt_required": True})
    print({"status": "COMPLETED" if code == 0 else "FAILED_PRESERVED", "output": str(output)})
    return code


if __name__ == "__main__":
    sys.exit(main())
