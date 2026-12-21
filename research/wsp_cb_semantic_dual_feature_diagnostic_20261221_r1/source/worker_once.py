"""One released saved-support semantic-column diagnostic. No model or solver."""
from pathlib import Path
import ctypes
import gzip
import hashlib
import json
import os
import re
import resource
import signal
import struct
import sys
import time
import traceback

EVENT = "wsp4e1f-cb-dual-semantic-columns-20261221-r1"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(path):
    h = hashlib.sha256()
    n = 0
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1048576), b""):
            h.update(chunk); n += len(chunk)
    return {"bytes": n, "sha256": h.hexdigest()}


def lower_limit(kind, soft, hard):
    old = resource.getrlimit(kind)
    need(all(x == resource.RLIM_INFINITY or x >= y for x, y in zip(old, (soft, hard))),
         "inherited resource bound cannot be raised")
    resource.setrlimit(kind, (soft, hard))


def main():
    start, cpu = time.monotonic(), time.process_time()
    need(len(sys.argv) == 4, "protocol, exact SHA and owned parent PID")
    ppath, expected, parent = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])
    raw = ppath.read_bytes()
    need(hashlib.sha256(raw).hexdigest() == expected, "frozen protocol")
    p = json.loads(raw); root = Path(p["event_root"]); limits = p["resources"]
    need(p["event_key"] == EVENT and os.getppid() == parent, "fixed event and parent")
    libc = ctypes.CDLL(None, use_errno=True)
    need(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0 and os.getppid() == parent,
         "owned parent-death binding")
    lower_limit(resource.RLIMIT_CPU, limits["worker_CPU_soft_seconds"], limits["worker_CPU_hard_seconds"])
    lower_limit(resource.RLIMIT_AS, limits["worker_AS_bytes"], limits["worker_AS_bytes"])
    lower_limit(resource.RLIMIT_FSIZE, limits["single_output_bytes"], limits["single_output_bytes"])
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.sched_setaffinity(0, p["affinity"])
    need(sorted(os.sched_getaffinity(0)) == p["affinity"], "frozen available affinity")
    need(sys.byteorder == "little" and sys.platform == "linux"
         and float.__getformat__("double") == "IEEE, little-endian", "fixed F64 ABI")
    need(libc.fegetround() == 0, "FE_TONEAREST before any semantic feature arithmetic")
    for row in p["source_pins"] + p["runtime_pins"]:
        need(pin(row["path"]) == {k: row[k] for k in ("bytes", "sha256")}, "source/runtime pin")
    release = json.loads((root / "preparation/ROOT_RELEASE.json").read_bytes())
    need(release.get("authorized") is True and release.get("event_key") == EVENT
         and release.get("protocol_sha256") == expected, "independent exact root release")
    sys.path.insert(0, str(root / "source"))
    import dual_feature_core as core
    from archive_inputs import Archive
    from saved_bytes_io import Writer, npz, sha
    out = root / "run"; out.mkdir(mode=0o700)
    writer = Writer(out, limits["single_output_bytes"], limits["total_output_bytes"])
    counts = {
        "whole_archive_hashes_before": 0, "whole_archive_hashes_after": 0,
        "archive_member_hash_checks": 0, "retained_support_rows_bound": 0,
        "saved_multiplier_nonnegative_checks": 0, "selected_worlds_loaded": 0,
        "unique_state_feature_evaluations": 0, "binary64_feature_subtractions": 0,
        "binary64_feature_products": 0, "fixed_channel_feature_products": 0,
        "new_optimizer": 0, "new_support_search": 0, "old_Bareiss_or_dual_solve": 0,
        "old_dual_identity_recomputation": 0, "new_H49_or_head_or_Actor": 0,
        "new_DP_or_Bellman_advantage": 0, "new_argmax_or_target_selection": 0,
        "new_RNG_or_model_parameter_artifacts": 0, "new_worlds": 0,
    }
    result = {"event_key": EVENT, "protocol_sha256": expected, "status": "FAILED",
              "counts": counts, "quality_admission": False}
    archives = []
    failure = None
    def check():
        need(time.monotonic()-start <= limits["worker_wall_seconds"], "worker wall budget")
        need(time.process_time()-cpu <= limits["worker_CPU_soft_seconds"], "worker CPU acceptance")
        need(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024 <= limits["worker_RSS_bytes"],
             "worker observed peak RSS")
        stat = os.statvfs(root)
        need(stat.f_bavail*stat.f_frsize >= limits["minimum_free_bytes"], "disk reserve")
    try:
        writer.write("RUN_STARTED.json", {"event_key": EVENT, "pid": os.getpid(),
                     "parent_pid": parent, "protocol_sha256": expected})
        original = Archive(p["archives"]["fixed149"], counts); archives.append(original)
        b = Archive(p["archives"]["B177"], counts); archives.append(b)
        previous = original.json("run/RESULT.json")
        previous_owner = original.json("owner/OWNER_RESULT.json")
        proof_raw = original.read("run/EXACT_FRACTION_FREE_RESULT.private.json")
        proof = json.loads(proof_raw)
        weight_raw = original.read("run/FIXED_SUPPORT_MULTIPLIERS.private.json")
        rows_raw = original.read("run/SELECTED_ORIGINAL_ROWS.private.json")
        need(previous["status"] == "COMPLETE"
             and previous["decision"] == "PROVEN_IDEAL_ANCHOR_SAFE_EXCLUDED"
             and previous_owner["passed"] is True and previous_owner["return_code"] == 0
             and previous_owner["worker_result"] == original.reads["run/RESULT.json"]
             and previous["proof"] == {"bytes": len(proof_raw), "sha256": sha(proof_raw)}
             and proof["passed"] is True and proof["exact_coefficient_identity"] is True
             and proof["all_original_multipliers_nonnegative"] is True
             and proof["objective_upper_bound"] == ["0x0", "0x1"]
             and proof["support_size"] == 149 and proof["support_search"] is False
             and proof["proposed_multiplier_artifact"] == {"bytes": len(weight_raw), "sha256": sha(weight_raw)},
             "complete prior exact unscaled witness and owner")
        weights, rows = json.loads(weight_raw), json.loads(rows_raw)
        need(weights["support_changed"] is False and weights["not_model_parameters"] is True
             and weights["support_indices"] == rows["indices"]
             and len(rows["rows"]) == len(weights["weighted_rows"]) == 149,
             "same complete149 support, no reselection")
        bound = []
        seen = set()
        for index, row, weight in zip(rows["indices"], rows["rows"], weights["weighted_rows"]):
            need(index == weight["row_index"] and row["row_id"] == weight["row_id"]
                 and row["row_id"] not in seen and row["rhs"] == ["0x0", "0x1"],
                 "original fixed unique homogeneous comparison")
            seen.add(row["row_id"])
            match = re.fullmatch(r"comparison\.w([0-9]{3})\.s([0-9]+)\.a([0-5])\.j([0-5])", row["row_id"])
            need(match is not None, "canonical original comparison descriptor")
            wi, si, desired, other = map(int, match.groups())
            need(desired != other and 0 <= wi < 177, "original world/actions")
            y = core.parse_fraction(weight["multiplier"], limits["maximum_integer_bits"])
            need(y >= 0, "inherited multiplier nonnegative")
            bound.append((wi, si, desired, other, y, row["row_id"], index))
            counts["retained_support_rows_bound"] += 1
            counts["saved_multiplier_nonnegative_checks"] += 1
        del weight_raw, rows_raw, weights, rows
        previous_b = b.json("run/RESULT.json")
        need(previous_b["status"] == "COMPLETE"
             and previous_b["baseline_Bellman_equalities_all_exact"] is True
             and previous_b["alias_saved_numerical_identity_qualified"] is True
             and previous_b["baseline_model_sha256"] == p["baseline_model_sha256"]
             and previous_b["fixed_non_Q_canonical_sha256"] == p["fixed_non_Q_canonical_sha256"]
             and previous_b["statistics"]["groups"] == 47496
             and previous_b["statistics"]["common_safe_empty_groups"] == 0,
             "original B completed safety/alias evidence is reused, not recomputed")
        deploy_raw = b.read("inputs/original_sources/joint_deploy.py")
        need(sha(deploy_raw) == p["joint_deploy_sha256"], "original observable semantics source")
        catalog = b.json("preparation/INPUT_CATALOG.private.json")
        input_pins = b.json("preparation/INPUT_MANIFEST.private.json")["files"]
        need(catalog["contract"] == "B" and catalog["old49_baseline"] == "candidate_939b"
             and catalog["Fresh6_baseline"] == "f32_576"
             and catalog["all_worlds_already_design_exposed"] is True
             and len(catalog["worlds"]) == 177 and len(input_pins) == 548,
             "unaltered original two-baseline177-world contract")
        def input_read(role):
            identity = input_pins[role]
            data = b.read(identity["path"])
            need({"bytes":len(data),"sha256":sha(data)}
                 == {k:identity[k] for k in ("bytes","sha256")}, "catalog original member pin")
            return data
        feature_records = {}; source_records = []
        for wi in sorted({x[0] for x in bound}):
            check()
            item = catalog["worlds"][wi]
            need(item["world"] == wi
                 and item["baseline"] == ("candidate_939b" if wi < 49 else "f32_576"),
                 "same original world assignment")
            world = json.loads(gzip.decompress(input_read(item["world_role"])))
            n = item["states"]
            need(len(world["states"]) == len(world["masks"]) == n
                 and world["root"] == item["root"], "original state order")
            arrays = npz(input_read(item["forward_role"]), {
                "q": ((n,6),"<f8"), "bank": ((n,9),"<f8"),
                "actions": ((n,),"<i8"), "legal_masks": ((n,6),"|b1")},
                ["q.npy","belief.npy","logit.npy","mass.npy","bank.npy","actions.npy","legal_masks.npy"])
            need(arrays["legal_masks"] == bytes(x for mask in world["masks"] for x in mask),
                 "saved complete mask binding")
            for si in sorted({x[1] for x in bound if x[0] == wi}):
                need(0 <= si < n, "original support state")
                q5 = arrays["q"][(6*si+5)*8:(6*si+6)*8]
                b1 = arrays["bank"][(9*si+1)*8:(9*si+2)*8]
                b7 = arrays["bank"][(9*si+7)*8:(9*si+8)*8]
                f = core.observable_features(world["states"][si]["tick"], q5, b1, b7)
                f["baseline_action"] = struct.unpack_from("<q",arrays["actions"],si*8)[0]
                f["mask"] = world["masks"][si]
                feature_records[(wi,si)] = f
                counts["unique_state_feature_evaluations"] += 1
                counts["binary64_feature_subtractions"] += 1
                counts["binary64_feature_products"] += 3
                source_records.append({"world":wi,"state":si,"original_baseline":item["baseline"],
                    **{k:v for k,v in f.items() if k!="exact"}})
                check()
            counts["selected_worlds_loaded"] += 1
            del arrays, world
        need(counts["unique_state_feature_evaluations"] <= 149, "fixed support state cap")
        columns = [[core.Fraction(0) for _ in range(6)] for _ in range(3)]
        for wi,si,a,j,y,row_id,index in bound:
            f = feature_records[(wi,si)]
            need(f["baseline_action"] == a and f["mask"][a] and f["mask"][j],
                 "original baseline-witness row still bound; not a replacement safe witness")
            core.add_fixed_row(columns,a,j,y,f["exact"],counts,limits["maximum_integer_bits"])
            check()
        need(counts["fixed_channel_feature_products"] == 149*3*6, "complete fixed2682 products")
        summaries = core.summarize_columns(columns, core.Fraction(1,1<<20), limits["maximum_integer_bits"])
        private = writer.write("SEMANTIC_COLUMNS_AND_BOUND.private.json",{
            "row_ids_in_original_order":[x[5] for x in bound],
            "features": list(core.FEATURES), "source_states":source_records,
            "c_channel_by_feature":[[core.encode(x) for x in row] for row in columns],
            "feature_sets": summaries, "reference_actual_margin":core.encode(core.Fraction(1,1<<20)),
            "normalization":"v=t*theta; actual strict gap is eta/t, t>0",
            "original_unscaled_dual_reused_not_resolved":True})
        all_zero = summaries[-1]["dual_column_is_exactly_zero"]
        result.update(status="COMPLETE", decision=(
            "INHERITED_WITNESS_EXCLUDES_EXPANDED_C_B_POSITIVE_MARGIN" if all_zero
            else "INHERITED_WITNESS_IS_SENSITIVE_TO_NEW_COLUMNS_ONLY"),
            feature_sets=summaries, private_columns=private,
            old_exact_identity_reused=True, original_CB_event_rewritten=False,
            witness_replacement_S_B_or_root_infeasibility_claimed=False,
            expanded_C_B_feasibility_claimed=False,
            actual_HIA_or_full_F64_head_qualification=False,
            original_upstream_and_Belief_must_remain_fixed=True,
            all_semantic_probability_ranges_observed=all(
                x["semantic_probability_ranges_observed"] for x in feature_records.values()))
    except BaseException as error:
        failure = repr(error)
        result.update(status="FAILED",error=failure,traceback=traceback.format_exc())
    finally:
        observations = {}
        for name, archive in zip(("fixed149","B177"),archives):
            try: observations[name] = archive.after()
            except BaseException as error:
                failure = failure or repr(error);result.update(status="FAILED",final_pin_error=repr(error))
        final_checks = []
        for row in p["source_pins"] + p["runtime_pins"]:
            check = {"path": row["path"], "passed": False}
            try:
                check["actual"] = pin(row["path"])
                check["passed"] = check["actual"] == {k:row[k] for k in ("bytes","sha256")}
            except BaseException as error:
                check["error"] = repr(error)
            final_checks.append(check)
        result["final_source_runtime_checks"] = final_checks
        result["rounding_mode_unchanged"] = libc.fegetround() == 0
        if not all(x["passed"] for x in final_checks) or not result["rounding_mode_unchanged"]:
            failure = failure or "final source/runtime/rounding mismatch"
            result["status"] = "FAILED"
        result["input_members_read"]=observations
        result.update(CPU_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-start,
                      observed_peak_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024)
        result["final_resource_acceptance"]={
            "CPU":result["CPU_seconds"]<=limits["worker_CPU_soft_seconds"],
            "wall":result["wall_seconds"]<=limits["worker_wall_seconds"],
            "RSS":result["observed_peak_RSS_bytes"]<=limits["worker_RSS_bytes"],
            "free":os.statvfs(root).f_bavail*os.statvfs(root).f_frsize>=limits["minimum_free_bytes"]}
        if not all(result["final_resource_acceptance"].values()):
            failure=failure or "final resources";result["status"]="FAILED"
        result["cost_scope"]="worker entry through final source/runtime/archive hashes; excludes final RESULT serialization"
        writer.write("RESULT.json",result,final=True)
        print(json.dumps({"event":EVENT,"status":result["status"],"CPU":result["CPU_seconds"],
                          "wall":result["wall_seconds"]},allow_nan=False))
    return 0 if failure is None and result["status"]=="COMPLETE" else 1


if __name__ == "__main__":
    raise SystemExit(main())

