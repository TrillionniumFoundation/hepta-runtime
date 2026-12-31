"""Declare fixed shadow rules, then bind the complete retained G result; zero FFI."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re

from shadow_bindings import ARMS, SPLITS, METHODS, SOURCE_SHA, ELF_SHA, CORE_SHA
from shadow_bindings import bind_matrix, need, pin, read_inventory, read_stable, sha, validate_kernel, wire

ROOT = Path(__file__).resolve().parent
LOCAL_SOURCES = ("shadow_bindings.py", "prepare_shadow.py", "run_shadow.py", "README_ZH.md")


def save_new(path, value):
    raw = wire(value)
    with path.open("xb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    return pin(raw)


def declare(args):
    need(args.g_directory is not None and args.arm_directory is not None and args.compiler is not None,
         "DECLARATION_REQUIRES_PRIVATE_SOURCE_LOCATIONS")
    g = args.g_directory.resolve(strict=True)
    arms = args.arm_directory.resolve(strict=True)
    compiler = args.compiler.resolve(strict=True)
    ndu = ROOT.parent
    paths = {"G_result": str(g / "RESULT.original.json"), "G_protocol": str(g / "EVAL_PROTOCOL.declared.public.json"),
        "stage_A_inputs": str(g / "STAGE_A_INPUTS.json"), "candidates": str(g.parent / "CANDIDATES.original.json"),
        "solve_result": str(g.parent / "SOLVE_RESULT.original.json")}
    protocol = json.loads(read_stable(Path(paths["G_protocol"])))
    for name in protocol["sources"]:
        need(re.fullmatch(r"[a-z_]+\.py", name) is not None, "G_SOURCE_BASENAME_ONLY")
        paths["G_source/" + name] = str(g / name)
    for arm in ARMS:
        paths["ARM/" + arm] = str(arms / ("ARM." + arm + ".json"))
    for label, relative in {"NDU_source": "ndu_y128_order.hepta", "NDU_derivation": "DERIVATION_ZH.md",
            "NDU_ELF": "build_v1/ndu_y128_order.so", "NDU_core": "build_v1/core.json",
            "NDU_build_receipt": "build_v1/build_receipt.json", "NDU_build_result": "build_v1/BUILD_RESULT.json",
            "NDU_qualification_result": "qualification_v2/RESULT.json",
            "NDU_qualification_events": "qualification_v2/observations.ndjson",
            "NDU_qualification_protocol": "PROTOCOL.v2.declared.public.json",
            "NDU_qualification_review": "RESULT_REVIEW.json"}.items():
        paths[label] = str(ndu / relative)
    qualification = json.loads(read_stable(Path(paths["NDU_qualification_result"])))
    for label in qualification["source_identities"]:
        if label.startswith("compiler/"):
            paths[label] = str(compiler / label.split("/", 1)[1])
    for name in LOCAL_SOURCES:
        paths["bridge/" + name] = str(ROOT / name)
    locations = {"schema": "hepta.ndu-shadow.private-locations.v1", "compiler_directory": str(compiler), "paths": paths}
    raw, identities = read_inventory(locations, include_g=False)
    validate_kernel(raw)
    stage = json.loads(raw["stage_A_inputs"])
    need([r["arm"] for r in stage["arms"]] == list(ARMS), "ORIGINAL_FOUR_ARM_ORDER")
    for row in stage["arms"]:
        need(pin(raw["ARM/" + row["arm"]]) == {k: row["arm_record"][k] for k in ("bytes", "sha256")}, "ALL_FOUR_LOCAL_ARM_PINS")
    rules = {"schema": "hepta.ndu-shadow.fixed-rules.v1", "declared_at_utc": datetime.now(timezone.utc).isoformat(),
        "state": "FIXED_RULES_ZERO_NATIVE_G_RESULT_NOT_YET_BOUND", "arm_order": list(ARMS), "split_order": list(SPLITS),
        "method_order": list(METHODS), "reference_method": "unchanged", "planned_native_calls": 120,
        "selection_policy": "Every four-arm five-split six-candidate pair; no selection by oracle result, effect size, or sign.",
        "law": {"rows": 128, "uniform_p": "1/128", "epsilon": "1", "beta_binary64_bits": "3fb999999999999a",
                "beta_exact": "3602879701896397/36028797018963968", "support": ["-9/4", "-1/4"]},
        "image_anchor": {"train": "final_train.content.continuation[:64]", "validation": "final.validation.content.continuation[:64]",
            "test": "final.test.content.continuation[:64]", "lineage_unseen": "final.test.content.continuation[:64]",
            "external": "final.test.content.continuation[:64]"},
        "coordinate_order": "64 original image Y followed by64 actual G speech Y, identically ordered for both arguments",
        "native": {"source_sha256": SOURCE_SHA, "artifact_sha256": ELF_SHA, "core_sha256": CORE_SHA,
            "export": "ndu_y128_order", "buffer_length_each": 1024, "qualified_public_calls_already_complete": 348,
            "repeat_public_qualification": False},
        "required_checks": ["G complete 2080 Predictor batches and24 edits/restores", "all source identities before/after unchanged",
            "image anchor tensor identity", "observed speech tensor identity", "all128-word terminal SHA",
            "exact mean and population variance", "independent Q128 interval", "exact quality_vs_unchanged",
            "candidate runtime generation recomputed from parent/payload/full parameter identities",
            "all24 candidates restored original parameters and allfive full output replays",
            "all120 owned input allocations/canaries immutable", "native_return durably recorded before oracle assertions"],
        "source_identities_without_G_result": identities,
        "new_forward_calls": 0, "new_gradient_calls": 0, "new_checkpoint_reads": 0, "new_parameter_writes": 0,
        "remote_compute": False, "production_adoptions": 0,
        "resources": {"cpu_count": 1, "address_space_bytes": 512 << 20, "CPU_seconds": 60, "wall_seconds": 120,
                      "maximum_file_bytes": 16 << 20},
        "failure_policy": "One reviewed invocation under one output directory; preserve dispatch/return/partial result. Unknown native outcome is not permission to rerun.",
        "publication": "Only source, hashes, scalar statistics and events; never publish private locations, raw image/speech Y arrays, or checkpoint parameters.",
        "scope": "Shadow check of retained actual terminal words; no new model evaluation, candidate reselection, adoption authority, or optimality claim."}
    private_identity = save_new(ROOT / "LOCATIONS.private.json", locations)
    rules["private_locations_identity"] = private_identity
    result = save_new(ROOT / "RULES.declared.public.json", rules)
    print(json.dumps({"status": rules["state"], "native_calls": 0, "planned_calls": 120, "rules": result}))


def bind(args):
    need(args.g_result_sha256 is not None and re.fullmatch(r"[0-9a-f]{64}", args.g_result_sha256)
         and args.g_result_bytes is not None and 0 < args.g_result_bytes <= 16 << 20, "EXTERNAL_RETAINED_G_RESULT_PIN_REQUIRED")
    rules_raw = read_stable(ROOT / "RULES.declared.public.json")
    rules = json.loads(rules_raw)
    location_raw = read_stable(ROOT / "LOCATIONS.private.json")
    need(pin(location_raw) == rules["private_locations_identity"], "FROZEN_PRIVATE_LOCATION_IDENTITY")
    locations = json.loads(location_raw)
    raw, identities = read_inventory(locations)
    need({k: v for k, v in identities.items() if k != "G_result"} == rules["source_identities_without_G_result"],
         "FIXED_PREDECLARED_SOURCES_UNCHANGED")
    need(identities["G_result"] == {"bytes": args.g_result_bytes, "sha256": args.g_result_sha256}, "RETAINED_G_RESULT_EXPECTED_IDENTITY")
    groups, calls = bind_matrix(raw)
    protocol = {"schema": "hepta.ndu-shadow.protocol.v1", "state": "FROZEN_ZERO_NATIVE_PENDING_ROOT_REVIEW",
        "bound_at_utc": datetime.now(timezone.utc).isoformat(), "rules": pin(rules_raw),
        "private_locations_identity": pin(location_raw), "source_identities": identities,
        "groups": groups, "matrix": [x["public"] for x in calls], "planned_native_calls": 120,
        "native_execution_started": False, "new_forward_calls": 0, "new_gradient_calls": 0,
        "checkpoint_reads": 0, "parameter_writes": 0, "production_adoptions": 0,
        "resources": rules["resources"], "scope": rules["scope"]}
    _, after = read_inventory(locations)
    need(after == identities and read_stable(ROOT / "RULES.declared.public.json") == rules_raw,
         "ALL_SOURCE_BYTES_STABLE_ACROSS_FREEZE")
    result = save_new(ROOT / "PROTOCOL.declared.public.json", protocol)
    print(json.dumps({"status": protocol["state"], "native_calls": 0, "planned_calls": 120,
                      "protocol": result, "G_result": identities["G_result"]}))


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--declare", action="store_true")
    action.add_argument("--bind", action="store_true")
    parser.add_argument("--g-directory", type=Path)
    parser.add_argument("--arm-directory", type=Path)
    parser.add_argument("--compiler", type=Path)
    parser.add_argument("--g-result-sha256")
    parser.add_argument("--g-result-bytes", type=int)
    args = parser.parse_args()
    if args.declare:
        declare(args)
    else:
        bind(args)


if __name__ == "__main__":
    main()
