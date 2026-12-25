# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Freeze the plan before rebuilding the already known first-world paths."""
import argparse
from fractions import Fraction as F
import json
from pathlib import Path
import resource
import time
from frozen_paths import build_bundle, pin, read, utility_contract
from recursive_contract import canonical, digest


def save(path, value):
    raw = canonical(value) + b"\n"
    with path.open("xb") as stream:
        stream.write(raw)
    return pin(raw)


def main():
    parser = argparse.ArgumentParser()
    for name in ("archive", "recovered", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    own = Path(__file__).resolve().parent
    profile_raw = read(own / "FROZEN_RECURSIVE_PROFILE.json")
    profile = json.loads(profile_raw)
    sources = {p.name:pin(p.read_bytes()) for p in own.glob("*.py")}
    save(args.output / "PROTOCOL.json", {"profile_file":pin(profile_raw), "profile_sha256":digest(profile),
        "utility_contract_sha256":digest(utility_contract(profile)), "sources":sources,
        "new_worlds":0, "model_forwards":0, "gradient_steps":0,
        "fixed_case":"development_000", "all_positive_mass_paths_required":True})
    started, cpu = time.monotonic_ns(), time.process_time_ns()
    try:
        bundle = build_bundle(archive=args.archive, recovered=args.recovered, profile=profile)
        identity = save(args.output / "BUNDLE.private.json", bundle)
        groups = []
        for model in bundle["models"].values():
            for law, group in model["laws"].items():
                paths = group["paths"]
                mean_error = sum((F(p["probability"]) * F(p["unit_discount_error"]) for p in paths), F(0))
                bound = sum((F(p["probability"]) * F(p["unit_discount_conversion_bound"]) for p in paths), F(0))
                assert abs(mean_error) <= bound
                groups.append({"model":model["name"], "law":law, "path_count":len(paths),
                    "events":sum(len(p["path"]["events"]) for p in paths),
                    "complete_mass_one":group["probability_mass"] == "1",
                    "full_net_PMF_reproduced":group["complete_original_pmf_reproduced"],
                    "unit_discount_mean_absolute_error":str(abs(mean_error)),
                    "unit_discount_mean_error_bound":str(bound)})
        result = {"schema":"hepta.wsp.recursive-path-preparation-result.v1", "completed":True,
            "scope":profile["scope"], "bundle":identity, "bundle_sha256":digest(bundle),
            "profile_sha256":digest(profile), "utility_contract_sha256":bundle["utility_contract_sha256"],
            "source_pins":bundle["source_pins"], "groups":groups,
            "cost":{"wall_ns":time.monotonic_ns() - started, "self_cpu_ns":time.process_time_ns() - cpu,
                    "peak_rss_kib":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss},
            "counts":bundle["original_evaluator_counts"], "new_worlds":0,
            "model_forwards":0, "gradient_steps":0, "production_applied":False,
            "general_stochastic_FBSDE_claim":False, "quality_improvement_claim":False,
            "raw_bundle_private_not_for_Git":True}
        save(args.output / "RESULT.json", result)
        print(json.dumps({k:v for k,v in result.items() if k not in ("source_pins", "counts")}, sort_keys=True))
    except BaseException as error:
        save(args.output / "FAILED.json", {"completed":False, "error":type(error).__name__ + ": " + str(error)})
        raise


if __name__ == "__main__":
    main()
