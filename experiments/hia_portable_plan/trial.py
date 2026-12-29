# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read-only regression for the HIA cover planner. Uses no external processes."""
import argparse
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys

PLANNER = "f531d71507a7f1941ed29c3d672a530de975b0a4d5bfd7bb0e24ed9c5e56f073"


def need(value, message):
    if not value:
        raise AssertionError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--main-api", type=Path)
    parser.add_argument("--runtime-catalog", type=Path)
    args = parser.parse_args()
    file = Path(__file__).resolve().with_name("plan.py")
    need(not file.is_symlink() and sha256(file.read_bytes()).hexdigest() == PLANNER, "planner pin")
    api = runpy.run_path(str(file))
    p = api["Planner"](args.hepta.resolve(strict=True))
    projections = api["validate_projection"](p.basis, args.main_api, args.runtime_catalog)
    wire, identity, decode = api["wire"], api["identity"], api["decode"]
    order = list(api["ORDER"])
    display = p.describe()
    need(display["manifest_sha256"] == identity(display["catalog"]), "manifest hash")
    queries = []
    refused = []
    scopes = {}
    counts = Counter()

    def check(query, outcome):
        result = p.plan(decode(wire(query)))
        need(result["status"] == outcome, (outcome, result["status"], result["reason"]))
        need(not any(result["policy"][key] for key in result["policy"] if key != "offline"), "authority")
        need(result["report_sha256"] == identity({k: v for k, v in result.items()
                                                  if k != "report_sha256"}), "receipt")
        if outcome == "retain":
            need(not result["assignment"] and not result["selected"], "partial acceptance")
        else:
            need(len(result["assignment"]) == len(query["peers"]) and
                 result["minimum_targets"] == len(result["selected"]) <= query["max_targets"], "coverage")
            offered = {r["slot"]: {v["profile_sha256"] for v in r["offers"]} for r in query["peers"]}
            for choice in result["assignment"]:
                need(choice["profile_sha256"] in offered[choice["slot"]], "not offered")
        counts[outcome] += 1
        queries.append([result["request_sha256"], result["report_sha256"]])
        return result

    def reject(label, action, *values):
        try:
            action(*values)
        except ValueError:
            refused.append(label)
            return
        raise AssertionError(label)

    native = ["linux-x64", "android-arm64", "macos-arm64"]
    for family, available in (("scalar", order[:7]), ("mix", order)):
        need(set(display["catalog"]["tables"][family]) == set(available), "catalog")
        for key in available:
            single = p.example(family, [[key]])
            only = check(single, "review")
            need(only["selected"][0]["offer"] == single["peers"][0]["offers"][0], "profile drift")
        all_slots = p.example(family, [[k] for k in available])
        full = check(all_slots, "review")
        need(full["minimum_targets"] == len(available), "distinct targets")
        need(check(dict(all_slots, max_targets=len(available)-1), "retain")["reason"] == "target_budget",
             "budget")
        for threshold in ("target_native", "application"):
            outcome = check(dict(all_slots, threshold=threshold), "retain")
            omitted = [key for i, key in enumerate(available, 1) if i not in outcome["uncovered_slots"]]
            expected = native if family == "scalar" and threshold == "target_native" else []
            need(omitted == expected, "unearned evidence")
            scopes[family+"/"+threshold] = omitted
    real = p.example("scalar", [[k] for k in native])
    check(dict(real, threshold="target_native"), "review")
    for scope, expected in (("main_object_label", order[:4]), ("audit_object_label", order[:6]),
                            ("runtime_result_label", native)):
        complete = p.example("scalar", [[k] for k in order[:7]])
        retained = check(dict(complete, scope=scope), "retain")
        found = [k for i, k in enumerate(order[:7], 1) if i not in retained["uncovered_slots"]]
        need(found == expected, "label projection")
        scopes[scope] = found
        check(dict(p.example("scalar", [[k] for k in expected]), scope=scope), "review")
        no_transfer = check(dict(p.example("mix", [["linux-x64"]]), scope=scope), "retain")
        need(no_transfer["exclusions"][0]["reason"] == "different_artifact_family", "wrong product")

    shared = p.example("mix", [order[:2], order[1:3], [order[1]], [order[4], order[5]]])
    best = check(shared, "review")
    need([r["offer"]["profile"] for r in best["selected"]] == ["linux-arm64", "ios-arm64"],
         "minimum or tie break")
    # Among two independently offered Apple alternatives, remove the device.
    simulator = deepcopy(shared)
    simulator["peers"][-1]["offers"].pop(0)
    need(check(simulator, "review")["assignment"][-1]["profile"] == "ios-simulator-arm64",
         "device and simulator conflated")
    permuted = deepcopy(shared)
    permuted["peers"].reverse()
    for slot in permuted["peers"]:
        slot["offers"].reverse()
    need(check(permuted, "review") == best and
         p.recheck(shared, best)["status"] == "rechecked", "unstable order")
    mismatch = p.example("scalar", [["android-arm64"]])
    for field, bad in (("abi", "aapcs64-gnu"), ("arch", "arm64"), ("environment", "simulator"),
                       ("target", "aarch64-unknown-linux-gnu"), ("target_version", "api-35"),
                       ("format", "COFF"), ("profile_sha256", "0"*64), ("profile", "unknown")):
        forged = deepcopy(mismatch)
        forged["peers"][0]["offers"][0][field] = bad
        check(forged, "retain")
    forged = deepcopy(mismatch)
    forged["peers"][0]["offers"][0] = p.example("mix", [["android-arm64"]])["peers"][0]["offers"][0]
    check(forged, "retain")
    altered = deepcopy(best)
    altered["policy"]["execution_authorized"] = True
    altered.pop("report_sha256")
    altered["report_sha256"] = identity(altered)
    reject("rehashed authority", p.recheck, shared, altered)
    reject("stale receipt", p.recheck, simulator, best)
    reject("duplicate key", decode, b'{"a":1,"a":2}')
    reject("size", decode, b" "*(api["LIMIT"]+1))
    for field, bad in (("manifest_sha256", "0"*64), ("workload_sha256", p.ids["scalar"]),
                       ("threshold", "auto"), ("scope", "installed"), ("max_targets", True),
                       ("peers", []), ("deploy", True)):
        reject(field, p.plan, dict(shared, **{field: bad}))
    for issue in ("duplicate_slot", "duplicate_offer", "host_field", "bool_slot"):
        q = deepcopy(shared)
        slot = q["peers"][0]
        if issue == "duplicate_slot":
            q["peers"].append(slot)
        elif issue == "duplicate_offer":
            slot["offers"].append(slot["offers"][0])
        elif issue == "bool_slot":
            slot["slot"] = True
        else:
            slot["host"] = "unused"
        reject(issue, p.plan, q)
    vectors = [[0], [255], [1 << i for i in range(8)], [3, 6, 5], [128]*8]
    state = 4273
    for _ in range(32):
        values = []
        for _ in range(8):
            state = (state*1664525+1013904223) & 0xffffffff
            values.append(state >> 24)
        vectors.append(values)
    results = [p.solve(v) for v in vectors]
    need(results[:5] == [0, 1, 255, 3, 128], "kernel controls")
    return dict(schema="hepta.runtime.offline-cover-trial.v1", manifest_sha256=p.manifest,
                planner_sha256=PLANNER, evidence_sha256=api["EVIDENCE"], algorithm_sha256=api["KERNEL"],
                algorithm_core_sha256=p.core.sha256, verified_inputs=len(p.basis["hepta_audit"]["source_sha256"]),
                optional_files_checked=projections, scope_matches=scopes, decisions=counts,
                decision_trace_sha256=identity(queries), controls=refused, vectors=len(vectors),
                vector_sha256=identity([vectors, results]), policy=api["POLICY"])


if __name__ == "__main__":
    print(json.dumps(main(), indent=2, sort_keys=True))
