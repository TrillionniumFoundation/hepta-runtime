#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive the four inseparable HIA owners for the installed native_jobs graph."""

import argparse
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
CURRENT = {
    "config_validation_span_rea.hepta": "937c32bd8b99e6353e5aea181630889ac1444ba0ccf8062dfcd3753832aa8e94",
    "config_validation_span_hia_catalog_v1.hepta": "4a21d79f3307a2e77fa6bac513d2ca410ed0d9394759e159dd2c1bab9ac6ecee",
    "config_validation_span_hia_catalog_v1_composition.json": "aebf61dc542d9abd6174b568a66ed1fc0bec93e2f14d2c8a7b1acf0f1cebde20",
    "config_identity_rea.hepta": "85d83510290b84243f03e45c22707d4403672bd9de764fcfd7923b5a30e2f0e6",
    "config_identity_rea_composition.json": "f2cda9a605ee23d5aa831be234f1466b3a9a8e479d765a2b090790c211d96cbe",
    "rea_profiles_value.hepta": "807afc1aa25f13a2451c88c01abca2a9bea29e7b225830d2300f37abed478741",
}
NATIVE_JOBS = {
    "config_json_span_native_jobs.hepta": "30661d827ecda91661192121df0e67dfe1ecd5126526fa0b413d3b0ec821b410",
    "config_identity_native_jobs.hepta": "2adee3054add7ca0d7e7585baaa34c10d745ee2606603c55a9f002546ed0bf03",
    "config_identity_native_jobs_composition.json": "be95377e339812fff2231c7e56ff564dbdc3c4785a11d3afd26997cee0b9e91a",
    "config_validation_span_native_jobs.hepta": "618c4f0ad5b87bdf745daa63e68e3c2db7456c3f8939f9262debd21274e51a2b",
    "config_validation_span_native_jobs_composition.json": "1a016a92ee8326bd41a6a08673247d1e1b68019e02fd39a935e716929bc30071",
}
AUTHOR_VALUE = "authoring/rea_profiles/author_value.py"
SUPPORT = "authoring/public_publication_v1/source_support.py"
AUTHOR_INPUTS = {
    AUTHOR_VALUE: "be917b46d5a8dc58e725b194ff3fdf962d3d4a2e082603c4c2f44181a5395091",
    SUPPORT: "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "authoring/rea_profiles/profiles_value.pseudo": "89c374dd9359b9ff23f4c0c10b8d0330bce8fd72d703e94a1174bcde3849bacb",
    "authoring/rea_profiles/original/rea_provider.rs": "c3a440361c7bcc45b6ea8673f4fb0a8988cd524bcac2530d64597660bbe1a7aa",
    "authoring/rea_profiles/baseline/config_identity.hepta": "59c849f25aa88c5dc9a86b8dc1990889a17abfbedc5d58557e193689894710ad",
}
MEMBERS = {
    "json": ("config_json_span_native_jobs.hepta", NATIVE_JOBS["config_json_span_native_jobs.hepta"]),
    "identity": ("config_identity_native_jobs.hepta", NATIVE_JOBS["config_identity_native_jobs.hepta"]),
    "validation": ("config_validation_span_catalog_native_jobs.hepta",
                   "a38c8f643d14a1caadbe232accdf91019fb241684b483a0fa77c386673f2c5d7"),
    "rea_profiles_value": ("rea_profiles_value_native_jobs.hepta",
                           "b9a91b6fc49bc2a6dae6aa8084880d32872eafe3da4d1b3c50104c4219df4183"),
}


def capture(root, pins):
    result = {}
    for name, expected in pins.items():
        raw = (root / name).read_bytes()
        if sha256(raw).hexdigest() != expected:
            raise ValueError(f"Unrecognized source: {root / name}")
        result[name] = raw
    return result


def compose_validation(api, support, current, jobs):
    _, _, _, assemble, render = api
    baseline = current["config_validation_span_rea.hepta"]
    catalog = current["config_validation_span_hia_catalog_v1.hepta"]
    extended = jobs["config_validation_span_native_jobs.hepta"]
    catalog_proof = json.loads(current["config_validation_span_hia_catalog_v1_composition.json"])
    jobs_proof = json.loads(jobs["config_validation_span_native_jobs_composition.json"])
    for source, proof in ((catalog, catalog_proof), (extended, jobs_proof)):
        support.require(proof["baseline"] == support.identity(baseline)
                        and proof["source"] == support.identity(source),
                        "Validator source lineage differs")
    old, public, native_jobs = (assemble(raw).as_dict() for raw in (baseline, catalog, extended))
    old_fn, catalog_fn, jobs_fn = (
        {f["name"]: f for f in program["functions"]} for program in (old, public, native_jobs))
    catalog_changed = {name for name in old_fn if catalog_fn.get(name) != old_fn[name]}
    jobs_changed = {name for name in old_fn if jobs_fn.get(name) != old_fn[name]}
    additions = jobs_fn.keys() - old_fn.keys()
    support.require(old_fn.keys() == catalog_fn.keys() and old_fn.keys() <= jobs_fn.keys()
                    and catalog_changed == set(catalog_proof["changed_functions"]) == {"f57"}
                    and jobs_changed == set(jobs_proof["changed_functions"]) == {"f6", "f40", "f71", "f74"},
                    "Independent validator change sets differ")

    combined = dict(native_jobs, module="runtime_config_validation_catalog_and_native_jobs_review",
                    functions=[catalog_fn["f57"] if f["name"] == "f57" else f
                               for f in native_jobs["functions"]])
    raw, stats = support.checked_program(api, combined)
    inverse_jobs = dict(combined, module=native_jobs["module"],
                        functions=[jobs_fn["f57"] if f["name"] == "f57" else f
                                   for f in combined["functions"]])
    inverse_catalog = dict(combined, module=public["module"],
                           functions=[catalog_fn[f["name"]] if f["name"] in jobs_changed else f
                                      for f in combined["functions"] if f["name"] not in additions])
    support.require(render(inverse_jobs).encode() == extended
                    and render(inverse_catalog).encode() == catalog,
                    "Validator inverse does not recover both admitted inputs")
    return raw, {"budget": stats, "catalog_functions": sorted(catalog_changed),
                 "native_job_functions": sorted(jobs_changed), "appended_functions": sorted(additions),
                 "catalog_sha256": catalog_proof["catalog"]["sha256"], "whole_input_inverses": True}


def derive_rea(support, hepta, stage, capture_author, current, jobs):
    # Use the original projection author unchanged. In its second run only the
    # admitted typed identity owner is replaced; the rendering rules are not.
    controls = {}
    for arm, state in (("original", current), ("native-jobs", jobs)):
        input_dir = stage / (arm + "-schema")
        input_dir.mkdir(mode=0o700)
        prefix = "config_identity_rea" if arm == "original" else "config_identity_native_jobs"
        for suffix in (".hepta", "_composition.json"):
            (input_dir / ("config_identity_rea" + suffix)).write_bytes(state[prefix + suffix])
        result = stage / (arm + "-value")
        command = [sys.executable, "-I", "-S", "-B", str(ROOT / AUTHOR_VALUE), "--runtime", str(ROOT),
                   "--hepta", str(hepta), "--schema", str(input_dir), "--output", str(result)]
        with (stage / (arm + ".stdout")).open("wb") as stdout, (stage / (arm + ".stderr")).open("wb") as stderr:
            with subprocess.Popen(command, stdout=stdout, stderr=stderr, cwd=stage) as child:
                status = child.wait()
        (stage / (arm + ".process.json")).write_bytes(
            support.ENCODE({"argv": command, "pid": child.pid, "exit": status}))
        support.require(status == 0, f"REA value author failed ({arm}): {status}")
        controls[arm] = ((result / "rea_profiles_value.hepta").read_bytes(),
                         (result / "generated_value.pseudo").read_bytes())
    support.require(controls["original"][0] == current["rea_profiles_value.hepta"],
                    "Original REA value does not reproduce byte for byte")
    support.require(controls["original"][1] == controls["native-jobs"][1],
                    "REA rendering rules changed instead of only the typed dependency")
    support.require(capture(ROOT, AUTHOR_INPUTS) == capture_author, "REA author inputs changed")
    return controls["native-jobs"][0], {"baseline_source_reproduced": True,
                                      "retained_renderer": support.identity(controls["original"][1])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--current-native", type=Path, required=True,
                        help="Native sources from the admitted current-catalog public graph")
    parser.add_argument("--native-jobs", type=Path, required=True,
                        help="Reviewed native_jobs HIA owner sources and composition proofs")
    parser.add_argument("--hepta", type=Path, required=True, help="Admitted compiler source checkout")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    current = capture(args.current_native, CURRENT)
    jobs = capture(args.native_jobs, NATIVE_JOBS)
    author_inputs = capture(ROOT, AUTHOR_INPUTS)
    filename = ROOT / SUPPORT
    spec = importlib.util.spec_from_file_location("installed_config_author_support", filename)
    support = importlib.util.module_from_spec(spec)
    exec(compile(author_inputs[SUPPORT], str(filename), "exec"), support.__dict__)
    hepta = args.hepta.resolve(strict=True)
    api = support.tools(hepta)
    validation, validator_proof = compose_validation(api, support, current, jobs)

    output = args.output.absolute()
    output.mkdir(mode=0o700)
    stage = output / "rea-derivation"
    stage.mkdir(mode=0o700)
    rea, rea_proof = derive_rea(support, hepta, stage, author_inputs, current, jobs)
    sources = {"json": jobs[MEMBERS["json"][0]], "identity": jobs[MEMBERS["identity"][0]],
               "validation": validation, "rea_profiles_value": rea}
    support.require(capture(args.current_native, CURRENT) == current
                    and capture(args.native_jobs, NATIVE_JOBS) == jobs, "Configuration sources changed")
    members = {}
    for role, raw in sources.items():
        file, pin = MEMBERS[role]
        support.require(support.SHA(raw) == pin, f"Unexpected authored source: {role}")
        (output / file).write_bytes(raw)
        members[role] = {"source": file, **support.identity(raw)}
    (output / "members.json").write_bytes(support.ENCODE({
        "schema": "hepta.runtime.installed-native-jobs.sources.v1", "members": members,
        "validation": validator_proof, "rea_value": rea_proof, "current_inputs": CURRENT,
        "native_jobs_inputs": NATIVE_JOBS, "author_inputs": AUTHOR_INPUTS,
        "default_graph_changed": False, "runtime_qualification": False,
    }))


if __name__ == "__main__":
    main()
