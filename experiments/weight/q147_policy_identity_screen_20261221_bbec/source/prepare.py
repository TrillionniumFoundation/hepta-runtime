"""Copy and freeze existing bytes only; never import a numerical backend."""
from pathlib import Path
import time
from screen_io import checked, need, obj, pin, save, write_once

HERE = Path(__file__).resolve().parents[1]
OLD = HERE.parent / "q147_joint_2x2_preparation"
EVENT = HERE.parent / "first_storage_changes_preparation"
EXPECTED = {
    "assets": "e69909f19a92a861a275d9ee216bccb5be79d894cd2f9bfc50dbe612b59103f9",
    "audit": "a0f5872241778a3adfc2fb21fbdca9901260160b763a515cb4d52fb7c119ef6c",
    "events": "39be126ea4229afc5d9261025656ef7aab575a1ebff0ac73d14110bc3f6c8436",
    "result": "f70c699aa875fcc11d4553f21b189641c908042b7aebdcbc1daf02e5be2fa909",
}


def main():
    cpu, wall = time.process_time(), time.monotonic()
    need(not (HERE / "INPUTS_FROZEN.json").exists(), "prepare is one-time")
    files = []

    def copy(source, target, expected=None):
        raw = Path(source).read_bytes() if expected is None else checked(source, expected)
        write_once(HERE / target, raw)
        record = {"relative_path": target, "source_path": str(source), **pin(raw)}
        files.append(record)
        return record

    def meta(key, source, name):
        raw = source.read_bytes()
        need(pin(raw)["sha256"] == EXPECTED[key], "fixed " + key)
        return obj(raw), copy(source, "inputs/provenance/" + name)

    assets, _ = meta("assets", OLD / "ASSETS_FROZEN.json", "ASSETS_FROZEN.json")
    audit, _ = meta("audit", OLD / "run_v1/AUDIT_FROZEN.json", "AUDIT_FROZEN.json")
    events, _ = meta("events", EVENT / "run_v1/EVENTS_FROZEN.json", "EVENTS_FROZEN.json")
    result, _ = meta("result", EVENT / "run_v1/RESULT.json", "EVENT_RESULT.json")
    source = obj((OLD / "SOURCE_FROZEN.json").read_bytes())
    need(pin((OLD / "SOURCE_FROZEN.json").read_bytes())["sha256"] ==
         "8d5993133de1b3cb04c64d59bea849613988e132724f0014d81f327c440185d9",
         "original source freeze")
    source_pins = {x["relative_path"]: x for x in source["files"]}
    audit_pins = {x["relative_path"]: x for x in audit["files"]}
    for filename in ["SOURCE_FROZEN.json", "PROTOCOL_FROZEN.json"]:
        copy(OLD / filename, "inputs/provenance/ORIGINAL_" + filename)
    for filename in ["SOURCE_FROZEN.json", "PROTOCOL_FROZEN.json", "INPUTS_FROZEN.json"]:
        copy(EVENT / filename, "inputs/provenance/EVENT_" + filename)
    for filename in ["common.py", "mathematics.py", "actor_and_guard.py"]:
        copy(OLD / "source" / filename, "dependencies/" + filename,
             source_pins["source/" + filename])
    for filename in ["actual_actor.py", "value_io.py"]:
        copy(OLD / "original_support" / filename, "dependencies/" + filename,
             assets["input_pins"]["original_" + filename])
    for filename in ["legacy_task.py", "joint_task.py", "joint_deploy.py", "frozen_value_core.py"]:
        copy(OLD / "inputs/original_source" / filename, "dependencies/" + filename,
             assets["input_pins"]["original_source/" + filename])
    models = {name: copy(OLD / "models" / (name + ".json.gz"),
                        "inputs/models/" + name + ".json.gz", assets["input_pins"][name])
              for name in ("parent", "e6")}
    profile = copy(OLD / "run_v1/NUMERIC_PROFILE.json", "inputs/NUMERIC_PROFILE.json")
    need(profile["sha256"] == "c22363be9ff76094fad848eaf2e068e775aafb47ec812895a4c9584e5581b1c9",
         "original numeric epoch")
    endpoints = []
    need(result["event_count"] == len(events["all_events"]) == 8, "fixed eight events")
    need(result["unique_endpoint_count"] == len(events["unique_endpoints"]) == 2,
         "fixed two deduplicated endpoints")
    expected_models = ["89f80fc93e6604b56a2cfa15df4f6dc1ffe678c983dee05ec6804c3d2bbc679a",
                       "c2d1d15a2f375955c654fe6103e5620764d30639d0f49095ccd1b6e716b589b2"]
    for index, entry in enumerate(events["unique_endpoints"]):
        ident = "endpoint_%02d" % (index + 1)
        need(entry["id"] == ident and entry["model"]["sha256"] == expected_models[index],
             "upstream fixed endpoint order")
        bound = {"id": ident, "aliases": entry["aliases"]}
        for key in ("model", "Q147_words"):
            rec = entry[key]
            bound[key] = copy(EVENT / "run_v1" / rec["relative_path"],
                              "inputs/" + rec["relative_path"], rec)
        bound["guard"] = copy(EVENT / "run_v1" / (ident + "_GUARD.json"),
                               "inputs/upstream/" + ident + "_GUARD.json")
        summary = result["guard_summary"][ident]
        need(summary == {"R4_pass": True, "new_failed_count": 0, "old_failed_count": 0,
                         "original_guard_pass": True, "outer_box_failed_count": 0},
             "existing endpoint guard report; no guard recomputation")
        endpoints.append(bound)
    copy(EVENT / "run_v1/E6_control_GUARD.json", "inputs/upstream/E6_control_GUARD.json")
    cases = []
    for rec in assets["cases"]:
        ident, count = rec["case_id"], rec["states"]
        dest = "inputs/cases/" + ident + "/"
        case = {k: rec[k] for k in ("case_id", "ordinal", "role", "source_group", "states")}
        case["world"] = copy(Path(rec["world"]["path"]), dest + "WORLD.json.gz", rec["world"])
        for name in ["CURRENT_H_BINDING.json", "PARENT_H48.f64le", "PARENT_FORWARD50.f64le"]:
            relative = "current_cases/" + ident + "/" + name
            case[name] = copy(OLD / "run_v1" / relative, dest + name, audit_pins[relative])
        for name in ["e6_Q3.f64le", "e6_ACTIONS.u8", "CASE_SUMMARY.json", "VALUES_PATHS_EXACT.json.gz"]:
            relative = "evaluations/" + ident + "/" + name
            case[name] = copy(OLD / "run_v1" / relative, dest + name, audit_pins[relative])
        need(case["PARENT_H48.f64le"]["bytes"] == count * 48 * 8 and
             case["PARENT_FORWARD50.f64le"]["bytes"] == count * 50 * 8 and
             case["e6_Q3.f64le"]["bytes"] == count * 3 * 8 and
             case["e6_ACTIONS.u8"]["bytes"] == count, "raw array extents")
        cases.append(case)
    need(len(cases) == 177 and sum(c["states"] for c in cases) == 76984,
         "all177 original state extent")
    need([c["ordinal"] for c in cases] == list(range(177)), "original case order")
    save(HERE / "INPUTS_FROZEN.json", {
        "schema": "hepta.q147.policy-identity.inputs.v1", "files": files,
        "cases": cases, "models": models, "endpoints": endpoints, "profile": profile,
        "all_worlds_previously_exposed": True, "historical_guard_audit_overlap": 17,
        "scientific_counts": {"head": 0, "Actor": 0, "DP": 0, "fit": 0, "Fresh64": 0},
        "CPU_seconds": time.process_time() - cpu, "wall_seconds": time.monotonic() - wall})


if __name__ == "__main__":
    main()
