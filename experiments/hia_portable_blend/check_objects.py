# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Optional in-process supplied-object check for Android and macOS blend objects."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy


DRIVER = "b397992db8042dd6cb8200babea5ad9a7b1b9824780c3870f42e974a9a895def"
CHECKERS = {
    "hepta/hia_arm64_object_validation.py": "a3d936e0110b39f7446802089719a700f77ab9930edc89d9e40cab62c5c22c54",
    "hepta/hia_arm64_object_format.py": "acd6e16dbd8054041a332da71ddc11aae8258c3568a036fe79bf3255fdb45f15",
    "hepta/hia_arm64_object_machine.py": "90cf7d22ac77a7d06e57d02b243a4374b71ed20f325a125a50fcfe987374b7e6"
}
GOALS = (
    "caller_precondition_is_satisfiable",
    "stack_accesses_within_owned_initialized_frame",
    "integer_callee_state_and_sp_preserved",
    "complete_straight_line_returns_to_restored_lr",
    "full_x0_equals_zero_extended_core_result",
)


def need(ok, why):
    if not ok:
        raise AssertionError(why)


def digest(data):
    return sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", required=True, type=Path)
    root = parser.parse_args().hepta.resolve(strict=True)
    driver = Path(__file__).resolve().with_name("pixels.py")
    need(not driver.is_symlink() and digest(driver.read_bytes()) == DRIVER, "driver identity")
    api = runpy.run_path(str(driver))
    for name, pin in CHECKERS.items():
        api["checked"](root / name, pin)
    review = api["Review"](root)
    from hepta.hia_arm64_object_validation import validate_arm64_scalar_object
    from hepta.hia_arm64_object_format import TARGETS
    import z3
    need(z3.get_version_string() == "4.15.4", "requires pinned Z3 4.15.4")
    need(set(TARGETS) == {"aarch64-linux-android", "arm64-apple-macos13"}, "validator targets")
    rows = []
    for target, _, _, _, emit in api["routes"]():
        if target not in TARGETS:
            continue
        objects = {key: emit(review.cores[key], target=target).object_bytes
                   for key in ("blend", "opaque")}
        for source, artifact in (("blend", "blend"), ("opaque", "opaque"), ("blend", "opaque")):
            expected = review.targets[target]["objects"][artifact]
            data = objects[artifact]
            core = review.cores[source]
            need(digest(data) == expected["object_sha256"], "object changed")
            # No producer metadata enters the supplied-object validator.
            result = validate_arm64_scalar_object(core.canonical_bytes, data, target=target)
            ok = source == artifact
            status = "smt_validated_not_executed" if ok else "refuted"
            need(result["status"] == status and result["ok"] is ok,
                 (target, source, artifact, result["status"], result.get("error", {}).get("type")))
            bound = result["object_binding"]
            need(result["core_sha256"] == core.sha256 and bound["entry_symbol"] == "gray_num" and
                 bound["object_sha256"] == expected["object_sha256"] and
                 bound["text_sha256"] == expected["text_sha256"] and bound["target"] == target and
                 bound["supplied_object_consumed"] is True and not bound["relocations"] and
                 not bound["imports"], "binding")
            obligations = result["obligations"]
            want = ["sat", "unsat", "unsat", "unsat", "unsat" if ok else "sat"]
            need(tuple(r["name"] for r in obligations) == GOALS and
                 [r["result"] for r in obligations] == want and
                 all(digest(r["smt2"].encode()) == r["smt2_sha256"] for r in obligations),
                 "incomplete or changed queries")
            need(result["scope"]["supplied_object_only"] and
                 not any(v for k, v in result["scope"].items() if k != "supplied_object_only"),
                 "unexpected authority")
            if ok:
                need(len(result["claims"]) == 5 and all(result["claims"].values()), "missing claim")
            else:
                witness = obligations[-1]["witness"]
                need(not result["claims"] and witness["actual_x0"] != witness["expected_x0"],
                     "wrong substitution accepted")
            rows.append(dict(target=target, source=source, artifact=artifact, status=status,
                             core_sha256=core.sha256, object_sha256=bound["object_sha256"],
                             text_sha256=bound["text_sha256"],
                             checker_sha256=result["checker_before"]["sha256"],
                             solver_identity_sha256=api["identity"](result["solver_before"]),
                             queries=[dict(name=r["name"], result=r["result"],
                                           smt2_sha256=r["smt2_sha256"]) for r in obligations],
                             instructions=result["machine"]["instructions_executed"],
                             claims=result["claims"]))
    need(len(rows) == 6, "two targets with three pairings each")
    return dict(schema="hepta.runtime.gray-supplied-object-check.v1", z3=z3.get_version_string(),
                driver_sha256=DRIVER, manifest_sha256=review.manifest, rows=rows,
                own_core_matches=4, unconditional_substitutions_refuted=2,
                scope="supplied objects under the Hepta integer register and stack model",
                native_execution=False, deployment_authorized=False, adoption_authorized=False,
                complete_abi_proved=False, whole_isa_proved=False, linked_image_checked=False)


if __name__ == "__main__":
    print(json.dumps(main(), sort_keys=True, indent=2))
