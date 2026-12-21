"""Local pure checks against the exact archived base manifest; no cloud effect."""
import ast
import copy
import difflib
import hashlib
import json
import sys
import time
from pathlib import Path
from resource_preflight import ARTIFACT_CAP, resource_file_preflight

ROOT = Path(__file__).resolve().parent
STUDY = ROOT.parent


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    out = ROOT / "QUALIFICATION.json"
    if out.exists():
        raise ValueError("Qualification must not overwrite a prior attempt")
    t, c = time.perf_counter(), time.process_time()
    payload_raw = (STUDY / "PAYLOAD.private.json").read_bytes()
    files = json.loads(payload_raw)["base_manifest"]["files"]
    maximum = max(row["size"] for row in files.values())
    cases = []

    def positive(name, limits, expected, **kwargs):
        r = resource_file_preflight(files, ARTIFACT_CAP, limits, **kwargs)
        assert r["eligible_for_file_sizes"] is expected
        assert r["artifact_cap_bytes"] == ARTIFACT_CAP and not r["resource_limits_modified"]
        cases.append({"name": name, "passed": True, "result": r})

    def refusal(name, f, cap, limits, **kwargs):
        try:
            resource_file_preflight(f, cap, limits, **kwargs)
        except ValueError as e:
            cases.append({"name": name, "passed": True, "expected_rejection": str(e)})
        else:
            raise AssertionError(name)

    positive("actual_v3_soft_hard_32MiB", (33554432, 33554432), False)
    assert cases[-1]["result"]["blocked_base_files"] == ["model.safetensors", "tokenizer/tokenizer.json"]
    positive("exact_required_boundary", (maximum, maximum), True)
    positive("one_byte_below_required", (maximum - 1, maximum), False)
    positive("adequate_finite_profile_keeps_artifact_32MiB", (1 << 30, 1 << 30), True)
    positive("small_soft_large_hard_is_not_raised", (33554432, 1 << 30), False)
    positive("small_soft_unlimited_hard_is_not_raised", (33554432, -1), False)
    positive("observed_unlimited_soft_hard", (-1, -1), True)
    positive("artifact_limit_unavailable", (1024, 1024), False)
    refusal("inconsistent_soft_hard", files, ARTIFACT_CAP, (maximum, 33554432))
    refusal("unlimited_soft_finite_hard", files, ARTIFACT_CAP, (-1, maximum))
    refusal("invalid_negative", files, ARTIFACT_CAP, (-2, -1))
    refusal("bool_is_not_limit", files, ARTIFACT_CAP, (True, -1))
    refusal("float_is_not_limit", files, ARTIFACT_CAP, (float(maximum), -1))
    refusal("missing_hard_limit", files, ARTIFACT_CAP, (maximum,))
    refusal("changed_artifact_budget", files, ARTIFACT_CAP + 1, (maximum, maximum))
    changed = copy.deepcopy(files)
    changed["model.safetensors"]["size"] = True
    refusal("bool_is_not_base_size", changed, ARTIFACT_CAP, (maximum, maximum))
    changed = copy.deepcopy(files)
    del changed["model.safetensors"]
    refusal("missing_pinned_base_file", changed, ARTIFACT_CAP, (maximum, maximum))
    body_path = STUDY / "prepared_v3/source_at_freeze/cloud_program.py"
    body_raw = body_path.read_bytes()
    assert sha(body_raw) == "89293b187fb400f314b28f78cf4edec1c0e037830a20c555c9c717f63752243b"
    helper_raw = (ROOT / "resource_preflight.py").read_bytes()
    helper = helper_raw.decode()
    original = body_raw.decode()
    insertion = "        install_private(protocol,work,evidence,deadline)\n"
    assert original.count(insertion) == 1
    new_code = ("        resource_check=resource_file_preflight(payload['base_manifest']['files'],\n"
                "            protocol['artifact_cap_bytes'],resource.getrlimit(resource.RLIMIT_FSIZE),resource.RLIM_INFINITY)\n"
                "        save(evidence/'RESOURCE_PREFLIGHT.json',resource_check)\n"
                "        need(resource_check['eligible_for_file_sizes'],'Inherited file limit cannot admit exact pinned base files')\n")
    proposal = original.replace("def cloud_main(protocol,payload_b64,program_source):\n",
                                helper + "\n\ndef cloud_main(protocol,payload_b64,program_source):\n")
    proposal = proposal.replace(insertion, new_code + insertion)
    ast.parse(proposal)
    # The proposed source differs only by the checked helper and pre-install call.
    assert proposal.replace(helper + "\n\n", "", 1).replace(new_code, "", 1) == original
    (ROOT / "cloud_program.v4_PROPOSAL_NOT_FROZEN.py").write_text(proposal)
    diff = "".join(difflib.unified_diff(original.splitlines(True), proposal.splitlines(True),
                                       fromfile="frozen_v3/cloud_program.py", tofile="v4_proposal/cloud_program.py"))
    (ROOT / "V4_PREFLIGHT_ONLY_PROPOSAL.patch").write_text(diff)
    assert not any(name in sys.modules for name in ("torch", "numpy", "transformers", "laya"))
    result = {"schema": "hepta.laya.file-resource-preflight.qualification.v1", "passed": True,
              "cases_passed": len(cases), "cases": cases,
              "actual_base_manifest_source_sha256": sha(payload_raw),
              "frozen_v3_body_sha256": sha(body_raw), "helper_sha256": sha(helper_raw),
              "proposal_body_sha256": sha(proposal.encode()), "proposal_patch_sha256": sha(diff.encode()),
              "required_single_file_bytes": maximum, "artifact_cap_bytes": ARTIFACT_CAP,
              "model_forwards": 0, "cloud_calls": 0, "dependencies_installed": 0,
              "resource_limits_modified": False, "v3_modified": False,
              "qualified_router_profile_available": False, "ready_for_cloud_launch": False,
              "scope": "Input-size admission only; no loader/import/numeric/model qualification",
              "cpu_seconds": time.process_time() - c, "wall_seconds": time.perf_counter() - t}
    out.write_text(json.dumps(result, sort_keys=True, indent=2, allow_nan=False) + "\n")
    print(json.dumps({k: result[k] for k in ("passed", "cases_passed", "proposal_body_sha256", "ready_for_cloud_launch", "cpu_seconds", "wall_seconds")}))


if __name__ == "__main__":
    main()
