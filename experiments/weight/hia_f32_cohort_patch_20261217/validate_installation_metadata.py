"""Function-level installation checks; never launches owner or native code."""
import copy
import hashlib
import json
import os
from pathlib import Path
import sys


def canonical(x):
    return (json.dumps(x, sort_keys=True, separators=(",", ":")) + "\n").encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def main():
    root = Path(__file__).resolve().parent
    package = root / "campaign-install-v1"
    expected = "1ae975786e91b0efaa21c701f1ee7e39515e4c73100cae2ed1cfc9e9637e4929"
    assert sha((package / "weight_runtime/cohort_campaign.py").read_bytes()) == expected
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(package))
    from weight_runtime.cohort_campaign import CohortCampaign, HandoffError
    out = Path("/tmp/wsp77_hia_metadata_validation_v1")
    out.mkdir(mode=0o700, exist_ok=False)
    os.umask(0o077)
    def put(name, raw):
        path = out / name
        path.write_bytes(raw)
        path.chmod(0o600)
        return path
    binary = put("never-executed-owner.fixture", b"Opaque metadata fixture; never executed.\n")
    config = put("config.json", canonical({"state_dir": str(out / "never-created-state")}))
    primary = root / "kernel-run-v1/f32_patch_batch.so"
    alternative = root / "kernel-run-v1/f32_patch_batch_alternate.so"
    profile = root / "kernel-run-v1/f32_patch_batch.profile.json"
    owner = {"binary": str(binary), "binary_sha256": sha(binary.read_bytes()),
             "config": str(config), "config_sha256": sha(config.read_bytes())}
    hia = {"schema": "hepta.weight.hia-f32-owner-installation.v1", "profile": str(profile),
           "profile_sha256": sha(profile.read_bytes()), "artifact": str(primary),
           "artifact_sha256": sha(primary.read_bytes())}
    protocol = {"schema": "hepta.hia.f32.installation-metadata-only.v1",
                "adapter_sha256": expected, "test_source_sha256": sha(Path(__file__).read_bytes()),
                "owner_fixture_is_executable": False, "owner_calls_allowed": 0,
                "native_kernel_calls_allowed": 0, "campaign_or_alpha_slots_allowed": 0,
                "scientific_entropy_allowed": 0,
                "cases": ["legacy-fixed-argv", "hia-fixed-argv", "outer-argv-rejected", "inner-argv-rejected",
                          "owner-pin", "profile-pin", "artifact-pin", "cross-kernel-binding",
                          "in-memory-profile-binding", "on-disk-profile-binding"]}
    put("PROTOCOL_FROZEN.json", canonical(protocol))
    cases = []
    def instance(label, value):
        p = put(label + ".json", canonical({"owner": value}))
        obj = CohortCampaign.__new__(CohortCampaign)
        obj.profile_path = p
        obj.profile_sha = sha(p.read_bytes())
        obj.profile = json.loads(p.read_bytes())
        return obj
    legacy = instance("legacy", owner)
    assert legacy._verify_owner() == [str(binary), str(config)]
    cases.append({"case": "legacy-fixed-argv", "passed": True})
    installed = dict(owner, hia_patch=hia)
    obj = instance("hia", installed)
    expected_argv = [str(binary), str(config), str(profile), hia["profile_sha256"], str(primary)]
    assert obj._verify_owner() == expected_argv
    cases.append({"case": "hia-fixed-argv", "passed": True})
    variants = [
        ("outer-argv-rejected", lambda x: x.update(argv=["unaccepted"]), "OWNER_INSTALLATION_FIELDS"),
        ("inner-argv-rejected", lambda x: x["hia_patch"].update(argv=["unaccepted"]), "HIA_OWNER_INSTALLATION_FIELDS"),
        ("owner-pin", lambda x: x.update(binary_sha256="0" * 64), "INSTALLATION_CHANGED"),
        ("profile-pin", lambda x: x["hia_patch"].update(profile_sha256="0" * 64), "INSTALLATION_CHANGED"),
        ("artifact-pin", lambda x: x["hia_patch"].update(artifact_sha256="0" * 64), "INSTALLATION_CHANGED"),
        ("cross-kernel-binding", lambda x: x["hia_patch"].update(artifact=str(alternative), artifact_sha256=sha(alternative.read_bytes())), "HIA_OWNER_ARTIFACT_BINDING")]
    for label, change, expected_error in variants:
        value = copy.deepcopy(installed)
        change(value)
        bad = instance(label, value)
        try:
            bad._verify_owner()
        except HandoffError as error:
            assert str(error) == expected_error
            cases.append({"case": label, "passed": True, "error": str(error)})
        else:
            raise AssertionError(label)
    obj.profile["owner"]["hia_patch"]["artifact_sha256"] = "0" * 64
    try:
        obj._verify_owner()
    except HandoffError as error:
        assert str(error) == "PROFILE_IN_MEMORY_CHANGED"
        cases.append({"case": "in-memory-profile-binding", "passed": True, "error": str(error)})
    else:
        raise AssertionError("in-memory mutation")
    obj = instance("on-disk", installed)
    obj.profile_path.write_bytes(canonical({"owner": dict(installed, arbitrary="changed")}))
    try:
        obj._verify_owner()
    except HandoffError as error:
        assert str(error) == "INSTALLATION_CHANGED"
        cases.append({"case": "on-disk-profile-binding", "passed": True, "error": str(error)})
    else:
        raise AssertionError("on-disk mutation")
    assert len(cases) == 10 and not (out / "never-created-state").exists()
    result = {"schema": "hepta.hia.f32.installation-metadata-result.v1", "passed": True,
              "protocol_sha256": sha((out / "PROTOCOL_FROZEN.json").read_bytes()),
              "adapter_sha256": expected, "test_source_sha256": protocol["test_source_sha256"],
              "cases": cases, "owner_calls": 0, "native_kernel_calls": 0,
              "campaign_slots": 0, "scientific_entropy": 0,
              "scope": "Direct _verify_owner function checks with an explicitly non-executable owner fixture; no constructor, native owner, Campaign, gate or model execution."}
    put("RESULT.json", canonical(result))
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
