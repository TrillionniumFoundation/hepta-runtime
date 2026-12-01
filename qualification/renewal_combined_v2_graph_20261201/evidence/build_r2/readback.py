"""Read original CI bytes only: no executable, numeric or public-control calls."""
from pathlib import Path, PurePosixPath
import hashlib
import io
import json
import time
import zipfile

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parent / "qualification/renewal_combined_v2_graph_20261201"
CPU, WALL = time.process_time(), time.monotonic()


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def archive(raw):
    result = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as source:
        assert source.testzip() is None
        for info in source.infolist():
            name = info.filename
            assert name not in result and not info.is_dir()
            assert not name.startswith("/") and ".." not in PurePosixPath(name).parts
            assert info.file_size <= 4 << 20
            body = source.read(info)
            assert len(body) == info.file_size
            result[name] = body
    return result


raw_zip = (ROOT / "ARTIFACT.zip").read_bytes()
assert pin(raw_zip) == {"bytes": 791950, "sha256": "3a1093d9ad11d8eeacbce93ba07953c65aa2f4693d6b224efa9d57d2727d66f0"}
files = archive(raw_zip)
assert len(files) == 127
qualification = json.loads(files["QUALIFICATION.json"])
assert qualification["source_commit"] == "4b6729aff0df92e872e533523bef07d150ef654f"
assert qualification["complete"] is True and qualification["commands_cleanup_observed"] is True
assert qualification["public_owner_controls_completed"] == 2
assert qualification["original_inputs_opened"] == qualification["original_graph_calls"] == 0
assert qualification["hidden_or_head_calls"] == qualification["DP_calls"] == 0
assert set(files) == {"QUALIFICATION.json"} | set(qualification["file_inventory"])
for name, expected in qualification["file_inventory"].items():
    assert pin(files[name]) == expected, name
    assert (ROOT / "artifact" / name).read_bytes() == files[name], name
log = (ROOT / "JOB.log").read_bytes()
assert pin(log) == {"bytes": 62248, "sha256": "158ad5ea8d7f73f7c20e97ee0511ab32fa75546c6c9070b3e97bf1d12fce4a7d"}
records = [json.loads(line.split("COMBINED_V2_QUALIFICATION ", 1)[1]) for line in log.decode().splitlines() if "COMBINED_V2_QUALIFICATION " in line]
assert records == [qualification]
source_files = json.loads(files["SOURCE_FILES.json"])
assert len(source_files) == 31
for name, expected in source_files.items():
    assert pin(files["source/" + name]) == expected
    local = ROOT.parent / "compiled_base" / name
    if name.startswith("qualification/renewal_combined_v2_graph_20261201/"):
        local = SOURCE / name.removeprefix("qualification/renewal_combined_v2_graph_20261201/")
    assert local.read_bytes() == files["source/" + name], name
build = json.loads(files["BUILD.json"])
assert pin(files["BUILD.json"]) == qualification["build"]
assert build["source_commit"] == qualification["source_commit"]
assert build["source_files"] == json.loads((SOURCE / "BUILD_SOURCE_PINS.json").read_bytes())["source_files"]
assert len(build["source_files"]) == 18
assert build["native"] == qualification["native"] == pin(files["native"])
assert build["toolchain_record"] == pin(files["rustc.stdout"])
assert build["description"] == json.loads(files["description.stdout"])
assert build["description"] == json.loads((SOURCE / "STUDY_PROTOCOL.json").read_bytes())["binary_binding"]
controls = json.loads(files["public_controls/RESULT.json"])
assert controls == qualification["public_owner_control_results"]
assert controls["complete"] is True and controls["numerical_calls"] == 0
assert [c["name"] for c in controls["controls"]] == ["normal_whole_cost", "timeout_descendant"]
inner_records = []
for control in controls["controls"]:
    name = control["name"]
    assert control["passed"] is True and control["numerical_calls"] == 0
    prefix = "public_controls/" + name + "/owned/"
    inner_raw = files[prefix + "RESULTS.zip"]
    summary = json.loads(files[prefix + "SUMMARY.json"])
    assert pin(inner_raw) == summary["archive"] == control["archive"]
    inner = archive(inner_raw)
    assert pin(inner["ARTIFACT_MEMBERS.json"]) == summary["manifest"]
    manifest = json.loads(inner["ARTIFACT_MEMBERS.json"])["members"]
    assert manifest == summary["members"]
    assert set(inner) == set(manifest) | {"ARTIFACT_MEMBERS.json"}
    for member, expected in manifest.items():
        assert pin(inner[member]) == expected
        assert inner[member] == files[prefix + member]
    process = json.loads(inner["process/PROCESS_RESULT.json"])
    assert process == control["original_process_result"]
    assert process["child_reaped"] is True and process["cleanup_certain"] is True
    assert process["process_group_terminated"] is True and process["scientific_cost_complete"] is True
    if name == "normal_whole_cost":
        assert process["terminal"] == "SUCCEEDED" and control["external_exit"] == 0
        assert "attempt/RESULT.json" in inner and "attempt/public_native/PROCESS.json" in inner
    else:
        assert process["terminal"] == "TIMED_OUT" and control["external_exit"] == 1
        assert "attempt/RESULT.json" not in inner and "attempt/PREFIX.json" in inner
        assert len(process["orphan_receipts"]) == 1
    inner_records.append({"name": name, "members": len(inner), "archive": pin(inner_raw), "all_crc_sha_and_outer_bytes_equal": True})
result = {
    "schema": "hepta.combined-v2.official-artifact-readback.v1",
    "source_commit": qualification["source_commit"],
    "run": 46555302505, "job": 142328730629, "artifact_id": 15443292000,
    "log": pin(log), "archive": pin(raw_zip), "members": len(files),
    "qualification": pin(files["QUALIFICATION.json"]), "build": pin(files["BUILD.json"]),
    "native": pin(files["native"]), "sources": len(source_files), "compiled_sources": 18,
    "full_all_members_crc_sha_and_local_bytes_equal": True,
    "complete_log_qualification_exactly_equal": True,
    "nested_control_archives": inner_records,
    "controls_passed": 2, "old_controls_replayed": False,
    "original_graphs": 0, "model_calls": 0, "DP_calls": 0,
    "readback_cpu_seconds_before_receipt": time.process_time() - CPU,
    "readback_wall_seconds_before_receipt": time.monotonic() - WALL,
    "qualification_driver_cpu": qualification["driver_cpu_seconds"],
    "qualification_waited_children_cpu_inclusive": qualification["all_waited_child_cpu_seconds_prefix"],
    "qualification_wall_before_final": qualification["wall_seconds_before_final"],
    "qualification_scope": qualification["cost_scope"],
    "new_original_five_graph_parity_qualified": False,
}
target = ROOT / "READBACK.json"
with target.open("x") as stream:
    stream.write(json.dumps(result, sort_keys=True, indent=2) + "\n")
print(json.dumps(result, sort_keys=True))
