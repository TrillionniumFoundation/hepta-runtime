"""Read only complete current transport receipts; execute no archived source."""
from pathlib import Path
import hashlib
import json
import os
import time
import zipfile

ROOT = Path(__file__).absolute().parent


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def need(value, message):
    if not value:
        raise ValueError(message)


def main():
    started = time.monotonic()
    manifest_raw = (ROOT / "original-manifest.json").read_bytes()
    need(pin(manifest_raw)["sha256"] == "e6abed85a4733bd848229340855f47bec2e2d28937595547bc01a23bd06f1df8", "complete original manifest")
    manifest = json.loads(manifest_raw)
    original = {row["key"]: row for row in manifest["artifacts"]}
    need(len(original) == 17, "complete original artifact domain")
    api_raw = (ROOT / "new-artifacts-api.json").read_bytes()
    api = json.loads(api_raw)
    need(api["total_count"] == len(api["artifacts"]) == 35, "complete observed new artifact list")
    actual = {row["id"]: row for row in api["artifacts"]}
    need(len(actual) == 35, "unique official artifact IDs")
    readback_raw = (ROOT / "transport17-readback.json").read_bytes()
    readback = json.loads(readback_raw)
    need(readback["status"] == "ALL17_OFFICIAL_ZIPS_AND_ALL_MEMBERS_READ" and readback["run"] == 47315807199,
         "complete prior independent readback")
    results = []
    seen = set()
    for retained in readback["artifacts"]:
        outer = retained["artifact"]
        archive = Path(retained["zip_path"])
        need(archive.parent == ROOT / "transport-evidence", "exact local data namespace")
        raw = archive.read_bytes()
        need(len(raw) == outer["bytes"] and hashlib.sha256(raw).hexdigest() == outer["sha256"], "whole official metadata ZIP")
        meta = actual[outer["id"]]
        need(meta["name"] == outer["name"] and meta["size_in_bytes"] == len(raw)
             and meta["digest"] == "sha256:" + outer["sha256"] and meta["expired"] is False,
             "official retained evidence identity")
        with zipfile.ZipFile(archive) as zip_file:
            names = zip_file.namelist()
            expected_names = {"original-artifact.json.stderr", "original-run.json", "original-artifact.json",
                              "original-run.json.stderr", "original.zip.stderr", "report.json", "upload-binding.json"}
            need(len(names) == len(set(names)) == 7 and set(names) == expected_names, "whole seven-member evidence namespace")
            members = {name: zip_file.read(name) for name in names}
        recorded = {row["name"]: row for row in retained["all_members"]}
        need(all(recorded[name]["bytes"] == len(raw) and recorded[name]["sha256"] == hashlib.sha256(raw).hexdigest()
                 for name, raw in members.items()), "all actual metadata bytes match earlier complete read")
        report = json.loads(members["report.json"])
        key = report["original"]["key"]
        need(key not in seen and key in original, "one exact original transport per key")
        seen.add(key)
        want = original[key]
        need(report["original"] == want, "complete fixed original input identity")
        need(report["schema"] == "hepta.runtime.r8-original-payload-transport.v1"
             and report["status"] == "COMPLETE_ORIGINAL_PAYLOAD_TRANSPORT" and report["error"] is None,
             "original transport success receipt")
        need(report["original_run"] == 47239181793 and report["original_attempt"] == 1
             and report["original_api_conclusion"] == "cancelled" and report["new_run"] == "47315807199"
             and report["new_attempt"] == "1" and report["native_qualification_inherited"] is False
             and report["original_native_result_reclassified"] is False and report["artifact_code_executed"] is False,
             "old cancelled domain and new data-only transport must remain distinct")
        need(report["transport_wall_seconds"] == 300 and report["cleanup_seconds"] == 3
             and type(report["elapsed_ns"]) is int and 0 <= report["elapsed_ns"] < 300_000_000_000,
             "original transport budget")
        need(report["manifest"] == {k: pin(manifest_raw)[k] for k in ("bytes", "sha256")}
             and report["original_zip"] == {k: want[k] for k in ("bytes", "sha256")}, "whole input pins")
        old_run = json.loads(members["original-run.json"])
        old_artifact = json.loads(members["original-artifact.json"])
        need(old_run["id"] == 47239181793 and old_run["run_attempt"] == 1
             and old_run["head_sha"] == manifest["runtime_source"] and old_run["conclusion"] == "cancelled",
             "actual original run API")
        need(old_artifact["id"] == want["id"] and old_artifact["name"] == want["name"]
             and old_artifact["size_in_bytes"] == want["bytes"] and old_artifact["digest"] == "sha256:" + want["sha256"],
             "actual original artifact API")
        commands = report["commands"]
        need(len(commands) == 3 and len({row["pid"] for row in commands}) == 3, "three actual owned network children")
        for command, output_name, suffix in zip(commands, ("original-run.json", "original-artifact.json", None),
                ("actions/runs/47239181793", "actions/artifacts/" + str(want["id"]), "actions/artifacts/" + str(want["id"]) + "/zip")):
            need(command["argv"] == ["gh", "api", "repos/TrillionniumFoundation/hepta-runtime/" + suffix]
                 and command["returncode"] == 0 and command["reaped"] is True and command["cleanup_limit_seconds"] == 3,
                 "original exact network argv and actual reap")
            expected_output = pin(members[output_name]) if output_name else want
            need(command["stdout"] == {k: expected_output[k] for k in ("bytes", "sha256")}, "whole raw network output pin")
        inventory = report["inventory"]
        need(len({row["name"] for row in inventory}) == len(inventory), "unique entire original payload inventory")
        names = {row["name"] for row in inventory}
        directories = {""} | {str(parent) for name in names for parent in Path(name).parents if str(parent) != "."}
        need(report["readback"] == {"bytes": sum(row["bytes"] for row in inventory), "directories": len(directories),
                                   "files": len(inventory), "independent_complete_leaf_sha_and_exact_namespace": True},
             "complete physical readback cardinality and byte accounting")
        binding = json.loads(members["upload-binding.json"])
        new_payload = actual[int(binding["new_artifact_id"])]
        need(binding["schema"] == "hepta.r8.original-artifact-retransport.v1" and binding["original_run"] == 47239181793
             and binding["original_invocation"] == "47239181793-1" and binding["original_api_conclusion"] == "cancelled"
             and binding["new_run"] == "47315807199" and binding["name"] == want["name"]
             and binding["native_qualified_by_transport"] is False and binding["original_result_reclassified"] is False,
             "new upload must not relabel original native results")
        need(new_payload["name"] == want["name"] and new_payload["digest"] == "sha256:" + binding["new_artifact_digest"]
             and new_payload["workflow_run"]["id"] == 47315807199
             and new_payload["workflow_run"]["head_sha"] == "a02ac3c02af21e49dd51cbb7d577b70fd86a5c38",
             "actual new official payload upload identity")
        results.append({"key": key, "original": want, "evidence_artifact": outer, "original_report": pin(members["report.json"]),
                        "new_payload_artifact": {k: new_payload[k] for k in ("id", "name", "size_in_bytes", "digest")},
                        "full_physical_readback": report["readback"], "actual_elapsed_ns": report["elapsed_ns"],
                        "all_three_network_children_reaped": True, "old_cancelled_unchanged": True})
    need(seen == set(original), "all17 transports must be represented")
    need(time.monotonic() - started < 60, "metadata-only readback deadline")
    result = {"schema": "hepta.runtime.original900.transport17.raw-receipt-consistency.v1", "status": "ALL17_EXACT_RECEIPTS_PASS",
              "run": 47315807199, "budget_seconds": 60, "elapsed_seconds_before_save": time.monotonic() - started,
              "original_manifest": pin(manifest_raw), "new_api": pin(api_raw), "prior_readback": pin(readback_raw),
              "artifacts": results, "original900_qualified": False, "native_qualified_by_transport": False}
    raw = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
    with (ROOT / "transport17-consistency.json").open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    need(time.monotonic() - started < 60, "metadata-only durable result was late")
    print(json.dumps({"status": result["status"], "artifacts": len(results), "result": pin(raw),
                      "elapsed_seconds": time.monotonic() - started}, sort_keys=True), flush=True)
    need(time.monotonic() - started < 60, "metadata-only final flush was late")


if __name__ == "__main__":
    main()
