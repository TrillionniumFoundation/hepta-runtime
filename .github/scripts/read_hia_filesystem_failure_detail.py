"""Read the fixed 42-MB observer artifact and retain exact failure-stage details.

No product command, compiler, original test, or native image is executed.
"""
from __future__ import annotations
import argparse
import base64
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import time
import zipfile

ARTIFACT = 15690486272
RUN = 47045226534
HEAD = "1cc8226b90b60599c6440677a4c98e96e9b21b05"
EXPECTED = {"bytes": 42222547, "sha256": "20845e587616b9c049f0e196b2eb49131ba758f41599c29eef4050e7fa14a98d"}
REPORT = {"bytes": 42345, "sha256": "50a507acd830a77e49ee73dd3ab135c864fe9260a9c42b8514d3a9958fd6453a"}
OBSERVER = {"bytes": 51406, "sha256": "1df3f15e71d7d5289b16ed4c924eb2fdfdcad0f2884d67d6e9bf81f64a079674",
            "git_blob": "57c889e6cd9b1980248c48ba1d3d93e0a1c727b7"}
WANTED = ("filesystem-public/original-controls-plan.json",
          "filesystem-public/original-controls/REFUSALS.json",
          "filesystem-public/original-controls/relocation-1/PROCESS.json")

def need(value, reason):
    if not value:
        raise ValueError(reason)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    need(os.environ["GITHUB_REPOSITORY"] == "TrillionniumFoundation/hepta-runtime",
         "unexpected observer repository")
    need(__import__("sys").flags.isolated == 1 and __import__("sys").dont_write_bytecode,
         "isolated no-bytecode reader required")
    here = Path(__file__).absolute().parent
    spec = importlib.util.spec_from_file_location("filesystem_observer", here / "read_hia_filesystem_failure_artifact.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.exact_source(here / "read_hia_filesystem_failure_artifact.py", OBSERVER)
    reader = module.load_original()
    reader.ARTIFACT_ID, reader.ARTIFACT_SIZE, reader.ARTIFACT_SHA256 = ARTIFACT, EXPECTED["bytes"], EXPECTED["sha256"]
    reader.fresh_directory(a.output)
    started = time.monotonic()
    own = reader.pin_file(Path(__file__).absolute())
    report = {"schema": "hepta.runtime.filesystem-failure-detail-readback.v1",
              "status": "HOLD", "artifact": EXPECTED, "artifact_id": ARTIFACT,
              "producer_run": RUN, "producer_head": HEAD,
              "original_qualification_rerun": False, "original_180_second_failure_reclassified": False,
              "native_or_rust_executed": False, "production_activated": False}
    def expired(_signum, _frame):
        raise TimeoutError("detail observation exceeded 300 seconds")
    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, 300)
    try:
        api = reader.api_json(f"/actions/artifacts/{ARTIFACT}", os.environ["GITHUB_TOKEN"])
        need(api.get("id") == ARTIFACT and api.get("size_in_bytes") == EXPECTED["bytes"]
             and api.get("digest") == "sha256:" + EXPECTED["sha256"]
             and api.get("expired") is False
             and api.get("workflow_run", {}).get("id") == RUN
             and api.get("workflow_run", {}).get("head_sha") == HEAD,
             "fixed observer artifact API binding differs")
        archive_path = a.output / "original-observer.zip"
        need(reader.download_archive(archive_path, os.environ["GITHUB_TOKEN"]) == EXPECTED,
             "fixed observer artifact download differs")
        rows, selected, logical = [], {}, 0
        with reader.pinned_file(archive_path, EXPECTED, "fixed observer ZIP") as fd, zipfile.ZipFile(fd) as archive:
            names = set()
            for member in archive.infolist():
                name = reader.safe_member(member)
                need(name not in names, "duplicate observer ZIP member")
                names.add(name)
                digest, size, keep = hashlib.sha256(), 0, (
                    name.endswith("/filesystem-failure-readback.json")
                    or name.endswith("/tar-members.jsonl.gz")
                    or "/tar-selected/" in name
                    or name.endswith("original-reader-controls.log")
                    or name.endswith("complete-failure-controls.log"))
                parts = []
                with archive.open(member) as stream:
                    for chunk in iter(lambda: stream.read(1 << 20), b""):
                        size += len(chunk)
                        logical += len(chunk)
                        need(logical <= 512 << 20, "observer ZIP logical bound exceeded")
                        digest.update(chunk)
                        if keep:
                            need(size <= 64 << 20, "selected observer member exceeds bound")
                            parts.append(chunk)
                need(size == member.file_size, "observer member length differs")
                rows.append({"member": name, "bytes": size, "sha256": digest.hexdigest(),
                             "crc32": member.CRC, "directory": member.is_dir()})
                if keep:
                    selected[name] = b"".join(parts)
        def select(relative):
            suffix = "reports/" + relative
            matches = [data for name, data in selected.items()
                       if name == suffix or name.endswith("/" + suffix)]
            need(len(matches) == 1, "selected complete observer report missing or ambiguous: " + relative)
            return matches[0]
        actual_raw = select("filesystem-failure-readback.json")
        need(pin(actual_raw) == REPORT, "complete original observer outcome differs")
        actual = reader.strict_json(actual_raw)
        need(actual["status"] == "COMPLETE_FAILURE_CUSTODY"
             and actual["observer_source"]["head"] == HEAD
             and actual["original_run"] == 47030073133
             and actual["original_job"] == 144010113543
             and actual["original_failure_reclassified"] is False,
             "original complete custody scope differs")
        tar = actual["unix_readback"]["readback"]
        exported = {}
        for item in tar["selected_reports"]:
            encoded = select(item["path"])
            need(pin(encoded) == item["retained"] == item["whole_encoded_output"]
                 and item["complete"] is True, "complete selected encoded report differs")
            raw = gzip.decompress(encoded)
            need(pin(raw) == item["raw"], "complete selected decoded report differs")
            if item["member"] in WANTED:
                reader.strict_json(raw)
                exported[item["member"]] = {**pin(raw), "base64": base64.b64encode(raw).decode("ascii")}
        need(set(exported) == set(WANTED), "original stage detail set incomplete")
        inventory = tar["member_inventory"]
        compressed = select(inventory["path"])
        need(pin(compressed) == inventory["retained"], "complete member inventory transport differs")
        digest, size, count, stage_rows = hashlib.sha256(), 0, 0, []
        bundle_digest = hashlib.sha256()
        bundle = {"members": 0, "regular_files": 0, "regular_bytes": 0, "directories": 0,
                  "special_members": [], "admission_sources": [], "mapping": None}
        bundle_prefix = "filesystem-public/original-controls/relocated-two/"
        with gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb") as stream:
            for line in stream:
                digest.update(line)
                size += len(line)
                count += 1
                need(size <= 128 << 20 and len(line) <= 1 << 20, "inventory logical bound exceeded")
                item = reader.strict_json(line)
                name = item["member"]
                if name.startswith(bundle_prefix):
                    bundle_digest.update(line)
                    bundle["members"] += 1
                    bundle["regular_files"] += int(item["regular"])
                    bundle["regular_bytes"] += item["size"] if item["regular"] else 0
                    bundle["directories"] += int(item["directory"])
                    if not item["regular"] and not item["directory"]:
                        bundle["special_members"].append(item)
                    relative = name[len(bundle_prefix):]
                    if relative.startswith("admission/") and relative.endswith(".py"):
                        bundle["admission_sources"].append(item)
                    if relative == "mapping.json":
                        bundle["mapping"] = item
                if name.startswith("filesystem-public/original-controls/relocation-") or (
                        name.startswith("filesystem-public/original-controls/")
                        and name.rsplit("/", 1)[-1] in ("RESULT.json", "REFUSALS.json")):
                    stage_rows.append(item)
        need({"bytes": size, "sha256": digest.hexdigest()} == inventory["raw"]
             and count == inventory["rows"] == 110289, "full original member inventory differs")
        bundle["complete_inventory_jsonl_sha256"] = bundle_digest.hexdigest()
        need(bundle["members"] > 0 and bundle["mapping"] is not None,
             "complete original relocated-two inventory is missing")
        need(reader.pin_file(Path(__file__).absolute()) == own, "detail source changed")
        module.exact_source(here / "read_hia_filesystem_failure_artifact.py", OBSERVER)
        report.update(status="COMPLETE_DETAIL_READBACK", all_zip_members=rows,
                      zip_logical_bytes=logical, all_zip_crc_sha256_verified=True,
                      original_observer_report=REPORT, decoded_inventory=inventory["raw"],
                      full_tar_inventory_rows=count, original_stage_members=stage_rows,
                      original_relocated_two_inventory=bundle,
                      exact_original_reports=exported, self_source=own)
    except BaseException as error:
        report["error"] = {"type": type(error).__name__,
                           "reason": str(error) if isinstance(error, ValueError) else "complete detail read failed"}
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    report["elapsed_seconds"] = time.monotonic() - started
    result = module.durable_new(a.output / "detail-readback.json", report)
    for name, item in report.get("exact_original_reports", {}).items():
        raw = base64.b64decode(item["base64"], validate=True)
        module.durable_new(a.output / (name.rsplit("/", 2)[-2].replace(".", "_") + "-source-pin.json"),
                           {"path": name, "bytes": item["bytes"], "sha256": item["sha256"]})
    packet = json.dumps(report, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode()
    need(len(packet) < 512 << 10, "complete detail packet exceeds original tool response budget")
    print("HIA_FILESYSTEM_FAILURE_DETAIL_PACKET " + base64.b64encode(packet).decode("ascii"))
    print(json.dumps({"status": report["status"], "result": result}, sort_keys=True))
    return 0 if report["status"] == "COMPLETE_DETAIL_READBACK" else 1

if __name__ == "__main__":
    raise SystemExit(main())
