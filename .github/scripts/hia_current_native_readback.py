"""Read the exact original campaign archive without executing or replaying it."""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import struct
from pathlib import Path, PurePosixPath
import tarfile
import zipfile

ARTIFACT_ID = 15622842903
RUN_ID = 46913064167
SOURCE = "974aadd871a22395b14f33a3a5fd147aa2fab4f7"
NAME = "hia-current-native-" + SOURCE + "-1"
BYTES = 349108811
SHA256 = "fee18e2b78bbce713d5dfc99fa4d663c0803f9866615ce282891f99113c992b2"
SELECTED = {
    "campaign.json", "acceptance.command.json", "acceptance.stdout", "acceptance.stderr",
    "acceptance/report.json", "acceptance/public-default-and-false.command.json",
    "acceptance/public-default-and-false.stdout", "acceptance/public-default-and-false.stderr",
    "acceptance/default-distribution/result.json",
    "acceptance/default-distribution/omitted/work-0/cold.json",
    "acceptance/default-distribution/omitted/work-0/release/build.json",
    "acceptance/default-distribution/omitted/work-0/release/distribution.json",
    "lifecycle.command.json", "lifecycle/report.json", "lifecycle.stdout", "lifecycle.stderr",
}
REQUIRED = {"campaign.json", "acceptance/report.json", "acceptance.command.json"}


def require(value, reason):
    if not value:
        raise RuntimeError(reason)


def ordinary_name(name):
    require(type(name) is str and name and "\\" not in name and "\0" not in name,
            "invalid archive member name")
    if name.startswith("./"):
        name = name[2:]
    if name in ("", "."):
        return ""
    name = name.rstrip("/")
    require(not PurePosixPath(name).is_absolute()
            and all(part not in ("", ".", "..") for part in name.split("/")),
            "archive member escapes its own name")
    return name


def readback(archive, metadata, output):
    require(not output.exists(), "readback output must be fresh")
    output.mkdir(mode=0o700)
    diagnostic = output / "diagnostics"
    diagnostic.mkdir(mode=0o700)
    row = json.loads(metadata.read_bytes())
    require(row["id"] == ARTIFACT_ID and row["name"] == NAME
            and row["size_in_bytes"] == BYTES
            and row["workflow_run"]["id"] == RUN_ID
            and row["workflow_run"]["head_sha"] == SOURCE,
            "metadata names another original invocation")
    with archive.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    require(archive.stat().st_size == BYTES and actual == SHA256
            and row["digest"] == "sha256:" + SHA256,
            "original complete artifact bytes differ")
    report = {
        "schema": "hepta.runtime.current-native-original-readback.v1",
        "status": "READING", "original_run_id": RUN_ID, "original_artifact_id": ARTIFACT_ID,
        "original_source": SOURCE, "archive": {"bytes": BYTES, "sha256": actual},
        "original_failure_reclassified_as_pass": False, "consumer_replayed": False,
        "zip_crc_complete": False, "gzip_complete": False, "members": [],
        "selected": {}, "selected_absent": [], "diagnostic_only": True,
    }
    selected_bytes = 0
    extra_bytes = 0
    with zipfile.ZipFile(archive) as outer:
        infos = outer.infolist()
        names = [item.filename for item in infos]
        require(len(names) == len(set(names)), "duplicate original ZIP members")
        for name in names:
            ordinary_name(name)
        require(outer.testzip() is None, "original ZIP CRC failed")
        report["zip_crc_complete"] = True
        inner = [name for name in names if PurePosixPath(name).name == "current-native-evidence.tar.gz"]
        require(len(inner) == 1, "expected one complete native evidence tar")
        report["zip_members"] = [
            {"name": item.filename, "bytes": item.file_size, "crc32": format(item.CRC, "08x")}
            for item in infos
        ]
        observed = set()
        with outer.open(inner[0]) as compressed, gzip.GzipFile(fileobj=compressed) as decoded:
            with tarfile.open(fileobj=decoded, mode="r|") as tar:
                for member in tar:
                    name = ordinary_name(member.name)
                    require(name not in observed, "duplicate complete tar member")
                    observed.add(name)
                    item = {"name": name, "bytes": member.size,
                            "type": member.type.decode("ascii"), "mode": member.mode}
                    if member.isfile():
                        sha = hashlib.sha256()
                        count = 0
                        extra = (".native-cold" in name and (name.endswith((".json", ".stderr", ".receipt", ".journal", ".jsonl"))
                                 or PurePosixPath(name).name == "native-owner.stdout"))
                        capture_extra = extra and name not in SELECTED and member.size <= 4 << 20 and extra_bytes + member.size <= 16 << 20
                        capture = bytearray() if name in SELECTED or capture_extra else None
                        if capture is not None:
                            require(member.size <= 16 << 20 and selected_bytes + member.size <= 32 << 20,
                                    "selected diagnostic exceeds its readback bound")
                        stream = tar.extractfile(member)
                        require(stream is not None, "regular tar member has no complete stream")
                        with stream:
                            while block := stream.read(1 << 20):
                                count += len(block)
                                require(count <= member.size, "tar member grew while reading")
                                sha.update(block)
                                if capture is not None:
                                    capture.extend(block)
                        require(count == member.size, "tar member ended early")
                        item["sha256"] = sha.hexdigest()
                        if capture is not None:
                            target = diagnostic / name
                            target.parent.mkdir(parents=True, exist_ok=True)
                            target.write_bytes(capture)
                            selected_bytes += count
                            if capture_extra:
                                extra_bytes += count
                            report["selected"][name] = {"bytes": count, "sha256": item["sha256"]}
                    else:
                        require(name not in SELECTED, "selected report is not an ordinary file")
                        if member.issym() or member.islnk():
                            item["linkname"] = member.linkname
                    report["members"].append(item)
            while decoded.read(1 << 20):
                pass
        report["gzip_complete"] = True
    require(REQUIRED <= report["selected"].keys(), "original invocation omitted required reports")
    report["selected_absent"] = sorted(SELECTED - report["selected"].keys())
    report["status"] = "VERIFIED_ORIGINAL_ARCHIVE"
    report["member_count"] = len(report["members"])
    report["regular_payload_bytes"] = sum(item["bytes"] for item in report["members"] if "sha256" in item)
    report["selected_bytes"] = selected_bytes
    (output / "readback.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print("READBACK_ARCHIVE " + json.dumps(
        {key: value for key, value in report.items() if key not in ("members", "zip_members")},
        sort_keys=True), flush=True)
    phase_index = [item for item in report["members"]
                   if ".native-cold/cold/qualification/" in item["name"]
                   and item["name"].endswith((".hiaqj", ".hiaqar", "driver.receipt"))]
    print("ORIGINAL_PHASE_INDEX " + json.dumps(phase_index, sort_keys=True), flush=True)
    for name in sorted(report["selected"]):
        raw = (diagnostic / name).read_bytes()
        if raw[:8] == b"HIACOR01" and len(raw) >= 256:
            fields = struct.unpack_from("<32Q", raw)
            print("ORIGINAL_OWNER_RECEIPT " + name + " " + json.dumps({
                "status": fields[1], "child_exit": fields[9], "timed_out": fields[10],
                "work_limit": fields[6], "work_ns": fields[19] - fields[4],
                "cleanup_ns": fields[23] - fields[19], "cleanup_limit": fields[7],
                "complete_receipt": report["selected"][name]}, sort_keys=True), flush=True)
        elif raw[:8] == b"HIAQOK01" and len(raw) == 64:
            fields = struct.unpack_from("<4Q", raw)
            print("ORIGINAL_DRIVER_RECEIPT " + name + " " + json.dumps({
                "node_count": fields[1], "plan_bytes": fields[2], "journal_bytes": fields[3],
                "journal_sha256": raw[32:64].hex(), "complete_receipt": report["selected"][name]},
                sort_keys=True), flush=True)
        elif name.endswith(".json"):
            try:
                value = json.loads(raw)
                pending = [("$", value)]
                while pending:
                    pointer, node = pending.pop()
                    if isinstance(node, dict):
                        if (node.get("timed_out") is True or node.get("passed") is False
                                or node.get("status") in ("FAIL", "FAILED", "HOLD", "INCOMPLETE")
                                or node.get("exit_code") not in (None, 0) or node.get("error")):
                            keys = ("schema", "name", "label", "phase", "status", "passed", "timed_out",
                                    "exit_code", "timeout_seconds", "elapsed_ns", "duration_ns",
                                    "stdout", "stderr", "error", "failure")
                            detail = {key: node[key] for key in keys if key in node}
                            print("ORIGINAL_FAILURE_DETAIL " + name + " " + pointer + " "
                                  + json.dumps(detail, sort_keys=True)[:12000], flush=True)
                        pending.extend((pointer + "/" + str(key), item) for key, item in node.items()
                                       if isinstance(item, (dict, list)))
                    elif isinstance(node, list):
                        pending.extend((pointer + "/" + str(index), item) for index, item in enumerate(node)
                                       if isinstance(item, (dict, list)))
                compact = json.dumps(value, sort_keys=True)
                print("ORIGINAL_JSON " + name + " " + compact[:50000], flush=True)
                if len(compact) > 50000:
                    print("ORIGINAL_JSON_LOG_PREFIX " + name + " full exact bytes retained in diagnostic artifact", flush=True)
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                print("ORIGINAL_JSON_PARSE_ERROR " + name + " " + str(error), flush=True)
        elif name.endswith((".stdout", ".stderr", ".receipt", ".journal", ".jsonl")) and raw:
            print("ORIGINAL_STREAM_TAIL " + name + " " + raw[-24000:].decode("utf-8", errors="replace"), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    readback(args.archive, args.metadata, args.output)


if __name__ == "__main__":
    main()
