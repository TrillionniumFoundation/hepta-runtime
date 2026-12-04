#!/usr/bin/env python3
"""Verify every archived byte and the one original 402-case execution."""
import argparse
import hashlib
import io
import json
import lzma
from pathlib import Path, PurePosixPath
import tarfile
import xml.etree.ElementTree as ET

def sha(data):
    return hashlib.sha256(data).hexdigest()

def need(value, reason):
    if not value:
        raise ValueError(reason)

def verify(root):
    index_raw = (root / "INDEX.json").read_bytes()
    need(sha(index_raw) == "b8c07e702df875d9950cedf19b724cf22c3da082d2ef25f7d03ad3b91b74fd97",
         "index authority differs")
    index = json.loads(index_raw)
    archive_report_raw = (root / "ARCHIVE-REPORT.json").read_bytes()
    need(sha(archive_report_raw) == "69319deb8fe908d8175b6f1cfea97b9f9f61ddefa189ad126c665248f52dd64a",
         "original archive report differs")
    report = json.loads(archive_report_raw)
    parts = []
    offset = 0
    for chunk in report["chunks"]:
        need(chunk["offset"] == offset, "chunk gap or reordering")
        raw = (root / chunk["name"]).read_bytes()
        need(len(raw) == chunk["bytes"] and sha(raw) == chunk["sha256"], "chunk bytes differ")
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        need(blob == chunk["git_blob"], "chunk Git blob differs")
        parts.append(raw)
        offset += len(raw)
    compressed = b"".join(parts)
    need(offset == 562356 and sha(compressed) ==
         "e0ed53a7e16e71155274bd919310acfc1434ac9cff8c2e19734cc47456d42a80",
         "complete original archive differs")
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=512 << 20)
    data = decoder.decompress(compressed, max_length=300 << 20)
    need(decoder.eof and not decoder.unused_data, "incomplete or appended XZ stream")
    rows = index["members"]
    files = {}
    seen = []
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for member in archive:
            need(len(seen) < len(rows), "extra archive member")
            row = rows[len(seen)]
            path = PurePosixPath(member.name)
            need(not path.is_absolute() and ".." not in path.parts, "unsafe archive path")
            need(member.name == row["path"] and member.name not in seen, "member order or identity differs")
            need((member.mode, member.uid, member.gid) ==
                 (row["mode"], row["uid"], row["gid"]), "member permissions differ")
            sec, ns = divmod(row["mtime_ns"], 1_000_000_000)
            need(member.pax_headers.get("mtime") == f"{sec}.{ns:09d}", "original timestamp differs")
            if row["kind"] == "directory":
                need(member.isdir() and member.size == 0, "directory kind differs")
            else:
                need(member.isreg() and member.size == row["bytes"], "file kind or size differs")
                stream = archive.extractfile(member)
                need(stream is not None, "missing file bytes")
                raw = stream.read()
                need(len(raw) == row["bytes"] and sha(raw) == row["sha256"], "file bytes differ")
                files[member.name] = raw
            seen.append(member.name)
    need(len(seen) == 156 and len(files) == 124, "complete archived set differs")
    need(sum(map(len, files.values())) == 16655426, "logical archived bytes differ")
    gate_path = "stage7d-original-402-project-gate-v1/"
    raw = files[gate_path + "REPORT.json"]
    need(raw == (root / "complete-gate-REPORT.json").read_bytes() and
         sha(raw) == "6b02876d2cb9de8489360ff060307f04439486c6988671c18672e0d3f412ad1e",
         "original complete-gate report differs")
    gate = json.loads(raw)
    need(gate["status"] ==
         "PASS_ORIGINAL_402_PROJECT_GATE_WITH_EXPLICIT_EXEC_HTTP_ONLY_AND_LOCAL_GIT_FIXTURES",
         "the original gate did not pass")
    need(gate["product_model_requests"] == 0 and gate["product_input_count_requests"] == 0,
         "unexpected model or count request")
    need((gate["original_gate_seconds"], gate["cleanup_seconds"],
          gate["original_test_seconds"], gate["original_test_retry_count"], gate["test_threads"]) ==
         (1800, 3, 60, 1, 8), "original execution budget changed")
    need(gate["retry_lines"] == [], "new execution was not retry-free")
    for name in ("source", "auxiliary"):
        need(files[gate_path + name + "-before.json"] ==
             files[gate_path + name + "-after.json"], "registered inputs changed")
    need(gate["compiled_images_before_after_bytes_equal"], "complete ELF bytes changed")
    receipt = gate["test_receipt"]
    need(receipt["returncode"] == 0 and receipt["termination_confirmed"] and
         receipt["owned_descendants"]["complete"] and
         receipt["owned_descendants"]["remaining_pids"] == [], "owned process did not complete")
    for name, pin in receipt["files"].items():
        raw_stream = files[gate_path + "original-tests/" + name]
        need(len(raw_stream) == pin["bytes"] and sha(raw_stream) == pin["sha256"],
             "original test output differs")
    xml_raw = files[gate_path + "complete-project-junit.xml"]
    pin = gate["managed_junit_after"]
    need(len(xml_raw) == pin["bytes"] and sha(xml_raw) == pin["sha256"],
         "original JUnit differs")
    need(b"<!DOCTYPE" not in xml_raw and b"<!ENTITY" not in xml_raw, "unexpected XML declaration")
    xml = ET.fromstring(xml_raw)
    cases = xml.findall(".//testcase")
    need(len(cases) == 402 and not xml.findall(".//failure") and
         not xml.findall(".//error") and not xml.findall(".//skipped"), "original cases did not all pass")
    need(xml.attrib["uuid"] == "935b0371-f157-480b-b8ad-4cecc088c747", "original run identity differs")
    observed = [{"classname": case.attrib["classname"], "name": case.attrib["name"],
                 "time": case.attrib["time"]} for case in cases]
    need(observed == pin["complete_case_inventory"], "complete case inventory changed")
    need(len({(case["classname"], case["name"]) for case in observed}) == 402, "duplicate case")
    return {
        "schema": "hepta.runtime.codex-exec-http-only-independent-evidence-reader.v1",
        "status": "PASS",
        "archive_sha256": sha(compressed),
        "members": len(seen),
        "files": len(files),
        "logical_file_bytes": sum(map(len, files.values())),
        "tests": 402,
        "passed": 402,
        "skipped": 0,
        "run_uuid": xml.attrib["uuid"],
        "new_test_calls": 0,
        "model_requests": 0,
        "input_count_requests": 0,
        "large_elf_bytes_in_archive": False,
        "large_elf_full_hash_receipts_retained": True,
    }

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    print(json.dumps(verify(args.directory), sort_keys=True))
