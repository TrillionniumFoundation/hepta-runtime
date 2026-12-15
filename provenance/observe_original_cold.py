"""Read-only inspection of the original postmerge 70ff cold-timeout artifact.
No product/native/Worker code or subprocess is imported, started or replayed.
"""
from __future__ import annotations
import base64
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import time
import urllib.parse
import urllib.request
import zipfile

ARTIFACT = 16822537203
SIZE = 66637240
SHA256 = "a133e15c705d943a155021f65c7233947ae232d828319fafdb8bca43126de034"
REPOSITORY = "TrillionniumFoundation/hepta-runtime"
RUNTIME = "70ff5927b1605cef632ea5c15c2bd6847a2d4886"
HEPTA = "dafd797f12c3175241d5977166a243db51b2cea7"
LIMIT = 180
CHUNK = 4096

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

class ArtifactRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(newurl)
        if target.scheme != "https" or target.username or target.password:
            raise ValueError("artifact redirect scheme")
        result = super().redirect_request(req, fp, code, msg, headers, newurl)
        if target.hostname != "api.github.com":
            result.remove_header("Authorization")
            result.unredirected_hdrs.pop("Authorization", None)
        return result

def selected(name):
    leaf = PurePosixPath(name).name
    if name.endswith("/"):
        return False
    if "phase-runs/explicit-traps-" in name:
        return leaf.endswith((".json", ".stdout.log", ".stderr.log"))
    if re.fullmatch(r"phase-.*\.process\.json", leaf):
        return True
    if re.fullmatch(r"phase-(keyword-modified|explicit-traps-(original|modified))(\.request)?\.json", leaf):
        return True
    if leaf == "phase-index.json":
        return True
    if re.fullmatch(r"(B[0-3]|M[1-3])\.receipt\.json", leaf):
        return True
    if leaf in {"hia-common-cold.json", "owner.json", "process-owner.json",
                "qualification.owner.json", "stage-outcomes.json", "integration.json",
                "hia-common-integration.json", "hia-common-stage.json"}:
        return True
    return "hia-common-stage/" in name and leaf.endswith((".json", ".log"))

def write_original(output, name, raw):
    target = output / "original" / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw)
    identity = {"path": name, **pin(raw)}
    print("HIA_COLD_ORIGINAL_BEGIN " + json.dumps(identity, sort_keys=True, separators=(",", ":")), flush=True)
    for index, offset in enumerate(range(0, len(raw), CHUNK)):
        piece = raw[offset:offset + CHUNK]
        row = {"path": name, "index": index, "offset": offset, "bytes": len(piece),
               "sha256": hashlib.sha256(piece).hexdigest(),
               "data_base64": base64.b64encode(piece).decode("ascii")}
        print("HIA_COLD_ORIGINAL_CHUNK " + json.dumps(row, sort_keys=True, separators=(",", ":")), flush=True)
    print("HIA_COLD_ORIGINAL_END " + json.dumps(identity, sort_keys=True, separators=(",", ":")), flush=True)
    return identity

def main():
    started = time.monotonic()
    observer = Path(__file__).read_bytes()
    if hashlib.sha256(observer).hexdigest() != os.environ["OBSERVER_SHA256"]:
        raise ValueError("observer source identity")
    output = Path(os.environ["RUNNER_TEMP"]) / "runtime70ff-original-cold-readback"
    output.mkdir(mode=0o700, exist_ok=False)
    token = os.environ.pop("GH_TOKEN", "")
    if not token:
        raise ValueError("artifact read-only credential absent")
    request = urllib.request.Request(
        "https://api.github.com/repos/" + REPOSITORY + "/actions/artifacts/" + str(ARTIFACT) + "/zip",
        headers={"Accept": "application/vnd.github+json", "Authorization": "Bearer " + token,
                 "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "hepta-retained-cold-data-reader"})
    data = bytearray()
    opener = urllib.request.build_opener(ArtifactRedirect())
    with opener.open(request, timeout=45) as stream:
        while True:
            if time.monotonic() - started >= LIMIT:
                raise TimeoutError("readback wall limit")
            piece = stream.read(min(1 << 20, SIZE + 1 - len(data)))
            if not piece:
                break
            data.extend(piece)
            if len(data) > SIZE:
                raise ValueError("original artifact size bound")
    token = ""
    request = None
    archive = bytes(data)
    del data
    if len(archive) != SIZE or hashlib.sha256(archive).hexdigest() != SHA256:
        raise ValueError("whole original artifact identity")
    inventory, originals, phase_processes, native_calls = [], [], [], []
    selected_total = 0
    with zipfile.ZipFile(io.BytesIO(archive)) as zipped:
        rows = zipped.infolist()
        if len(rows) > 65536 or len({row.filename for row in rows}) != len(rows):
            raise ValueError("original ZIP member inventory")
        for row in rows:
            path = PurePosixPath(row.filename)
            if (path.is_absolute() or ".." in path.parts or "\\" in row.filename
                    or "\0" in row.filename or row.flag_bits & 1):
                raise ValueError("original ZIP member name")
            item = {"path": row.filename, "bytes": row.file_size, "compressed_bytes": row.compress_size,
                    "compression": row.compress_type, "crc32": row.CRC,
                    "zip_mode": (row.external_attr >> 16) & 0xffff,
                    "zip_time": list(row.date_time), "header_offset": row.header_offset}
            inventory.append(item)
            relevant_binary = "phase-runs/explicit-traps-" in row.filename and not row.is_dir()
            if not selected(row.filename) and not relevant_binary:
                continue
            if time.monotonic() - started >= LIMIT:
                raise TimeoutError("readback wall limit")
            if row.file_size > 8 * 1024 * 1024:
                raise ValueError("selected original member bound")
            raw = zipped.read(row)
            item.update(pin(raw))
            if not selected(row.filename):
                continue
            selected_total += len(raw)
            if selected_total > 12 * 1024 * 1024:
                raise ValueError("selected original aggregate bound")
            originals.append(write_original(output, row.filename, raw))
            if row.filename.endswith(".json"):
                try:
                    value = json.loads(raw)
                except (ValueError, UnicodeError):
                    continue
                if isinstance(value, dict) and value.get("schema") == "hepta.hia.selfhost-phase-process.v1":
                    phase_processes.append({"path": row.filename, **value})
                if "phase-runs/explicit-traps-" in row.filename and isinstance(value, dict) and "wall_elapsed_ns" in value:
                    native_calls.append({"path": row.filename, "case": value.get("case"),
                        "status": value.get("status"), "returncode": value.get("returncode"),
                        "wall_elapsed_ns": value.get("wall_elapsed_ns"),
                        "native_elapsed_ns": value.get("native_elapsed_ns"), "format": value.get("format")})
    required = {
        "15ad4bba480c2f6f54bb48894bb67708d97662dbdcc3764af4a04322674680fc",
        "b6981b6ef6d72b950ec909db5a05fa4b9941221e818fb9afddc42159a6c53e0f",
    }
    if not required.issubset({row["sha256"] for row in originals}):
        raise ValueError("original public cold and phase-index pins absent")
    if Path(__file__).read_bytes() != observer:
        raise ValueError("observer changed")
    inventory_raw = (json.dumps(inventory, sort_keys=True, separators=(",", ":")) + "\n").encode()
    (output / "ZIP_INVENTORY.json").write_bytes(inventory_raw)
    result = {"schema": "hepta.audit.runtime70ff-original-cold-readback.v1",
        "status": "READBACK_PASS", "artifact_id": ARTIFACT, "archive": pin(archive),
        "runtime_source": RUNTIME, "hepta_source": HEPTA,
        "original_run": 49418260662, "original_job": 152111513861,
        "inventory": pin(inventory_raw), "member_count": len(inventory),
        "selected_originals": originals, "selected_bytes": selected_total,
        "phase_processes": sorted(phase_processes, key=lambda row: row["started_monotonic_ns"]),
        "explicit_trap_call_receipts": native_calls,
        "observer": pin(observer), "wall_seconds": time.monotonic() - started,
        "readback_wall_limit_seconds": LIMIT, "product_execution": False,
        "original_cold_reexecuted": False, "original_qualification_transferred": False}
    result_raw = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
    (output / "RESULT.json").write_bytes(result_raw)
    (output / "observe_original_cold.py").write_bytes(observer)
    write_original(output, "READER_ZIP_INVENTORY.json", inventory_raw)
    write_original(output, "READER_RESULT.json", result_raw)
    print("HIA_COLD_READBACK_RESULT " + json.dumps({"result": pin(result_raw),
          "archive": pin(archive), "selected_files": len(originals), "selected_bytes": selected_total,
          "phase_processes": len(phase_processes), "native_call_receipts": len(native_calls),
          "wall_seconds": result["wall_seconds"], "product_execution": False},
          sort_keys=True, separators=(",", ":")), flush=True)

if __name__ == "__main__":
    main()
