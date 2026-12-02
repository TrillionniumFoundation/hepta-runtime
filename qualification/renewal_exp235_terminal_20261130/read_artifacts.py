#!/usr/bin/env python3
"""Read two existing public artifacts completely; no build or numeric execution."""
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import resource
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

HERE = Path(__file__).resolve().parent
OUT = Path(os.environ["RUNNER_TEMP"]) / "exp235-artifact-readback"
OUT.mkdir(mode=0o700, exist_ok=False)
START = time.monotonic()
CAP = 1 << 20
OLD_CONTROLS = ["exact_reduction_public_oracle", "bounded_fma_public_oracle",
                "word_domain_and_mode_refusals", "complete_binary_frame_and_tail"]
NEW_CONTROLS = ["complete_public_stage_and_six_score_frame",
                "closed_frame_domain_and_numeric_refusals"]
SPECS = [
    dict(label="core", artifact_id=15430760033, run_id=46526645097,
         head="a807d6e9107fafd0b4d7624b1b443b6469913790", bytes=192326,
         sha256="a7b40a0c2664bc44c3661dfbeae13313ccf7cb8f18ebb53c6c42cfcf2ed052f5",
         binary="hepta-renewal-numpy-exp-probe", binary_pin=None, controls=OLD_CONTROLS),
    dict(label="terminal", artifact_id=15430919758, run_id=46530987722,
         head="8c76354a7be541eec4064703595a5b684dc56c59", bytes=191976,
         sha256="eca869b407f69fe4c28c6aa847eb35cc383292a3b6006207c92fcdb22bd43164",
         binary="hepta-renewal-exp235-terminal",
         binary_pin=dict(bytes=405104, sha256="572c85acdbb99b0f2242f7db47cd36066b531aafa7a5478e815d90084a82c21c"),
         controls=NEW_CONTROLS),
]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(raw):
    return dict(bytes=len(raw), sha256=sha(raw))


def save(name, raw):
    with (OUT / name).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def budget():
    if time.monotonic() - START > 120:
        raise TimeoutError("bounded public artifact readback")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(NoRedirect())


def api_request(url):
    if not url.startswith("https://api.github.com/repos/TrillionniumFoundation/hepta-runtime/actions/"):
        raise ValueError("closed artifact API")
    return urllib.request.Request(url, headers={
        "Authorization": "Bearer " + os.environ["GH_TOKEN"],
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28"})


def download(spec):
    base = "https://api.github.com/repos/TrillionniumFoundation/hepta-runtime/actions/artifacts/" + str(spec["artifact_id"])
    budget()
    with OPENER.open(api_request(base), timeout=20) as reply:
        metadata_raw = reply.read(65537)
    if len(metadata_raw) > 65536:
        raise ValueError("bounded API metadata")
    metadata = json.loads(metadata_raw)
    if (metadata["id"] != spec["artifact_id"] or metadata["expired"] is not False
            or metadata["size_in_bytes"] != spec["bytes"]
            or metadata["digest"] != "sha256:" + spec["sha256"]
            or metadata["workflow_run"]["id"] != spec["run_id"]
            or metadata["workflow_run"]["head_sha"] != spec["head"]):
        raise ValueError("original artifact API identity")
    save(spec["label"] + ".API.json", metadata_raw)
    response = None
    try:
        response = OPENER.open(api_request(base + "/zip"), timeout=20)
    except urllib.error.HTTPError as exc:
        if exc.code not in (301, 302, 303, 307, 308):
            raise
        location = exc.headers.get("Location", "")
        exc.close()
        parsed = urllib.parse.urlsplit(location)
        if (len(location) > 16384 or parsed.scheme != "https" or parsed.username
                or parsed.password or not parsed.hostname
                or not any(parsed.hostname.endswith(suffix) for suffix in
                    (".blob.core.windows.net", ".actions.githubusercontent.com", ".githubusercontent.com"))):
            raise ValueError("official signed artifact location")
        # The GitHub token never accompanies the signed storage request.
        response = OPENER.open(urllib.request.Request(location), timeout=20)
    prefix = bytearray()
    try:
        with response:
            while True:
                budget()
                chunk = response.read(min(65536, CAP + 1 - len(prefix)))
                if not chunk:
                    break
                prefix.extend(chunk)
                if len(prefix) > CAP:
                    raise ValueError("bounded artifact ZIP")
    except BaseException as exc:
        if isinstance(exc, http.client.IncompleteRead) and exc.partial:
            prefix.extend(exc.partial[:CAP + 1 - len(prefix)])
        save(spec["label"] + ".ZIP.prefix", bytes(prefix))
        raise
    raw = bytes(prefix)
    save(spec["label"] + ".zip", raw)
    if pin(raw) != {k: spec[k] for k in ("bytes", "sha256")}:
        raise ValueError("actual complete ZIP bytes")
    return raw


def verify(spec, raw):
    expected = {"SOURCE.json", "BUILD.jsonl", "RESULT.json", spec["binary"]}
    if spec["binary_pin"] is not None:
        expected.add("BINARY.json")
    for name in spec["controls"]:
        expected.update({name + suffix for suffix in (".stdout", ".stderr", ".json")})
    records, data = [], {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        if (len(entries) != len(expected) or set(i.filename for i in entries) != expected
                or any(i.is_dir() or i.flag_bits & 1 or i.file_size > 2 << 20 for i in entries)
                or sum(i.file_size for i in entries) > 4 << 20):
            raise ValueError("complete original bounded member set")
        for info in entries:
            budget()
            body = archive.read(info)
            if len(body) != info.file_size:
                raise ValueError("member extent")
            records.append(dict(path=info.filename, crc32=info.CRC, **pin(body)))
            data[info.filename] = body
    source, result = [json.loads(data[name]) for name in ("SOURCE.json", "RESULT.json")]
    if (source["source_commit"] != spec["head"] or result["source_commit"] != spec["head"]
            or source["protocol_sha256"] != result["protocol_sha256"] or result["all_pass"] is not True
            or [r["name"] for r in result["controls"]] != spec["controls"]
            or any(r["passed"] is not True or r["reaped"] is not True
                   or r["exit_code"] != 0 or r["errors"] for r in result["controls"])):
        raise ValueError("original source and completed controls")
    for record in result["controls"]:
        name = record["name"]
        if (json.loads(data[name + ".json"]) != record
                or sha(data[name + ".stdout"]) != record["stdout_sha256"]
                or sha(data[name + ".stderr"]) != record["stderr_sha256"]):
            raise ValueError("complete original control outputs")
    native = pin(data[spec["binary"]])
    if data[spec["binary"]][:4] != b"\x7fELF":
        raise ValueError("retained ELF header")
    if spec["binary_pin"] is not None:
        if native != spec["binary_pin"]:
            raise ValueError("terminal ELF original log pin")
        binary_record = json.loads(data["BINARY.json"])
        if ({k: binary_record[k] for k in ("bytes", "sha256")} != native
                or binary_record["source_commit"] != spec["head"]
                or result["standalone_binary"] != binary_record):
            raise ValueError("standalone binary record")
    return dict(label=spec["label"], artifact_id=spec["artifact_id"], original_run_id=spec["run_id"],
                original_source_commit=spec["head"], whole_zip=pin(raw), members=records,
                all_CRC_SHA_checked=True, standalone_elf=native, numeric_execution=False)


def main():
    result = dict(schema="hepta.exp235-existing-artifacts.readback.v1", complete=False,
                  source_sha256=sha(Path(__file__).read_bytes()), artifacts=[],
                  builds=0, tests=0, exp_calls=0, original_array_reads=0, model_calls=0)
    error = None
    try:
        for spec in SPECS:
            result["phase"] = spec["label"]
            result["artifacts"].append(verify(spec, download(spec)))
        budget()
        result["complete"] = True
    except BaseException as exc:
        error = dict(type=type(exc).__name__, message_sha256=sha(str(exc).encode()))
        result["error"] = error
    finally:
        cpu = resource.getrusage(resource.RUSAGE_SELF)
        result["process_cpu_seconds_before_final_receipt"] = cpu.ru_utime + cpu.ru_stime
        result["body_wall_seconds_before_final_receipt"] = time.monotonic() - START
        result["cost_scope"] = "Cumulative process CPU includes imports; body wall begins after imports. Final receipt/fsync and workflow upload excluded. No child execution."
        raw = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
        save("READBACK.json", raw)
        print("EXP235_ARTIFACT_READBACK " + json.dumps(result, sort_keys=True))
    return 0 if result["complete"] and error is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
