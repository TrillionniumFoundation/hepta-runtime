#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read a completed public interface artifact; no NumPy import or child execution."""
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import resource
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

OUT = Path(os.environ["RUNNER_TEMP"]) / "exp235-interface-whole-readback"
OUT.mkdir(mode=0o700, exist_ok=False)
START = time.monotonic()
CAP = 2 << 20
SPEC = dict(label="interface", artifact_id=15434925482, run_id=46536081347,
    head="80611b8275fe8daaf34a059b6b5c4df078dc4e4d", bytes=1059924,
    sha256="21a223fc31e39fa9bf9fe5e6923f220bc5c3512fb039fec109d721e74d2a7083")
FITS, COUNTS = (11, 23, 37, 53, 71), (431, 431, 431, 432, 432)
STAGES = ("clipped", "negative", "exp", "denominator", "belief", "call_product",
          "call", "put_product", "put", "six", "trace19")
FIRST, SECOND = "five_baselines_one_retained_frame", "late_binding_and_baseline_refusals"
BASE = "exp235-interface/"
ELF = dict(bytes=405104, sha256="572c85acdbb99b0f2242f7db47cd36066b531aafa7a5478e815d90084a82c21c")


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


def expected_names():
    names = {BASE + name for name in ("SOURCE.json", "RETAINED_ARTIFACT.json",
        "hepta-renewal-exp235-terminal", "NUMPY_WHEEL.json", "PUBLIC_PROFILE.json",
        FIRST + ".json", SECOND + ".json", "RESULT.json")}
    for control, labels in ((FIRST, ("fixture",)), (SECOND, ("late_member", "duplicate_state", "bad_fifth_baseline"))):
        for label in labels:
            stem = BASE + control + "/" + label + "/"
            names.update({stem + "RETAINED_PUBLIC.zip", stem + "original/ORIGINAL_PROTOCOL.json"})
            names.update(stem + "original/graphs/fit_" + str(fit) + "/world_public.json.gz" for fit in FITS)
        for fit in FITS:
            stages = STAGES if control == FIRST or fit != FITS[-1] else STAGES[:-1]
            for stage in stages:
                names.update(BASE + control + "/NUMPY/" + str(fit) + "/" + stage + suffix for suffix in (".bin", ".json"))
    names.update(BASE + FIRST + "/native/" + name for name in
                 ("REQUEST.bin", "CLAIM_BEFORE_FORK.json", "NATIVE.bin", "STDERR.log", "PROCESS.json"))
    names.update({BASE + FIRST + "/NATIVE_RECEIPT.json", BASE + FIRST + "/COMPARISONS.json", BASE + SECOND + "/REFUSALS.json"})
    names.update({"exp235-artifact-readback/terminal.API.json", "exp235-artifact-readback/terminal.zip"})
    if len(names) != 264:
        raise ValueError("source-derived complete public artifact count")
    return names


def verify(raw):
    names = expected_names()
    data, members = {}, []
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        if (len(infos) != len(names) or len({i.filename for i in infos}) != len(names)
                or {i.filename for i in infos} != names
                or any(i.is_dir() or i.flag_bits & 1 or i.file_size > 1 << 20 for i in infos)
                or sum(i.file_size for i in infos) > 32 << 20):
            raise ValueError("complete original264 public members")
        for info in infos:
            budget()
            body = archive.read(info)
            if len(body) != info.file_size:
                raise ValueError("complete member CRC/extent")
            data[info.filename] = body
            members.append(dict(path=info.filename, crc32=info.CRC, **pin(body)))
    def value(name):
        return json.loads(data[BASE + name])
    source, result = value("SOURCE.json"), value("RESULT.json")
    if (source["source_commit"] != SPEC["head"] or result["source_commit"] != SPEC["head"]
            or source["protocol"] != dict(bytes=5666,sha256="c85aa91af0d0cb3bcb1a930a537f071fae562b41131394db8c1531806553f194")
            or result["complete"] is not True or result["actual_2157_study_executed"] is not False
            or result["whole_science_owner_qualified"] is not False or result["timeout_cleanup_qualified"] is not False
            or [c["name"] for c in result["controls"]] != [FIRST, SECOND]
            or any(c["passed"] is not True for c in result["controls"])):
        raise ValueError("original completed public-only control result")
    for control in result["controls"]:
        if value(control["name"] + ".json") != control:
            raise ValueError("complete individual control receipt")
    if pin(data[BASE + "hepta-renewal-exp235-terminal"]) != ELF:
        raise ValueError("unchanged retained ELF")
    old_zip = data["exp235-artifact-readback/terminal.zip"]
    if pin(old_zip) != dict(bytes=191976,sha256="eca869b407f69fe4c28c6aa847eb35cc383292a3b6006207c92fcdb22bd43164"):
        raise ValueError("complete original retained-ELF artifact")
    nested_members = []
    with zipfile.ZipFile(io.BytesIO(old_zip)) as archive:
        if len(archive.infolist()) != 11:
            raise ValueError("original retained-ELF11 members")
        for info in archive.infolist():
            body = archive.read(info)
            nested_members.append(dict(path=info.filename, crc32=info.CRC, **pin(body)))
        if archive.read("hepta-renewal-exp235-terminal") != data[BASE+"hepta-renewal-exp235-terminal"]:
            raise ValueError("same entire retained binary")
    comparisons = value(FIRST + "/COMPARISONS.json")
    if ([v["fit"] for v in comparisons] != list(FITS)
            or any(v["all_stage_words_equal"] is not True or v["six_words_equal"] is not True for v in comparisons)):
        raise ValueError("whole stage/six comparison records")
    for control in (FIRST, SECOND):
        for fit, rows in zip(FITS, COUNTS):
            stages = STAGES if control == FIRST or fit != FITS[-1] else STAGES[:-1]
            for stage in stages:
                stem = control + "/NUMPY/" + str(fit) + "/" + stage
                raw_array, metadata = data[BASE+stem+".bin"], value(stem+".json")
                shape = [rows, 19] if stage == "trace19" else [rows,6] if stage == "six" else [rows]
                if ({k:metadata[k] for k in ("bytes","sha256")} != pin(raw_array)
                        or metadata["shape"] != shape or metadata["dtype"] != "<f8"):
                    raise ValueError("every returned public stage metadata and bytes")
    request, output = [data[BASE+FIRST+"/native/"+name] for name in ("REQUEST.bin","NATIVE.bin")]
    if (len(request) != 69036 or request[:8] != b"RXF235I1"
            or struct.unpack("<I",request[8:12])[0] != 2157
            or len(output) != 327884 or output[:8] != b"RXF235O1"
            or struct.unpack("<I",output[8:12])[0] != 2157):
        raise ValueError("complete original single frame")
    expected = b"".join(data[BASE+FIRST+"/NUMPY/"+str(fit)+"/trace19.bin"] for fit in FITS)
    if output[20:] != expected or len(expected) != 2157 * 152:
        raise ValueError("all40983 returned words against independently retained references")
    echoed = b"".join(expected[index*152:index*152+32] for index in range(2157))
    if request[12:] != echoed:
        raise ValueError("complete2157 raw4 echoes")
    native = value(FIRST+"/native/PROCESS.json")
    if (native != value(FIRST+"/NATIVE_RECEIPT.json")
            or native != result["controls"][0]["observed"]["native_receipt"]
            or not all(native[name] is True for name in ("complete","child_reaped","cleanup_certain","terminal_wait4_received"))
            or native["waited_child_cpu_seconds"] is None or native["exit_code"] != 0
            or native["errors"] or data[BASE+FIRST+"/native/STDERR.log"]):
        raise ValueError("actual normal child complete receipt")
    if len(value(SECOND+"/REFUSALS.json")) != 3 or not result["controls"][1]["observed"]["returned_fifth_six_prefix_retained"]:
        raise ValueError("original refusal and returned-prefix result")
    public_profile = value("PUBLIC_PROFILE.json")
    if public_profile["numpy_version"] != "2.3.5" or public_profile["original_numeric_profile_qualified"] is not False:
        raise ValueError("public profile distinct from original")
    return dict(original_control_result=result, original_source=source, members=members,
        nested_retained_artifact_members=nested_members, all264_CRC_SHA_checked=True,
        complete_request_response_bytes_checked=True, all40983_stage_words_equal_by_readback=True,
        public_profile=public_profile, profile_pin=pin(data[BASE+"PUBLIC_PROFILE.json"]), standalone_elf=ELF)


def main():
    record = dict(schema="hepta.exp235-public-interface-whole-readback.v1", complete=False,
        original_source_commit=SPEC["head"], original_run=SPEC["run_id"], original_artifact_id=SPEC["artifact_id"],
        original_whole_zip={key:SPEC[key] for key in ("bytes","sha256")}, reader_source=pin(Path(__file__).read_bytes()),
        new_tests=0, native_builds=0, exp_calls=0, NumPy_imports=0, original_array_reads=0, child_processes=0)
    try:
        record.update(verify(download(SPEC)))
        budget()
        record["complete"] = True
    except BaseException as exc:
        record["error"] = dict(type=type(exc).__name__,message_sha256=sha(str(exc).encode()))
    finally:
        usage = resource.getrusage(resource.RUSAGE_SELF)
        record["process_cpu_seconds_before_receipt"] = usage.ru_utime + usage.ru_stime
        record["body_wall_seconds_before_receipt"] = time.monotonic()-START
        record["cost_scope"] = "Cumulative process CPU includes imports; wall begins after stdlib imports. Final receipt and workflow upload excluded. No numerical execution."
        save("READBACK.json",(json.dumps(record,sort_keys=True,indent=2)+"\n").encode())
        print("EXP235_INTERFACE_READBACK "+json.dumps(record,sort_keys=True),flush=True)
    return 0 if record["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
