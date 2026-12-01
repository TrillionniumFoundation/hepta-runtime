# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One independent byte readback of the already completed public cold-control artifact."""
import base64
import hashlib
import io
import json
import os
from pathlib import PurePosixPath
import resource
import signal
import stat
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

REPOSITORY = "TrillionniumFoundation/hepta-runtime"
SOURCE = "ac688ca78b12dfe02037f81b1b6da4ae66cdc01a"
RUN, ARTIFACT = 46573925223, 15452116592
EXPECTED = dict(bytes=60384, sha256="664501c3443585b9ef3a1147bb25f9888c4d9f9ebd9106499fba0e6a867928e8")
PROTOCOL = "2ffa23f4e7e987d2592a0c1fb62a531d8136842670fcd228390c2449dbca92b7"
PHRASE = "model session does not match its owner, current policy, schema or identity"
ORIGINAL = dict(bytes=240, sha256="7cc61b2316aafb92104f7791324ed0b59ab3c1c58501b5d5d8da6ffa610ede1c")
CANDIDATE = dict(bytes=240, sha256="bb58d825cac28a240c8cab14247a2140a5e6c649eeafafb4b14b2a2f6a70b549")


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def emit(value):
    print(json.dumps(value, sort_keys=True, separators=(",", ":")), flush=True)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def get(url, token=None, cap=1 << 20, redirect=False):
    headers = {"Accept-Encoding": "identity", "User-Agent": "hepta-independent-public-cold-readback-v1"}
    if token is not None:
        require(urllib.parse.urlsplit(url).netloc == "api.github.com", "credential host")
        headers.update(Authorization="Bearer " + token, Accept="application/vnd.github+json",
                       **{"X-GitHub-Api-Version": "2022-11-28"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request(url, headers=headers)
    try:
        response = opener.open(request, timeout=15)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        if redirect:
            require(response.status == 302, "one original artifact redirect")
            location = response.headers["Location"]
            parsed = urllib.parse.urlsplit(location)
            require(parsed.scheme == "https" and parsed.hostname and parsed.port in (None, 443)
                    and parsed.username is None and parsed.password is None
                    and any(parsed.hostname.endswith(s) for s in
                            (".blob.core.windows.net", ".actions.githubusercontent.com")), "delivery authority")
            return location
        require(response.status == 200 and response.headers.get("Content-Encoding") in (None, "identity"),
                "exact artifact metadata/body transport")
        raw = response.read(cap + 1)
        require(len(raw) <= cap, "bounded transport body")
        return raw


def members(raw, maximum):
    result = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        require(len(infos) <= maximum and len({i.filename for i in infos}) == len(infos), "unique ZIP inventory")
        total = 0
        for info in infos:
            path = PurePosixPath(info.filename)
            require(not path.is_absolute() and ".." not in path.parts and "\\" not in info.filename
                    and not info.flag_bits & 1 and stat.S_IFMT(info.external_attr >> 16)
                    in (0, stat.S_IFREG, stat.S_IFDIR), "regular bounded ZIP")
            if info.is_dir():
                require(info.file_size == 0, "empty ZIP directory")
                continue
            total += info.file_size
            require(info.file_size <= 32 << 20 and total <= 64 << 20, "expanded ZIP cap")
            body = archive.read(info)  # Includes complete CRC verification.
            require(len(body) == info.file_size, "whole original member")
            result[info.filename] = body
    return result


def checked_manifest(data, schema):
    value = json.loads(data["ARTIFACT_MEMBERS.json"])
    require(value["schema"] == schema, "manifest schema")
    expected = {n: pin(v) for n, v in data.items() if n != "ARTIFACT_MEMBERS.json"}
    require(value["members"] == expected, "complete original member SHA inventory")
    return value


def json_member(data, name):
    return json.loads(data[name])


def rpc(raw):
    records = [json.loads(line[5:].strip()) for line in raw.decode().splitlines()
               if line.startswith("data:") and line[5:].strip()]
    envelope = records[-1] if records else json.loads(raw)
    require("error" not in envelope, "original JSON-RPC returned an envelope error")
    result = envelope["result"]
    text = "\n".join(c["text"] for c in result.get("content", []) if c.get("type") == "text")
    return result, text


def frames(kind, name, raw):
    identity = pin(raw)
    for offset in range(0, max(1, len(raw)), 8192):
        emit(dict(schema="hepta-cold-readback-frame-v1", kind=kind, name=name, offset=offset,
                  complete=identity, chunk_base64=base64.b64encode(raw[offset:offset+8192]).decode()))


def main():
    start, cpu = time.monotonic(), time.process_time()
    record = dict(schema="hepta-independent-public-cold-readback-v1", complete=False,
        original_run=RUN, original_source=SOURCE, artifact=ARTIFACT, expected_archive=EXPECTED,
        new_model_calls=0, new_runtime_invocations=0, new_controls=0, new_DP_calls=0,
        original_qualification_runs=0, original_API_actor_fields_published=False, error=None)
    try:
        require(sys.dont_write_bytecode and os.environ.get("GITHUB_RUN_ATTEMPT") == "1"
                and os.environ.get("GITHUB_RUN_NUMBER") == "1", "one new readback only")
        resource.setrlimit(resource.RLIMIT_CPU, (10, 12))
        resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
        def alarm(*_):
            raise TimeoutError("fixed 60 second readback wall cap")
        signal.signal(signal.SIGALRM, alarm)
        signal.alarm(60)
        token = os.environ.pop("GITHUB_TOKEN")
        api = "https://api.github.com/repos/" + REPOSITORY
        run_raw = get(api + "/actions/runs/" + str(RUN), token)
        run = json.loads(run_raw)
        require(run["id"] == RUN and run["head_sha"] == SOURCE and run["run_attempt"] == 1
                and run["status"] == "completed" and run["conclusion"] == "success", "original official terminal")
        meta_raw = get(api + "/actions/artifacts/" + str(ARTIFACT), token)
        meta = json.loads(meta_raw)
        require(meta["id"] == ARTIFACT and meta["name"] == "public-f32-completed-cold-original"
                and meta["workflow_run"]["id"] == RUN and meta["workflow_run"]["head_sha"] == SOURCE
                and meta["size_in_bytes"] == EXPECTED["bytes"]
                and meta["digest"] == "sha256:" + EXPECTED["sha256"] and meta["expired"] is False,
                "exact original artifact identity")
        location = get(api + "/actions/artifacts/" + str(ARTIFACT) + "/zip", token, redirect=True)
        token = None
        raw = get(location, cap=EXPECTED["bytes"])
        require(pin(raw) == EXPECTED, "complete original ZIP bytes")
        outer = members(raw, 64)
        require(len(outer) == 18, "original outer eighteen files")
        checked_manifest(outer, "hepta-public-cold-official-members-v1")
        inner_raw = outer["CONTROL_RESULTS.zip"]
        inner = members(inner_raw, 512)
        inner_manifest = checked_manifest(inner, "hepta-public-completed-cold-members-v1")
        require(inner_manifest["credential_files_excluded"] is True
                and inner_manifest["unknown_writer_traversed"] is False, "declared privacy/cleanup envelope")
        require(not any(name.endswith(("/A.token", "/B.token")) for name in inner), "no credential file")
        top = json_member(outer, "RESULT.json")
        owner = json_member(outer, "OWNER_FINAL.original.json")
        external = json_member(outer, "EXTERNAL_WAIT.original.json")
        control = json_member(inner, "control/RESULT.json")
        process = json_member(inner, "owner/PROCESS_RESULT.json")
        require(top["complete"] is True and top["official_source_commit"] == SOURCE
                and top["official_run_id"] == RUN and top["new_public_control_attempts"] == 1, "one original control")
        require(owner["status"] == "COMPLETE" and owner["cleanup_certain"] is True
                and owner["archive"]["archive"] == pin(inner_raw) and owner["protocol_sha256"] == PROTOCOL,
                "whole original owner/archive/protocol")
        require(owner["worker_process"] == process and process["child_exit_code"] == 0
                and all(process[k] is True for k in ("child_reaped", "process_group_terminated",
                                                   "cleanup_certain", "scientific_cost_complete")), "original owned terminal")
        require(external["reaped"] is True and external["exit_code"] == 0, "original external wait")
        require(control["status"] == "COMPLETE" and control["cleanup_certain"] is True
                and control["protocol_sha256"] == PROTOCOL and all(control["gates"].values()), "all original control gates")
        work = control["work"]
        require((work["tool_calls_attempted"], work["tool_calls_completed"], work["denials_observed"],
                 work["public_roundtrips_completed"], work["public_f32_recoveries_completed"]) == (6, 5, 1, 1, 2),
                "fixed original call counts")
        require([s["label"] for s in control["servers"]] == ["A_initial", "B_foreign", "A_cold"]
                and len({s["pid"] for s in control["servers"]}) == 3
                and all(s["reaped"] and s["cleanup_certain"] for s in control["servers"]), "three distinct original servers")
        require(json_member(inner, "control/RETAINED_BEFORE_COLD.json")
                == json_member(inner, "control/RETAINED_AFTER_COLD.json"), "all retained bytes and modes unchanged")
        denial, text = rpc(inner["control/servers/B_foreign/HTTP/003.response"])
        require(denial.get("isError") is True and text.count(PHRASE) == 1, "exact native foreign-owner denial")
        completed = json_member(inner, "control/COMPLETED.json")
        result = completed["result"]
        def artifact_path(value):
            marker = "/actual_completed_http_once_v1/"
            require(value.count(marker) == 1, "new synthetic control artifact path")
            return value.split(marker, 1)[1]
        require(pin(inner[artifact_path(result["candidate"]["artifact_path"])]) == CANDIDATE
                and pin(inner[artifact_path(result["restoration"]["artifact_path"])]) == ORIGINAL, "complete fixture and inverse")
        for i in (1, 2):
            restored = json_member(inner, "control/RECOVERED_" + str(i) + ".json")
            require(restored["session_authority_sha256"] == completed["session_authority_sha256"], "same test authority")
            value = restored["result"]
            require(value["restoration"]["artifact_id"] == result["restoration"]["artifact_id"]
                    and value["original_completion_present"] is True and value["restoration_verified"] is True
                    and value["new_request"]["forward"]["outputs"] == [[1.5, 1.5]], "same exact inverse and new restored readout")
            require(all(value[k] is False for k in ("original_source_path_opened", "parent_forward_replayed",
                "candidate_forward_replayed", "new_candidate_published", "original_guard_records_modified")), "no replay/republish")
        disposition = json_member(inner, "CREDENTIAL_DISPOSITION.json")
        require(disposition["token_values_archived"] is False and disposition["whole_payload_token_scan"] is True
                and disposition["deleted_after_complete_and_reaped"] is True, "original token scan/disposition")
        record.update(complete=True, outer_members={n: pin(v) for n, v in outer.items()},
            inner_archive=pin(inner_raw), inner_members={n: pin(v) for n, v in inner.items()},
            original_api_whole_pins=dict(run=pin(run_raw), artifact=pin(meta_raw)),
            original_control_costs=dict(outer_waited_cpu=top["external_waited_cpu_seconds"],
                controller_cpu=top["controller_self_cpu_seconds"], controller_wall=top["wall_before_final_receipt"]),
            completed_public_F32_cold_reconcile_verified=True, interrupted_publication_verified=False,
            fixed_B_cold_recovery_verified=False, abrupt_crash_verified=False, live_rollback_verified=False)
        # Only the hash-authenticated original synthetic fixture artifact is emitted.
        frames("archive", "ORIGINAL.zip", raw)
        for name, body in sorted(outer.items()):
            frames("outer", name, body)
        for name, body in sorted(inner.items()):
            frames("inner", name, body)
    except BaseException as error:
        record["error"] = dict(type=type(error).__name__, message_sha256=hashlib.sha256(str(error).encode()).hexdigest())
    finally:
        signal.alarm(0)
        record.update(readback_self_cpu_seconds=time.process_time()-cpu, wall_before_final_receipt=time.monotonic()-start,
                      final_encoding_upload_cleanup_tail="UNKNOWN",
                      cost_scope="This new transport/byte-validation process is separate from the completed original control.")
        emit(record)
    return 0 if record["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
