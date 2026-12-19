#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Inspect one already-completed public artifact. No Worker or case is run."""
import os
import resource
import signal
import sys
import time

START = time.monotonic()
PHASE = "startup"
REPO = "TrillionniumFoundation/hepta-runtime"
REPO_ID = 1400900949
BRANCH = "refs/heads/research/inspect-worker-original-c689-v1"
RUN_ID = 50547586400
ARTIFACT_ID = 17334140691
ORIGINAL_COMMIT = "c689c2b47d83a39a4ab8710a36bedc9a82346f40"
ZIP_BYTES = 1714977
ZIP_SHA = "5b31f860715fd2e7e5de6718834225730dbbce763ffa258cf06eef62f4827954"
TARGETS = {
    "formal/REPORT.json": (1941, "640c6789217830c455f3f072902a7f47136ac400590a3f744fda101444152b35"),
    "formal/failed/CASE.json": (142590, "99f0b314d7d9f9d9ab04f75223bfcadb984e4daa9c0396cbd7e20a1e73746b28"),
}
# upload-artifact's common-root prefix, or the explicitly stripped-root layout.
PREFIXES = ("hia-worker-terminal/", "")
OBSERVED_FILES = (
    "request.json", "worker-release-cgroup.json", "worker-release-entry.json",
    "worker-release-launch-diagnostic.json", "exit.json", "exit.witness.json", "child.json",
)
MAX_UNCOMPRESSED = 96 << 20
MAX_MEMBERS = 4096
MAX_JSON = 1 << 20
MAX_OUTPUT = 2 << 20
API_REQUESTS = 0
ZIP_DOWNLOADS = 0

class Refused(Exception):
    pass

def need(ok, code):
    if not ok:
        raise Refused(code)

def wall_signal(_signum, _frame):
    raise Refused("SCRIPT_WALL_LIMIT")

def limits():
    signal.signal(signal.SIGALRM, wall_signal)
    signal.alarm(120)
    for kind, bound in ((resource.RLIMIT_CPU, 60), (resource.RLIMIT_AS, 512 << 20),
                        (resource.RLIMIT_CORE, 0)):
        old = resource.getrlimit(kind)
        finite = [x for x in old if x != resource.RLIM_INFINITY]
        new = min([bound] + finite)
        need(new >= 0, "RESOURCE_LIMIT")
        resource.setrlimit(kind, (new, new))
    os.umask(0o077)

def audit(event, _args):
    if event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn",
                 "os.fork", "os.forkpty", "pty.spawn"):
        raise Refused("CHILD_EXECUTION_FORBIDDEN")

def execute():
    global PHASE, API_REQUESTS, ZIP_DOWNLOADS
    import base64
    import hashlib
    import io
    import json
    import re
    import stat
    import urllib.error
    import urllib.parse
    import urllib.request
    import zipfile
    import zlib
    from pathlib import Path

    sys.addaudithook(audit)
    need(len(sys.argv) == 1 and sys.flags.isolated and sys.flags.no_site
         and sys.dont_write_bytecode and not sys.flags.optimize, "ISOLATED_FIXED_ENTRY")
    need(sys.platform == "linux", "LINUX_LIMITS_REQUIRED")
    need(os.environ.get("GITHUB_REPOSITORY") == REPO
         and os.environ.get("GITHUB_REF") == BRANCH
         and os.environ.get("GITHUB_EVENT_NAME") == "push"
         and os.environ.get("GITHUB_RUN_ATTEMPT") == "1", "EXACT_FIRST_PUSH_ONLY")
    inspector_commit = os.environ.get("GITHUB_SHA", "")
    need(re.fullmatch("[0-9a-f]{40}", inspector_commit) is not None, "INSPECTOR_COMMIT")
    token = os.environ.pop("GITHUB_TOKEN", None)
    need(type(token) is str and 1 <= len(token) <= 4096
         and "\r" not in token and "\n" not in token, "TOKEN_UNAVAILABLE")
    source_raw = Path(__file__).read_bytes()

    def pin(raw):
        return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

    def canonical(obj):
        return (json.dumps(obj, sort_keys=True, ensure_ascii=True, allow_nan=False,
                           separators=(",", ":")) + "\n").encode("ascii")

    def unique(pairs):
        obj = {}
        for key, value in pairs:
            need(key not in obj, "DUPLICATE_JSON_KEY")
            obj[key] = value
        return obj

    def decode(raw):
        need(len(raw) <= MAX_JSON, "JSON_EXTENT")
        def bad_constant(_value):
            raise Refused("NONFINITE_JSON")
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                         parse_constant=bad_constant)
        need(type(obj) is dict, "JSON_OBJECT_REQUIRED")
        return obj

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, _request, _fp, _code, _message, _headers, _url):
            return None

    # No ambient proxy credentials; no automatic redirect or cookie/auth handler.
    def opener():
        return urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def body(response, maximum):
        declared = response.headers.get("Content-Length")
        if declared is not None:
            need(declared.isdecimal() and int(declared) <= maximum, "HTTP_BODY_EXTENT")
        need(response.headers.get("Content-Encoding", "identity") == "identity",
             "HTTP_CONTENT_ENCODING")
        chunks, count = [], 0
        while True:
            part = response.read(min(65536, maximum + 1 - count))
            if not part:
                break
            count += len(part)
            need(count <= maximum, "HTTP_BODY_OVER_LIMIT")
            chunks.append(part)
        raw = b"".join(chunks)
        if declared is not None:
            need(len(raw) == int(declared), "HTTP_BODY_INCOMPLETE")
        return raw

    api_base = "https://api.github.com/repos/" + REPO
    api_headers = {
        "Accept": "application/vnd.github+json", "Authorization": "Bearer " + token,
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "hepta-fixed-original-artifact-inspector-v1",
        "Accept-Encoding": "identity",
    }

    def api_json(suffix):
        global API_REQUESTS
        API_REQUESTS += 1
        request = urllib.request.Request(api_base + suffix, headers=api_headers, method="GET")
        try:
            response = opener().open(request, timeout=20)
        except urllib.error.HTTPError as error:
            error.close()
            raise Refused("FIXED_API_HTTP_STATUS") from None
        with response:
            need(response.status == 200, "FIXED_API_HTTP_STATUS")
            return decode(body(response, MAX_JSON))

    PHASE = "fixed_api_identity"
    run = api_json("/actions/runs/" + str(RUN_ID))
    need(run.get("id") == RUN_ID and run.get("head_sha") == ORIGINAL_COMMIT
         and run.get("status") == "completed"
         and run.get("repository", {}).get("id") == REPO_ID
         and run.get("repository", {}).get("full_name") == REPO
         and run.get("head_repository", {}).get("id") == REPO_ID,
         "ORIGINAL_RUN_IDENTITY")
    artifact_path = "/actions/artifacts/" + str(ARTIFACT_ID)
    artifact = api_json(artifact_path)
    origin = artifact.get("workflow_run")
    need(type(origin) is dict and origin.get("id") == RUN_ID
         and origin.get("head_sha") == ORIGINAL_COMMIT
         and origin.get("repository_id") == REPO_ID
         and origin.get("head_repository_id") == REPO_ID, "ARTIFACT_ORIGIN")
    need(artifact.get("id") == ARTIFACT_ID and artifact.get("expired") is False
         and artifact.get("size_in_bytes") == ZIP_BYTES
         and artifact.get("digest") == "sha256:" + ZIP_SHA
         and artifact.get("archive_download_url") == api_base + artifact_path + "/zip",
         "ARTIFACT_IDENTITY")

    PHASE = "single_original_download"
    API_REQUESTS += 1
    request = urllib.request.Request(api_base + artifact_path + "/zip",
                                     headers=api_headers, method="GET")
    location = None
    try:
        unexpected = opener().open(request, timeout=20)
    except urllib.error.HTTPError as error:
        try:
            need(error.code == 302, "EXPECTED_ARTIFACT_REDIRECT")
            locations = error.headers.get_all("Location", [])
            need(len(locations) == 1, "SINGLE_ARTIFACT_LOCATION")
            location = locations[0]
        finally:
            error.close()
    else:
        unexpected.close()
        raise Refused("EXPECTED_ARTIFACT_REDIRECT")
    need(type(location) is str and 1 <= len(location) <= 16384
         and all(ord(c) >= 33 and ord(c) < 127 for c in location), "LOCATION_SHAPE")
    url = urllib.parse.urlsplit(location)
    host = url.hostname or ""
    need(url.scheme == "https" and url.username is None and url.password is None
         and url.port in (None, 443) and not url.fragment
         and (re.fullmatch("[a-z0-9]{3,24}[.]blob[.]core[.]windows[.]net", host)
              or host == "results-receiver.actions.githubusercontent.com"),
         "OFFICIAL_ARTIFACT_STORAGE_ONLY")
    # New unauthenticated request and new opener. The signed URL is never logged.
    storage_request = urllib.request.Request(location, method="GET", headers={
        "Accept": "application/octet-stream", "Accept-Encoding": "identity",
        "User-Agent": "hepta-fixed-original-artifact-inspector-v1",
    })
    need(not storage_request.has_header("Authorization"), "STORAGE_AUTH_FORBIDDEN")
    ZIP_DOWNLOADS += 1
    try:
        response = opener().open(storage_request, timeout=30)
    except urllib.error.HTTPError as error:
        error.close()
        raise Refused("ARTIFACT_STORAGE_HTTP_STATUS") from None
    with response:
        need(response.status == 200, "ARTIFACT_STORAGE_HTTP_STATUS")
        raw_zip = body(response, ZIP_BYTES)
    del token, api_headers, location, storage_request, request
    need(pin(raw_zip) == {"bytes": ZIP_BYTES, "sha256": ZIP_SHA}, "WHOLE_ZIP_PIN")

    PHASE = "all_members_crc_and_extent"
    target_names = {prefix + name for prefix in PREFIXES for name in TARGETS}
    auxiliary_names = {
        prefix + "formal/failed/failed-original-" + name
        for prefix in PREFIXES for name in OBSERVED_FILES
    }
    retained, member_manifest, seen = {}, [], set()
    total = 0
    with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as archive:
        members = archive.infolist()
        need(0 < len(members) <= MAX_MEMBERS, "ZIP_MEMBER_COUNT")
        need(sum(item.file_size for item in members) <= MAX_UNCOMPRESSED, "ZIP_DECLARED_TOTAL")
        for item in members:
            name = item.filename
            need(name == item.orig_filename and 0 < len(name.encode("utf-8")) <= 1024
                 and "\\" not in name and "\x00" not in name and not name.startswith("/")
                 and all(32 <= ord(c) < 127 for c in name), "ZIP_PATH")
            directory = name.endswith("/")
            canonical_name = name[:-1] if directory else name
            parts = canonical_name.split("/")
            need(all(p not in ("", ".", "..") and ":" not in p for p in parts)
                 and canonical_name not in seen, "ZIP_UNIQUE_PATH")
            seen.add(canonical_name)
            need(not item.flag_bits & 1 and item.compress_type in
                 (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED), "ZIP_ENCODING")
            kind = stat.S_IFMT(item.external_attr >> 16)
            need(kind in (0, stat.S_IFREG, stat.S_IFDIR)
                 and (kind != stat.S_IFDIR or directory), "ZIP_MEMBER_KIND")
            need(not directory or item.file_size == 0, "ZIP_DIRECTORY_BODY")
            digest, crc, count, chunks = hashlib.sha256(), 0, 0, []
            capture = name in target_names or name in auxiliary_names
            if capture:
                need(item.file_size <= MAX_JSON, "RETAINED_JSON_EXTENT")
            with archive.open(item, "r") as stream:
                while True:
                    chunk = stream.read(65536)
                    if not chunk:
                        break
                    count += len(chunk)
                    total += len(chunk)
                    need(total <= MAX_UNCOMPRESSED and count <= item.file_size,
                         "ZIP_ACTUAL_TOTAL")
                    digest.update(chunk)
                    crc = zlib.crc32(chunk, crc)
                    if capture:
                        chunks.append(chunk)
            need(count == item.file_size and crc & 0xffffffff == item.CRC,
                 "ZIP_MEMBER_CRC_OR_SIZE")
            member_manifest.append({
                "path": name, "bytes": count, "sha256": digest.hexdigest(),
                "crc32": format(item.CRC, "08x"), "directory": directory,
            })
            if capture:
                retained[name] = b"".join(chunks)
    chosen = [prefix for prefix in PREFIXES
              if all(prefix + name in retained for name in TARGETS)]
    need(len(chosen) == 1, "UNIQUE_FIXED_MEMBER_LAYOUT")
    prefix = chosen[0]
    expected_target_names = {prefix + key for key in TARGETS}
    need(set(retained) & target_names == expected_target_names, "DUPLICATE_TARGET_LAYOUT")
    for name, (size, digest) in TARGETS.items():
        need(pin(retained[prefix + name]) == {"bytes": size, "sha256": digest},
             "COMPLETE_ORIGINAL_JSON_PIN")
    original_report = decode(retained[prefix + "formal/REPORT.json"])
    original_case = decode(retained[prefix + "formal/failed/CASE.json"])
    need(original_report.get("schema") == "hepta.runtime.worker-terminal-formal-development.v1"
         and original_report.get("status") == "FAIL" and original_report.get("cases") == [],
         "ORIGINAL_FAILED_REPORT")
    need(original_case.get("case") == "failed" and original_case.get("status") == "FAIL",
         "ORIGINAL_FAILED_CASE")
    index = original_report.get("failed_case", {})
    need(type(index) is dict and index.get("case") == "failed"
         and index.get("bytes") == TARGETS["formal/failed/CASE.json"][0]
         and index.get("sha256") == TARGETS["formal/failed/CASE.json"][1],
         "REPORT_CASE_LINK")

    PHASE = "fixed_safe_projection"
    def obj(value):
        need(type(value) is dict, "PROJECTION_OBJECT")
        return value

    def boolean(value):
        need(type(value) is bool, "PROJECTION_BOOLEAN")
        return value

    def integer(value):
        need(type(value) is int and -(1 << 63) <= value < (1 << 64), "PROJECTION_INTEGER")
        return value

    def number_or_none(value):
        return None if value is None else integer(value)

    def hash_word(value):
        need(type(value) is str and re.fullmatch("[0-9a-f]{64}", value), "PROJECTION_HASH")
        return value

    def word(value):
        need(type(value) is str and re.fullmatch("[A-Za-z_][A-Za-z0-9_.-]{0,127}", value),
             "PROJECTION_ENUM")
        return value

    def text(value):
        need(type(value) is str and len(value.encode("utf-8")) <= 16384
             and all(c in "\n\r\t" or 32 <= ord(c) < 127 for c in value),
             "FIXED_KERNEL_TEXT")
        return value

    def selected(value, fields):
        value = obj(value)
        return {key: convert(value[key]) for key, convert in fields.items() if key in value}

    def omission(value):
        raw = canonical(value)
        return {"content_not_published": True, "canonical_value_pin": pin(raw)}

    def observed(value, conversion):
        value = obj(value)
        status = value.get("status")
        need(status in ("observed", "unavailable"), "OBSERVATION_STATUS")
        out = {"status": status}
        if status == "observed":
            out["value"] = conversion(value["value"])
        else:
            out.update(selected(value, {"errno": number_or_none, "error_type": word}))
        return out

    def kernel_text(value):
        return selected(value, {"text": text, "complete": boolean})

    def namespace(value):
        need(type(value) is str and re.fullmatch("(?:user|mnt|pid|cgroup|net):\\[[0-9]{1,20}\\]", value),
             "NAMESPACE_LINK")
        return value

    def image(value):
        return selected(value, {key: integer for key in
            ("device", "inode", "uid", "gid", "mode", "bytes")} |
            {"regular_file": boolean})

    def status_fields(value):
        value = obj(value)
        fields = obj(value.get("fields", {}))
        output = {}
        for key in ("Uid", "Gid", "NSpid", "NoNewPrivs", "Seccomp", "Seccomp_filters"):
            if key in fields:
                raw = fields[key]
                need(type(raw) is str and len(raw) <= 256
                     and re.fullmatch("[0-9 \\t]+", raw), "KERNEL_NUMERIC_FIELD")
                output[key] = raw
        return {"fields": output, "complete": boolean(value["complete"])}

    def failed_popen(value):
        fields = {key: boolean for key in (
            "diagnostic_only", "execution_proved", "child_birth_identity_observed",
            "constructor_returned", "original_wait_observed")}
        fields.update({key: integer for key in ("frames_inspected", "child_pid")})
        fields.update({key: number_or_none for key in ("wait_status", "returncode", "errno")})
        fields.update({key: word for key in ("status", "reason", "source", "error_type")})
        fields["implementation_code_sha256"] = hash_word
        output = selected(value, fields)
        if "python_version" in value:
            version = value["python_version"]
            need(type(version) is list and len(version) == 3
                 and all(type(x) is int and 0 <= x <= 10000 for x in version),
                 "PYTHON_VERSION")
            output["python_version"] = version
        return output

    def diagnostic(value):
        value = obj(value)
        need(value.get("schema") == "hepta.hia.worker-launch-diagnostic.v1"
             and value.get("scope") == "supervisor_launch_failure_before_capture_close",
             "DIAGNOSTIC_SCHEMA")
        output = selected(value, {key: boolean for key in
            ("diagnostic_only", "execution_proved", "permission_cause_determined")} |
            {key: integer for key in ("pid", "uid", "euid", "gid", "egid")} |
            {"errno": number_or_none, "error_type": word})
        output["schema"] = value["schema"]
        if "target" in value:
            target = value["target"]
            need(type(target) is str and re.fullmatch("/proc/self/fd/[0-9]{1,12}", target),
                 "FIXED_FD_TARGET")
            output["target"] = target
        for key in ("image_before", "image_after"):
            if key in value:
                output[key] = observed(value[key], image)
        for key in ("image_seals", "image_descriptor_flags", "image_filesystem_flags"):
            if key in value:
                output[key] = observed(value[key], integer)
        if "image_link" in value:
            # Link content is unnecessary; retain its whole semantic-value pin.
            output["image_link"] = observed(value["image_link"], omission)
        if "process_status" in value:
            output["process_status"] = observed(value["process_status"], status_fields)
        if "failed_popen" in value:
            output["failed_popen"] = failed_popen(value["failed_popen"])
        context = obj(value.get("kernel_context", {}))
        output["kernel_context"] = {key: observed(context[key], kernel_text) for key in
            ("lsm_current", "apparmor_current", "active_lsms", "memfd_noexec", "uid_map", "gid_map")
            if key in context}
        spaces = obj(value.get("namespaces", {}))
        output["namespaces"] = {key: observed(spaces[key], namespace)
                                for key in ("user", "mnt", "pid", "cgroup") if key in spaces}
        return output

    def metadata(value):
        return selected(value, {"bytes": integer, "sha256": hash_word,
                                "status": word, "exit": number_or_none})

    def terminal(value):
        return selected(value, {key: boolean for key in (
            "output_complete", "output_durable", "launch_confirmed", "timed_out",
            "cancelled")} | {"exit_code": number_or_none, "signal": number_or_none})

    def kernel_window(value):
        value = obj(value)
        output = selected(value, {key: boolean for key in (
            "diagnostic_only", "execution_proved", "lease_release_authorized",
            "permission_cause_determined", "audit_history_complete",
            "kernel_events_attributed_to_worker", "failed_exec_child_pid_observed",
            "other_identity_selected", "observer_identity_is_failed_exec_identity",
            "wall_clock_delta_consistent")} | {"status": word})
        if "journal_envelopes" in value:
            output["journal_envelopes"] = selected(value["journal_envelopes"], {
                "decoded_record_count": integer, "envelopes_valid": boolean,
                "record_limit_reached": boolean, "errno": number_or_none})
        if "transport" in value:
            output["transport"] = selected(value["transport"],
                {key: boolean for key in ("command_started", "leader_reaped",
                    "group_stop_requested", "process_group_quiescence_verified",
                    "command_transport_complete", "excess_byte_observed",
                    "completion_after_deadline")} |
                {"exit_code": number_or_none, "observer_child_pid": integer})
        streams = obj(value.get("original_streams", {}))
        output["original_streams"] = {key: metadata(streams[key]) | selected(streams[key],
            {"eof_observed": boolean, "limit_reached": boolean})
            for key in ("stdout", "stderr") if key in streams}
        return output

    def supervisor(value):
        value = obj(value)
        output = selected(value, {"status": word, "attempts": integer} |
            {key: boolean for key in ("diagnostic_only", "security_policy_changed",
                "exec_success_proved", "lease_release_authorized",
                "replacement_process_observed", "original_process_alive_before_and_after")})
        fields = obj(value.get("kernel_fields", {}))
        output["kernel_fields"] = {}
        for key in ("attr/current", "uid_map", "gid_map"):
            if key in fields:
                output["kernel_fields"][key] = selected(fields[key],
                    {"bytes": integer, "sha256": hash_word, "text": text,
                     "read_errno": number_or_none})
        if "status" in fields:
            original_status = obj(fields["status"])
            reduced = {}
            if "text" in original_status:
                for line in text(original_status["text"]).splitlines():
                    name, colon, val = line.partition(":")
                    if colon and name in ("Uid", "Gid", "NSpid", "NoNewPrivs",
                                          "Seccomp", "Seccomp_filters"):
                        reduced[name] = val.strip()
            output["kernel_fields"]["status"] = metadata(original_status) | {
                "selected_numeric_fields": status_fields({"fields": reduced, "complete": True})["fields"],
                "whole_proc_status_not_published": True,
            }
        return output

    # Every retained failure-file value used below must equal its original ZIP JSON.
    observation = obj(original_case.get("failure_observations", {}))
    files = obj(observation.get("files", {}))
    file_projection = {}
    for name in OBSERVED_FILES:
        if name not in files:
            continue
        row = obj(files[name])
        projected = metadata(row)
        if row.get("status") == "retained":
            path = "failed-original-" + name
            need(row.get("path") == path, "ORIGINAL_OBSERVATION_PATH")
            member_name = prefix + "formal/failed/" + path
            need(member_name in retained and pin(retained[member_name]) ==
                 {"bytes": row.get("bytes"), "sha256": row.get("sha256")},
                 "OBSERVATION_ORIGINAL_BYTE_PIN")
            if "value" in row:
                need(canonical(decode(retained[member_name])) == canonical(row["value"]),
                     "OBSERVATION_ORIGINAL_JSON_VALUE")
            if name == "worker-release-launch-diagnostic.json" and "value" in row:
                projected["safe_diagnostic"] = diagnostic(row["value"])
            elif name == "exit.json" and "value" in row:
                projected["safe_terminal"] = terminal(row["value"])
        file_projection[name] = projected

    case_projection = {
        "schema": "hepta.inspect.original-worker-safe-case-projection.v1",
        "original_member": prefix + "formal/failed/CASE.json",
        "original_pin": pin(retained[prefix + "formal/failed/CASE.json"]),
        "original_json_fully_read_and_hashed_in_job": True,
        "original_json_not_published_to_log": True,
        "case": "failed", "status": "FAIL",
        "flags": selected(original_case, {key: boolean for key in (
            "fixture_controller_owner", "fixture_worker_business_program",
            "actual_production_start_source", "actual_sealed_entry_capture",
            "actual_sealed_worker_exec")}),
        "failure_file_metadata_and_safe_values": file_projection,
        "omitted_categories": [
            "request_and_profile_and_controller_and_source_values",
            "free_text_errors_and_tracebacks", "launcher_stdout_and_stderr",
            "unit_journal_tail_and_raw_kernel_audit_messages",
            "arbitrary_command_arguments_environment_and_paths",
        ],
    }
    if "launch_diagnostic" in original_case:
        direct = obj(original_case["launch_diagnostic"])
        case_projection["direct_launch_diagnostic"] = metadata(direct) | {
            "safe_value": diagnostic(direct["value"])}
    if "kernel_audit_window" in original_case:
        case_projection["kernel_audit_window"] = kernel_window(original_case["kernel_audit_window"])
    if "supervisor_context" in original_case:
        case_projection["supervisor_context"] = supervisor(original_case["supervisor_context"])
    if "error" in original_case:
        case_projection["original_error_not_published"] = omission(original_case["error"])

    report_projection = {
        "schema": "hepta.inspect.original-worker-safe-report-projection.v1",
        "original_member": prefix + "formal/REPORT.json",
        "original_pin": pin(retained[prefix + "formal/REPORT.json"]),
        "original_json_fully_read_and_hashed_in_job": True,
        "original_json_not_published_to_log": True,
        "status": "FAIL", "completed_cases": 0,
        "flags": selected(original_report, {key: boolean for key in (
            "cold_qualified", "default_route_enabled", "installed_production_lease_consumed",
            "full_hia_business_worker_qualified", "controller_owner_is_fixture",
            "cross_boot_qualified", "observer_restart_qualified", "whole_stack_closure")}),
        "failed_case_pin": metadata(index),
        "error_not_published": omission(original_report.get("error")),
        "free_text_error_can_include_nested_launcher_stderr": True,
    }
    if "kernel" in original_report:
        kernel = original_report["kernel"]
        need(type(kernel) is str and re.fullmatch("[A-Za-z0-9_.+~-]{1,256}", kernel),
             "KERNEL_RELEASE")
        report_projection["kernel"] = kernel
    for key in ("launcher_source_sha256", "qualifier_sha256", "context_observer_sha256"):
        if key in original_report:
            report_projection[key] = hash_word(original_report[key])
    if "source_sha256" in original_report:
        sources = obj(original_report["source_sha256"])
        need(set(sources) <= {"protocol", "native", "custody", "terminal", "capture", "directory"},
             "ORIGINAL_SOURCE_HASH_NAMES")
        report_projection["source_sha256"] = {key: hash_word(value) for key, value in sources.items()}

    PHASE = "complete_projection_output"
    outputs = {
        "REPORT.safe-projection.json": canonical(report_projection),
        "CASE.safe-projection.json": canonical(case_projection),
        "ZIP_MEMBER_MANIFEST.json": canonical({
            "schema": "hepta.inspect.original-artifact-all-members.v1",
            "whole_zip": {"bytes": ZIP_BYTES, "sha256": ZIP_SHA},
            "all_crc_and_extents_verified": True, "uncompressed_bytes": total,
            "members": member_manifest,
        }),
    }
    summary = {
        "schema": "hepta.inspect.original-worker-artifact-result.v1",
        "status": "COMPLETE_FIXED_ORIGINAL_ARTIFACT_SAFE_PROJECTION",
        "repository": REPO, "original_run_id": RUN_ID, "artifact_id": ARTIFACT_ID,
        "original_commit": ORIGINAL_COMMIT, "inspector_commit": inspector_commit,
        "inspector_source": pin(source_raw),
        "whole_zip": {"bytes": ZIP_BYTES, "sha256": ZIP_SHA},
        "all_members_crc_verified": len(member_manifest), "uncompressed_bytes": total,
        "original_member_pins": {name: {"bytes": size, "sha256": digest}
                                 for name, (size, digest) in TARGETS.items()},
        "raw_original_report_and_case_not_disclosed": True,
        "fixed_api_requests": API_REQUESTS, "original_zip_downloads": ZIP_DOWNLOADS,
        "worker_cases_replayed": 0, "rust_commands": 0, "subprocesses_started": 0,
        "original_case_status_retained": "FAIL",
        "outputs": {name: pin(raw) for name, raw in outputs.items()},
        "cpu_seconds_self": time.process_time(), "elapsed_seconds": time.monotonic() - START,
        "limits": {"script_alarm_seconds": 120, "cpu_seconds": 60,
                   "address_space_bytes": 512 << 20, "zip_total_bytes": MAX_UNCOMPRESSED},
    }
    need(API_REQUESTS == 3 and ZIP_DOWNLOADS == 1, "FIXED_REQUEST_COUNTS")
    lines = []
    for name, raw in outputs.items():
        whole = pin(raw)
        chunks = (len(raw) + 8191) // 8192
        lines.append(canonical({"marker": "HEPTA_ORIGINAL_ARTIFACT_BEGIN_V1",
                                "file": name, **whole, "chunks": chunks}))
        for index, at in enumerate(range(0, len(raw), 8192)):
            chunk = raw[at:at + 8192]
            lines.append(canonical({
                "marker": "HEPTA_ORIGINAL_ARTIFACT_CHUNK_V1", "file": name,
                "index": index, "offset": at, **pin(chunk),
                "base64": base64.b64encode(chunk).decode("ascii"),
            }))
        lines.append(canonical({"marker": "HEPTA_ORIGINAL_ARTIFACT_END_V1",
                                "file": name, **whole, "chunks": chunks}))
    lines.append(canonical({"marker": "HEPTA_ORIGINAL_ARTIFACT_COMPLETE_V1", "result": summary}))
    need(sum(map(len, lines)) <= MAX_OUTPUT, "PUBLIC_OUTPUT_BUDGET")
    for line in lines:
        sys.stdout.buffer.write(line)
    sys.stdout.buffer.flush()
    signal.alarm(0)
    return 0

if __name__ == "__main__":
    try:
        limits()
        exit_code = execute()
    except BaseException as error:
        # Never render arbitrary exception text, HTTP headers, response bodies,
        # environment values or the signed storage URL.
        code = str(error) if type(error) is Refused else "UNEXPECTED_INSPECTION_FAILURE"
        if not code or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789" for c in code):
            code = "UNEXPECTED_INSPECTION_FAILURE"
        safe = ('{"marker":"HEPTA_ORIGINAL_ARTIFACT_REJECTED_V1","phase":"' + PHASE
                + '","code":"' + code + '","complete":false}\n').encode("ascii")
        try:
            os.write(1, safe)
        except BaseException:
            pass
        exit_code = 1
    raise SystemExit(exit_code)
