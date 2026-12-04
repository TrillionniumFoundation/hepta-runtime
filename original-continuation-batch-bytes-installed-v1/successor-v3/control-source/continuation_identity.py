# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Data-only provenance for one explicitly selected native-to-original continuation.

This module neither executes native/Rust code nor changes CI environment values.
The original current_invocation function remains the authority for the *actual*
current execution. The producer's immutable invocation has a separate name.
The original native/capture/readback predicates remain mandatory at every caller.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
import gzip
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import signal
import stat
import sys
import time
import urllib.request

PROFILE = "hepta.runtime.batch-original-continuation.v1"
AUTHORITY_SHA256 = "94db6f9599fd34c52cbc9b755e98b374bfec2d9f066171ccdd19e36f999024af"
MAX_PROOF_FILE = 128 << 20
ORIGINAL_BUDGET = 180
IDENTITY_REQUEST_SECONDS = 15
SOURCE_FIELDS = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid",
                 "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
DIRECTORY_FIELDS = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid")


def require(value, message):
    if not value:
        raise ValueError("batch continuation: " + message)


def exact(actual, expected, message):
    require(type(actual) is type(expected) and actual == expected, message)


def unique(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON member")
            result[key] = value
        return result
    def bad(value):
        raise ValueError("batch continuation: non-finite JSON number " + value)
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)


def encoded(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False, allow_nan=False) + "\n").encode()


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def check_pin(raw, expected, label):
    require(type(expected) is dict and set(expected) in (
        {"bytes", "sha256"}, {"bytes", "sha256", "git_blob"}), label + " pin shape")
    require(type(expected["bytes"]) is int and 0 <= expected["bytes"] <= MAX_PROOF_FILE,
            label + " byte limit")
    actual = pin(raw)
    exact({key: actual[key] for key in expected}, expected, label + " full bytes")
    return actual


def stamp(value, fields=SOURCE_FIELDS):
    return tuple(getattr(value, name) for name in fields)


def held_read(path, expected=None, *, limit=MAX_PROOF_FILE):
    """Every ancestor stays open until final named reachability and leaf checks."""
    path = Path(path)
    require(path.is_absolute() and path == Path(os.path.abspath(path))
            and ".." not in path.parts and path.name not in ("", ".", ".."),
            "canonical absolute input path required")
    owned, edges = [], []
    error = None
    try:
        root = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        owned.append(root)
        require(stat.S_ISDIR(os.fstat(root).st_mode), "root is not a directory")
        parent = root
        for name in path.parts[1:-1]:
            before = os.stat(name, dir_fd=parent, follow_symlinks=False)
            require(stat.S_ISDIR(before.st_mode), "input parent is not an ordinary directory")
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                         dir_fd=parent)
            owned.append(fd)
            exact(stamp(os.fstat(fd), DIRECTORY_FIELDS), stamp(before, DIRECTORY_FIELDS),
                  "parent changed while opening")
            edges.append((parent, name, fd, stamp(before, DIRECTORY_FIELDS)))
            parent = fd
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=parent)
        owned.append(fd)
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and 0 <= before.st_size <= limit, "regular single-link bounded file required")
        data = bytearray()
        while True:
            block = os.read(fd, min(1 << 20, limit + 1 - len(data)))
            if not block:
                break
            data.extend(block)
            require(len(data) <= limit, "input exceeded complete-read limit")
        exact(stamp(os.fstat(fd)), stamp(before), "input descriptor changed during complete read")
        exact(stamp(os.stat(path.name, dir_fd=parent, follow_symlinks=False)),
              stamp(before), "input name changed during complete read")
        raw = bytes(data)
        exact(len(raw), before.st_size, "short input read")
        if expected is not None:
            check_pin(raw, expected, str(path))
        return raw
    except BaseException as caught:
        error = caught
        raise
    finally:
        failures = []
        for parent, name, fd, before in reversed(edges):
            try:
                exact(stamp(os.fstat(fd), DIRECTORY_FIELDS), before, "held parent changed")
                exact(stamp(os.stat(name, dir_fd=parent, follow_symlinks=False), DIRECTORY_FIELDS),
                      before, "named parent is no longer reachable")
            except BaseException as caught:
                failures.append(caught)
        for fd in reversed(owned):
            try:
                os.close(fd)
            except BaseException as caught:
                failures.append(caught)
        if failures and error is None:
            raise failures[0]


def load_authority(path):
    raw = held_read(path, limit=1 << 20)
    exact(hashlib.sha256(raw).hexdigest(), AUTHORITY_SHA256, "frozen authority whole SHA")
    value = unique(raw)
    exact(value["schema"], "hepta.runtime.batch-continuation-fixed-authority.v1",
          "frozen authority schema")
    return value, pin(raw)


def verify_current_api(jobs, environment, observed_checkout, expected_job_name):
    """Admit one actual execution without reusing the producer's environment."""
    exact(environment.get("GITHUB_ACTIONS"), "true", "actual Actions execution required")
    repository = environment.get("GITHUB_REPOSITORY")
    exact(repository, "TrillionniumFoundation/hepta-runtime", "actual repository")
    run, attempt = environment.get("GITHUB_RUN_ID"), environment.get("GITHUB_RUN_ATTEMPT")
    require(type(run) is str and re.fullmatch(r"[1-9][0-9]*", run)
            and type(attempt) is str and re.fullmatch(r"[1-9][0-9]*", attempt),
            "actual run/attempt missing")
    head = environment.get("GITHUB_SHA")
    require(type(head) is str and re.fullmatch(r"[0-9a-f]{40}", head),
            "actual head missing")
    exact(observed_checkout, head, "actual observer checkout must equal current run head")
    require(type(expected_job_name) is str and expected_job_name,
            "frozen caller must name its actual job")
    require(type(jobs) is dict and type(jobs.get("total_count")) is int
            and type(jobs.get("jobs")) is list and jobs["total_count"] == len(jobs["jobs"]),
            "complete current attempt job inventory required")
    rows = [row for row in jobs["jobs"] if row.get("name") == expected_job_name]
    exact(len(rows), 1, "current recipe job is missing or ambiguous")
    row = rows[0]
    for key, value in {"run_id": int(run), "run_attempt": int(attempt), "head_sha": head,
                       "status": "in_progress", "conclusion": None}.items():
        exact(row.get(key), value, "current job " + key)
    require(type(row.get("id")) is int and row["id"] > 0
            and type(row.get("runner_id")) is int and row["runner_id"] > 0
            and row.get("runner_name") == environment.get("RUNNER_NAME")
            and type(row.get("started_at")) is str and row.get("completed_at") is None,
            "current actual runner/start identity")
    parsed = datetime.fromisoformat(row["started_at"].replace("Z", "+00:00"))
    require(parsed.tzinfo is not None, "current job start has no timezone")
    exact(row.get("run_url"), "https://api.github.com/repos/" + repository
          + "/actions/runs/" + run, "current job run URL")
    return {"repository": repository, "run": int(run), "attempt": int(attempt),
            "invocation": run + "-" + attempt, "head": head,
            "job": row["id"], "job_name": expected_job_name,
            "runner_id": row["runner_id"], "runner_name": row["runner_name"],
            "started_at": row["started_at"]}


@contextmanager
def request_deadline(seconds):
    """One wall clock for HTTP open/read/close; never replace an earlier alarm."""
    require(signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)
            and signal.SIGALRM not in signal.sigpending(), "existing alarm cannot be replaced")
    blocked = signal.pthread_sigmask(signal.SIG_BLOCK, [])
    require(signal.SIGALRM not in blocked, "blocked alarm cannot enforce request wall time")
    started = time.monotonic()
    previous = signal.getsignal(signal.SIGALRM)
    def expired(signum, frame):
        raise TimeoutError("batch continuation identity request exceeded its original 15 seconds")
    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield started
        require(time.monotonic() - started < seconds, "identity request deadline passed")
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def capture_current(environment, observed_checkout, expected_job_name, token):
    require(type(token) is str and token, "read-only Actions token required")
    run, attempt = environment.get("GITHUB_RUN_ID"), environment.get("GITHUB_RUN_ATTEMPT")
    require(type(run) is str and re.fullmatch(r"[1-9][0-9]*", run)
            and type(attempt) is str and re.fullmatch(r"[1-9][0-9]*", attempt),
            "current API address must be numeric")
    url = ("https://api.github.com/repos/TrillionniumFoundation/hepta-runtime/actions/runs/"
           + run + "/attempts/" + attempt + "/jobs?per_page=100")
    request = urllib.request.Request(url, headers={"Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "hepta-explicit-original-continuation"})
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise ValueError("batch continuation: current identity redirects are forbidden")
    with request_deadline(IDENTITY_REQUEST_SECONDS) as sent:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=IDENTITY_REQUEST_SECONDS) as response:
            require(response.status == 200 and response.geturl() == url,
                    "current identity API status or redirect differs")
            raw = response.read((2 << 20) + 1)
            require(len(raw) <= 2 << 20, "current API response limit")
        identity = verify_current_api(unique(raw), environment, observed_checkout, expected_job_name)
        elapsed = time.monotonic() - sent
        require(elapsed < IDENTITY_REQUEST_SECONDS, "current request wall deadline")
    return {"schema": "hepta.runtime.actual-continuation-job.v1", "identity": identity,
            "complete_jobs_api": pin(raw), "request_seconds": elapsed,
            "request_budget_seconds": IDENTITY_REQUEST_SECONDS,
            "execution_qualified": False}, raw


def verify_origin(authority, proof):
    """Reopen fixed complete proof bytes; these are history, never a new gate PASS."""
    exact(set(proof), set(authority["proof_files"]), "complete frozen proof namespace")
    for name, expected in authority["proof_files"].items():
        check_pin(proof[name], expected, name)
    owner = unique(proof["reader-owner.json"])
    seal_phase = unique(proof["seal-phase.json"])
    transport_phase = unique(proof["transport-phase.json"])
    final = unique(proof["final-phase.json"])
    jobs = unique(proof["terminal-jobs.json"])
    collector = authority["collector"]
    rows = [j for j in jobs["jobs"] if j.get("id") == collector["job"]]
    exact(len(rows), 1, "one completed original collector job")
    job = rows[0]
    for key, value in {"run_id": collector["run"], "run_attempt": collector["attempt"],
                       "head_sha": collector["head"], "status": "completed",
                       "conclusion": "success", "started_at": collector["started_at"],
                       "completed_at": collector["completed_at"]}.items():
        exact(job.get(key), value, "collector terminal " + key)
    elapsed = (datetime.fromisoformat(job["completed_at"].replace("Z", "+00:00"))
               - datetime.fromisoformat(job["started_at"].replace("Z", "+00:00"))).total_seconds()
    exact(elapsed, float(collector["whole_job_seconds"]), "whole original job elapsed")
    require(elapsed < collector["budget_seconds"] == 900, "original whole-job budget")
    required_steps = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,25,26,50,51,52,53}
    exact({s["number"] for s in job["steps"] if s["conclusion"] == "success"},
          required_steps, "all original collector and post steps")
    for phase, record in (("seal", seal_phase), ("transport", transport_phase), ("final", final)):
        exact(record["status"], "COMPLETE_ORIGINAL_COLLECTOR_PHASE", phase + " completion")
        exact(record["phase"], phase, phase + " kind")
        exact(record["original_returncode"], 0, phase + " actual returncode")
        exact(record["runtime"], authority["runtime"], phase + " Runtime")
        exact(record["runtime_tree"], authority["runtime_tree"], phase + " tree")
        exact(record["compiler"], authority["compiler"], phase + " historical compiler")
        exact(record["invocation"], authority["native_invocation"], phase + " source invocation")
        exact(record["actual_job"]["id"], collector["job"], phase + " original job")
        exact(record["actual_job"]["run_id"], collector["run"], phase + " original run")
        exact(record["actual_job"]["head_sha"], collector["head"], phase + " execution head")
        exact(record["F23_or_R9_qualified"], False, phase + " unrelated qualification")
        exact(record["fresh_stage_budget_created"], False, phase + " no new clock")
        exact(record["runtime_implementation_before"], record["runtime_implementation_after"],
              phase + " full Runtime source closure")
        exact(record["observer_implementation_before"], record["observer_implementation_after"],
              phase + " full observer source closure")
        exact(record["absolute_deadline_monotonic"], seal_phase["absolute_deadline_monotonic"],
              phase + " shared original job deadline")
    exact(transport_phase["actual_seal_report"], pin(proof["seal-phase.json"])["sha256"],
          "transport actual seal receipt")
    exact(final["seal_report_sha256"], pin(proof["seal-phase.json"])["sha256"], "final actual seal")
    exact(final["transport_report_sha256"], pin(proof["transport-phase.json"])["sha256"], "final transport")
    exact(owner["status"], "COMPLETE_ORIGINAL_READER_STATEMENTS", "whole original readers")
    cleanup = owner["cleanup"]
    require(cleanup["complete"] is True and cleanup["observed_echild"] is True
            and cleanup["errors"] == [] and cleanup["remaining_children"] == []
            and cleanup["cleanup_seconds"] == 3 and 0 <= cleanup["elapsed_seconds"] < 3,
            "original complete owned cleanup")
    exact(len(owner["children"]), 2, "two original reader children")
    exact(set(owner["exit_codes"]), {str(x["pid"]) for x in owner["children"].values()},
          "all original child terminal identities")
    require(all(type(code) is int and code == 0 for code in owner["exit_codes"].values()),
            "all original reader children actually succeeded")
    compressed = proof["complete-semantic-values.json.gz"]
    with gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb") as handle:
        semantic_raw = handle.read(MAX_PROOF_FILE + 1)
        require(len(semantic_raw) <= MAX_PROOF_FILE and handle.read(1) == b"",
                "complete semantic decoded limit")
    check_pin(semantic_raw, authority["semantic"], "all 84 complete raw reader values")
    semantic = unique(semantic_raw)
    exact(set(semantic), {"source", "plan", "input_report", "completed_statements", "complete_reader_values"},
          "whole semantic object fields")
    exact(semantic["completed_statements"], list(range(144)), "all original statements")
    exact(len(semantic["complete_reader_values"]), 84, "whole original returned-value set")
    for key in ("source", "plan", "input_report"):
        exact(semantic[key], owner[key], "raw values and actual Owner " + key)
    exact(seal_phase["complete_semantic_values"], authority["semantic"], "seal retains complete values")
    exact(seal_phase["seals"], authority["native_files"], "both exact original seals")
    exact(owner["owner_binding"], seal_phase["original_owner"], "same original Owner")
    exact(set(owner["owner_binding"]["class_methods"]),
          {"__init__", "cleanup", "close", "launch", "observe", "on_signal", "reap", "tick"},
          "all eight unchanged original Owner methods")
    exact(owner["owner_binding"]["all_method_code_equal"], True, "original Owner actual code identity")
    mapping = unique(proof["transport-map.json"])
    exact(mapping["binding"]["runtime_source"], authority["runtime"], "full payload source")
    exact(mapping["binding"]["invocation"], authority["native_invocation"], "full payload invocation")
    exact(mapping["binding"]["native_sha256"], authority["native_files"]["original-native.json"]["sha256"],
          "full payload native seal")
    exact(len(mapping["references"]), 87339, "all original complete payload references")
    observation = transport_phase["original_transport_result"]
    exact(observation["transport_sha256"], pin(proof["transport-map.json"])["sha256"], "full map observed SHA")
    exact(observation["complete_files"], 87339, "full original file count")
    exact(observation["complete_bytes"], 7554922348, "full original logical bytes")
    exact(observation["all_original_bytes_retained"], True, "no omitted payload bytes")
    return {"schema": PROFILE, "native_invocation": authority["native_invocation"],
            "runtime": authority["runtime"], "runtime_tree": authority["runtime_tree"],
            "compiler": authority["compiler"], "collector": collector,
            "proof_files": {name: pin(raw) for name, raw in proof.items()},
            "native_files": authority["native_files"], "semantic": authority["semantic"],
            "complete_statements": 144, "complete_reader_values": 84,
            "complete_payload_files": 87339, "complete_payload_bytes": 7554922348,
            "original_native_invocation_rewritten": False, "current_environment_overridden": False,
            "original_recipe_success_inherited": False, "new_native_calls": 0}


def verify_physical_inputs(authority, source, output):
    source, output = Path(source), Path(output)
    raw = {name: held_read(output / name, expected) for name, expected in authority["native_files"].items()}
    native, report = unique(raw["original-native.json"]), unique(raw["original-native-report.json"])
    for key, value in {"source": str(source), "output": str(output),
                       "invocation": authority["native_invocation"]}.items():
        exact(native["context"].get(key), value, "actual native immutable context " + key)
    exact(native["context"]["checkout_head"], report["checkout_head"], "native recorded checkout identity")
    exact(report["qualification_pipeline"]["invocation"], authority["native_invocation"],
          "actual native producer invocation")
    for key, value in {"status":"NATIVE_COMPONENTS_PASS", "native_components_status":"PASS",
                       "rust_comparison_status":"PENDING"}.items():
        exact(report.get(key), value, "actual sealed native scope " + key)
    actual_sources = {}
    for row in authority["original_sources"]:
        actual = held_read(source / row["path"], {k: row[k] for k in ("bytes", "sha256")})
        actual_sources[row["path"]] = pin(actual)
        exact(report["source_sha256"].get(row["path"]), row["sha256"],
              "selected original implementation is inside the original native seal")
    return {"source": str(source), "output": str(output), "original_sources": actual_sources,
            "native_files": {name: pin(data) for name, data in raw.items()}}


def admit_source_invocation(source_invocation, current, origin, physical, legacy_current_invocation):
    """The original guard validates the actual current run; never pretend it is old."""
    exact(source_invocation, origin["native_invocation"], "requested native producer invocation")
    require(current["identity"]["invocation"] != source_invocation,
            "explicit continuation cannot disguise an ordinary same-run invocation")
    legacy_current_invocation(current["identity"]["invocation"])
    require(origin["original_native_invocation_rewritten"] is False
            and origin["current_environment_overridden"] is False
            and origin["original_recipe_success_inherited"] is False,
            "continuation provenance scope")
    exact(physical["native_files"], origin["native_files"], "actual two-seal physical provenance")
    return {"producer_invocation": source_invocation,
            "execution_invocation": current["identity"]["invocation"],
            "execution_identity": current["identity"],
            "origin": origin, "physical_inputs": physical,
            "original_recipe_budget_seconds": ORIGINAL_BUDGET,
            "old_same_run_consumer_claimed_pass": False}
