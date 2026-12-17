#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Finite public-source qualification. No private data, service or native FFI."""
import hashlib
import json
import math
import os
from pathlib import Path
import re
import resource
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import time

PINNED = {
  "src/mcp/wsp_domain_owner/f64_native_chain/f64_artifact.rs": {
    "bytes": 8711,
    "sha256": "6d273839037cb61a73d65957fdf04c528ac8934cf6f449a8f93acefa59b7a8b0"
  },
  "src/mcp/wsp_domain_owner/f64_native_chain/packet.rs": {
    "bytes": 14411,
    "sha256": "815bf38d0de8bae6284fc3c758a623c545093b4147bd046fdbe927b01cb23a45"
  },
  "src/mcp/wsp_domain_owner/f64_native_chain/product/mod.rs": {
    "bytes": 15795,
    "sha256": "e9cb5997a50da9ad9e5e8c8afc710afb4837a0551d9b5bd6ed2f1db7917f6ea5"
  },
  "src/mcp/wsp_domain_owner/f64_native_chain/product/profile.rs": {
    "bytes": 18810,
    "sha256": "aaf0a4c90e0a6ba779ae392519b17133ffbf412236cb2fd4f53fb49490fb85a9"
  },
  "src/mcp/wsp_domain_owner/f64_native_chain/product/store.rs": {
    "bytes": 11046,
    "sha256": "bbe8015173d2699922605588635ede14b0601fdd1ab896ecaec3af24b7c82503"
  },
  "src/mcp/wsp_domain_owner/f64_native_chain/product/two_coordinate.rs": {
    "bytes": 11345,
    "sha256": "73007231739ea85a6ebe98c54cf5e194bb1a84212689fb6ba5d99ad43eeb9a9f"
  },
  "src/mcp/wsp_domain_owner/f64_native_chain/product/two_coordinate_native.rs": {
    "bytes": 16574,
    "sha256": "1282966cfbd885a16cf927f9f98e9320e14dbec1b3e29765ab7b637d0f5911e9"
  },
  "src/mcp/wsp_domain_owner/f64_native_chain/product/two_coordinate_quality.rs": {
    "bytes": 27114,
    "sha256": "4479c2b1d8f8f7f3d269ed8a74cbd7823b0841257d06ac432965141da42e5526"
  },
  "src/mcp/wsp_domain_owner/f64_native_chain/product/two_coordinate_rational.rs": {
    "bytes": 7329,
    "sha256": "de5e5dde08e2b611334953365ab1b4b3abf872ba524e3aff5c7be14ef1f65816"
  },
  "src/mcp/wsp_domain_owner/f64_native_chain/product/two_coordinate_tests.rs": {
    "bytes": 15535,
    "sha256": "1ccf47baf4267bbc0141b52d71eda0ebeb78e424ba6f83ff121ee7f84bd370ef"
  },
  "src/mcp/wsp_domain_owner/f64_native_chain/product/two_coordinate_worker.py": {
    "bytes": 9997,
    "sha256": "3a3ea8116a37fe823c3c120c3b36c02a80881e6fed84b1e8fdbc9a941905102d"
  },
  "Cargo.toml": {
    "bytes": 4259,
    "sha256": "bf00111f6ec88df9df4d0d1d14c125a64ce4f6bdc6724ba20e70498f56dcae7f"
  },
  "Cargo.lock": {
    "bytes": 90188,
    "sha256": "1509860cac0e7f26e6a845edfec1c87ae3bd92380ecaa357457e5263e861d631"
  },
  "rustfmt.toml": {
    "bytes": 17,
    "sha256": "bce79651b2e2ff42e1c54b9a26c5e17af5222f9f65ab51d9563a48fd159dae84"
  },
  "src/mcp/wsp_domain_owner/f64_native_chain/product/tests.rs": {
    "bytes": 9107,
    "sha256": "10a51ac723244589c7234eac76ad174539c4802abab7a119c99fbed456a3dba0"
  },
  "src/mcp/wsp_domain_owner/f64_native_chain/product/completion_tests.rs": {
    "bytes": 9002,
    "sha256": "d3b1399aec53ba5e4c00ee0b9a90c9ced1213b68d85d26885e10efb74ac6d224"
  },
  "src/mcp/wsp_domain_owner/f64_native_chain/product/negative_full64.rs": {
    "bytes": 36266,
    "sha256": "abb62d34c126cb808dad7d69751d01883b5b2bd0d2dade69ac6f762b4ac2d3a1"
  },
  "src/mcp/wsp_domain_owner/f64_native_chain/product/negative_full64_tests.rs": {
    "bytes": 10102,
    "sha256": "a87d4ba962f991d83fd74215d85d2edeb638ef5cae61d624289aadd9868eedce"
  },
  "src/mcp/wsp_domain_owner/f64_native_chain/product/two_coordinate_negative.rs": {
    "bytes": 12959,
    "sha256": "f9cbd47b479fce4ad9bd078e4f814bb7d7d83c1cb2129d641103a000961d812f"
  },
  "src/mcp/wsp_domain_owner/f64_native_chain/product/two_coordinate_negative_tests.rs": {
    "bytes": 6594,
    "sha256": "22bcc7b3fc8a8d97cbc73fbdff01c25ea33c1a623ee7a8e7fc03e5b1aeb301e0"
  }
}
NEW = [
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::exact_two_coordinate_support_and_inverse",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::legacy_bias_profile_does_not_accept_weight113",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::both_named_words_must_change",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::protected_full_model_content_rejected",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::inverse_requires_original_entire_gzip_not_just196",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::exact_q60_signed_zero_and_endpoints",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::q60_refuses_fractional_loss_nonfinite_and_subnormal",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::exact_q120_receipt_binds_two_words_and_protected_scope",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::strict_equalities_and_radius_cannot_be_rounded_to_pass",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::signed_zero_physical_change_is_not_nonempty_math_edit",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::full_width_refusal_and_zero_native_calls_never_mint_success",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::local_return_requires_whole_frame_context_and_image",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::exact_fraction_parser_rejects_noncanonical_or_oversized_input",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::root_mass_and_duplicate_atoms_cannot_be_silently_fixed",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::interior_stoploss_failure_is_not_hidden_by_equal_mean",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::group_cvar_is_mixture_before_quantile",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::full_support_proves_outer_tails_and_exact_intervals",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::original_outer_job_and_request_digest_are_exact",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::original_outer_nonzero_or_cancelled_terminal_refused",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::original_outer_complete_durable_and_full_logs_required",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_tests::original_outer_opaque_or_missing_start_refused"
]
OLD = [
  "mcp::wsp_domain_owner::f64_native_chain::product::tests::model_handle_rejects_stale_generation_owner_policy_and_pipeline",
  "mcp::wsp_domain_owner::f64_native_chain::product::tests::rollback_restores_bytes_without_aba_or_counter_wrap",
  "mcp::wsp_domain_owner::f64_native_chain::product::tests::writer_lease_survives_caller_drop_until_transport_guard_release",
  "mcp::wsp_domain_owner::f64_native_chain::product::tests::atomic_commit_recovers_both_publication_crash_windows",
  "mcp::wsp_domain_owner::f64_native_chain::product::tests::final_spawn_guard_rechecks_current_profile_and_writer_identity",
  "mcp::wsp_domain_owner::f64_native_chain::product::tests::private_custody_rejects_links_and_permissive_records",
  "mcp::wsp_domain_owner::f64_native_chain::product::tests::public_schema_excludes_raw_native_results_and_unversioned_edits",
  "mcp::wsp_domain_owner::f64_native_chain::product::tests::original_request_cannot_be_replaced_while_pending",
  "mcp::wsp_domain_owner::f64_native_chain::product::tests::new_model_directory_parent_sync_failure_blocks_writer_admission",
  "mcp::wsp_domain_owner::f64_native_chain::product::tests::existing_model_directory_sync_failure_keeps_current_record_unchanged"
]
COMPLETION = [
  "mcp::wsp_domain_owner::f64_native_chain::product::completion_tests::completion_absent_marker_distinguishes_unstarted_and_pending",
  "mcp::wsp_domain_owner::f64_native_chain::product::completion_tests::completion_matching_marker_binds_both_operations",
  "mcp::wsp_domain_owner::f64_native_chain::product::completion_tests::completion_corrupt_marker_never_reports_complete",
  "mcp::wsp_domain_owner::f64_native_chain::product::completion_tests::completion_marker_requires_original_request_and_commit",
  "mcp::wsp_domain_owner::f64_native_chain::product::completion_tests::completion_rejects_transplanted_request_operation_or_predecessor",
  "mcp::wsp_domain_owner::f64_native_chain::product::completion_tests::completion_rejects_noncanonical_duplicate_and_unknown_commit_records",
  "mcp::wsp_domain_owner::f64_native_chain::product::completion_tests::completion_commit_without_marker_remains_pending_after_publication",
  "mcp::wsp_domain_owner::f64_native_chain::product::completion_tests::completion_orphan_commit_is_not_reported_as_unstarted",
  "mcp::wsp_domain_owner::f64_native_chain::product::completion_tests::completion_only_accepts_closed_publication_names"
]
NEGATIVE = [
  "mcp::wsp_domain_owner::f64_native_chain::product::negative_full64::tests::exact_full64_negative_is_a_complete_valid_outcome",
  "mcp::wsp_domain_owner::f64_native_chain::product::negative_full64::tests::forged_acceptance_or_single_gate_cannot_override_exact_full64",
  "mcp::wsp_domain_owner::f64_native_chain::product::negative_full64::tests::omitted_world_or_crossed_law_cannot_complete",
  "mcp::wsp_domain_owner::f64_native_chain::product::negative_full64::tests::full_support_knots_cannot_be_omitted_or_forged",
  "mcp::wsp_domain_owner::f64_native_chain::product::negative_full64::tests::probability_mass_and_old_evidence_label_are_not_relaxed",
  "mcp::wsp_domain_owner::f64_native_chain::product::negative_full64::tests::margin_comparison_and_exact_aggregate_are_bound",
  "mcp::wsp_domain_owner::f64_native_chain::product::negative_full64::tests::real_local_exec_shape_does_not_invent_h_job_fields",
  "mcp::wsp_domain_owner::f64_native_chain::product::negative_full64::tests::wrong_session_failure_and_opaque_terminal_are_rejected",
  "mcp::wsp_domain_owner::f64_native_chain::product::negative_full64::tests::local_terminal_sha_and_source_dispatch_are_not_interchangeable",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_negative::tests::negative_commit_cannot_publish_candidate",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_negative::tests::rejection_restore_keeps_parent_with_one_generation_and_revocation",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_negative::tests::negative_restoration_is_apply_and_not_an_explicit_rollback",
  "mcp::wsp_domain_owner::f64_native_chain::product::two_coordinate_negative::tests::retained_negative_commit_cannot_change_the_full_parent_or_generation"
]
REPOSITORY = "TrillionniumFoundation/hepta-runtime"
BRANCH = "refs/heads/research/wsp-hia-dual-solve-20261213-5177"
WALL = 6600
MEM_MIN = 12 * 1024**3
DISK_MIN = 8 * 1024**3
DISK_STOP = 2 * 1024**3
AS_MAX = 14 * 1024**3
FILE_MAX = 2 * 1024**3
LOG_TOTAL = 32 * 1024**2
ONE_LOG = 16 * 1024**2
START = time.monotonic()
DEADLINE = START + WALL
STATE = {"schema": "wsp-public-two-coordinate-ci-result.v1", "status": "HOLD",
         "complete": False, "new_expected": 21, "old_expected": 10, "completion_expected": 9,
         "new_passed": 0, "old_passed": 0, "completion_passed": 0,
         "negative_expected": 13, "negative_passed": 0, "records": [],
         "failures": [], "private_inputs": 0, "native_FFI": 0,
         "Actor": 0, "runtime_transaction_canary": False,
         "full_project_CI": False, "source_format_modified": False}
USED_LOG = 0
OUTPUTS = set()
OUTPUT_BYTES = 0
ROOT = None
WORK = None
ENV = None
SOURCE_BEFORE = {}
TOOLS = {}
BINARY = None


def identity(s):
    return [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid,
            s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns]


def remaining():
    left = DEADLINE - time.monotonic()
    if left <= 0:
        raise RuntimeError("finite owner wall exhausted")
    return left


def pin(path, cap=FILE_MAX, check_time=True):
    path = Path(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size > cap:
            raise RuntimeError("ordinary bounded file required: " + str(path))
        digest = hashlib.sha256()
        count = 0
        while True:
            if check_time:
                remaining()
            part = os.read(fd, min(1024**2, before.st_size + 1 - count))
            if not part:
                break
            count += len(part)
            digest.update(part)
            if count > before.st_size:
                raise RuntimeError("file grew during read: " + str(path))
        after = os.fstat(fd)
        named = path.stat(follow_symlinks=False)
        if identity(before) != identity(after) or identity(after) != identity(named) or count != before.st_size:
            raise RuntimeError("complete file identity changed: " + str(path))
        return {"bytes": count, "sha256": digest.hexdigest(), "stat": identity(after)}
    finally:
        os.close(fd)


def read(path, cap):
    observed = pin(path, cap)
    with open(path, "rb") as stream:
        value = stream.read(cap + 1)
    if len(value) != observed["bytes"] or hashlib.sha256(value).hexdigest() != observed["sha256"]:
        raise RuntimeError("bounded byte read changed")
    return value


def put(name, value):
    global OUTPUT_BYTES
    destination = ROOT / name
    destination.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    if len(raw) > 4 * 1024**2 or OUTPUT_BYTES + len(raw) > 64 * 1024**2:
        raise RuntimeError("metadata or whole evidence byte cap")
    with open(destination, "xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    OUTPUTS.add(name)
    OUTPUT_BYTES += len(raw)


def resources():
    values = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        name, _, rest = line.partition(":")
        if name == "MemAvailable":
            values["mem_available_bytes"] = int(rest.split()[0]) * 1024
    values["disk_available_bytes"] = shutil.disk_usage(ROOT).free
    values["monotonic_elapsed_seconds"] = time.monotonic() - START
    return values


def child_limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (AS_MAX, AS_MAX))
    resource.setrlimit(resource.RLIMIT_FSIZE, (FILE_MAX, FILE_MAX))
    cpu = max(1, math.ceil(DEADLINE - time.monotonic()))
    resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))


def command(label, argv, seconds):
    global USED_LOG, OUTPUT_BYTES
    if not re.fullmatch(r"[A-Z0-9_]+", label):
        raise RuntimeError("fixed command label required")
    remaining()
    if resources()["disk_available_bytes"] < DISK_STOP:
        raise RuntimeError("disk reserve below stop threshold before " + label)
    limit = min(float(seconds), remaining())
    record = {"label": label, "argv": argv, "timeout_seconds": limit,
              "started_elapsed_seconds": time.monotonic() - START,
              "returncode": None, "logs_complete": False,
              "terminated_for_limit": None}
    STATE["records"].append(record)
    put("commands/" + label + ".intent.json", record)
    paths = [ROOT / ("logs/" + label + ".stdout"), ROOT / ("logs/" + label + ".stderr")]
    for path in paths:
        path.parent.mkdir(parents=True, exist_ok=True)
    streams = [open(path, "xb") for path in paths]
    OUTPUTS.update(path.relative_to(ROOT).as_posix() for path in paths)
    proc = None
    selector = selectors.DefaultSelector()
    counts = [0, 0]
    began = time.monotonic()
    problem = None
    try:
        proc = subprocess.Popen(argv, cwd=WORK, env=ENV, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True, preexec_fn=child_limits)
        record["pid"] = proc.pid
        for index, pipe in enumerate((proc.stdout, proc.stderr)):
            os.set_blocking(pipe.fileno(), False)
            selector.register(pipe, selectors.EVENT_READ, index)
        while selector.get_map() or proc.poll() is None:
            if time.monotonic() - began >= limit:
                problem = "command wall limit"
                break
            if resources()["disk_available_bytes"] < DISK_STOP:
                problem = "disk reserve stop"
                break
            for key, _ in selector.select(timeout=0.25):
                part = os.read(key.fileobj.fileno(), 65536)
                if not part:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    continue
                index = key.data
                room = min(ONE_LOG - counts[index], LOG_TOTAL - USED_LOG,
                           64 * 1024**2 - OUTPUT_BYTES)
                kept = part[:max(0, room)]
                streams[index].write(kept)
                counts[index] += len(kept)
                USED_LOG += len(kept)
                OUTPUT_BYTES += len(kept)
                if len(kept) != len(part):
                    problem = "bounded log cap; retained prefix is incomplete"
                    break
            if problem:
                break
        if problem:
            record["terminated_for_limit"] = problem
            try:
                os.killpg(proc.pid, signal.SIGKILL)
                record["owned_process_group_kill_requested"] = True
            except ProcessLookupError:
                record["owned_process_group_already_absent"] = True
        record["returncode"] = proc.wait(timeout=5)
        record["logs_complete"] = problem is None and not selector.get_map()
    except BaseException as exc:
        problem = problem or type(exc).__name__ + ": " + str(exc)
        record["error"] = problem
        if proc is not None and proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5)
        raise
    finally:
        selector.close()
        if proc is not None:
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None and not pipe.closed:
                    pipe.close()
        for stream in streams:
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
        record["wall_seconds"] = time.monotonic() - began
        record["stdout"] = pin(paths[0], ONE_LOG, check_time=False)
        record["stderr"] = pin(paths[1], ONE_LOG, check_time=False)
        put("commands/" + label + ".result.json", record)
    if problem:
        raise RuntimeError(label + ": " + problem)
    return record, read(paths[0], ONE_LOG), read(paths[1], ONE_LOG)


def require_command(label, argv, seconds):
    result, out, err = command(label, argv, seconds)
    if result["returncode"] != 0 or not result["logs_complete"]:
        raise RuntimeError(label + " failed; original logs retained")
    return out, err


def source_pins():
    result = {}
    for path, expected in PINNED.items():
        observed = pin(WORK / path, 2 * 1024**2)
        if any(observed[key] != expected[key] for key in ("bytes", "sha256")):
            raise RuntimeError("sealed source differs: " + path)
        result[path] = observed
    for path in (".github/workflows/wsp-two-coordinate-research.yml",
                 "scripts/wsp_two_coordinate_research_ci.py"):
        result[path] = pin(WORK / path, 2 * 1024**2)
    return result


def qualify():
    global WORK, ENV, SOURCE_BEFORE, TOOLS, BINARY, OUTPUT_BYTES
    if os.environ.get("GITHUB_REPOSITORY") != REPOSITORY or os.environ.get("GITHUB_REF") != BRANCH:
        raise RuntimeError("only the exact research branch is admitted")
    if os.environ.get("GITHUB_EVENT_NAME") != "push":
        raise RuntimeError("only this push-triggered qualification is admitted")
    commit = os.environ.get("GITHUB_SHA", "")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise RuntimeError("complete pushed commit required")
    WORK = Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)
    STATE["github"] = {key: os.environ.get(key) for key in
                       ("GITHUB_REPOSITORY", "GITHUB_REF", "GITHUB_SHA", "GITHUB_RUN_ID",
                        "GITHUB_RUN_ATTEMPT", "RUNNER_OS", "RUNNER_ARCH", "ImageOS", "ImageVersion")}
    STATE["resource_contract"] = {
        "wall_seconds": WALL, "MemAvailable_min_bytes": MEM_MIN,
        "disk_admission_bytes": DISK_MIN, "disk_stop_bytes": DISK_STOP,
        "per_process_address_space_bytes": AS_MAX,
        "per_file_child_write_limit_bytes": FILE_MAX,
        "captured_log_total_bytes": LOG_TOTAL, "per_stream_log_bytes": ONE_LOG,
        "cargo_build_jobs": 1, "CARGO_INCREMENTAL": "0",
        "disk_admission_is_not_a_proof_of_compile_space": True,
        "no_preinstalled_SDK_or_foreign_directory_deletion": True}
    initial = resources()
    STATE["resources_initial"] = initial
    put("RESOURCE_ADMISSION.json", {"observed": initial, "required": STATE["resource_contract"]})
    if initial.get("mem_available_bytes", 0) < MEM_MIN or initial["disk_available_bytes"] < DISK_MIN:
        raise RuntimeError("new Actions resource admission failed; no tool install/build/test")
    target = ROOT.parent / "target"
    cargo_home = ROOT.parent / "cargo-home"
    tmp = ROOT.parent / "tmp"
    for path in (target, cargo_home, tmp):
        path.mkdir(mode=0o700)
    ENV = {name: os.environ[name] for name in
           ("PATH", "HOME", "RUSTUP_HOME", "SSL_CERT_DIR", "SSL_CERT_FILE") if name in os.environ}
    ENV.update({"CARGO_HOME": str(cargo_home), "CARGO_TARGET_DIR": str(target),
                "CARGO_BUILD_JOBS": "1", "CARGO_INCREMENTAL": "0",
                "CARGO_NET_RETRY": "0", "CARGO_HTTP_TIMEOUT": "60",
                "RUSTUP_TOOLCHAIN": "1.95.0", "TMPDIR": str(tmp),
                "LC_ALL": "C.UTF-8", "LANG": "C.UTF-8", "TERM": "dumb",
                "CARGO_TERM_COLOR": "never", "RUST_TEST_THREADS": "1",
                "PYTHONDONTWRITEBYTECODE": "1", "GIT_OPTIONAL_LOCKS": "0"})
    head, _ = require_command("SOURCE_HEAD", ["git", "rev-parse", "HEAD"], 15)
    if head.decode().strip() != commit:
        raise RuntimeError("checkout is not exact pushed SHA")
    tree, _ = require_command("SOURCE_TREE", ["git", "rev-parse", "HEAD^{tree}"], 15)
    STATE["source_commit"] = commit
    STATE["source_tree"] = tree.decode().strip()
    clean, _ = require_command("SOURCE_CLEAN_BEFORE",
                               ["git", "status", "--porcelain", "--untracked-files=no"], 30)
    if clean:
        raise RuntimeError("tracked source is dirty before build")
    SOURCE_BEFORE = source_pins()
    put("SOURCE_BEFORE.json", SOURCE_BEFORE)
    for path in SOURCE_BEFORE:
        dest = ROOT / "source" / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        raw = read(WORK / path, 2 * 1024**2)
        if OUTPUT_BYTES + len(raw) > 64 * 1024**2:
            raise RuntimeError("source evidence byte cap")
        with open(dest, "xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        OUTPUTS.add(dest.relative_to(ROOT).as_posix())
        OUTPUT_BYTES += len(raw)
    rustup = shutil.which("rustup", path=ENV["PATH"])
    if rustup is None:
        raise RuntimeError("hosted runner rustup unavailable")
    TOOLS["rustup"] = {"path": str(Path(rustup).resolve(strict=True))}
    TOOLS["rustup"]["pin"] = pin(TOOLS["rustup"]["path"], 256 * 1024**2)
    require_command("TOOLCHAIN_INSTALL",
                    [rustup, "toolchain", "install", "1.95.0", "--profile", "minimal",
                     "--component", "rustfmt", "--no-self-update"], 600)
    for name in ("rustc", "cargo", "rustfmt"):
        out, _ = require_command("WHICH_" + name.upper(),
                                 [rustup, "which", "--toolchain", "1.95.0", name], 30)
        resolved = Path(out.decode().strip()).resolve(strict=True)
        TOOLS[name] = {"path": str(resolved), "pin": pin(resolved, 256 * 1024**2)}
    ENV["PATH"] = str(Path(TOOLS["cargo"]["path"]).parent) + os.pathsep + ENV["PATH"]
    ENV["RUSTC"] = TOOLS["rustc"]["path"]
    ENV["RUSTFMT"] = TOOLS["rustfmt"]["path"]
    rustc, _ = require_command("RUSTC_VERSION", [TOOLS["rustc"]["path"], "-vV"], 30)
    if not rustc.decode().startswith("rustc 1.95.0 "):
        raise RuntimeError("required Rust1.95.0 differs")
    require_command("CARGO_VERSION", [TOOLS["cargo"]["path"], "-V"], 30)
    require_command("RUSTFMT_VERSION", [TOOLS["rustfmt"]["path"], "--version"], 30)
    for name, value in (("python", sys.executable),
                        ("git", shutil.which("git", path=ENV["PATH"])),
                        ("cargo-fmt", shutil.which("cargo-fmt", path=ENV["PATH"])),
                        ("cc", shutil.which("cc", path=ENV["PATH"])),
                        ("ld", shutil.which("ld", path=ENV["PATH"])),
                        ("ar", shutil.which("ar", path=ENV["PATH"]))):
        if not value:
            raise RuntimeError("required hosted build tool unavailable: " + name)
        resolved = Path(value).resolve(strict=True)
        TOOLS[name] = {"path": str(resolved), "pin": pin(resolved, 256 * 1024**2)}
    put("TOOLS_BEFORE.json", TOOLS)
    cargo = TOOLS["cargo"]["path"]
    fmt, _, _ = command("FORMAT_CHECK", [cargo, "fmt", "--all", "--", "--check"], 120)
    STATE["format_passed"] = fmt["returncode"] == 0
    # A nonzero formatting gate remains a failure. Independent build/test
    # diagnostics use unchanged source and cannot turn that gate into a PASS.
    require_command("LOCKED_FETCH", [cargo, "fetch", "--locked", "--target",
                                    "x86_64-unknown-linux-gnu"], 600)
    before_build = resources()
    STATE["resources_before_build"] = before_build
    if before_build["mem_available_bytes"] < MEM_MIN or before_build["disk_available_bytes"] < DISK_MIN:
        raise RuntimeError("fresh resource admission before compiler failed")
    build, _ = require_command("BUILD_LIBTEST",
                               [cargo, "test", "--offline", "--locked", "--lib", "--no-run",
                                "--message-format=json", "-j", "1"], 5400)
    artifacts = []
    for line in build.decode().splitlines():
        message = json.loads(line)
        target_info = message.get("target", {})
        if (message.get("reason") == "compiler-artifact" and
                message.get("profile", {}).get("test") is True and
                target_info.get("name") == "hepta_runtime" and
                target_info.get("kind") == ["lib"] and
                Path(target_info.get("src_path", "")) == WORK / "src/lib.rs"):
            artifacts.append(message)
    if len(artifacts) != 1 or not artifacts[0].get("executable"):
        raise RuntimeError("exact newly-built library test artifact must be unique")
    artifact = artifacts[0]
    binary = Path(artifact["executable"]).resolve(strict=True)
    if not binary.is_relative_to(target) or not os.access(binary, os.X_OK):
        raise RuntimeError("test binary is outside the fresh target")
    BINARY = {"path": str(binary), "pin": pin(binary), "cargo_artifact": artifact}
    put("BUILT_LIBTEST.json", BINARY)
    listing, _ = require_command("LIBTEST_LIST",
                                [str(binary), "--list", "--format", "terse"], 30)
    tests, benchmarks, summaries = [], [], []
    for line in listing.decode().splitlines():
        if not line:
            continue
        if line.endswith(": test"):
            tests.append(line[:-6])
        elif line.endswith(": benchmark"):
            benchmarks.append(line[:-11])
        elif re.fullmatch(r"\d+ tests?, \d+ benchmarks?", line):
            summaries.append(line)
        else:
            raise RuntimeError("unrecognized complete libtest inventory line")
    if len(tests) != len(set(tests)) or len(benchmarks) != len(set(benchmarks)) or len(summaries) > 1:
        raise RuntimeError("duplicate or malformed full libtest inventory")
    if summaries:
        counts = [int(n) for n in re.findall(r"\d+", summaries[0])]
        if counts != [len(tests), len(benchmarks)]:
            raise RuntimeError("libtest summary count differs from full list")
    if any(tests.count(name) != 1 for name in NEW + OLD + COMPLETION + NEGATIVE):
        raise RuntimeError("all53 exact named tests must occur once")
    put("LIBTEST_INVENTORY.parsed.json", {
        "observed_total_tests": len(tests), "observed_benchmarks": len(benchmarks),
        "complete_tests": tests, "new_expected": NEW, "old_expected": OLD,
        "completion_expected": COMPLETION, "negative_expected": NEGATIVE})
    test_deadline = min(DEADLINE, time.monotonic() + 600)
    for index, name in enumerate(NEW + OLD + COMPLETION + NEGATIVE):
        seconds = min(60, test_deadline - time.monotonic())
        if seconds <= 0:
            raise RuntimeError("finite53-test stage exhausted")
        raw, _ = require_command("TEST_" + str(index + 1).zfill(2),
                                 [str(binary), name, "--exact", "--nocapture", "--test-threads=1"],
                                 seconds)
        summaries = re.findall(
            r"^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; \d+ filtered out; finished in .+$",
            raw.decode(), flags=re.MULTILINE)
        if len(summaries) != 1:
            raise RuntimeError("test did not report exactly1 pass and0 ignored: " + name)
        key = ("new_passed" if index < len(NEW) else
               "old_passed" if index < len(NEW) + len(OLD) else
               "completion_passed" if index < len(NEW) + len(OLD) + len(COMPLETION) else "negative_passed")
        STATE[key] += 1
    if source_pins() != SOURCE_BEFORE:
        raise RuntimeError("tracked selected source identity changed during qualification")
    for name, tool in TOOLS.items():
        if pin(tool["path"], 256 * 1024**2) != tool["pin"]:
            raise RuntimeError("tool identity changed: " + name)
    if pin(binary) != BINARY["pin"]:
        raise RuntimeError("new test ELF identity changed")
    clean, _ = require_command("SOURCE_CLEAN_AFTER",
                               ["git", "status", "--porcelain", "--untracked-files=no"], 30)
    if clean:
        raise RuntimeError("tracked source dirty after qualification")
    STATE["source_and_tools_unchanged"] = True
    STATE["all31_test_processes_passed"] = STATE["new_passed"] == 21 and STATE["old_passed"] == 10
    STATE["all40_test_processes_passed"] = (STATE["all31_test_processes_passed"] and
                                             STATE["completion_passed"] == 9)
    STATE["all53_test_processes_passed"] = (STATE["all40_test_processes_passed"] and
                                             STATE["negative_passed"] == 13)
    if not STATE["all53_test_processes_passed"]:
        raise RuntimeError("exact 21+10+9+13 test counts differ")
    if not STATE["format_passed"]:
        raise RuntimeError("original FORMAT_CHECK failed; build/tests are diagnostics only")
    STATE["complete"] = True
    STATE["status"] = "PASS_SCOPED_53_RUST_TESTS"


def main():
    global ROOT
    os.umask(0o022)
    run = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    if not re.fullmatch(r"[1-9][0-9]*", run) or not re.fullmatch(r"[1-9][0-9]*", attempt):
        raise RuntimeError("original GitHub run identity required")
    parent = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True) / ("wsp-two-coordinate-" + run + "-" + attempt)
    parent.mkdir(mode=0o700)
    ROOT = parent / "evidence"
    ROOT.mkdir(mode=0o700)
    try:
        qualify()
    except BaseException as exc:
        STATE["failures"].append({"type": type(exc).__name__, "message": str(exc)})
        STATE["complete"] = False
        STATE["status"] = "HOLD"
    STATE["work_before_final_evidence_wall_seconds"] = time.monotonic() - START
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    STATE["reaped_children_cpu_seconds"] = usage.ru_utime + usage.ru_stime
    STATE["resources_final"] = resources()
    started_tests = {r["argv"][1] for r in STATE["records"]
                     if r["label"].startswith("TEST_") and r.get("pid")}
    STATE["actual_started_test_processes"] = len(started_tests)
    STATE["remaining_unexecuted_exact_names"] = [n for n in NEW + OLD + COMPLETION + NEGATIVE if n not in started_tests]
    put("RESULTS.json", STATE)
    manifest = {}
    # 68 command records * 4 members + 22 source files + 6 fixed metadata = 300.
    # MANIFEST and COMPLETE are the final two extra files, so the archive has <=302.
    if len(OUTPUTS) > 300:
        raise RuntimeError("finite evidence member cap")
    for name in sorted(OUTPUTS):
        observed = pin(ROOT / name, ONE_LOG, check_time=False)
        manifest[name] = {key: observed[key] for key in ("bytes", "sha256")}
    put("MANIFEST.json", {"schema": "wsp-public-two-coordinate-ci-manifest.v1",
                          "files": manifest, "logs_total_bytes": USED_LOG,
                          "member_count": len(manifest),
                          "pre_manifest_total_bytes": sum(p["bytes"] for p in manifest.values())})
    complete = {"schema": "wsp-public-two-coordinate-ci-complete.v1",
                "complete": STATE["complete"], "status": STATE["status"],
                "source_commit": STATE.get("source_commit"),
                "owner_elapsed_before_complete_write_seconds": time.monotonic() - START,
                "new_passed": STATE["new_passed"],
                "old_passed": STATE["old_passed"], "completion_passed": STATE["completion_passed"],
                "negative_passed": STATE["negative_passed"],
                 "requires_original_GitHub_job_success": True,
                "result": {k: pin(ROOT / "RESULTS.json", ONE_LOG, check_time=False)[k]
                           for k in ("bytes", "sha256")},
                "manifest": {k: pin(ROOT / "MANIFEST.json", ONE_LOG, check_time=False)[k]
                             for k in ("bytes", "sha256")}}
    put("COMPLETE.json", complete)
    print(json.dumps(complete, sort_keys=True), flush=True)
    return 0 if STATE["complete"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
