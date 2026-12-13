#!/usr/bin/env python3
# Copyright (c) 2026 Muvon Un Limited
"""Fixed 71 Rust unit tests; selected test bodies, build scripts and procedural macros execute."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import time

START_NS = time.monotonic_ns()
OWNER_SECONDS = 3000
DEADLINE_NS = START_NS + OWNER_SECONDS * 1_000_000_000
CLEANUP_END_NS = DEADLINE_NS + 3_000_000_000
WORK_END_NS = DEADLINE_NS - 60_000_000_000
SIGNALS = []
COMMANDS = []
GIT_ENV = None
OUT = None
ACTIVE = None
REPORT = None
RAW_LIMIT = 64 << 20
CONTROL_RAW_LIMIT = 4 << 20
RAW_TOTAL_LIMIT = 512 << 20
INLINE_LIMIT = 256 << 10
SCHEMA = "runtime.fixed-rust-selected-unit-tests.v1"
FIXED_SOURCE = "4bc0f4e2e06e4372abb40f26530fe15b20509ee7"
FIXED_TREE = "a47a59feaaf2c5d3bfb7741cbd5f95649185b26d"
FIXED_PARENT = "21df9ece5d33ae2267cb434e9152b456469d463d"
CONTROLLER_PARENT = "4bc0f4e2e06e4372abb40f26530fe15b20509ee7"
BRANCH = "audit/runtime-4bc0-selected-rust-unit-tests-a6095"
WORKFLOW = "Fixed Runtime 4bc0 selected Rust unit tests"
GROUPS = [
    {
        "label": "provider-unit-tests",
        "filter": "mcp::hia_provider::tests::",
        "source_path": "src/mcp/hia_provider_tests.rs",
        "expected_ids": [
            "mcp::hia_provider::tests::absent_native_helper_selection_preserves_legacy_profile_bytes",
            "mcp::hia_provider::tests::native_helpers_are_fixed_admin_inputs_and_change_the_existing_mutation_identity_body",
            "mcp::hia_provider::tests::native_helper_profiles_require_paired_pins_and_disjoint_admitted_paths",
            "mcp::hia_provider::tests::terminal_report_must_bind_exactly_the_selected_native_helpers",
            "mcp::hia_provider::tests::selfhost_selection_binds_fixed_argv_profile_and_existing_request_owner",
            "mcp::hia_provider::tests::selfhost_profiles_require_paired_pins_and_disjoint_admitted_paths",
            "mcp::hia_provider::tests::completed_emission_binds_the_selected_producer_and_selfhost_object_scope",
            "mcp::hia_provider::tests::observation_failure_keeps_original_operation_and_schema_without_transport_secrets",
            "mcp::hia_provider::tests::exact_replay_retains_the_same_owner_but_changed_payload_collides",
            "mcp::hia_provider::tests::code_and_profile_changes_do_not_allocate_a_fresh_mutation_key",
            "mcp::hia_provider::tests::only_the_installed_admin_command_and_pins_enter_the_process_owner",
            "mcp::hia_provider::tests::capture_paths_use_the_profile_host_and_reject_foreign_roots_or_authority",
            "mcp::hia_provider::tests::profiles_fail_closed_on_missing_pins_root_overlap_and_disallowed_writes",
            "mcp::hia_provider::tests::zero_exit_is_not_a_domain_result_and_every_report_identity_is_checked",
            "mcp::hia_provider::tests::runtime_operation_is_bound_to_the_complete_original_process",
            "mcp::hia_provider::tests::valid_schema_cannot_rebind_a_read_result_to_another_artifact",
            "mcp::hia_provider::tests::canonical_request_digest_matches_python_unicode_encoding",
            "mcp::hia_provider::tests::rollback_result_must_restore_the_requested_retained_generation",
            "mcp::hia_provider::tests::completed_version_reports_cannot_replay_or_skip_an_epoch",
            "mcp::hia_provider::tests::version_epoch_exhaustion_cannot_be_reported_as_completed",
            "mcp::hia_provider::tests::adoption_requires_a_fresh_generation_without_assuming_adjacent_versions",
            "mcp::hia_provider::tests::equivalent_capture_spelling_does_not_change_a_bound_original_request",
            "mcp::hia_provider::tests::pre_execution_admission_errors_offer_correction_without_an_operation_claim",
            "mcp::hia_provider::tests::maximum_utf8_capture_survives_json_escaping_within_the_full_worker_bound",
            "mcp::hia_provider::tests::worker_report_replay_cannot_restore_an_unscoped_legacy_proof",
            "mcp::hia_provider::tests::scoped_proof_claims_cannot_rebind_request_or_checker_identity",
            "mcp::hia_provider::tests::native_machine_proofs_bind_the_exact_artifact_and_build_receipt",
            "mcp::hia_provider::tests::scoped_checker_receipts_bind_the_selected_native_helper_installation",
            "mcp::hia_provider::tests::scoped_checker_selection_digest_cannot_be_replayed_across_installations",
            "mcp::hia_provider::tests::scalar_shared_selection_is_fixed_and_retains_original_request_owner",
            "mcp::hia_provider::tests::scalar_shared_selection_requires_exact_profile_and_paired_compiler",
            "mcp::hia_provider::tests::scalar_shared_emission_preserves_selected_format_and_nonexecution_scope",
            "mcp::hia_provider::tests::scalar_shared_proof_method_is_bound_to_its_selected_delivery",
            "mcp::hia_provider::tests::scalar_shared_execution_preserves_owner_and_binds_fixed_admin_inputs",
            "mcp::hia_provider::tests::scalar_shared_execution_requires_exact_selection_delivery_and_compiler",
            "mcp::hia_provider::tests::scalar_shared_execution_results_require_the_selected_profile_without_legacy_promotion",
            "mcp::hia_provider::tests::scalar_shared_execution_keeps_artifact_and_epoch_bindings",
            "mcp::hia_provider::tests::scalar_leaf_selection_requires_matching_delivery_execution_and_manifest_pins",
            "mcp::hia_provider::tests::scalar_leaf_selection_binds_fixed_argv_without_changing_the_operation_owner",
            "mcp::hia_provider::tests::scalar_leaf_selection_cannot_be_supplied_by_mcp_arguments",
            "mcp::hia_provider::tests::scalar_leaf_emission_binding_requires_explicit_leaf_codegen",
            "mcp::hia_provider::tests::scalar_leaf_proof_binding_cannot_reuse_the_b04_checker_identity",
            "mcp::hia_provider::tests::scalar_leaf_execution_binding_requires_the_new_explicit_execution_selection",
            "mcp::hia_provider::tests::typed_workspace_configuration_requires_exactly_seven_closed_admin_fields",
            "mcp::hia_provider::tests::typed_workspace_manifest_paths_and_digests_keep_the_existing_installation_policy",
            "mcp::hia_provider::tests::typed_workspace_absence_preserves_legacy_serialization_and_request_bytes",
            "mcp::hia_provider::tests::typed_workspace_fixed_argv_and_pins_bind_requests_without_new_owner_authority",
            "mcp::hia_provider::tests::typed_workspace_emission_binds_the_selected_unexecuted_elf_scope",
            "mcp::hia_provider::tests::typed_workspace_schema_valid_reports_cannot_switch_operator_selection",
            "mcp::hia_provider::tests::typed_workspace_verification_keeps_exact_core_only_claims_and_installation",
            "mcp::hia_provider::tests::typed_workspace_marker_never_grants_execution_activation_or_other_tool_scope",
            "mcp::hia_provider::tests::typed_workspace_admin_fields_remain_unavailable_to_tool_callers",
            "mcp::hia_provider::tests::typed_workspace_candidate_success_requires_the_selected_workspace_import"
        ]
    },
    {
        "label": "contract-unit-tests",
        "filter": "mcp::hia_contract::tests::",
        "source_path": "src/mcp/hia_contract_tests.rs",
        "expected_ids": [
            "mcp::hia_contract::tests::all_tools_expose_the_exact_reviewed_schemas",
            "mcp::hia_contract::tests::arbitrary_executables_and_unknown_nested_authority_are_not_tool_arguments",
            "mcp::hia_contract::tests::equivalence_and_refinement_cannot_omit_their_actual_subjects",
            "mcp::hia_contract::tests::version_numbers_remain_lossless_and_bounded",
            "mcp::hia_contract::tests::accepted_operations_cannot_claim_a_completed_result",
            "mcp::hia_contract::tests::emission_cannot_claim_execution_adoption_or_a_hidden_compiler",
            "mcp::hia_contract::tests::resource_uris_are_exact_opaque_names_and_pages_are_bounded",
            "mcp::hia_contract::tests::a_new_schema_constraint_cannot_be_silently_ignored",
            "mcp::hia_contract::tests::maximum_escaped_read_page_fits_the_actual_dual_content_wire_limit",
            "mcp::hia_contract::tests::every_proof_outcome_carries_its_scope_without_global_authority",
            "mcp::hia_contract::tests::legacy_proofs_and_missing_scope_or_checker_identity_are_rejected",
            "mcp::hia_contract::tests::proof_results_cannot_erase_obligations_or_claim_global_safety",
            "mcp::hia_contract::tests::lowering_plan_and_native_proofs_retain_the_exact_selected_subject",
            "mcp::hia_contract::tests::conditional_delivery_validates_only_the_selected_then_or_else_branch",
            "mcp::hia_contract::tests::typed_workspace_formats_keep_owner_selection_out_of_the_caller_schema",
            "mcp::hia_contract::tests::typed_workspace_result_contract_is_unexecuted_elf_or_core_admission_only"
        ]
    },
    {
        "label": "router-unit-tests",
        "filter": "mcp::server::server_tests::hia_registered_",
        "source_path": "src/mcp/server_tests.rs",
        "expected_ids": [
            "mcp::server::server_tests::hia_registered_router_metadata_matches_the_reviewed_catalog",
            "mcp::server::server_tests::hia_registered_typed_workspace_routes_keep_the_seven_owner_fields_private"
        ]
    }
]
EXPECTED_TESTS = 71
LIBTEST_STDOUT_LIMIT = 4 << 20
STEPS = [(group["label"], ["test", "--locked", "--all-features", "--lib", group["filter"],
          "--", "--test-threads=1"]) for group in GROUPS]



class ObservationError(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise ObservationError(message)


def signal_seen(number, _frame):
    SIGNALS.append({"signal": number, "monotonic_ns": time.monotonic_ns()})


def remaining():
    now = time.monotonic_ns()
    require(not SIGNALS, "interrupted by outer supervisor")
    require(now < DEADLINE_NS, "whole selected-unit owner deadline exceeded")
    return (DEADLINE_NS - now) / 1_000_000_000

def wire(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                       allow_nan=False) + "\n").encode("utf-8")

def digest(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def identity(info):
    return {"dev": info.st_dev, "ino": info.st_ino, "mode": info.st_mode,
            "uid": info.st_uid, "gid": info.st_gid, "nlink": info.st_nlink,
            "size": info.st_size, "mtime_ns": info.st_mtime_ns, "ctime_ns": info.st_ctime_ns}

def read_regular(path, limit, *, with_raw=True, timed=True):
    if timed:
        remaining()
    path = Path(path)
    prior = path.lstat()
    require(stat.S_ISREG(prior.st_mode) and not path.is_symlink(), "regular file required: " + str(path))
    require(prior.st_size <= limit, "file size ceiling: " + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(identity(before) == identity(prior), "file changed while opening: " + str(path))
        sha = hashlib.sha256()
        blob = hashlib.sha1(b"blob " + str(before.st_size).encode("ascii") + b"\0")
        blocks = []
        count = 0
        while True:
            if timed:
                remaining()
            block = os.read(fd, 1 << 20)
            if not block:
                break
            count += len(block)
            require(count <= limit and count <= before.st_size, "file grew while reading: " + str(path))
            sha.update(block)
            blob.update(block)
            if with_raw:
                blocks.append(block)
        after = os.fstat(fd)
        require(count == before.st_size and identity(before) == identity(after)
                and identity(after) == identity(path.lstat()), "file read identity drift: " + str(path))
        return {"path": str(path), "bytes": count, "sha256": sha.hexdigest(),
                "git_blob": blob.hexdigest(), "before": identity(before), "after": identity(after)}, (
                    b"".join(blocks) if with_raw else None)
    finally:
        os.close(fd)

def save(name, raw):
    path = OUT / name
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
    return {"path": name, **digest(raw)}

def group_exists(pgid):
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False


def clean_group(process):
    started = time.monotonic_ns()
    bound = min(started + 3_000_000_000, CLEANUP_END_NS)
    record = {"started_monotonic_ns": started, "deadline_monotonic_ns": bound,
              "signals": [], "group_absent": False, "leader_reaped": process.poll() is not None,
              "scope": "original process group and leader; not an ECHILD or detached-descendant proof"}
    if group_exists(process.pid) and time.monotonic_ns() < bound:
        try:
            os.killpg(process.pid, signal.SIGTERM)
            record["signals"].append("SIGTERM")
        except ProcessLookupError:
            pass
        soft_end = min(time.monotonic_ns() + 200_000_000, bound)
        while time.monotonic_ns() < soft_end and (process.poll() is None or group_exists(process.pid)):
            time.sleep(min(0.01, max(0.0, (soft_end - time.monotonic_ns()) / 1_000_000_000)))
    if group_exists(process.pid) and time.monotonic_ns() < bound:
        try:
            os.killpg(process.pid, signal.SIGKILL)
            record["signals"].append("SIGKILL")
        except ProcessLookupError:
            pass
    while time.monotonic_ns() < bound and (process.poll() is None or group_exists(process.pid)):
        time.sleep(min(0.01, max(0.0, (bound - time.monotonic_ns()) / 1_000_000_000)))
    record.update({"finished_monotonic_ns": time.monotonic_ns(),
                   "leader_reaped": process.poll() is not None,
                   "group_absent": not group_exists(process.pid), "returncode": process.returncode})
    record["within_cleanup_deadline"] = record["finished_monotonic_ns"] <= bound
    return record


def raw_total_bytes():
    total = 0
    for row in COMMANDS:
        for field in ("stdout_path", "stderr_path"):
            if row.get(field) is not None:
                path = OUT / row[field]
                try:
                    info = path.lstat()
                except FileNotFoundError:
                    continue
                require(stat.S_ISREG(info.st_mode) and not path.is_symlink(), "raw command file changed type")
                total += info.st_size
    return total


def command(label, argv, cwd, cap_seconds=10, *, work=False):
    global ACTIVE
    remaining()
    require(ACTIVE is None, "an original command still owns the capture scope")
    now = time.monotonic_ns()
    phase_end = WORK_END_NS if work else DEADLINE_NS - 3_000_000_000
    require(now < phase_end, "no command admission time remains")
    limit = ((phase_end - now) / 1_000_000_000 if cap_seconds is None
             else min(float(cap_seconds), (phase_end - now) / 1_000_000_000))
    require(limit > 0.05, "no bounded command admission time remains")
    number = len(COMMANDS)
    require(number < 160 and re.fullmatch("[a-z0-9-]{1,80}", label), "command inventory or label limit")
    base = "commands/%03d-%s" % (number, label)
    stdout_path = OUT / (base + ".stdout")
    stderr_path = OUT / (base + ".stderr")
    stdout_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    record = {"label": label, "argv": list(argv), "cwd": str(cwd), "child_limit_seconds": limit,
              "whole_deadline_monotonic_ns": DEADLINE_NS, "start_monotonic_ns": None,
              "exit_observed_monotonic_ns": None, "returncode": None, "failure": None,
              "cleanup": None, "stdout": None, "stderr": None,
              "stdout_path": stdout_path.relative_to(OUT).as_posix(),
              "stderr_path": stderr_path.relative_to(OUT).as_posix(),
              "raw_limit_each": RAW_LIMIT if work else CONTROL_RAW_LIMIT}
    COMMANDS.append(record)
    process = None
    problem = None
    out_fd = err_fd = None
    try:
        out_fd = os.open(stdout_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        err_fd = os.open(stderr_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        remaining()
        record["start_monotonic_ns"] = time.monotonic_ns()
        child_end = min(record["start_monotonic_ns"] + int(limit * 1_000_000_000), phase_end)
        record["child_deadline_monotonic_ns"] = child_end
        process = subprocess.Popen(list(argv), cwd=cwd, env=GIT_ENV, stdin=subprocess.DEVNULL,
                                   stdout=out_fd, stderr=err_fd, start_new_session=True)
        ACTIVE = process
        record["pid"] = process.pid
        while True:
            code = process.poll()
            observed = time.monotonic_ns()
            require(not SIGNALS, "command interrupted by outer supervisor")
            require(observed < child_end, "command deadline exceeded")
            require(os.fstat(out_fd).st_size <= record["raw_limit_each"]
                    and os.fstat(err_fd).st_size <= record["raw_limit_each"]
                    and raw_total_bytes() <= RAW_TOTAL_LIMIT,
                    "raw output ceiling exceeded; original files retained without truncation")
            if code is not None:
                record["returncode"] = code
                record["exit_observed_monotonic_ns"] = observed
                require(not group_exists(process.pid), "leader exited while original process group remains")
                break
            time.sleep(min(0.05, max(0.0, (child_end - observed) / 1_000_000_000)))
    except BaseException as exc:
        problem = exc
        record["failure"] = {"type": type(exc).__name__, "message": str(exc)}
    finally:
        if process is not None:
            try:
                record["returncode"] = process.poll()
                record["cleanup"] = clean_group(process)
            except BaseException as exc:
                record["cleanup"] = {"leader_reaped": process.poll() is not None,
                    "group_absent": False, "within_cleanup_deadline": False,
                    "error": type(exc).__name__ + ": " + str(exc),
                    "scope": "same original group; cleanup observation failed"}
                if problem is None:
                    problem = exc
            if record["cleanup"]["leader_reaped"] and record["cleanup"]["group_absent"]:
                ACTIVE = None
        for fd in (out_fd, err_fd):
            if fd is not None:
                try:
                    os.close(fd)
                except BaseException as exc:
                    if problem is None:
                        problem = exc
        for field, path in (("stdout", stdout_path), ("stderr", stderr_path)):
            try:
                # Hash after cleanup; a bounded but overlarge file is retained and never truncated.
                info, _ = read_regular(path, record["raw_limit_each"], with_raw=False, timed=False)
                record[field] = {**info, "relative_path": path.relative_to(OUT).as_posix(), "complete_hash": True}
            except BaseException as exc:
                record[field] = {"relative_path": path.relative_to(OUT).as_posix(),
                                 "complete_hash": False, "diagnostic": type(exc).__name__ + ": " + str(exc)}
                if problem is None:
                    problem = exc
        record["record"] = save(base + ".json", wire({key: value for key, value in record.items() if key != "record"}))
    if process is not None:
        cleanup = record["cleanup"]
        require(cleanup["leader_reaped"] and cleanup["group_absent"] and cleanup["within_cleanup_deadline"],
                "original child cleanup not complete within the declared cleanup endpoint")
    if problem is not None:
        raise ObservationError(record["failure"]["message"] if record["failure"] else str(problem))
    require(record["returncode"] == 0, "original command returned " + str(record["returncode"]) + ": " + label)
    remaining()
    return record


def captured(record, field):
    info, raw = read_regular(OUT / record[field]["relative_path"], record["raw_limit_each"])
    require({key: info[key] for key in ("bytes", "sha256", "git_blob")}
            == {key: record[field][key] for key in ("bytes", "sha256", "git_blob")}, "original stream changed")
    return raw


def validate_test_stdout(raw, expected, label):
    """Accept only the exact successful libtest case set from this command."""
    require(isinstance(raw, bytes) and 0 < len(raw) <= LIBTEST_STDOUT_LIMIT,
            "bounded nonempty libtest stdout required: " + label)
    require(raw.endswith(b"\n") and all(byte == 10 or 32 <= byte <= 126 for byte in raw),
            "libtest stdout must be complete plain ASCII lines: " + label)
    lines = [line for line in raw.decode("ascii").split("\n") if line != ""]
    require(len(expected) > 0 and len(set(expected)) == len(expected),
            "nonempty unique expected test set required")
    require(len(lines) == len(expected) + 2, "libtest line count differs: " + label)
    require(lines[0] == "running %d tests" % len(expected), "libtest running count differs: " + label)
    actual = []
    for line in lines[1:-1]:
        match = re.fullmatch(r"test ([A-Za-z0-9_:]+) \.\.\. ok", line)
        require(match is not None, "non-passing, ignored or malformed libtest case: " + label)
        actual.append(match.group(1))
    require(len(actual) == len(expected) and len(set(actual)) == len(actual)
            and set(actual) == set(expected), "missing, duplicate or unexpected executed test ID: " + label)
    result = re.fullmatch(
        r"test result: ok\. ([0-9]{1,7}) passed; ([0-9]{1,7}) failed; ([0-9]{1,7}) ignored; "
        r"([0-9]{1,7}) measured; ([0-9]{1,7}) filtered out; finished in ([0-9]{1,7}(?:\.[0-9]{1,9})?)s",
        lines[-1])
    require(result is not None, "one complete successful libtest summary required: " + label)
    passed, failed, ignored, measured, filtered = (int(result.group(i)) for i in range(1, 6))
    require(passed == len(expected) and failed == 0 and ignored == 0 and measured == 0,
            "libtest counts are not the exact all-executed set: " + label)
    return {"expected_ids": list(expected), "executed_ids": actual,
            "expected_count": len(expected), "passed": passed, "failed": failed,
            "ignored": ignored, "measured": measured, "filtered_out": filtered,
            "elapsed_seconds_text": result.group(6), "zero_tests_rejected": True,
            "exact_set_observed": True}


def retain_test_result(record, group):
    info, raw = read_regular(OUT / record["stdout"]["relative_path"], LIBTEST_STDOUT_LIMIT)
    require(all(info[key] == record["stdout"][key] for key in ("bytes", "sha256", "git_blob")),
            "original libtest stdout changed before bounded parsing")
    parsed = validate_test_stdout(raw, group["expected_ids"], group["label"])
    result = {"schema": "runtime.fixed-rust-libtest-result.v1",
              "label": group["label"], "filter": group["filter"],
              "source_path": group["source_path"], "source_commit": FIXED_SOURCE,
              "source_tree": FIXED_TREE, "command_record": record["record"],
              "original_stdout": {key: record["stdout"][key]
                                  for key in ("relative_path", "bytes", "sha256", "git_blob")},
              "original_stderr": {key: record["stderr"][key]
                                  for key in ("relative_path", "bytes", "sha256", "git_blob")},
              "original_returncode": record["returncode"],
              "exit_observed_monotonic_ns": record["exit_observed_monotonic_ns"],
              "whole_deadline_monotonic_ns": DEADLINE_NS, "parsed": parsed,
              "qualification_scope": "only the fixed Rust unit-test IDs; outer success still required"}
    return save("test-results/" + group["label"] + ".json", wire(result))


def git(label, root, *arguments):
    record = command(label, [GIT_ENV["HIA_UNIT_GIT"], "-C", str(root), *arguments], root)
    require(captured(record, "stderr") == b"", "unexpected Git control stderr: " + label)
    return captured(record, "stdout"), record


def parse_tree(raw):
    require(raw.endswith(b"\0"), "complete ls-tree terminator required")
    rows = []
    seen = set()
    for entry in raw[:-1].split(b"\0"):
        head, path_raw = entry.split(b"\t", 1)
        mode, kind, oid, size = head.decode("ascii").split()
        path = path_raw.decode("utf-8", errors="strict")
        require(mode in ("100644", "100755") and kind == "blob" and re.fullmatch("[0-9a-f]{40}", oid),
                "unexpected source Git object")
        require(path and path not in seen and not path.startswith("/") and "\\" not in path
                and all(part not in ("", ".", "..") for part in path.split("/"))
                and not any(ord(char) < 32 or ord(char) == 127 for char in path), "unsafe/duplicate Git path")
        seen.add(path)
        rows.append({"path": path, "mode": mode, "git_blob": oid, "bytes": int(size)})
    return sorted(rows, key=lambda item: item["path"])

def checkout_snapshot(label, root, expected_commit, expected_tree=None, expected_parent=None,
                      expected_count=None, expected_bytes=None, required_files=None):
    head_raw, _ = git(label + "-head", root, "rev-parse", "--verify", "HEAD")
    require(head_raw == (expected_commit + "\n").encode(), "checkout HEAD differs")
    tree_raw, _ = git(label + "-tree", root, "rev-parse", "HEAD^{tree}")
    tree = tree_raw.decode("ascii").strip()
    require(re.fullmatch("[0-9a-f]{40}", tree) and (expected_tree is None or tree == expected_tree),
            "checkout tree differs")
    commit_raw, commit_record = git(label + "-commit", root, "cat-file", "-p", "HEAD")
    parents = re.findall(rb"^parent ([0-9a-f]{40})$", commit_raw.split(b"\n\n", 1)[0], re.M)
    if expected_parent is not None:
        require(parents == [expected_parent.encode()], "checkout sole parent differs")
    tree_list, tree_record = git(label + "-files", root, "ls-tree", "-r", "-l", "-z", "--full-tree", "HEAD")
    rows = parse_tree(tree_list)
    if expected_count is not None:
        require(len(rows) == expected_count, "checkout file count differs")
    if expected_bytes is not None:
        require(sum(row["bytes"] for row in rows) == expected_bytes, "checkout full byte count differs")
    index_raw, index_record = git(label + "-index", root, "ls-files", "--stage", "-z")
    expected_index = {(row["path"], row["mode"], row["git_blob"], "0") for row in rows}
    actual_index = []
    require(index_raw.endswith(b"\0"), "complete index required")
    for entry in index_raw[:-1].split(b"\0"):
        head, path_raw = entry.split(b"\t", 1)
        mode, oid, stage = head.decode("ascii").split()
        actual_index.append((path_raw.decode("utf-8", errors="strict"), mode, oid, stage))
    require(len(actual_index) == len(expected_index) and set(actual_index) == expected_index,
            "stage-0 index differs from original exact tree")
    status_raw, status_record = git(label + "-status", root, "status", "--porcelain=v1", "-z",
                                    "--untracked-files=all", "--ignored")
    require(status_raw == b"", "checkout contains tracked/untracked/ignored changes")
    observed = set()
    for directory, names, files in os.walk(root, followlinks=False):
        remaining()
        names.sort()
        if Path(directory) == root:
            require(".git" in names, "independent checkout needs a .git directory")
            names.remove(".git")
        for name in names:
            require(not (Path(directory) / name).is_symlink(), "directory symlink in checkout")
        for name in sorted(files):
            path = Path(directory) / name
            require(not path.is_symlink(), "file symlink in checkout")
            observed.add(path.relative_to(root).as_posix())
    require(observed == {row["path"] for row in rows}, "full working file set differs from tree")
    material = []
    selected = {}
    for row in rows:
        remaining()
        info, _ = read_regular(root / row["path"], max(row["bytes"], 1), with_raw=False)
        require(info["bytes"] == row["bytes"] and info["git_blob"] == row["git_blob"],
                "direct file bytes differ from Git blob: " + row["path"])
        actual_mode = "100755" if info["before"]["mode"] & 0o111 else "100644"
        require(actual_mode == row["mode"], "working file executable mode differs")
        material.append({**row, "sha256": info["sha256"]})
        if required_files and row["path"] in required_files:
            wanted = required_files[row["path"]]
            require(all(info[key] == wanted[key] for key in ("bytes", "sha256", "git_blob")),
                    "fixed required source file differs")
            selected[row["path"]] = info
    if required_files:
        require(set(selected) == set(required_files), "fixed source file missing")
    map_record = save(label + ".source-map.json", wire(material))
    return {"head": expected_commit, "tree": tree, "parents": [x.decode() for x in parents],
            "files": len(rows), "bytes": sum(row["bytes"] for row in rows), "source_map": map_record,
            "required_files": selected, "git_commit": commit_record["stdout"],
            "git_tree_listing": tree_record["stdout"], "git_index": index_record["stdout"],
            "git_status": status_record["stdout"]}

def same_snapshot(before, after):
    for key in ("head", "tree", "parents", "files", "bytes"):
        require(before[key] == after[key], "checkout before/after identity differs: " + key)
    for key in ("source_map", "git_index", "git_tree_listing", "git_commit", "git_status"):
        require(all(before[key][field] == after[key][field] for field in ("bytes", "sha256", "git_blob")),
                "checkout before/after raw identity differs: " + key)
    require(before["required_files"] == after["required_files"], "required source inode/bytes drift")

def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate input JSON field")
        result[key] = value
    return result

def failure(phase, exc):
    row = {"phase": phase, "type": type(exc).__name__, "message": str(exc),
           "monotonic_ns": time.monotonic_ns(), "command_count": len(COMMANDS)}
    REPORT["failures"].append(row)
    if REPORT["first_failure"] is None:
        REPORT["first_failure"] = row
    return row


def checkpoint():
    remaining()
    return save("checkpoints/%03d.json" % REPORT["checkpoint_count"], wire({
        "schema": SCHEMA, "status": REPORT["status"], "phase": REPORT["phase"],
        "source_commit": FIXED_SOURCE, "source_tree": FIXED_TREE,
        "first_failure": REPORT["first_failure"], "gates": REPORT["gates"],
        "commands_started": len(COMMANDS), "monotonic_ns": time.monotonic_ns(),
        "deadline_monotonic_ns": DEADLINE_NS}))


def mark_checkpoint():
    item = checkpoint()
    REPORT["checkpoints"].append(item)
    REPORT["checkpoint_count"] += 1


def resolved_tool(name):
    requested = shutil.which(name)
    require(requested is not None, "required tool missing: " + name)
    actual = Path(requested).resolve(strict=True)
    info, _ = read_regular(actual, 256 << 20, with_raw=False)
    require(info["before"]["mode"] & 0o111, "tool is not executable: " + name)
    return {"requested": requested, "resolved": str(actual), "file": info}


def bootstrap_tools():
    python = Path(sys.executable).resolve(strict=True)
    python_info, _ = read_regular(python, 256 << 20, with_raw=False)
    return {"python": {"requested": sys.executable, "resolved": str(python), "file": python_info},
            **{name: resolved_tool(name) for name in ("git", "rustup", "timeout")}}


def install_original_toolchain(controller, rustup):
    for label, args in (
        ("rust-install", ["toolchain", "install", "1.95.0", "--profile", "minimal"]),
        ("rust-components", ["component", "add", "rustfmt", "clippy", "--toolchain", "1.95.0"]),
        ("rust-default", ["default", "1.95.0"]),
    ):
        REPORT["phase"] = label
        mark_checkpoint()
        command(label, [str(rustup), *args], controller, None, work=True)
    REPORT["toolchain_install_commands_completed"] = 3


def toolchain_snapshot(label, controller, rustup):
    selected = {}
    versions = {}
    root = None
    for name in ("cargo", "rustc", "rustfmt", "cargo-fmt", "clippy-driver", "cargo-clippy", "rustdoc"):
        row = command(label + "-which-" + name,
                      [str(rustup), "which", "--toolchain", "1.95.0", name], controller)
        require(captured(row, "stderr") == b"", "unexpected rustup which stderr")
        raw = captured(row, "stdout")
        path_text = raw.decode("utf-8", errors="strict")
        require(path_text.endswith("\n") and path_text.count("\n") == 1, "one actual tool path required")
        requested_path = Path(path_text[:-1])
        require(requested_path.is_absolute(), "absolute toolchain path required")
        path = requested_path.resolve(strict=True)
        require(path.name == name and path.parent.name == "bin", "unexpected selected tool basename")
        candidate_root = path.parent.parent
        if root is None:
            root = candidate_root
        require(candidate_root == root, "selected compiler tools span different toolchains")
        info, _ = read_regular(path, 256 << 20, with_raw=False)
        require(info["before"]["mode"] & 0o111, "selected compiler tool is not executable")
        selected[name] = {**info, "requested_path": str(requested_path)}
    GIT_ENV["PATH"] = str(root / "bin") + os.pathsep + REPORT["initial_tool_search_PATH"]
    for name in ("cargo", "rustc", "rustfmt", "clippy-driver", "rustdoc"):
        argv = [selected[name]["path"], "--version"]
        if name == "rustc":
            argv.append("--verbose")
        row = command(label + "-version-" + name, argv, controller)
        versions[name] = {"stdout": digest(captured(row, "stdout")),
                          "stderr": digest(captured(row, "stderr")),
                          "stdout_text": captured(row, "stdout").decode("utf-8", errors="strict"),
                          "stderr_text": captured(row, "stderr").decode("utf-8", errors="strict"),
                          "command_record": row["record"]}
    require(re.search(r"^release: 1\.95\.0$", versions["rustc"]["stdout_text"], re.M),
            "actual rustc release is not 1.95.0")
    require(re.search(r"^host: x86_64-unknown-linux-gnu$", versions["rustc"]["stdout_text"], re.M),
            "actual compiler host differs from fixed Ubuntu x64 scope")
    require(re.match(r"cargo 1\.95\.0(?:\s|$)", versions["cargo"]["stdout_text"]),
            "actual cargo release is not 1.95.0")
    sysroot = command(label + "-sysroot", [selected["rustc"]["path"], "--print", "sysroot"], controller)
    require(captured(sysroot, "stderr") == b""
            and captured(sysroot, "stdout") == (str(root) + "\n").encode("utf-8"),
            "actual rustc sysroot differs from selected toolchain")
    driver_libraries = {}
    for path in sorted((root / "lib").glob("librustc_driver-*.so")):
        require(len(driver_libraries) < 4 and path.resolve(strict=True) == path,
                "bounded regular rustc driver libraries required")
        driver_libraries[path.name] = read_regular(path, 512 << 20, with_raw=False)[0]
    stable_versions = {name: {key: row[key] for key in ("stdout", "stderr", "stdout_text", "stderr_text")}
                       for name, row in versions.items()}
    return {"root": str(root), "executables": selected, "rustc_driver_libraries": driver_libraries,
            "versions": stable_versions, "version_records": {name: row["command_record"] for name, row in versions.items()},
            "scope": "selected Rust executables and rustc-driver libraries; not a hermetic OS or dependency-build provenance claim"}


def same_toolchain(before, after):
    for key in ("root", "executables", "rustc_driver_libraries", "versions"):
        require(before[key] == after[key], "Rust toolchain identity drift: " + key)


def resources():
    disk = os.statvfs(OUT)
    record = {"uid": os.getuid(), "euid": os.geteuid(), "gid": os.getgid(),
              "uname": list(os.uname()), "available_disk_bytes": disk.f_bavail * disk.f_frsize,
              "additional_memory_limit": None, "memory_limit_claim": False,
              "CARGO_BUILD_JOBS": "1", "CARGO_INCREMENTAL": "0"}
    try:
        page_size = os.sysconf("SC_PAGE_SIZE")
        record["physical_memory_bytes"] = os.sysconf("SC_PHYS_PAGES") * page_size
        record["available_physical_pages_bytes_observation"] = os.sysconf("SC_AVPHYS_PAGES") * page_size
        record["memory_observation_scope"] = "sysconf at observation time; not a cgroup or future-availability guarantee"
    except BaseException as exc:
        record["memory_observation_error"] = type(exc).__name__ + ": " + str(exc)
    return record


def main():
    global OUT, GIT_ENV, REPORT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--controller", required=True, type=Path)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    for path in (args.controller, args.source, args.output):
        require(path.is_absolute() and ".." not in path.parts, "explicit absolute path required")
    controller = args.controller.resolve(strict=True)
    source = args.source.resolve(strict=True)
    require(controller != source and not controller.is_relative_to(source) and not source.is_relative_to(controller),
            "controller and product checkouts must be independent")
    root_temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    run = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    require(re.fullmatch("[1-9][0-9]*", run) and re.fullmatch("[1-9][0-9]*", attempt), "actual run identity required")
    require(args.output.parent.resolve(strict=True) == root_temp
            and args.output.name == "runtime4bc0-unit-tests-" + run + "-" + attempt,
            "output must be a unique task directory under actual RUNNER_TEMP")
    require(not args.output.is_relative_to(source) and not args.output.is_relative_to(controller),
            "task evidence and target must be outside both checkouts")
    os.umask(0o077)
    args.output.mkdir(mode=0o700)
    OUT = args.output.resolve(strict=True)
    for name in ("temporary", "cargo-target"):
        (OUT / name).mkdir(mode=0o700)
    REPORT = {"schema": SCHEMA, "status": "RUNNING", "phase": "bootstrap",
              "scope": "71 selected Rust unit tests; exact provider53, contract16 and router2",
              "source_commit": FIXED_SOURCE, "source_tree": FIXED_TREE,
              "actual_controller_commit": os.environ.get("GITHUB_SHA"),
              "run_id": run, "run_attempt": attempt, "python_version": sys.version,
              "start_monotonic_ns": START_NS, "deadline_monotonic_ns": DEADLINE_NS,
              "work_end_monotonic_ns": WORK_END_NS, "cleanup_end_monotonic_ns": CLEANUP_END_NS,
              "owner_seconds": OWNER_SECONDS, "work_postcheck_reserve_seconds": 60,
              "cleanup_seconds": 3, "job_limit_minutes": 60,
              "source": {}, "controller": {}, "commands": COMMANDS,
              "gates": [{"ordinal": i + 1, "label": label, "official_argv": ["cargo", "+1.95.0", *args_],
                         "status": "NOT_RUN", "command": None, "failure": None, "test_result": None,
                          "expected_ids": GROUPS[i]["expected_ids"],
                          "expected_count": len(GROUPS[i]["expected_ids"])}
                        for i, (label, args_) in enumerate(STEPS)],
              "toolchain_install_commands_completed": 0,
              "checkpoints": [], "checkpoint_count": 0,
              "tools_before": None, "tools_after": None,
              "toolchain_before": None, "toolchain_after": None,
              "postchecks": {}, "first_failure": None, "failures": [], "signals": SIGNALS,
              "qualified": False, "qualification": {"selected_Rust_unit_tests_observed": False,
                 "all_Rust_tests": False, "MCP": False, "SSH": False,
                "Hepta_installation": False, "native": False, "cold": False, "solver": False,
                "release": False, "catalog_pair": False},
              "execution_semantics": "The 71 fixed product Rust unit-test bodies execute. Cargo can execute dependency build scripts and procedural macros. The selected tests do not schedule live HIA/SSH/MCP or ELF execution. No hermetic or all-suite claim.",
              "original_failure_preservation": "First failure is immutable; later gates stay NOT_RUN. Late output or postcheck failure vetoes any earlier successful command."}
    spec = None
    required_controller = None
    actual_commit = os.environ.get("GITHUB_SHA", "")
    try:
        require(sys.platform == "linux" and os.uname().machine == "x86_64"
                and sys.flags.isolated == 1 and sys.dont_write_bytecode is True,
                "Linux x64 isolated no-bytecode observer required")
        require(sys.version_info[:2] == (3, 14), "same Python3.14 minor as fixed Source55 observer required")
        require(os.environ.get("GITHUB_ACTIONS") == "true"
                and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
                "actual GitHub-hosted execution required")
        spec_info, spec_raw = read_regular(controller / "audit-controller/unit-tests-input.json", 64 << 10)
        REPORT["input"] = spec_info
        save("fixed-input.json", spec_raw)
        require(spec_info["sha256"] == os.environ.get("UNIT_INPUT_SHA256"), "fixed input digest differs")
        spec = json.loads(spec_raw.decode("utf-8", errors="strict"), object_pairs_hook=no_duplicates)
        require(spec["binding_finalized"] is True and spec["scope"] == "selected-rust-provider-contract-router-unit-tests",
                "disabled selected-unit input")
        require(spec["schema"] == "runtime.fixed-rust-selected-unit-input.v1"
                and spec["repository"] == "TrillionniumFoundation/hepta-runtime",
                "fixed selected-unit schema/repository required")
        require(spec["source"]["commit"] == FIXED_SOURCE and spec["source"]["tree"] == FIXED_TREE
                and spec["source"]["parent"] == FIXED_PARENT
                and spec["source"]["files"] == 5365 and spec["source"]["bytes"] == 163509743
                and spec["controller_parent"] == CONTROLLER_PARENT, "actual fixed product/parent identity differs")
        require(spec["controller_branch"] == BRANCH and spec["workflow_name"] == WORKFLOW
                and os.environ.get("GITHUB_REPOSITORY") == spec["repository"]
                and os.environ.get("GITHUB_REF") == "refs/heads/" + BRANCH
                and os.environ.get("GITHUB_WORKFLOW") == WORKFLOW
                and os.environ.get("GITHUB_EVENT_NAME") == "push", "exact independent workflow required")
        require(re.fullmatch("[0-9a-f]{40}", actual_commit), "actual controller commit required")
        require(spec["commands"] == [row["official_argv"] for row in REPORT["gates"]],
                "fixed three-group test command inventory differs")
        require(spec["test_groups"] == GROUPS and spec["expected_total_tests"] == EXPECTED_TESTS
                and [len(group["expected_ids"]) for group in GROUPS] == [53, 16, 2],
                "fixed 53/16/2 test identity inventory differs")
        require(len({name for group in GROUPS for name in group["expected_ids"]}) == EXPECTED_TESTS
                and all(all(name.startswith(group["filter"]) for name in group["expected_ids"])
                        for group in GROUPS), "duplicate test IDs or IDs outside fixed filters")
        require(spec["libtest_stdout_parse_limit_bytes"] == LIBTEST_STDOUT_LIMIT,
                "fixed libtest stdout parsing bound differs")
        require(spec["limits"] == {
            "job_timeout_minutes": 60, "driver_seconds": 3000, "outer_timeout_seconds": 3000,
            "outer_cleanup_seconds": 3, "command_cleanup_seconds": 3,
            "postcheck_reserve_seconds": 60, "control_command_seconds": 10,
            "raw_stream_bytes_each": RAW_LIMIT, "control_stream_bytes_each": CONTROL_RAW_LIMIT,
            "raw_stream_total_bytes": RAW_TOTAL_LIMIT, "controlled_stdout_bytes": INLINE_LIMIT,
            "additional_memory_limit": None, "memory_limit_claim": False},
            "reviewed limits differ")
        require(Path(__file__).resolve(strict=True) == controller / "audit-controller/run_unit_tests.py",
                "executed driver path differs")
        driver_info, _ = read_regular(Path(__file__).resolve(strict=True), 128 << 10)
        require(all(driver_info[k] == spec["driver"][k] for k in ("bytes", "sha256", "git_blob")),
                "actual driver bytes differ")
        REPORT["driver"] = driver_info
        REPORT["limits"] = spec["limits"]
        require(os.environ.get("CARGO_BUILD_JOBS") == "1" and os.environ.get("CARGO_INCREMENTAL") == "0",
                "original single-job nonincremental environment required")
        REPORT["initial_tool_search_PATH"] = os.environ["PATH"]
        names = ("PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LC_ALL", "TZ",
                 "CARGO_HOME", "RUSTUP_HOME", "GITHUB_ACTIONS", "RUNNER_ENVIRONMENT")
        GIT_ENV = {k: os.environ[k] for k in names if k in os.environ}
        GIT_ENV.update({"TMPDIR": str(OUT / "temporary"), "TMP": str(OUT / "temporary"),
                       "TEMP": str(OUT / "temporary"), "CARGO_TARGET_DIR": str(OUT / "cargo-target"),
                       "CARGO_BUILD_JOBS": "1", "CARGO_INCREMENTAL": "0", "RUSTUP_TOOLCHAIN": "1.95.0", "CARGO_TERM_COLOR": "never",
                       "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_REPLACE_OBJECTS": "1",
                       "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
                       "GIT_TERMINAL_PROMPT": "0"})
        REPORT["environment_policy"] = {"inherited_names": list(names),
            "recorded_fixed_values": {k: GIT_ENV[k] for k in (
                "TMPDIR", "CARGO_TARGET_DIR", "CARGO_BUILD_JOBS", "CARGO_INCREMENTAL",
                "RUSTUP_TOOLCHAIN", "CARGO_TERM_COLOR", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM")},
            "HOME_changed": False, "privilege_changed": False,
            "GitHub_or_Actions_token_forwarded": False,
            "unlisted_ambient_variables_not_forwarded": True}
        REPORT["tools_before"] = bootstrap_tools()
        GIT_ENV["HIA_UNIT_GIT"] = REPORT["tools_before"]["git"]["resolved"]
        REPORT["resources_before"] = resources()
        mark_checkpoint()
        git_version = command("git-version", [GIT_ENV["HIA_UNIT_GIT"], "--version"], controller)
        REPORT["git_version"] = captured(git_version, "stdout").decode("utf-8", errors="strict")
        timeout_version = command("timeout-version", [REPORT["tools_before"]["timeout"]["resolved"], "--version"], controller)
        REPORT["timeout_version"] = captured(timeout_version, "stdout").decode("utf-8", errors="strict")
        require(REPORT["timeout_version"].startswith("timeout (GNU coreutils)"), "GNU timeout required")
        required_controller = {
            "audit-controller/unit-tests-input.json": {k: spec_info[k] for k in ("bytes", "sha256", "git_blob")},
            "audit-controller/run_unit_tests.py": spec["driver"]}
        REPORT["phase"] = "exact-source-and-controller-before"
        REPORT["controller"]["before"] = checkout_snapshot(
            "controller-before", controller, actual_commit, expected_parent=CONTROLLER_PARENT,
            expected_count=3, required_files=required_controller)
        require({r["path"] for r in json.loads((OUT / "controller-before.source-map.json").read_bytes())}
                == set(spec["controller_paths"]), "controller full path set differs")
        REPORT["source"]["before"] = checkout_snapshot(
            "source-before", source, FIXED_SOURCE, FIXED_TREE, FIXED_PARENT,
            5365, 163509743, spec["source"]["required_files"])
        mark_checkpoint()
        rustup = Path(REPORT["tools_before"]["rustup"]["resolved"])
        install_original_toolchain(controller, rustup)
        REPORT["phase"] = "actual-rust-toolchain-before"
        REPORT["toolchain_before"] = toolchain_snapshot("rust-before", controller, rustup)
        tc = REPORT["toolchain_before"]["executables"]
        GIT_ENV.update({"RUSTC": tc["rustc"]["path"], "RUSTDOC": tc["rustdoc"]["path"],
                       "RUSTFMT": tc["rustfmt"]["path"]})
        REPORT["resolved_compiler_environment"] = {k: GIT_ENV[k] for k in ("RUSTC", "RUSTDOC", "RUSTFMT")}
        mark_checkpoint()
        for gate, group, (label, args_) in zip(REPORT["gates"], GROUPS, STEPS, strict=True):
            require(REPORT["first_failure"] is None, "first failure forbids later unit-test groups")
            REPORT["phase"] = label
            mark_checkpoint()
            gate["status"] = "RUNNING"
            start_count = len(COMMANDS)
            try:
                row = command(label, [tc["cargo"]["path"], *args_], source, None, work=True)
                gate["command"] = row["record"]
                gate["test_result"] = retain_test_result(row, group)
                gate["status"] = "EXACT_EXPECTED_TESTS_PASSED"
            except BaseException as exc:
                gate["status"] = "FAILED"
                gate["failure"] = failure(label, exc)
                if len(COMMANDS) > start_count:
                    gate["command"] = COMMANDS[start_count].get("record")
                break
            mark_checkpoint()
    except BaseException as exc:
        failure(REPORT["phase"], exc)
    # Postchecks never re-execute a failed unit-test group, and do not replace first_failure.
    if spec is not None and GIT_ENV is not None and REPORT["source"].get("before"):
        for phase, run_check in (
            ("source-after", lambda: checkout_snapshot("source-after", source, FIXED_SOURCE, FIXED_TREE,
                FIXED_PARENT, 5365, 163509743, spec["source"]["required_files"])),
            ("controller-after", lambda: checkout_snapshot("controller-after", controller, actual_commit,
                REPORT["controller"]["before"]["tree"], CONTROLLER_PARENT, expected_count=3,
                required_files=required_controller)),
            ("bootstrap-tools-after", bootstrap_tools),
        ):
            REPORT["phase"] = phase
            try:
                observed = run_check()
                if phase == "source-after":
                    REPORT["source"]["after"] = observed
                    same_snapshot(REPORT["source"]["before"], observed)
                elif phase == "controller-after":
                    REPORT["controller"]["after"] = observed
                    same_snapshot(REPORT["controller"]["before"], observed)
                else:
                    REPORT["tools_after"] = observed
                    require(REPORT["tools_before"] == observed, "bootstrap tool identity drift")
                REPORT["postchecks"][phase] = "MATCH"
            except BaseException as exc:
                REPORT["postchecks"][phase] = "FAILED"
                failure(phase, exc)
        if REPORT["toolchain_before"] is not None:
            REPORT["phase"] = "rust-toolchain-after"
            try:
                REPORT["toolchain_after"] = toolchain_snapshot(
                    "rust-after", controller, Path(REPORT["tools_before"]["rustup"]["resolved"]))
                same_toolchain(REPORT["toolchain_before"], REPORT["toolchain_after"])
                REPORT["postchecks"]["rust-toolchain-after"] = "MATCH"
            except BaseException as exc:
                REPORT["postchecks"]["rust-toolchain-after"] = "FAILED"
                failure("rust-toolchain-after", exc)
    try:
        require(ACTIVE is None, "original command still registered")
        require(REPORT["first_failure"] is None and not SIGNALS
                and all(g["status"] == "EXACT_EXPECTED_TESTS_PASSED" for g in REPORT["gates"])
                and REPORT["toolchain_install_commands_completed"] == 3
                and set(REPORT["postchecks"]) == {"source-after", "controller-after",
                    "bootstrap-tools-after", "rust-toolchain-after"}
                and set(REPORT["postchecks"].values()) == {"MATCH"},
                "three exact test groups and all source/tool postchecks did not complete")
        require(raw_total_bytes() <= RAW_TOTAL_LIMIT, "aggregate original stream bound exceeded")
        remaining()
        require(sum(g["expected_count"] for g in REPORT["gates"]) == EXPECTED_TESTS
                and all(g["test_result"] is not None for g in REPORT["gates"]),
                "all 71 exact executed test results must be retained")
        REPORT["qualification"]["selected_Rust_unit_tests_observed"] = True
        REPORT["observed_selected_test_count"] = EXPECTED_TESTS
        REPORT["status"] = "SEVENTY_ONE_SELECTED_RUST_UNIT_TESTS_OBSERVED"
        REPORT["phase"] = "final-evidence"
        REPORT["finished_monotonic_ns"] = time.monotonic_ns()
        summary = save("selected-unit-summary.json", wire(REPORT))
        marker = {"schema": SCHEMA, "status": REPORT["status"], "summary": summary,
                  "source_commit": FIXED_SOURCE, "source_tree": FIXED_TREE,
                  "controller_commit": actual_commit, "run_id": run, "run_attempt": attempt,
                  "commands": [{"label": g["label"], "status": g["status"], "command": g["command"],
                                 "test_result": g["test_result"], "expected_count": g["expected_count"]}
                               for g in REPORT["gates"]],
                  "observed_selected_test_count": EXPECTED_TESTS,
                   "selection_counts": [53, 16, 2],
                   "qualified": False, "outer_exit_zero_and_actual_job_success_required": True}
        encoded = b"HIA_RUST_SELECTED_UNIT_RESULT " + wire(marker)
        require(len(encoded) < INLINE_LIMIT - 4096, "bounded marker output required")
        remaining()
        sys.stdout.buffer.write(encoded)
        sys.stdout.buffer.flush()
        remaining()
        terminal = {"schema": SCHEMA, "status": REPORT["status"], "exit_code": 0,
                    "summary": summary, "emitted_bytes": len(encoded),
                    "emitted_sha256": hashlib.sha256(encoded).hexdigest(),
                    "monotonic_ns": time.monotonic_ns(), "deadline_monotonic_ns": DEADLINE_NS,
                    "qualified": False, "outer_terminal_required": True}
        sys.stdout.buffer.write(b"HIA_RUST_SELECTED_UNIT_TERMINAL " + wire(terminal))
        sys.stdout.buffer.flush()
        remaining()
        return 0
    except BaseException as exc:
        if REPORT["first_failure"] is None:
            failure(REPORT["phase"], exc)
        REPORT["qualification"]["selected_Rust_unit_tests_observed"] = False
        REPORT["status"] = "SELECTED_RUST_UNIT_TESTS_FAILED"
        REPORT["finished_monotonic_ns"] = time.monotonic_ns()
        retained = save("selected-unit-failure.json", wire(REPORT))
        sys.stdout.buffer.write(b"HIA_RUST_SELECTED_UNIT_TERMINAL " + wire({
            "schema": SCHEMA, "status": "SELECTED_RUST_UNIT_TESTS_FAILED", "exit_code": 1, "failure": retained,
            "first_failure": REPORT["first_failure"], "qualified": False,
            "monotonic_ns": time.monotonic_ns(), "deadline_monotonic_ns": DEADLINE_NS,
            "prior_success_markers_are_not_authority": True}))
        sys.stdout.buffer.flush()
        return 1


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, signal_seen)
    signal.signal(signal.SIGINT, signal_seen)
    try:
        raise SystemExit(main())
    except Exception as exc:
        print("HIA_RUST_SELECTED_UNIT_BOOTSTRAP_ERROR " + json.dumps({
            "type": type(exc).__name__, "message": str(exc), "qualified": False,
            "original_outer_exit_and_streams_required": True}, ensure_ascii=False), file=sys.stderr, flush=True)
        raise
