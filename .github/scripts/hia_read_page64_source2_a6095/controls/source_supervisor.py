"""Bounded Source-only successor; no native owner or product target is invoked."""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import time

STREAM_CAP = 4 << 20
CLEANUP_SECONDS = 3.0
WHOLE_SECONDS = 600.0
POST_RESERVE = 30.0
DERIVED = (
    "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
    "docs/HIA_AGENT_NATIVE_CONTRACT_SCHEMA_CHECK.json",
    "docs/HIA_SELFHOST_LANGUAGE_COVERAGE.json",
    "docs/HIA_SELFHOST_CORE_SUPPORT.json",
    "examples/hia_bootstrap/agent_journal.hepta",
)
SOURCE_CLASS = "CompilerOwnedSourceAgentSourceTests"
SOURCE_METHODS = (
    "test_default_discovery_and_original_profiles_remain_unselected",
    "test_actual_worker_source_branch_preserves_report_and_avoids_helper_scope",
    "test_operator_partial_or_mixed_selection_is_rejected_before_any_owner",
    "test_complete_service_route_retains_originals_and_replays_without_owners",
    "test_complete_candidate_and_fresh_binding_precede_byte_production",
    "test_compile_only_refusals_precede_execution_and_direct_emitter_consumers",
    "test_full_caller_schema_and_formal_source_gate_registration_are_preserved",
)
COMPANION_IDS = (
    "tests.test_hia_compiler_owned_agent_contract.CompilerOwnedAgentDiscoverySourceTests.test_real_describe_and_paged_read_retain_complete_contract_and_guide",
    "tests.test_hia_compiler_owned_agent_contract.CompilerOwnedAgentDiscoverySourceTests.test_discovery_keeps_the_complete_catalog_and_only_the_existing_backend",
    "tests.test_hia_compiler_owned_agent_contract.CompilerOwnedAgentDiscoverySourceTests.test_reserved_profile_text_is_refused_before_any_builder_or_owner",
    "tests.test_hia_compiler_owned_agent_contract.CompilerOwnedAgentDiscoverySourceTests.test_reading_or_supplying_activation_text_never_selects_the_profile",
    "tests.test_hia_compiler_owned_agent_contract.CompilerOwnedAgentDiscoverySourceTests.test_guide_is_registered_and_changes_the_actual_installation_identity",
    "tests.test_hia_compiler_owned_agent_contract.CompilerOwnedAgentDiscoverySourceTests.test_missing_registered_guide_does_not_publish_partial_discovery",
    "tests.test_hia_compiler_owned_source_producer.CompilerOwnedSourceProducerSourceTests.test_actual_complete_fixed_constructor_and_registered_source_authority",
    "tests.test_hia_compiler_owned_source_producer.CompilerOwnedSourceProducerSourceTests.test_actual_owner_file_capture_and_description_without_native_entries",
    "tests.test_hia_compiler_owned_source_producer.CompilerOwnedSourceProducerSourceTests.test_manifest_roles_and_ambient_selection_refuse_before_mapping",
    "tests.test_hia_compiler_owned_source_producer.CompilerOwnedSourceProducerSourceTests.test_scope_restores_original_context_after_body_exception",
    "tests.test_hia_compiler_owned_source_producer.CompilerOwnedSourceProducerSourceTests.test_complete_caller_and_fresh_admission_precede_public_builder",
    "tests.test_hia_compiler_owned_source_producer.CompilerOwnedSourceProducerSourceTests.test_public_builder_exact_arguments_and_after_source_custody",
    "tests.test_hia_compiler_owned_source_producer.CompilerOwnedSourceProducerSourceTests.test_complete_retained_originals_and_separate_policy_join",
)
AFFECTED_IDS = (
    "tests.test_hia_resource_workspace_agent.ResourceWorkspaceAgentSourceTests.test_default_service_keeps_eleven_tools_and_no_resource_selection",
    "tests.test_hia_resource_workspace_agent.ResourceWorkspaceAgentSourceTests.test_discovered_workspace_has_valid_whole_private_core_and_real_resource_edges",
    "tests.test_hia_resource_workspace_agent.ResourceWorkspaceAgentSourceTests.test_caller_schemas_do_not_select_owners_or_supply_live_resource_inputs",
    "tests.test_hia_resource_workspace_agent.ResourceWorkspaceAgentSourceTests.test_context_records_compile_only_scope_and_requires_exact_objective",
    "tests.test_hia_resource_workspace_agent.ResourceWorkspaceAgentSourceTests.test_selected_execution_and_non_core_proof_routes_refuse_before_consumers",
    "tests.test_hia_resource_workspace_agent.ResourceWorkspaceAgentSourceTests.test_actual_candidate_store_replays_core_without_reissuing_mock_graph",
    "tests.test_hia_resource_workspace_agent.ResourceWorkspaceAgentSourceTests.test_raw_reader_retains_exact_four_per_module_plus_six_and_rejects_changed_rows",
    "tests.test_hia_resource_workspace_agent.ResourceWorkspaceAgentSourceTests.test_new_result_schema_preserves_unselected_schema_and_has_no_execution_claim",
    "tests.test_hia_agent_execution_request_binding.ExecutionRequestBindingSourceTests.test_default_and_delivery_only_keep_original_two_field_wire",
    "tests.test_hia_agent_execution_request_binding.ExecutionRequestBindingSourceTests.test_explicit_execution_changes_digest_but_not_tool_key_owner",
    "tests.test_hia_agent_execution_request_binding.ExecutionRequestBindingSourceTests.test_existing_hosted_binding_is_preserved",
    "tests.test_hia_agent_execution_request_binding.ExecutionRequestBindingSourceTests.test_binding_does_not_mutate_caller_arguments",
    "tests.test_hia_agent_execution_request_binding.ExecutionRequestBindingSourceTests.test_retained_replay_identity_check_is_selected_only",
    "tests.test_hia_agent_journal_native.JournalSourceTests.test_source_reproduces_and_original_owner_is_unchanged",
    "tests.test_hia_agent_journal_native.JournalSourceTests.test_reference_owner_guard_rejects_native_dispatch_and_misplaced_field",
)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def wire(value):
    return json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True,
                      allow_nan=False).encode("utf-8") + b"\n"


def save(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        if stream.write(raw) != len(raw):
            raise OSError("incomplete evidence write")
        stream.flush()
        os.fsync(stream.fileno())
    return pin(raw)


def platform_precheck():
    if (sys.platform != "linux" or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL
            or any(not hasattr(os, name) for name in (
                "waitid", "P_PID", "WEXITED", "WNOHANG", "WNOWAIT", "getpgid", "getsid", "killpg"))):
        raise RuntimeError("default SIGCHLD and unreaped Linux waitid/PG/SID observation are required")


def observe_leader(process):
    value = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    if value is not None and value.si_pid != process.pid:
        raise RuntimeError("waitid returned a different leader")
    return value


def signal_original_group(process, which, events):
    # No wait()/poll()/waitpid() has reaped this original leader.
    pgid, sid = os.getpgid(process.pid), os.getsid(process.pid)
    if pgid != process.pid or sid != process.pid:
        raise RuntimeError("original unreaped leader no longer has its exact PGID/SID")
    os.killpg(process.pid, which)
    events.append({"signal": int(which), "pgid": pgid, "sid": sid,
                   "leader_not_reaped": True})


def cleanup_original_group(process):
    """At most TERM/KILL then reap in one three-second cleanup window.

    This covers the original leader/process group, not subreaper ECHILD or
    escaped descendants. Every destructive signal precedes leader reaping.
    """
    began = time.monotonic()
    until = began + CLEANUP_SECONDS
    record = {"scope": "original process group and leader only", "signals": [],
              "leader_reaped": False, "ECHILD_claimed": False,
              "escaped_descendants_excluded": False, "status": "FAILED"}
    try:
        if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
            raise RuntimeError("SIGCHLD disposition changed before cleanup")
        observe_leader(process)
        signal_original_group(process, signal.SIGTERM, record["signals"])
        remaining = until - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Source group cleanup deadline before final signal")
        time.sleep(min(0.05, remaining))
        observe_leader(process)
        signal_original_group(process, signal.SIGKILL, record["signals"])
        remaining = until - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Source group cleanup deadline before leader reap")
        record["exit_code"] = process.wait(timeout=remaining)
        record["leader_reaped"] = True
        if time.monotonic() >= until:
            raise TimeoutError("Source group cleanup completed late")
        record["status"] = "GROUP_SIGNALED_AND_LEADER_REAPED"
    except BaseException as error:
        record["failure"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        record["seconds"] = time.monotonic() - began
        process._hia_source_cleanup_record = record
    return record


def stream_observation(path):
    """An original stream prefix is never called complete or assigned its full pin."""
    if not path.exists():
        return {"available": False, "complete": False, "pin": None}
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("original stream must remain an ordinary single-link file")
        raw = stream.read(STREAM_CAP + 1)
        after = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid",
              "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    stable = (tuple(getattr(before, k) for k in fields) ==
              tuple(getattr(after, k) for k in fields) ==
              tuple(getattr(path.stat(follow_symlinks=False), k) for k in fields))
    complete = stable and before.st_size == len(raw) and len(raw) <= STREAM_CAP
    return {"available": True, "complete": complete, "observed_size": before.st_size,
            "stable": stable, "over_acceptance_cap": before.st_size > STREAM_CAP,
            "pin": pin(raw) if complete else None,
            "observed_prefix": None if complete else pin(raw[:STREAM_CAP])}


def run_phase(label, argv, budget, *, source, env, evidence, deadline):
    if re.fullmatch("[a-z0-9-]+", label) is None or budget not in (30.0, 60.0, 120.0):
        raise ValueError("fixed Source phase label/budget required")
    began = time.monotonic()
    if began + budget + CLEANUP_SECONDS >= deadline - POST_RESERVE:
        raise TimeoutError("insufficient original remaining Source window for a new phase")
    end = began + budget
    stdout, stderr = evidence / (label + ".stdout"), evidence / (label + ".stderr")
    process = leader = cleanup = original_error = cleanup_error = None
    timed_out = exceeded = False
    item = {"label": label, "argv": [str(x) for x in argv], "per_command_seconds": budget,
            "cleanup_seconds": CLEANUP_SECONDS, "status": "FAILED", "exit_code": None,
            "stdout": None, "stderr": None}
    try:
        platform_precheck()
        with stdout.open("xb") as out, stderr.open("xb") as err:
            stdout.chmod(0o600)
            stderr.chmod(0o600)
            process = subprocess.Popen(argv, cwd=source, env=env, stdin=subprocess.DEVNULL,
                                       stdout=out, stderr=err, start_new_session=True)
            while True:
                leader = observe_leader(process)
                exceeded = stdout.stat().st_size > STREAM_CAP or stderr.stat().st_size > STREAM_CAP
                timed_out = time.monotonic() >= end
                if leader is not None or exceeded or timed_out:
                    break
                time.sleep(min(0.01, max(0.0, end - time.monotonic())))
    except BaseException as error:
        original_error = error
        raise
    finally:
        # Exceptional waitid/stat/control-signal paths use the same cleanup.
        if process is not None:
            try:
                cleanup = cleanup_original_group(process)
            except BaseException as error:
                cleanup_error = error
                cleanup = getattr(process, "_hia_source_cleanup_record", None)
        try:
            item["stdout"] = stream_observation(stdout)
            item["stderr"] = stream_observation(stderr)
            exceeded = exceeded or any(row.get("over_acceptance_cap", False)
                                       for row in (item["stdout"], item["stderr"]))
            item.update({
                "seconds": time.monotonic() - began, "timed_out": timed_out,
                "capture_cap_exceeded": exceeded, "leader_observed_without_reaping": leader is not None,
                "cleanup": cleanup, "exit_code": cleanup.get("exit_code") if cleanup else None,
                "original_failure": ({"type": type(original_error).__name__, "message": str(original_error)}
                                     if original_error is not None else None),
                "cleanup_failure": ({"type": type(cleanup_error).__name__, "message": str(cleanup_error)}
                                    if cleanup_error is not None else None),
            })
            if (original_error is None and cleanup_error is None and leader is not None
                    and not timed_out and not exceeded and cleanup is not None
                    and cleanup["status"] == "GROUP_SIGNALED_AND_LEADER_REAPED"
                    and cleanup["exit_code"] == 0
                    and all(row.get("complete") is True for row in (item["stdout"], item["stderr"]))
                    and time.monotonic() < deadline - POST_RESERVE):
                item["status"] = "EXIT_ZERO"
            save(evidence / (label + ".command.json"), wire(item))
        except BaseException as evidence_error:
            if original_error is None or not isinstance(evidence_error, Exception):
                raise
        if cleanup_error is not None and (original_error is None or not isinstance(cleanup_error, Exception)):
            raise cleanup_error
    if item["status"] != "EXIT_ZERO":
        raise RuntimeError("Source phase did not complete within its original boundary: " + label)
    return item


def read_stable(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_mode & 0o022
                or not 0 <= before.st_size <= limit):
            raise ValueError("fixed input must remain bounded/regular/single-link/non-writable")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid",
              "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    if (len(raw) != before.st_size
            or tuple(getattr(before, k) for k in fields) !=
               tuple(getattr(after, k) for k in fields)
            or tuple(getattr(before, k) for k in fields) !=
               tuple(getattr(path.stat(follow_symlinks=False), k) for k in fields)):
        raise ValueError("fixed input changed during complete read")
    return raw, before


def source_snapshot(source, expected):
    names = {row["path"] for row in expected["files"]}
    observed = {p.relative_to(source).as_posix() for p in source.rglob("*") if p.is_file()}
    if observed != names:
        raise ValueError("complete exported source path set differs")
    rows = []
    for old in expected["files"]:
        path = source / old["path"]
        if path.resolve(strict=True) != path:
            raise ValueError("source export contains a symlinked path")
        raw, metadata = read_stable(path, 16 << 20)
        rows.append({"path": old["path"], "mode": "100755" if metadata.st_mode & 0o111 else "100644",
                     **pin(raw)})
    return {"schema": expected["schema"], "files": rows, "file_count": len(rows),
            "total_bytes": sum(row["bytes"] for row in rows)}


def tools_snapshot():
    python = Path(sys.executable).resolve(strict=True)
    package = importlib.metadata.distribution("jsonschema")
    if package.version != "4.26.0":
        raise ValueError("the independent Source method requires actual jsonschema 4.26.0")
    module = Path(package.locate_file("jsonschema/__init__.py")).resolve(strict=True)
    # Actual identities are observed, not inherited from a prior interpreter.
    executable, _ = read_stable(python, 64 << 20)
    package_raw, _ = read_stable(module, 1 << 20)
    return {"python_version": sys.version, "python": pin(executable),
            "jsonschema_version": package.version, "jsonschema_module": pin(package_raw)}


def read_pinned(path, expected, limit):
    raw, _ = read_stable(path, limit)
    if pin(raw) != expected:
        raise ValueError("fixed method input bytes differ: " + path.name)
    return raw


def require_source_stderr(raw, expected_ids=None):
    stderr = raw.decode("utf-8", errors="strict")
    observed = re.findall(r"^(test_[a-z0-9_]+) \(([^()]+)\) \.\.\. ok$", stderr, re.MULTILINE)
    full_ids = (["__main__." + SOURCE_CLASS + "." + name for name in SOURCE_METHODS]
                if expected_ids is None else list(expected_ids))
    if not full_ids or len(full_ids) != len(set(full_ids)):
        raise ValueError("nonempty unique fixed Source IDs required")
    expected = sorted((name.rsplit(".", 1)[1], name) for name in full_ids)
    if (sorted(observed) != expected or len(observed) != len(set(observed))
            or ("\nRan " + str(len(full_ids)) + " tests in ") not in stderr
            or not stderr.rstrip().endswith("\nOK")):
        raise ValueError("original Source stderr lacks the exact complete successful ID set")
    return [full_id for _method, full_id in observed]



COMPATIBILITY_IDS = ('tests.test_hia_resource_module_kernel.ResourceModuleKernelSourceTests.test_original_ten_functions_retain_bodies_effects_and_dual_order', 'tests.test_hia_resource_module_kernel.ResourceModuleKernelSourceTests.test_generated_core_roundtrip_and_unchanged_capacity', 'tests.test_hia_resource_module_kernel_v2.ResourceModuleKernelV2SourceTests.test_original_full_f0_closure_types_and_capacities_are_preserved', 'tests.test_hia_resource_module_kernel_v2.ResourceModuleKernelV2SourceTests.test_generated_core_roundtrip_and_unchanged_limits', 'tests.test_hia_resource_modules_v2.ResourceModuleV2CompanionSourceTests.test_exact_full_f0_workspace_keeps_original_bodies_types_and_order', 'tests.test_hia_resource_modules_v2.ResourceModuleV2CompanionSourceTests.test_full_f0_second_admission_preserves_refusal_order', 'tests.test_hia_compiler_owned_profile.CompilerOwnedProfileSourceTests.test_adapter_checks_policy_original_source_and_bounds_before_allocation', 'tests.test_hia_agent_installed_resources.AgentInstalledResourceSourceTests.test_sdist_manifest_explicitly_preserves_every_agent_resource', 'tests.test_hia_agent_installed_resources.AgentInstalledResourceSourceTests.test_every_actual_worker_asset_is_in_source_release_and_shared_identity', 'tests.test_hia_selfhost_contract.SelfhostContractTests.test_contract_binds_support_and_complete_seed_source_closure', 'tests.test_hia_selfhost_language_coverage.SelfhostLanguageSourceTests.test_inventory_matches_supported_features_actual_hia_and_source_closure', 'tests.test_hia_selfhost.SelfhostSourceTests.test_complete_compiler_is_valid_core_and_reproducible_source')
SOURCE_GROUPS = (
    ("bridge7", tuple("tests.test_hia_compiler_owned_source_agent."
                     + SOURCE_CLASS + "." + name for name in SOURCE_METHODS)),
    ("companion13", COMPANION_IDS),
    ("affected15", AFFECTED_IDS),
    ("compatibility12", COMPATIBILITY_IDS),
)
BASE_COMMIT = "b5bf60f7b7e693f66871ab79d481cb07221db2b9"
BASE_TREE = "f23b8df1d0627007f665684403fa0dbf714c7f3d"
MAIN_COMMIT = "167e21a84ee86a46d62b0c9ec600eb25cfb42e14"
AUTHOR_TREE = "d89a272a8bb8f1dfc0d6427c9dc4e71fb672f4a3"
AUTHOR_FILES = 3394
AUTHOR_BYTES = 92293257

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--evidence", required=True)
    args = parser.parse_args(argv)
    started = time.monotonic()
    deadline = started + WHOLE_SECONDS
    root = Path(__file__).resolve().parent
    platform_precheck()
    plan_raw, _ = read_stable(Path(args.plan).resolve(strict=True), 65536)
    if hashlib.sha256(plan_raw).hexdigest() != args.plan_sha256:
        raise ValueError("exact frozen compatibility Source plan required")
    plan = json.loads(plan_raw)
    expected_groups = [{"label": name, "ids": list(ids)} for name, ids in SOURCE_GROUPS]
    expected_budgets = {"whole_seconds": 600, "post_reserve_seconds": 30,
                        "cleanup_seconds": 3, "source_seconds": 120,
                        "generation_seconds": 60, "per_stream_acceptance_bytes": STREAM_CAP}
    method_raw, _ = read_stable(Path(__file__).resolve(strict=True), 1 << 20)
    if (plan.get("schema") != "hepta.audit.main167-r2-compatibility-source-plan.v1"
            or plan.get("enabled") is not True
            or plan.get("base_commit") != BASE_COMMIT or plan.get("base_tree") != BASE_TREE
            or plan.get("main_commit") != MAIN_COMMIT or plan.get("author_tree") != AUTHOR_TREE
            or plan.get("method") != pin(method_raw)
            or plan.get("source_groups") != expected_groups
            or plan.get("derived_allowlist") != list(DERIVED)
            or plan.get("budgets") != expected_budgets
            or plan.get("native_execution") is not False):
        raise ValueError("closed compatibility Source plan differs")
    exact_ids = [ident for _label, ids in SOURCE_GROUPS for ident in ids]
    if len(exact_ids) != 47 or len(set(exact_ids)) != 47:
        raise ValueError("exact unique compatibility Source inventory differs")
    source = Path(args.source).resolve(strict=True)
    evidence = Path(args.evidence)
    if (not evidence.is_absolute() or evidence.exists() or evidence.is_symlink()
            or evidence.parent.resolve(strict=True) != evidence.parent
            or source == root or source in evidence.parents or evidence in source.parents):
        raise ValueError("new evidence and independent exact source are required")
    expected_raw = read_pinned(root / "export-map.json", plan["author_map"], 2 << 20)
    expected = json.loads(expected_raw)
    if expected["file_count"] != AUTHOR_FILES or expected["total_bytes"] != AUTHOR_BYTES:
        raise ValueError("fixed complete compatibility source counts differ")
    selection_raw = read_pinned(root / "source-selection.json", plan["source_selection"], 65536)
    selection = json.loads(selection_raw)
    if selection["groups"] != expected_groups or selection["unique_id_count"] != 47:
        raise ValueError("fixed existing Source selection differs")
    if any(key.startswith("HEPTA_HIA_") and key.endswith("_MANIFEST") for key in os.environ):
        raise ValueError("Source method refuses every ambient HIA manifest key")
    evidence.mkdir(mode=0o700)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(root), "TMPDIR": str(root),
           "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    commands = []
    original = None
    after_tests = None
    report = {"schema": "hepta.audit.main167-r2-compatibility-source-result.v1",
              "status": "HOLD", "base_commit": BASE_COMMIT, "base_tree": BASE_TREE,
              "main_commit": MAIN_COMMIT, "author_tree": AUTHOR_TREE,
              "method": plan["method"], "plan": pin(plan_raw), "author_map": plan["author_map"],
              "source_selection": plan["source_selection"],
              "native_execution": False, "cold_execution": False, "product_owner_invoked": False,
              "prior_source_results_relabelled": False,
              "source_before_after_equal": False}
    def phase(label, command, budget):
        try:
            return run_phase(label, command, budget, source=source, env=env,
                             evidence=evidence, deadline=deadline)
        finally:
            receipt = evidence / (label + ".command.json")
            if receipt.exists():
                commands.append(json.loads(read_stable(receipt, 65536)[0]))
    try:
        before = source_snapshot(source, expected)
        if before != expected:
            raise ValueError("complete actual source differs from frozen compatibility input")
        save(evidence / "source-before-map.json", wire(before))
        tool_before = tools_snapshot()
        save(evidence / "tools-before.json", wire(tool_before))
        for label, generator in (
            ("resource-object-check", "tools/generate_hia_resource_module_object.py"),
            ("resource-object-v2-check", "tools/generate_hia_resource_module_object_v2.py"),
        ):
            phase(label, [sys.executable, "-I", "-B", generator, "--check"], 60.0)
        after_checks = source_snapshot(source, expected)
        save(evidence / "source-after-object-checks-map.json", wire(after_checks))
        if after_checks != before:
            raise ValueError("check-only original generators changed source bytes")
        generation = (
            ("catalog", [sys.executable, "-I", "-B", "tools/generate_hia_agent_native_contract.py"]),
            # The original journal generator imports its package from this exact
            # exported root; retain its original module invocation, with no ambient PYTHONPATH.
            ("journal", [sys.executable, "-B", "-m", "tools.generate_hia_agent_journal"]),
            ("coverage", [sys.executable, "-I", "-B",
                          "tests/test_hia_selfhost_language_coverage.py", "--generate-inventory"]),
            ("support", [sys.executable, "-I", "-B", "tools/generate_hia_selfhost_contract.py"]),
            ("check", [sys.executable, "-I", "-B", "tools/generate_hia_selfhost_contract.py", "--check"]),
        )
        by_path = {row["path"]: row for row in expected["files"]}
        round_maps = []
        for number in (1, 2):
            for label, command in generation:
                phase("round" + str(number) + "-" + label, command, 60.0)
            observed = source_snapshot(source, expected)
            changed = {row["path"] for row in observed["files"] if row != by_path[row["path"]]}
            if not changed <= set(DERIVED):
                raise ValueError("official generation changed a non-allowlisted source")
            round_maps.append(observed)
            save(evidence / ("round" + str(number) + "-map.json"), wire(observed))
            for path in DERIVED:
                save(evidence / ("round" + str(number) + "-" + Path(path).name),
                     read_stable(source / path, 16 << 20)[0])
        if round_maps[0] != round_maps[1]:
            raise ValueError("complete official generation source maps differ between rounds")
        for path in DERIVED:
            if (read_stable(evidence / ("round1-" + Path(path).name), 16 << 20)[0]
                    != read_stable(evidence / ("round2-" + Path(path).name), 16 << 20)[0]):
                raise ValueError("original generated bodies differ between rounds")
        observed_groups = {}
        observed_ids = []
        for label, ids in SOURCE_GROUPS:
            phase("source-" + label, [sys.executable, "-I", "-B",
                  "tools/run_hia_unittest_gate.py", *ids], 120.0)
            actual = require_source_stderr(
                read_stable(evidence / ("source-" + label + ".stderr"), STREAM_CAP)[0], ids)
            observed_groups[label] = actual
            observed_ids.extend(actual)
        if len(observed_ids) != 47 or sorted(observed_ids) != sorted(exact_ids):
            raise ValueError("exact complete successful Source47 ID inventory differs")
        after_tests = source_snapshot(source, expected)
        save(evidence / "source-after-tests-map.json", wire(after_tests))
        if after_tests != round_maps[1]:
            raise ValueError("source changed during original Source controls")
        report.update({
            "status": "SOURCE47_AND_OFFICIAL_TWO_ROUNDS_PASS", "source_tests": 47,
            "source_groups": observed_groups, "source_unique_ids": observed_ids,
            "source_before_after_equal": True,
            "official_generation_commands": 10, "check_only_commands": 2,
            "two_round_full_maps_equal": True,
            "generated_changes": [row["path"] for row in after_tests["files"]
                                  if row != by_path[row["path"]]],
            "final_source_map": pin(wire(after_tests)),
            "final_source_files": after_tests["file_count"],
            "final_source_bytes": after_tests["total_bytes"],
        })
    except BaseException as error:
        original = error
        report["failure"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        try:
            current = source_snapshot(source, expected)
            save(evidence / "source-final-map.json", wire(current))
            if original is None and current != after_tests:
                report["source_before_after_equal"] = False
                raise ValueError("final source changed after successful Source controls")
            tool_after = tools_snapshot()
            save(evidence / "tools-after.json", wire(tool_after))
            if tool_after != locals().get("tool_before"):
                raise ValueError("Source tool identity changed")
            report["tools_before_after_equal"] = True
        except BaseException as error:
            report["status"] = "HOLD"
            report["postcheck_failure"] = {"type": type(error).__name__, "message": str(error)}
            if not isinstance(error, Exception):
                raise
        report["commands"] = commands
        report["elapsed_seconds"] = time.monotonic() - started
        save(evidence / "commands.json", wire(commands))
        if time.monotonic() >= deadline:
            report["status"] = "HOLD"
            report["late_failure"] = "whole Source deadline before final record"
        result_pin = save(evidence / "result.json", wire(report))
        if time.monotonic() >= deadline:
            raise TimeoutError("whole Source deadline after final record")
        print(json.dumps({"status": report["status"], "result": result_pin,
                          "source_tests": report.get("source_tests", 0),
                          "native_execution": False}, sort_keys=True), flush=True)
        if time.monotonic() >= deadline:
            raise TimeoutError("whole Source deadline after final flush")
    return 0 if report["status"] == "SOURCE47_AND_OFFICIAL_TWO_ROUNDS_PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
