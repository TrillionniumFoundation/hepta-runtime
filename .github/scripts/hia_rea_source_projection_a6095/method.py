"""Disabled-plan Source projection using the unchanged official generators.

No historical raw reference is reauthenticated. No target, HIA compiler, engine,
live MCP service, package manager or environment probe is invoked. The method
and map are outside a complete ordinary source export. Product files change only
through the existing catalog main()/REA write_json() paths.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import signal
import stat
import subprocess
import sys
import time
import unittest

STREAM_CAP = 4 << 20
CLEANUP_SECONDS = 3.0
WHOLE_SECONDS = 300.0
POST_RESERVE = 30.0
SOURCE_FILE_CAP = 16 << 20
MAP_CAP = 4 << 20
MAP_NAME = "runtime-integration-map.json"
REA_LEDGER = "docs/rea-native/compatibility/REA_6_8_0_LEDGER.json"
FAMILY_CONTRACT = "deploy/contracts/hepta-hia-agent-native-v1.json"
QUALIFICATION_INDEX = "docs/rea-native/compatibility/REA_6_8_0_QUALIFICATIONS.json"
EXPECTED_PLAN = json.loads(r'''{"schema":"hepta.runtime.hia-rea-source-projection-plan.v2","candidate":{"repository":"TrillionniumFoundation/hepta-runtime","base_commit":"8cad176519fa1a9ba9cfac8d799f6999fd985025","formatted_commit":"d0583e9f45a4fba341dcdd2e8d57e7d712cb2356","formatted_tree":"cb9173bd5dcd1972bb4f6a39dbafaf054bcd345a","commit":"53083f5ff4f8df996006ba74e970d9976d12e604","parents":["d0583e9f45a4fba341dcdd2e8d57e7d712cb2356"],"tree_sha":"727013b48943e57f4a5078cc97cd5c46939d613a","file_count":9758,"total_bytes":408478945,"map":{"bytes":2077735,"sha256":"98cad157989d1bde06f1ea4aa82faa8a15f788a318b8084382e0fee47981682f","git_blob":"41bead3b01a0efadb0b1cbf20e1fc895bc36c457"}},"required_files":{"scripts/rea_compatibility_ledger.py":{"bytes":35925,"sha256":"3e6ccb06e7a41f39e7a5ce1d27adff62e37fc3302ee585f514de350d7113478a","git_blob":"de03a8cde67595b6f99c505c01540b61da6cf052"},"docs/rea-native/compatibility/REA_6_8_0_INPUTS.json":{"bytes":20897,"sha256":"31b9fc41fd9e4a626072de0ea10446c25660eb347949270e40d6ce02b1abd119","git_blob":"44ece1a58ce1eafd8e0bdfda5c42c4265f36c03f"},"docs/rea-native/PUBLISHED_6_8_0_ORACLE.json":{"bytes":1760,"sha256":"163d38ff667afb619ee594c4b01870443941266bbc74b2a4dfa117d1f16dd8ee","git_blob":"d8d4f2609d7821882ef769c9dd0861bec8c064f6"},"docs/rea-native/compatibility/REA_6_8_0_CAPABILITY_MAP.json":{"bytes":157520,"sha256":"006c0628a29760d8d2a5423902199cfedbf2c0ee25e0cd7197f17f3128b0800f","git_blob":"9a8f2b679a2330967838f230af425baf88bc518b"},"docs/rea-native/compatibility/REA_6_8_0_ENVIRONMENT.json":{"bytes":70207,"sha256":"b1bd6c31cf869b4d27154e5221cd6e3358d6f6e96873629cdae77076f18488b4","git_blob":"92a68922ba2689d084c33e32f9e6a7164a494455"},"scripts/rea_dependency_probe.py":{"bytes":5104,"sha256":"14fc3a083965574393a9808c83a8533c88609e76973ce3a29a819795e604c5a9","git_blob":"4b980c45aec331780957417cc0dbd88ffa6c0f22"},"deploy/hia_mcp_catalog.py":{"bytes":5677,"sha256":"687282c53246b69854daaef2fc876e5ff531f73988b9aa12a05eb872926e0afc","git_blob":"7ca2fd722682b13f8f5c9fb7189ec23008cfc8a9"},"deploy/mcp_tool_contract.py":{"bytes":4903,"sha256":"b94224b8f5d0b922a534a98d9234c6ba5ba7cc030b01a284813f468f512fa560","git_blob":"f44a5233e12816c0b641da080f947d7225dff0e1"},"tests/hia_mcp_catalog_tests.py":{"bytes":10864,"sha256":"ecc7e5d3e8b28be2efc0412191834377dcabef029cd7cc509a2d56c7d1ed4279","git_blob":"d1d4700020e6ca8812ccec877884c7680d0482b5"},"tests/rea_compatibility_ledger_tests.py":{"bytes":25766,"sha256":"e3de52b9e725ecca0f4a7206de2869d60d60fbec1ade1432cbe51eccc11c568c","git_blob":"290d8c8b2287f2407fa1b81154e5973b2f67de42"},"src/mcp/hia_tool_catalog.json":{"bytes":522325,"sha256":"597fcaee0ba4b2581a6c756fdb13f629cdc1e8b88a91ec759d8c6e9923e34b83","git_blob":"4b1902705afcbc4ccb2cc0891d1c1ebe4cc046ff"},"src/mcp/hia_tool_catalog_c703_native_v1.json":{"bytes":237692,"sha256":"5fa3f5dd168df0eb4c3017df5326d916da0983ccc70c9ad2f4d862bb9913ca68","git_blob":"6ddb73e18b593ecdb6b09e6c72ed2c49488f24bc"}},"baseline_ledger":{"bytes":792075,"sha256":"4eb9a530626685e6ee82e03c0a559840f99b3ddbf4bc44e6eb6155ffccf8f0e1","git_blob":"a4821a1bf90434333872d437c4f000166a832f8a"},"family_contract":{"bytes":521419,"sha256":"98dcaafc1276352631bfa1bbf5c1491af2221ac2db7cb65d16a3a38c1b090264","git_blob":"b8a00ea2f6d58fb6f507f70c150fc857e6c80303"},"expected_mapped_source_changes":[{"path":"src/mcp/server_tests.rs","before":{"bytes":54482,"sha256":"c25941ee0220443296f72a2904d8cd95d482573da9066ef594fcf6b63f7610dc"},"after":{"bytes":59540,"sha256":"890110f713f414f386a5d9d16cff76c7e7eaa60833998362b78bef5ecc6e571b"}},{"path":"src/native_observation.rs","before":{"bytes":10386,"sha256":"a64c16b0555df11e2443081c6bf3e5e7b428d06067d714f270ecf081416d8bb7"},"after":{"bytes":10550,"sha256":"ed23339a6ece386b3b58b2ac8a463dfe5715f4030087ea7664c0a3a48ccfe101"}}],"exact_source_test_ids":["hia_mcp_catalog_tests.BuildContractProfileTests.test_build_contract_selection_is_closed_and_does_not_read_an_arbitrary_path","hia_mcp_catalog_tests.BuildContractProfileTests.test_c703_is_an_explicit_exact_catalog_not_a_union_or_default_replacement","hia_mcp_catalog_tests.BuildContractProfileTests.test_default_profile_preserves_the_reviewed_leaf_and_arm_result_contracts","hia_mcp_catalog_tests.BuildContractProfileTests.test_other_build_contract_cannot_pass_actual_registration_comparison","hia_mcp_catalog_tests.ContractIndexTests.test_contract_count_requires_integer_type","hia_mcp_catalog_tests.ContractIndexTests.test_independent_equal_typed_index_remains_valid","hia_mcp_catalog_tests.ContractIndexTests.test_independent_index_boolean_number_aliases_are_rejected","hia_mcp_catalog_tests.HiaCatalogTests.test_all_operation_hints_require_the_original_boolean_type","hia_mcp_catalog_tests.HiaCatalogTests.test_complete_catalog_without_cursor_preserves_supported_capture_shapes","hia_mcp_catalog_tests.HiaCatalogTests.test_complete_registered_catalog_and_frozen_contract_still_match","hia_mcp_catalog_tests.HiaCatalogTests.test_malformed_definitions_and_annotations_fail_as_contract_errors","hia_mcp_catalog_tests.HiaCatalogTests.test_missing_duplicate_or_additional_hia_routes_are_rejected","hia_mcp_catalog_tests.HiaCatalogTests.test_nested_schema_number_cannot_be_replaced_with_boolean","hia_mcp_catalog_tests.HiaCatalogTests.test_nonterminal_catalog_page_is_not_a_complete_registration","hia_mcp_catalog_tests.HiaCatalogTests.test_schema_boolean_cannot_be_replaced_with_equal_python_integer","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_authenticated_catalog_requires_both_independent_profiles","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_auxiliary_cli_is_separate_from_published_tool_count_and_detects_drift","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_catalog_compaction_preserves_string_and_number_tokens","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_discovery_cannot_be_used_as_provider_qualification","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_duplicate_json_members_are_not_silently_overwritten","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_handwritten_pass_is_refused_in_interfaces_auxiliary_and_gate_declarations","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_having_no_external_dependencies_does_not_close_code_or_differential_blockers","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_malformed_catalog_is_not_hashed_as_valid","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_mapping_cannot_declare_a_passed_qualification","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_mapping_cannot_invent_an_upstream_tool_or_native_handler","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_mapping_cannot_rename_partial_to_equivalent","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_nonfinite_constants_are_refused","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_offline_check_binds_immutable_snapshot_beyond_name_digest","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_offline_check_binds_observation_and_probe_bytes","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_offline_check_cannot_hide_cli_coverage_by_emptying_auxiliary_map","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_offline_check_detects_stale_source_bytes_and_unmapped_handlers","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_offline_check_needs_no_cache_network_process_or_current_git_head","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_offline_check_rejects_count_name_order_and_index_drift","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_offline_check_rejects_row_and_summary_fake_qualification","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_offline_check_reprojects_mapping_even_if_mapping_digest_is_updated","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_offline_check_retains_strict_parity_gate_and_rejects_cache_argument","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_operation_candidate_is_not_a_qualification_without_receipts","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_optional_empty_index_preserves_inventory_and_fake_pass_is_rejected","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_raw_pin_update_cannot_hide_wrong_catalog_semantic_digest","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_reference_byte_tamper_is_refused_before_classification","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_relative_paths_and_symlink_escapes_are_refused","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_restore_rejects_duplicate_zip_members_without_network","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_runtime_inventory_detects_added_and_deleted_native_handlers","rea_compatibility_ledger_tests.LedgerIntegrityTests.test_unknown_mapping_gate_is_refused"],"budgets":{"whole_seconds":300,"post_reserve_seconds":30,"phase_seconds":60,"cleanup_seconds":3,"per_stream_acceptance_bytes":4194304,"per_source_file_bytes":16777216,"map_bytes":4194304},"scope":{"raw_reference_authenticity":"NOT_REVERIFIED","published_tools":229,"qualified_tools":0,"native_interfaces":37,"mapped_sources":373,"raw_reference_cache_used":false,"network":false,"native_or_target_execution":false,"live_mcp":false,"environment_probe_rerun":false,"original_actions_requests":0},"derived_paths":["deploy/contracts/hepta-hia-agent-native-v1.json","docs/rea-native/compatibility/REA_6_8_0_LEDGER.json"],"expected_changed_product_paths":["docs/rea-native/compatibility/REA_6_8_0_LEDGER.json"],"binding_status":"FROZEN_ACTUAL_FORMATTED_COMMIT","paired_hepta":{"repository":"TrillionniumFoundation/Hepta","commit":"97750a09f9de5728e8859a57597ae56b42575571","tree":"b9a4ec8002278d9c92fe7f077e09802f7d46475e","catalog_path":"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json","catalog":{"bytes":522325,"sha256":"597fcaee0ba4b2581a6c756fdb13f629cdc1e8b88a91ec759d8c6e9923e34b83","git_blob":"4b1902705afcbc4ccb2cc0891d1c1ebe4cc046ff"},"qualification":"HOLD_SEPARATE_FROM_CATALOG_BYTES"},"catalog_profile":"default","catalog_test_patch":{"index":{"bytes":2307,"sha256":"989ccf0db9d5c00a6002ac69d872fb66c6af0fa0636974bb0714285164d1e537","git_blob":"05d61dd562a44d29188822f94e1b0db3c31c101b"},"patch":{"bytes":3728,"sha256":"be0d731733873c702c623d5ec48fcdfab3ae3364026d47041f1af013c13778f4","git_blob":"ae1fcf07148464de5004d72f1219845c3f4ce5e3"},"before":{"bytes":9316,"sha256":"1320845fb540cc2453506deabdf6357f165d0524b00ed4989a992905f5f82e4d","git_blob":"5ea3013d6b67fcc4419a96036d09fe5264d1f956"},"after":{"bytes":10864,"sha256":"ecc7e5d3e8b28be2efc0412191834377dcabef029cd7cc509a2d56c7d1ed4279","git_blob":"d1d4700020e6ca8812ccec877884c7680d0482b5"},"must_follow_actual_formatted_source":true}}''')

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

def read_pinned(path, expected, limit):
    raw, _ = read_stable(path, limit)
    if pin(raw) != expected:
        raise ValueError("fixed method input bytes differ: " + path.name)
    return raw

def check_deadline(deadline):
    if time.monotonic() >= deadline:
        raise TimeoutError("original Source projection deadline exhausted")


def exact(value, expected, label):
    if wire(value) != wire(expected):
        raise ValueError(label)


def safe_relative(value):
    if (not isinstance(value, str) or not value or "\\" in value or ":" in value
            or PurePosixPath(value).is_absolute() or ".." in PurePosixPath(value).parts
            or PurePosixPath(value).as_posix() != value):
        raise ValueError("exact ordinary source path required")
    return value


def git_tree(rows):
    root = {}
    for row in rows:
        parts = safe_relative(row["path"]).split("/")
        target = root
        for name in parts[:-1]:
            target = target.setdefault(name, {})
            if not isinstance(target, dict):
                raise ValueError("Git source file/directory collision")
        if parts[-1] in target:
            raise ValueError("duplicate Git source leaf")
        target[parts[-1]] = (row["mode"], row["git_blob"])
    def finish(node):
        items = []
        for name, value in node.items():
            if isinstance(value, dict):
                mode, sha, key = "40000", finish(value), name + "/"
            else:
                mode, sha = value
                key = name
            items.append((key.encode("utf-8"), mode.encode() + b" " +
                          name.encode("utf-8") + b"\0" + bytes.fromhex(sha)))
        payload = b"".join(value for _, value in sorted(items))
        return hashlib.sha1(b"tree " + str(len(payload)).encode() + b"\0" + payload).hexdigest()
    return finish(root)


def source_snapshot(source, expected, deadline):
    files = expected["files"]
    wanted = {safe_relative(row["path"]) for row in files}
    if len(wanted) != len(files) or len(files) != EXPECTED_PLAN["candidate"]["file_count"]:
        raise ValueError("exact unique full source inventory required")
    directories = {""}
    for name in wanted:
        parts = name.split("/")
        directories.update("/".join(parts[:i]) for i in range(1, len(parts)))
    observed, visited = set(), set()
    pending = [("", source)]
    while pending:
        prefix, folder = pending.pop()
        check_deadline(deadline)
        if prefix in visited or prefix not in directories:
            raise ValueError("unexpected or repeated exported source directory")
        visited.add(prefix)
        with os.scandir(folder) as entries:
            for entry in entries:
                check_deadline(deadline)
                name = prefix + "/" + entry.name if prefix else entry.name
                if entry.is_symlink():
                    raise ValueError("source export contains a symlink")
                if entry.is_dir(follow_symlinks=False):
                    if name not in directories:
                        raise ValueError("untracked exported source directory")
                    pending.append((name, Path(entry.path)))
                elif entry.is_file(follow_symlinks=False):
                    if name not in wanted or name in observed:
                        raise ValueError("untracked or duplicate exported source file")
                    observed.add(name)
                else:
                    raise ValueError("source export contains a nonregular member")
                if len(observed) + len(visited) + len(pending) > len(wanted) + len(directories):
                    raise ValueError("exported source enumeration exceeded its fixed inventory")
    if observed != wanted or visited != directories:
        raise ValueError("complete exported source membership differs")
    rows = []
    for original in files:
        check_deadline(deadline)
        path = source / original["path"]
        if path.resolve(strict=True) != path:
            raise ValueError("source path resolved outside its exact file")
        raw, metadata = read_stable(path, SOURCE_FILE_CAP)
        rows.append({"path": original["path"],
                     "mode": "100755" if metadata.st_mode & 0o111 else "100644",
                     **pin(raw)})
    check_deadline(deadline)
    return {"schema": "hepta.runtime.complete-source-snapshot.v1",
            "file_count": len(rows), "total_bytes": sum(row["bytes"] for row in rows),
            "tree_sha": git_tree(rows), "files": rows}


def compare_initial(actual, expected):
    for key in ("file_count", "total_bytes", "tree_sha"):
        exact(actual[key], EXPECTED_PLAN["candidate"][key], "candidate " + key + " differs")
    names = ("path", "mode", "git_blob", "bytes")
    exact([{key: row[key] for key in names} for row in actual["files"]],
          [{key: row[key] for key in names} for row in expected["files"]],
          "full exported Git leaves differ from the frozen candidate")


def require_derived_only(actual, before):
    prior = {row["path"]: row for row in before["files"]}
    if len(prior) != len(actual["files"]) or set(prior) != {row["path"] for row in actual["files"]}:
        raise ValueError("generation changed complete source membership")
    changed = [row["path"] for row in actual["files"] if row != prior[row["path"]]]
    if set(changed) - set(EXPECTED_PLAN["derived_paths"]):
        raise ValueError("official generation changed a non-derived source")
    return changed


def tool_snapshot():
    executable = Path(sys.executable).resolve(strict=True)
    raw, _ = read_stable(executable, 64 << 20)
    return {"python_version": sys.version, "executable": str(executable),
            "executable_pin": pin(raw), "implementation": sys.implementation.name,
            "platform": sys.platform, "qualification": "SOURCE_RUNTIME_OBSERVATION_ONLY"}


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ValueError("fixed source module could not be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def require_plan(path, sha256):
    raw, _ = read_stable(path, 65536)
    if hashlib.sha256(raw).hexdigest() != sha256:
        raise ValueError("exact external Source plan hash required")
    value = json.loads(raw)
    if value.get("enabled") is not True:
        raise ValueError("Source projection plan is disabled")
    method_raw, _ = read_stable(Path(__file__).resolve(strict=True), 1 << 20)
    exact(value.get("method"), pin(method_raw), "method differs from the frozen plan")
    exact({key: item for key, item in value.items() if key not in ("enabled", "method")},
          EXPECTED_PLAN, "closed Source plan differs")
    return value, raw


def verify_required_sources(source):
    for name, expected in EXPECTED_PLAN["required_files"].items():
        read_pinned(source / name, expected, SOURCE_FILE_CAP)
    if (source / QUALIFICATION_INDEX).exists():
        raise ValueError("this source-only projection forbids an operation-qualification index")


def read_input_map(method_root):
    raw = read_pinned(method_root / MAP_NAME, EXPECTED_PLAN["candidate"]["map"], MAP_CAP)
    expected = json.loads(raw)
    exact(expected["file_count"], EXPECTED_PLAN["candidate"]["file_count"], "map count differs")
    exact(expected["total_bytes"], EXPECTED_PLAN["candidate"]["total_bytes"], "map bytes differ")
    exact(expected["tree_sha"], EXPECTED_PLAN["candidate"]["tree_sha"], "map tree differs")
    if git_tree(expected["files"]) != expected["tree_sha"]:
        raise ValueError("complete map does not rebuild its exact Git tree")
    return expected, raw


def audit_no_targets():
    forbidden = ("subprocess.Popen", "os.system", "os.posix_spawn", "os.posix_spawnp",
                 "os.fork", "os.forkpty", "ctypes.dlopen", "ctypes.dlsym",
                 "mmap.__new__", "socket.connect", "socket.bind")
    observed = {name: 0 for name in forbidden}
    def hook(event, arguments):
        if event in observed:
            observed[event] += 1
            raise RuntimeError("source-only child attempted forbidden event: " + event)
    sys.addaudithook(hook)
    return observed


def all_cases(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from all_cases(item)
        else:
            yield item

def projection_round(source, evidence, label, work_deadline):
    check_deadline(work_deadline)
    verify_required_sources(source)
    baseline_raw = read_pinned(evidence / "ledger-before.json",
                               EXPECTED_PLAN["baseline_ledger"], SOURCE_FILE_CAP)
    sys.path.insert(0, str(source / "deploy"))
    family = load_module("hia_mcp_catalog", source / "deploy/hia_mcp_catalog.py")
    contract_module = sys.modules.get("mcp_tool_contract")
    if contract_module is None:
        raise ValueError("official catalog contract import is absent")
    previous_argv = sys.argv
    try:
        sys.argv = [str(source / "deploy/hia_mcp_catalog.py"),
                    "--build-contract-profile", EXPECTED_PLAN["catalog_profile"], "--output",
                    str(source / FAMILY_CONTRACT)]
        family.main()
    finally:
        sys.argv = previous_argv
    check_deadline(work_deadline)
    family_raw = read_pinned(source / FAMILY_CONTRACT,
                             EXPECTED_PLAN["family_contract"], SOURCE_FILE_CAP)
    official_frozen = family.freeze(EXPECTED_PLAN["catalog_profile"])
    contract_module.ToolContract(official_frozen).verify_integrity()
    contract_module.ToolContract(json.loads(family_raw)).verify_integrity()
    if contract_module.canonical(official_frozen) != contract_module.canonical(json.loads(family_raw)):
        raise ValueError("official family freeze differs from the complete written contract")

    rea = load_module("rea_compatibility_ledger", source / "scripts/rea_compatibility_ledger.py")
    inputs = rea.read_json(source / rea.INPUTS_PATH)
    mapping = rea.read_json(source / rea.MAP_PATH)
    environment = rea.read_json(source / rea.ENVIRONMENT_PATH)
    baseline = rea.parse_json(baseline_raw, "immutable baseline ledger")
    snapshots = rea.snapshot_rows(baseline["tools"])
    if rea.digest_json(snapshots) != inputs["catalog_snapshot_sha256"]:
        raise ValueError("original repository snapshot digest differs")
    published = rea.published_pin(source, inputs)
    # Existing source-projection API; raw generate()/verify_inputs()/restore()
    # are deliberately not called or represented as having succeeded.
    projected = rea.assemble_ledger(source, published, inputs, mapping, environment, snapshots)
    exact(projected["tools"], baseline["tools"], "a complete original tool/qualification row changed")
    exact({key: value for key, value in projected.items() if key != "runtime"},
          {key: value for key, value in baseline.items() if key != "runtime"},
          "source projection changed a non-runtime top-level field")
    exact({key: value for key, value in projected["runtime"].items()
           if key not in ("source_files", "source_manifest_sha256")},
          {key: value for key, value in baseline["runtime"].items()
           if key not in ("source_files", "source_manifest_sha256")},
          "source projection changed a non-source runtime field")
    before_rows = {row["path"]: row for row in baseline["runtime"]["source_files"]}
    after_rows = {row["path"]: row for row in projected["runtime"]["source_files"]}
    if (len(before_rows) != 373 or len(after_rows) != 373
            or set(before_rows) != set(after_rows)):
        raise ValueError("the complete 373-path runtime mapping differs")
    changed = sorted(name for name in before_rows if wire(before_rows[name]) != wire(after_rows[name]))
    wanted = sorted(row["path"] for row in EXPECTED_PLAN["expected_mapped_source_changes"])
    exact(changed, wanted, "source projection did not change exactly the reviewed source records")
    for item in EXPECTED_PLAN["expected_mapped_source_changes"]:
        name = item["path"]
        for records, side in ((before_rows, "before"), (after_rows, "after")):
            exact(records[name], {"path": name, "bytes": item[side]["bytes"],
                                 "sha256": item[side]["sha256"]},
                  "a reviewed source record differs: " + name + "/" + side)
    if (projected["summary"]["published_tools"] != 229
            or projected["summary"]["qualified_tools"] != 0
            or projected["summary"]["native_interfaces"] != 37):
        raise ValueError("inventory count or qualification state changed")
    check_deadline(work_deadline)
    # The official writer computes/serializes all derived fields. No ledger
    # hash, row or fingerprint is patched manually.
    rea.write_json(source / REA_LEDGER, projected)
    rea.check_mapping(source, inputs, mapping, environment, rea.read_json(source / REA_LEDGER))
    returns = []
    for parity in (False, True):
        arguments = ["check-mapping", "--root", str(source)]
        if parity:
            arguments.append("--require-parity")
        observed = rea.main(arguments)
        expected = 3 if parity else 0
        if type(observed) is not int or observed != expected:
            raise ValueError("original offline mapping/parity return differs")
        returns.append({"argv": arguments, "python_main_return": observed,
                        "raw_reference_authenticity": "NOT_REVERIFIED"})
    check_deadline(work_deadline)
    ledger_raw, _ = read_stable(source / REA_LEDGER, SOURCE_FILE_CAP)
    save(evidence / (label + "-REA_6_8_0_LEDGER.json"), ledger_raw)
    save(evidence / (label + "-hepta-hia-agent-native-v1.json"), family_raw)
    check_deadline(work_deadline)
    return {"scope": "OFFICIAL_SOURCE_PROJECTION_ONLY",
            "raw_reference_authenticity": "NOT_REVERIFIED",
            "historical_raw_catalogs_reauthenticated": False,
            "upstream_git_source_reauthenticated": False,
            "family_contract": pin(family_raw),
            "family_actual_native_catalog_verified": False,
            "ledger": pin(ledger_raw), "changed_mapped_source_paths": changed,
            "complete_snapshot_and_qualification_rows_unchanged": True,
            "all_other_top_level_and_runtime_fields_unchanged": True,
            "official_mapping_returns": returns, "qualified_tools": 0}


def source_controls(source, work_deadline):
    check_deadline(work_deadline)
    verify_required_sources(source)
    sys.path.insert(0, str(source / "deploy"))
    modules = [load_module(name, source / "tests" / (name + ".py"))
               for name in ("hia_mcp_catalog_tests", "rea_compatibility_ledger_tests")]
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromModule(module)
                               for module in modules)
    cases = list(all_cases(suite))
    ids = [case.id() for case in cases]
    exact(sorted(ids), EXPECTED_PLAN["exact_source_test_ids"],
          "the original Source44 definitions or namespaces differ")
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate original Source case")
    result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(suite)
    check_deadline(work_deadline)
    if (result.testsRun != len(ids) or not result.wasSuccessful() or result.skipped
            or result.expectedFailures or result.unexpectedSuccesses):
        raise ValueError("the original Source44 controls did not all execute successfully")
    return {"scope": "ORIGINAL_PURE_SOURCE_CONTROLS", "tests_run": result.testsRun,
            "unique_test_ids": sorted(ids), "skipped": 0,
            "family_catalog_tests": 15, "rea_ledger_tests": 29,
            "native_or_mcp_qualification": False}


def child_main(args, source, evidence):
    if args.phase not in ("round1", "round2", "source44") or args.work_deadline is None:
        raise ValueError("fixed internal Source phase required")
    now = time.monotonic()
    if not now < args.work_deadline <= now + WHOLE_SECONDS:
        raise ValueError("original shared finite Source deadline required")
    observed = audit_no_targets()
    report = {"schema": "hepta.runtime.hia-rea-source-child.v1", "phase": args.phase,
              "status": "HOLD", "raw_reference_authenticity": "NOT_REVERIFIED",
              "native_or_target_execution": False}
    try:
        if args.phase == "source44":
            report["observations"] = source_controls(source, args.work_deadline)
        else:
            report["observations"] = projection_round(source, evidence, args.phase,
                                                       args.work_deadline)
        verify_required_sources(source)
        if any(observed.values()):
            raise ValueError("Source child attempted a forbidden effect")
        report["status"] = "SOURCE_PASS"
    except BaseException as error:
        report["failure"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        report["forbidden_event_counts"] = dict(observed)
        if time.monotonic() >= args.work_deadline:
            report["status"] = "HOLD"
            report["late_failure"] = "original shared work deadline exhausted"
        check_deadline(args.work_deadline)
        result_pin = save(evidence / (args.phase + "-result.json"), wire(report))
        check_deadline(args.work_deadline)
        print(json.dumps({"phase": args.phase, "status": report["status"],
                          "result": result_pin, "raw_reference_authenticity": "NOT_REVERIFIED"},
                         sort_keys=True), flush=True)
        check_deadline(args.work_deadline)
    return 0 if report["status"] == "SOURCE_PASS" else 1


def original_stderr_ids(raw):
    text = raw.decode("utf-8", errors="strict")
    rows = re.findall(r"^(test_[a-z0-9_]+) \(([^()]+)\) \.\.\. ok$", text, re.MULTILINE)
    ids = [qualified for name, qualified in rows
           if qualified.rsplit(".", 1)[-1] == name]
    if (sorted(ids) != EXPECTED_PLAN["exact_source_test_ids"] or len(ids) != len(set(ids))
            or "\nRan 44 tests in " not in text or not text.rstrip().endswith("\nOK")):
        raise ValueError("full original Source stderr lacks all 44 exact successful IDs")
    return sorted(ids)

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--phase", choices=("round1", "round2", "source44"))
    parser.add_argument("--work-deadline", type=float)
    args = parser.parse_args(argv)
    started = time.monotonic()
    deadline = started + WHOLE_SECONDS
    work_deadline = deadline - POST_RESERVE
    method_path = Path(__file__).resolve(strict=True)
    method_root = method_path.parent
    plan, plan_raw = require_plan(Path(args.plan).resolve(strict=True), args.plan_sha256)
    expected, map_raw = read_input_map(method_root)
    source = Path(args.source).resolve(strict=True)
    evidence = Path(args.evidence)
    if (not evidence.is_absolute() or evidence.parent.resolve(strict=True) != evidence.parent
            or method_root == source or method_root.is_relative_to(source)
            or evidence.is_relative_to(source) or source.is_relative_to(evidence)):
        raise ValueError("separate real source/method/evidence locations required")
    if any(key.startswith("HEPTA_HIA_") and key.endswith("_MANIFEST") for key in os.environ):
        raise ValueError("no ambient HIA selection is admitted by this Source method")
    if args.phase is not None:
        if (not evidence.is_dir() or evidence.is_symlink()
                or evidence.stat().st_uid != os.getuid() or evidence.stat().st_mode & 0o022):
            raise ValueError("original private evidence directory required")
        return child_main(args, source, evidence)
    if args.work_deadline is not None:
        raise ValueError("a caller cannot replace the whole Source deadline")
    if evidence.exists() or evidence.is_symlink():
        raise ValueError("new Source evidence directory required")
    evidence.mkdir(mode=0o700)
    (evidence / "temporary").mkdir(mode=0o700)
    env = {"PATH": "/usr/bin:/bin", "HOME": os.environ["HOME"],
           "TMPDIR": str(evidence / "temporary"), "LANG": "C.UTF-8",
           "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    commands = []
    report = {"schema": "hepta.runtime.hia-rea-source-projection-result.v1", "status": "HOLD",
              "candidate": plan["candidate"], "method": plan["method"], "plan": pin(plan_raw),
              "raw_reference_authenticity": "NOT_REVERIFIED",
              "source_only": True, "native_or_target_execution": False,
              "live_mcp": False, "environment_probe_rerun": False,
              "original_actions_requests": 0, "historical_raw_inputs_read": 0,
              "qualified_tools": 0, "all_qualification_rows_unchanged": False,
              "group_cleanup_scope": "original process group and leader only",
              "ECHILD_or_escaped_descendant_custody_claimed": False}
    original = None
    before = tool_before = None

    def phase(label):
        arguments = [sys.executable, "-I", "-B", str(method_path),
                     "--plan", str(Path(args.plan).resolve(strict=True)),
                     "--plan-sha256", args.plan_sha256, "--source", str(source),
                     "--evidence", str(evidence), "--phase", label,
                     "--work-deadline", repr(work_deadline)]
        try:
            run_phase(label, arguments, 60.0, source=source, env=env,
                      evidence=evidence, deadline=deadline)
        finally:
            receipt = evidence / (label + ".command.json")
            if receipt.exists():
                commands.append(json.loads(read_stable(receipt, 65536)[0]))
        child = json.loads(read_stable(evidence / (label + "-result.json"), 1 << 20)[0])
        if (child.get("phase") != label or child.get("status") != "SOURCE_PASS"
                or child.get("raw_reference_authenticity") != "NOT_REVERIFIED"
                or child.get("native_or_target_execution") is not False
                or any(child["forbidden_event_counts"].values())):
            raise ValueError("complete original Source child result differs")
        return child

    try:
        platform_precheck()
        check_deadline(work_deadline)
        method_raw, _ = read_stable(method_path, 1 << 20)
        save(evidence / "method.original.py", method_raw)
        save(evidence / "plan.original.json", plan_raw)
        save(evidence / "input-map.original.json", map_raw)
        save(evidence / "request.original.json", wire({
            "argv": [str(method_path), *sys.argv[1:]], "source": str(source),
            "evidence": str(evidence), "child_environment": env,
            "method": pin(method_raw), "plan": pin(plan_raw),
            "input_map": pin(map_raw), "budgets": plan["budgets"]}))
        before = source_snapshot(source, expected, work_deadline)
        compare_initial(before, expected)
        verify_required_sources(source)
        save(evidence / "source-before-map.json", wire(before))
        baseline = read_pinned(source / REA_LEDGER, plan["baseline_ledger"], SOURCE_FILE_CAP)
        save(evidence / "ledger-before.json", baseline)
        save(evidence / "family-contract-before.json",
             read_pinned(source / FAMILY_CONTRACT, plan["family_contract"], SOURCE_FILE_CAP))
        tool_before = tool_snapshot()
        save(evidence / "tools-before.json", wire(tool_before))
        round_maps = []
        round_results = []
        for label in ("round1", "round2"):
            round_results.append(phase(label))
            actual = source_snapshot(source, expected, work_deadline)
            changed = require_derived_only(actual, before)
            exact(sorted(changed), plan["expected_changed_product_paths"],
                  "only the ledger should differ after official source projection")
            round_maps.append(actual)
            save(evidence / (label + "-full-map.json"), wire(actual))
        exact(round_maps[0], round_maps[1], "complete generated maps differ between official rounds")
        for suffix in ("REA_6_8_0_LEDGER.json", "hepta-hia-agent-native-v1.json"):
            left, _ = read_stable(evidence / ("round1-" + suffix), SOURCE_FILE_CAP)
            right, _ = read_stable(evidence / ("round2-" + suffix), SOURCE_FILE_CAP)
            if left != right:
                raise ValueError("complete official derived bytes differ between rounds")
        source_result = phase("source44")
        original_ids = original_stderr_ids(read_stable(evidence / "source44.stderr", STREAM_CAP)[0])
        exact(original_ids, source_result["observations"]["unique_test_ids"],
              "original stderr and Source result ID sets differ")
        after = source_snapshot(source, expected, work_deadline)
        exact(after, round_maps[1], "Source controls changed the complete generated source")
        save(evidence / "source-after-controls-map.json", wire(after))
        check_deadline(work_deadline)
        report.update({"status": "SOURCE_PROJECTION_AND_SOURCE44_PASS",
                       "all_qualification_rows_unchanged": True,
                       "non_derived_source_bytes_unchanged": True,
                       "two_round_full_maps_equal": True,
                       "two_round_complete_derived_bytes_equal": True,
                       "family_contract_bytes_unchanged": True,
                       "changed_mapped_sources": [row["path"] for row in
                                                  plan["expected_mapped_source_changes"]],
                       "source_tests": 44, "source_unique_ids": original_ids,
                       "official_round_results": round_results,
                       "source_result": source_result,
                       "final_source_tree": after["tree_sha"],
                       "final_source_map": pin(wire(after)),
                       "final_source_files": after["file_count"],
                       "final_source_bytes": after["total_bytes"]})
    except BaseException as error:
        original = error
        report["failure"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        try:
            current = source_snapshot(source, expected, deadline)
            save(evidence / "source-final-map.json", wire(current))
            final_rows = {row["path"]: row for row in current["files"]}
            for name in (REA_LEDGER, FAMILY_CONTRACT):
                check_deadline(deadline)
                raw, _ = read_stable(source / name, SOURCE_FILE_CAP)
                exact(pin(raw), {key: final_rows[name][key]
                                 for key in ("bytes", "sha256", "git_blob")},
                      "final complete derived body differs from its observed full map")
                save(evidence / ("final-" + Path(name).name), raw)
                check_deadline(deadline)
            tool_after = tool_snapshot()
            save(evidence / "tools-after.json", wire(tool_after))
            if tool_before is None or wire(tool_after) != wire(tool_before):
                raise ValueError("Source interpreter identity changed or before-observation is unavailable")
            verify_required_sources(source)
            read_pinned(Path(args.plan).resolve(strict=True), pin(plan_raw), 65536)
            read_pinned(method_path, plan["method"], 1 << 20)
            read_pinned(method_root / MAP_NAME, plan["candidate"]["map"], MAP_CAP)
            if before is not None:
                require_derived_only(current, before)
            if report["status"] == "SOURCE_PROJECTION_AND_SOURCE44_PASS":
                exact(current, after, "final complete source changed after accepted Source controls")
            check_deadline(deadline)
            report["tools_before_after_equal"] = True
            report["method_plan_and_map_before_after_equal"] = True
        except BaseException as error:
            report["status"] = "HOLD"
            report["postcheck_failure"] = {"type": type(error).__name__, "message": str(error)}
            if not isinstance(error, Exception):
                raise
        report["commands"] = commands
        report["elapsed_seconds"] = time.monotonic() - started
        check_deadline(deadline)
        save(evidence / "commands.json", wire(commands))
        check_deadline(deadline)
        result_pin = save(evidence / "result.json", wire(report))
        check_deadline(deadline)
        print(json.dumps({"status": report["status"], "result": result_pin,
                          "source_tests": report.get("source_tests", 0),
                          "raw_reference_authenticity": "NOT_REVERIFIED",
                          "native_or_target_execution": False}, sort_keys=True), flush=True)
        check_deadline(deadline)
    return 0 if report["status"] == "SOURCE_PROJECTION_AND_SOURCE44_PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
