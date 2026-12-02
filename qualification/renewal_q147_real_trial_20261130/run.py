# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One original fit11 byte-only release-MCP trial; original files remain read-only."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import stat
import time

PROFILE = "renewal_q147_unverified_research_trial_v1"
HELPER_SHA = "7c7e504f2227846d6434ba1306454455aea1c3178799def379e5c37f1f54735d"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def read_bound(path, expected, cap):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= cap:
            raise ValueError("bounded regular qualification input")
        raw = stream.read(cap + 1)
        after = os.fstat(stream.fileno())
    if (len(raw) != before.st_size or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or before.st_ctime_ns != after.st_ctime_ns
            or (expected is not None and sha(raw) != expected)):
        raise ValueError("exact qualification input changed")
    return raw

def put(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())

def save(path, value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"
    if len(raw) > 65536:
        raise ValueError("bounded trial metadata")
    put(path, raw)
    return dict(bytes=len(raw), sha256=sha(raw))

def load_module(path, name, expected, cap):
    read_bound(path, expected, cap)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if Path(module.__file__).resolve() != Path(path).resolve():
        raise ValueError("source module origin")
    return module

def execute(config, protocol_sha):
    origin = time.monotonic()
    os.umask(0o077)
    protocol_raw = read_bound(config["protocol"], protocol_sha, 65536)
    protocol = json.loads(protocol_raw)
    if protocol["status"] != "SEALED_BEFORE_SINGLE_EXECUTION":
        raise ValueError("draft protocol is not executable")
    if not isinstance(protocol["runtime_release_elf_sha256"], str):
        raise ValueError("original release ELF must be frozen before execution")
    here = Path(__file__).resolve().parent
    for name in ("run.py", "source_bytes.py", "controller_sequence.py"):
        read_bound(here / name, protocol["source_sha256"][name], 65536)
    source = load_module(here / "source_bytes.py", "fixed_q147_source_bytes",
                         protocol["source_sha256"]["source_bytes.py"], 65536)
    helper_path = Path(config["mcp_helper"])
    if protocol["helper_sha256"] != HELPER_SHA:
        raise ValueError("fixed original helper API")
    sequence = load_module(here / "controller_sequence.py", "q147_controller_sequence",
                           protocol["source_sha256"]["controller_sequence.py"], 65536)
    helper = load_module(helper_path, "fixed_q147_owned_mcp", HELPER_SHA, 30000)
    runtime_raw = read_bound(config["runtime"], protocol["runtime_release_elf_sha256"], 128 << 20)
    root = Path(config["owned_root"]).resolve()
    root.mkdir(mode=0o700)  # Deliberately create-only: an uncertain trial is never restarted.
    for name in ("workspace", "state", "installed", "client-one", "client-two"):
        (root / name).mkdir(mode=0o700)
    runtime = root / "installed" / "hepta-runtime"
    put(runtime, runtime_raw)
    runtime.chmod(0o500)
    report = dict(schema="hepta.renewal.q147.actual-release-byte-trial.v1",
        protocol_sha256=protocol_sha, runtime_sha256=sha(runtime_raw),
        gates={}, work={}, phase="SOURCE_AUTHENTICATION", actual_roundtrip_submissions=0,
        completed_trial_receipt_observed=False, all_pass=False,
        hidden_forwards=0, head_forwards=0, graph_constructions=0, dp_calls=0,
        neural_gradients=0, optimizer_calls=0, new_candidate_selection=0,
        source_to_verified_plan_executed=False, scientific_quality_remeasured=False,
        production_promotion=False, original_five_parent_numeric_gate="0/5_UNCHANGED",
        release_cold_sigkill_exercised=False,
        release_recovery_scope="Only completed-trial reconciliation; actual cold SIGKILL is separately qualified in the18 native controls.")
    clients = sequence.ControllerSequence()
    client = prepared = trial = None
    request_id = 10
    work = report["work"]

    def deadline(recovery=False):
        remaining = (110 if recovery else 70) - (time.monotonic() - origin)
        if remaining < 5:
            raise TimeoutError("fixed whole-probe phase budget; no new attempt")
        return min(90, remaining)

    def call(current, name, arguments, refuse=False, recovery=False):
        nonlocal request_id
        limit = deadline(recovery)
        request_id += 1
        work["mcp_tool_calls_attempted"] = work.get("mcp_tool_calls_attempted", 0) + 1
        current.send(dict(jsonrpc="2.0", id=request_id, method="tools/call",
            params=dict(name=name, arguments=arguments)))
        response = current.response(request_id, timeout=limit)
        work["mcp_tool_responses_observed"] = work.get("mcp_tool_responses_observed", 0) + 1
        content = response.get("content", [])
        if len(content) != 1 or content[0].get("type") != "text":
            raise ValueError("one bounded typed MCP response required")
        text = content[0]["text"]
        if len(text.encode()) > 65536:
            raise ValueError("bounded model research receipt")
        if refuse:
            if response.get("isError") is not True:
                raise ValueError("negative authority/intent request was not refused")
            return text
        if response.get("isError"):
            raise RuntimeError("MCP refused; message SHA " + sha(text.encode()))
        return json.loads(text)

    def start(name):
        deadline()
        current = helper.Mcp(runtime, root / "runtime.json", root / name)
        clients.append(current)
        current.request(1, "initialize", dict(protocolVersion="2026-07-28",
            capabilities={}, clientInfo=dict(name="hepta-q147-byte-trial", version="1")))
        current.send(dict(jsonrpc="2.0", method="notifications/initialized", params={}))
        return current

    def request(kind, **fields):
        return dict(profile=PROFILE, operation=dict(kind=kind, **fields))

    def recovery_request():
        return request("renewal_q147_research_recover", journal_id=prepared["journal_id"],
                       expected_intent_sha256=prepared["intent_sha256"])

    def retained(receipt, role):
        identifier = receipt["artifact_id"]
        if not isinstance(identifier, str) or len(identifier) != 68 or not identifier.startswith("wr1_"):
            raise ValueError("closed artifact identifier")
        if any(c not in "0123456789abcdef" for c in identifier[4:]):
            raise ValueError("closed artifact identifier hex")
        path = root / "state" / "weight-artifacts-v1" / identifier / "model.json.gz"
        if Path(receipt["artifact_path"]) != path or path.is_symlink():
            raise ValueError("artifact path is not the new owned trial")
        if path.stat().st_mode & 0o777 != 0o600:
            raise ValueError("private artifact mode")
        if set(p.name for p in path.parent.iterdir()) != {"model.json.gz", "manifest.json"}:
            raise ValueError("complete artifact member set")
        raw = source.checked_file(path, (None, receipt["sha256"]), source.GZIP_CAP, work)
        manifest_raw = read_bound(path.parent / "manifest.json", None, 524288)
        manifest = source.parsed(manifest_raw)
        if (manifest["intent_sha256"] != prepared["intent_sha256"]
                or manifest["artifact_id"] != identifier
                or manifest["target_sha256"] != sha(raw)
                or manifest["journal_id"] != prepared["journal_id"]
                or manifest["inverse"] is not (role == "restored")):
            raise ValueError("actual artifact manifest intent and bytes")
        report[role + "_artifact_sha256"] = sha(raw)
        return path, raw

    def terminate(signum, frame):
        raise TimeoutError("outer deadline: preserve inverse obligation")

    previous = signal.signal(signal.SIGTERM, terminate)
    try:
        parts = source.original_inputs(config["original_root"], config["original_result_zip"], work)
        report["original_candidate_member"] = parts["original_member"]
        report["original_checkpoint_json_sha256"] = parts["parent_json_sha256"]
        report["frozen_candidate_checkpoint_json_sha256"] = parts["candidate_json_sha256"]
        report["frozen_candidate196_f64_le_sha256"] = sha(parts["candidate_head"])
        report["frozen_candidate_q147_f64_le_sha256"] = sha(parts["candidate_head"][:1176])
        report["selected_gen_identity"] = parts["selected_gen_identity"]
        wrapper = source.capsule(parts)
        wrapper_path = root / "workspace" / "proposal.safetensors"
        put(wrapper_path, wrapper)
        report["capsule_sha256"] = sha(wrapper)
        save(root / "runtime.json", dict(state_dir=str(root / "state"),
            controller_workspace_roots=[str(root / "workspace")],
            hosts={"denied":dict(ssh_target="never-connect-q147-qualification",
                remote_state_dir=str(root / "no-remote"), allow_execute=False,
                allow_write=False, allow_pty=False, allow_job_network=False)}))
        report["phase"] = "OPEN_AND_PREPARE"
        client = start("client-one")
        session = call(client, "rea_model_session_open",
                       dict(path=str(wrapper_path), expected_sha256=sha(wrapper)))["session_id"]
        admitted_source = dict(session_id=session, capsule_sha256=sha(wrapper))
        prepared = call(client, "rea_model_session_weight",
                        request("renewal_q147_research_prepare", source=admitted_source))
        transform = prepared["byte_transform"]
        report["gates"]["source_and_exact_words_bound"] = (
            prepared["status"] == "RESEARCH_BYTES_PREPARED"
            and transform["parent_gzip_sha256"] == source.PARENT_PIN[1]
            and transform["parent_head196_f64_le_sha256"] == sha(parts["original_head"])
            and transform["candidate_head196_f64_le_sha256"] == source.HEAD_SHA
            and transform["candidate_q147_f64_le_sha256"] == sha(parts["candidate_head"][:1176])
            and transform["nonhead_and_b49_preserved"] is True
            and transform["exact_radius"]["within_budget"] is True)
        report["gates"]["prepare_has_no_publication_or_plan_grant"] = (
            prepared["journal_written"] is False and prepared["artifact_published"] is False
            and all(prepared[k] is False for k in ("compiler_execution_authenticated",
                "native_verified_plan_consumed", "quality_verified", "write_authority_granted", "promotion")))
        wrong = "0" * 64 if prepared["intent_sha256"] != "0" * 64 else "1" * 64
        refused = call(client, "rea_model_session_weight", request("renewal_q147_research_roundtrip",
            source=admitted_source, expected_journal_id=prepared["journal_id"],
            expected_intent_sha256=wrong), refuse=True)
        artifact_root = root / "state" / "weight-artifacts-v1"
        report["gates"]["changed_intent_refused_before_publication"] = (
            "prepared intent differs" in refused and not list(artifact_root.iterdir())
            and not (root / "state" / "weight-cohort-journal-v1").exists())
        if not all(report["gates"].values()):
            raise ValueError("pre-publication gates failed")
        report["phase"] = "ONE_ORIGINAL_ROUNDTRIP"
        report["actual_roundtrip_submissions"] = 1
        trial = call(client, "rea_model_session_weight", request("renewal_q147_research_roundtrip",
            source=admitted_source, expected_journal_id=prepared["journal_id"],
            expected_intent_sha256=prepared["intent_sha256"]))
        report["completed_trial_receipt_observed"] = True
        report["gates"]["actual_roundtrip_and_inverse_verified"] = (
            trial["status"] == "RESTORED" and trial["candidate_bytes_and_scope_verified"] is True
            and trial["restoration_verified"] is True and trial["errors"] == [])
        report["gates"]["research_authority_not_promoted"] = all(trial[k] is False for k in (
            "source_modified", "live_pointer_modified", "compiler_execution_authenticated",
            "native_verified_plan_consumed", "quality_verified", "numeric_parity_verified",
            "production_eligible", "promotion", "automatic_retry"))
        _, candidate = retained(trial["candidate"], "candidate")
        restored_path, restored = retained(trial["restoration"], "restored")
        _, actual_model = source.decoded(candidate, work)
        actual_head = source.words(actual_model)
        report["gates"]["independent_full196_and_b49_readback"] = (
            actual_head == parts["candidate_head"]
            and actual_head[1176:] == parts["original_head"][1176:])
        report["gates"]["independent_protected_model_and_exact_radius"] = (
            source.protected(actual_model) == source.protected(parts["parent_model"])
            and source.exact_radius(parts["original_head"], actual_head, work))
        report["gates"]["original_inverse_is_complete_bitexact"] = restored == parts["parent"]
        report["new_candidate_gzip_equals_old_wrapper"] = sha(candidate) == source.CANDIDATE_SHA
        report["gzip_wrapper_equality_is_not_required"] = True
        if not all(report["gates"].values()):
            raise ValueError("actual byte roundtrip gate failed")
        report["phase"] = "SOURCE_DELETED_COMPLETED_RECONCILIATION"
        snapshots = root / "state" / "rea-model-sessions-v1"
        if snapshots.is_symlink() or not snapshots.is_dir():
            raise ValueError("owned retained-source directory")
        shutil.rmtree(snapshots)
        wrapper_path.unlink()
        recovered = call(client, "rea_model_session_weight", recovery_request(), recovery=True)
        repeated = call(client, "rea_model_session_weight", recovery_request(), recovery=True)
        report["gates"]["completed_recovery_without_source_is_immutable"] = (
            recovered == repeated and recovered["status"] == "RESTORED"
            and recovered["restoration_verified"] is True
            and restored_path.read_bytes() == parts["parent"] and not snapshots.exists()
            and not wrapper_path.exists())
        # The controller state lock is exclusive. The new transport has a different owner.
        report["first_shutdown_before_foreign"] = clients.close_before_next(client)
        foreign = start("client-two")
        denied = call(foreign, "rea_model_session_weight", recovery_request(), refuse=True, recovery=True)
        report["gates"]["foreign_owner_cannot_read_or_restore_trial"] = (
            "unavailable or not authorized" in denied and str(root) not in denied
            and source.PARENT_PIN[1] not in denied and source.HEAD_SHA not in denied)
        report["foreign_refusal_sha256"] = sha(denied.encode())
        for path, pin, cap in parts["input_pins"]:
            source.checked_file(path, pin, cap, work)
        report["gates"]["all_original_inputs_unchanged"] = True
        report["all_pass"] = all(report["gates"].values())
        report["phase"] = "FINISHED"
    except BaseException as error:
        report["all_pass"] = False
        report["failure_type"] = type(error).__name__
        report["failure_message_sha256"] = sha(str(error).encode())
        if (client is not None and prepared is not None and report["actual_roundtrip_submissions"]
                and not clients.was_closed(client)):
            report["failure_cleanup_recover_attempted"] = True
            try:
                recovered = call(client, "rea_model_session_weight", recovery_request(), recovery=True)
                report["failure_cleanup_recovery_status"] = recovered.get("status")
                if recovered.get("restoration_verified") is True:
                    _, inverse = retained(recovered["restoration"], "restored")
                    report["failure_cleanup_inverse_verified"] = inverse == parts["parent"]
                else:
                    report["failure_cleanup_inverse_verified"] = False
                    report["failure_cleanup_unknown"] = True
            except BaseException as recovery_error:
                report["failure_cleanup_unknown"] = True
                report["failure_cleanup_error_type"] = type(recovery_error).__name__
        elif client is not None and clients.was_closed(client) and trial is not None:
            report["failure_cleanup_recover_attempted"] = False
            report["failure_recovery_scope"] = "Original stdio owner is closed; no impersonation or new restore."
            try:
                if not sequence.clean_shutdown(clients.close(client)):
                    raise RuntimeError("original controller cleanup remains uncertain")
                _, inverse = retained(trial["restoration"], "restored")
                report["failure_cleanup_inverse_verified"] = inverse == parts["parent"]
                if not report["failure_cleanup_inverse_verified"]:
                    report["failure_cleanup_unknown"] = True
            except BaseException as inverse_error:
                report["failure_cleanup_unknown"] = True
                report["failure_cleanup_error_type"] = type(inverse_error).__name__
    finally:
        closes = clients.close_all()
        report["mcp_shutdowns"] = closes
        report["gates"]["both_mcp_owners_reaped_cleanly"] = len(closes) == 2 and all(
            row.get("owner_reaped") is True and row.get("reader_threads_joined") is True
            and not row.get("reader_errors") and row.get("exit_code") == 0 for row in closes)
        report["all_pass"] = report["all_pass"] and all(report["gates"].values())
        child = resource.getrusage(resource.RUSAGE_CHILDREN)
        report["waited_children_cpu_cumulative_at_body_end"] = child.ru_utime + child.ru_stime
        report["body_wall_seconds"] = time.monotonic() - origin
        report["cost_scope"] = "Body wall excludes initial Python imports and final receipt write; outer original owner must account whole process and cleanup."
        report["whole_budget_verified_by_outer"] = False
        report["qualification_requires"] = "Original official exit0, complete private artifact readback, actual whole owner CPU<=60 and wall<=180, all ownership/cleanup flags true."
        save(root / "RESULT.json", report)
        signal.signal(signal.SIGTERM, previous)
    if not report["all_pass"]:
        raise RuntimeError("byte trial failed; preserve artifacts and original inverse, no replay")
    return dict(output=str(root), result_sha256=sha((root / "RESULT.json").read_bytes()),
                all_pass=True, production_promotion=False)
