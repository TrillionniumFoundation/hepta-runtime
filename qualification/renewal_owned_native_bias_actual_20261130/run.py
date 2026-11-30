# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One original-source native bias trial. DRAFT; no supplied candidate or proof."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import time

PROFILE = "renewal_gen0_read_bias_native_trial_v1"
METHOD = "renewal-gen0-read-bias-conditional-v1"
BASE_IO_SHA = "94834ce4fdb2c45568dc13971331c227343d9fd7f057828ff0aebe11de96c8d7"
BASE_BYTES_SHA = "7713d2dd5aae6284768fbcf3ffd1b6ab1ada1676684db3189f83b4d6527c2d1a"
HELPER_SHA = "7c7e504f2227846d6434ba1306454455aea1c3178799def379e5c37f1f54735d"

def initial_module(path, expected, name):
    raw = Path(path).read_bytes()
    if len(raw) > 65536 or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("fixed harmless byte helper source")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if Path(module.__file__).resolve() != Path(path).resolve():
        raise ValueError("helper source origin")
    return module

def execute(config, protocol_sha):
    origin = time.monotonic()
    os.umask(0o077)
    io = initial_module(config["base_io"], BASE_IO_SHA, "native_bias_original_io")
    protocol = json.loads(io.read_bound(config["protocol"], protocol_sha, 65536))
    if protocol["status"] != "SEALED_BEFORE_SINGLE_EXECUTION":
        raise ValueError("draft source-native study cannot execute")
    here = Path(__file__).resolve().parent
    for name in ("run.py", "source_adapter.py", "controller_sequence.py"):
        io.read_bound(here / name, protocol["source_sha256"][name], 65536)
    source = io.load_module(config["base_source_bytes"], "native_bias_original_bytes",
        BASE_BYTES_SHA, 65536)
    adapter = io.load_module(here / "source_adapter.py", "native_bias_source_adapter",
        protocol["source_sha256"]["source_adapter.py"], 65536)
    sequence = io.load_module(here / "controller_sequence.py", "native_bias_controller_sequence",
        protocol["source_sha256"]["controller_sequence.py"], 65536)
    helper = io.load_module(config["mcp_helper"], "native_bias_owned_mcp", HELPER_SHA, 30000)
    runtime_raw = io.read_bound(config["runtime"], protocol["runtime_release_elf_sha256"], 128 << 20)
    root = Path(config["owned_root"]).resolve()
    root.mkdir(mode=0o700)
    for name in ("workspace", "state", "installed", "client-one", "client-two"):
        (root / name).mkdir(mode=0o700)
    runtime = root / "installed" / "hepta-runtime"
    io.put(runtime, runtime_raw)
    runtime.chmod(0o500)
    report = dict(schema="hepta.renewal.native-bias.actual-owned-trial.v1",
        protocol_sha256=protocol_sha, runtime_sha256=io.sha(runtime_raw),
        gates={}, work={}, phase="ORIGINAL_SOURCE", actual_roundtrip_submissions=0,
        native_execution=None, original_inputs_unchanged=False, all_pass=False,
        caller_candidate_or_proof_used=False, independent_python_dp_replay=False,
        scientific_quality_remeasured=False, production_promotion=False,
        original_five_parent_numeric_gate="0/5_UNCHANGED",
        native_numeric_scope="same new legacy host-tanh/host-exp conditional profile",
        full_q147_optimum=False, full32world_optimum=False,
        release_cold_sigkill_exercised=False,
        recovery_scope="Completed trial reconciliation; prior18 actual cold controls are separate.")
    work = report["work"]
    clients = sequence.ControllerSequence()
    client = prepared = parts = trial = None
    request_id = 10

    def remaining(recovery=False):
        seconds = (170 if recovery else 140) - (time.monotonic() - origin)
        if seconds < 5:
            raise TimeoutError("fixed attempt phase deadline; no recomputation")
        return min(100, seconds)

    def call(current, name, arguments, refuse=False, recovery=False):
        nonlocal request_id
        limit = remaining(recovery)
        request_id += 1
        work["mcp_tool_calls_attempted"] = work.get("mcp_tool_calls_attempted", 0) + 1
        current.send(dict(jsonrpc="2.0", id=request_id, method="tools/call",
            params=dict(name=name, arguments=arguments)))
        result = current.response(request_id, timeout=limit)
        work["mcp_tool_responses_observed"] = work.get("mcp_tool_responses_observed", 0) + 1
        blocks = result.get("content", [])
        if len(blocks) != 1 or blocks[0].get("type") != "text":
            raise ValueError("one original bounded MCP text result")
        text = blocks[0]["text"]
        if len(text.encode()) > 65536:
            raise ValueError("MCP response cap")
        if refuse:
            if result.get("isError") is not True:
                raise ValueError("negative request was not refused")
            return text
        if result.get("isError"):
            raise RuntimeError("MCP refusal SHA " + io.sha(text.encode()))
        return source.parsed(text.encode())

    def start(name):
        remaining()
        current = helper.Mcp(runtime, root / "runtime.json", root / name)
        clients.append(current)
        current.request(1, "initialize", dict(protocolVersion="2026-07-28",
            capabilities={}, clientInfo=dict(name="hepta-native-bias-trial", version="1")))
        current.send(dict(jsonrpc="2.0", method="notifications/initialized", params={}))
        return current

    def request(kind, **fields):
        return dict(profile=PROFILE, operation=dict(kind=kind, **fields))

    def recover():
        return call(client, "rea_model_session_weight",
            request("renewal_bias_recover", attempt_id=prepared["attempt_id"]), recovery=True)

    def retained(receipt, role, actual_trial):
        identifier = receipt["artifact_id"]
        if (type(identifier) is not str or len(identifier) != 68 or not identifier.startswith("wr1_")
                or any(c not in "0123456789abcdef" for c in identifier[4:])):
            raise ValueError("fixed artifact ID")
        path = root / "state" / "weight-artifacts-v1" / identifier / "model.json.gz"
        if Path(receipt["artifact_path"]) != path or path.is_symlink() or path.stat().st_mode & 0o777 != 0o600:
            raise ValueError("only private owned artifact")
        if set(p.name for p in path.parent.iterdir()) != {"model.json.gz", "manifest.json"}:
            raise ValueError("exact artifact directory")
        raw = source.checked_file(path, (None, receipt["sha256"]), source.GZIP_CAP, work)
        manifest = source.parsed(io.read_bound(path.parent / "manifest.json", None, 524288))
        if (manifest["intent_sha256"] != actual_trial["intent_sha256"]
                or manifest["artifact_id"] != identifier or manifest["target_sha256"] != io.sha(raw)
                or manifest["journal_id"] != actual_trial["journal_id"]
                or manifest["inverse"] is not (role == "restored")):
            raise ValueError("actual original manifest differs")
        return path, raw

    def terminate(signum, frame):
        raise TimeoutError("outer deadline; retain original inverse obligation")

    previous = signal.signal(signal.SIGTERM, terminate)
    try:
        parts = adapter.original_inputs(source, config["original_root"], work)
        report["source_identity"] = dict(parent_gzip_sha256=source.PARENT_PIN[1],
            parent_json_sha256=parts["parent_json_sha256"],
            original_head196_f64_le_sha256=source.sha(parts["original_head"]),
            selected_gen_identity=parts["selected_gen_identity"])
        wrapper = adapter.capsule(source, parts)
        wrapper_path = root / "workspace" / "source.safetensors"
        io.put(wrapper_path, wrapper)
        report["capsule_sha256"] = io.sha(wrapper)
        io.save(root / "runtime.json", dict(state_dir=str(root / "state"),
            controller_workspace_roots=[str(root / "workspace")],
            hosts={"denied": dict(ssh_target="never-connect-native-bias-trial",
                remote_state_dir=str(root / "no-remote"), allow_execute=False,
                allow_write=False, allow_pty=False, allow_job_network=False)}))
        client = start("client-one")
        session = call(client, "rea_model_session_open",
            dict(path=str(wrapper_path), expected_sha256=io.sha(wrapper)))["session_id"]
        admitted = dict(session_id=session, capsule_sha256=io.sha(wrapper))
        inspected = call(client, "rea_model_session_weight",
            dict(**admitted, profile="renewal_fixed_gen_source_v1",
                operation=dict(kind="renewal_source_inspect")))
        io.save(root / "INSPECTION.json", inspected)
        auth = inspected["authenticated_original"]
        report["gates"]["original_source_and_circuit_inspected"] = (
            auth["original"]["checkpoint_gzip_sha256"] == source.PARENT_PIN[1]
            and auth["original"]["protocol_sha256"] == source.PROTOCOL_PIN[1]
            and auth["original"]["graph_gzip_sha256"] == parts["selected_gen_identity"]["graph_sha256"]
            and auth["decoded_sources"]["checkpoint_json_sha256"] == parts["parent_json_sha256"]
            and auth["tensors"]["readout"]["head196_f64_le_sha256"] == io.sha(parts["original_head"])
            and inspected["source_owner_policy_revalidated"] is True
            and inspected["attempt_budget_claimed"] is False
            and inspected["hidden_forwards"] == 0 and inspected["head_forwards"] == 0)
        prepared = call(client, "rea_model_session_weight", request("renewal_bias_prepare", source=admitted))
        io.save(root / "PREPARED.json", prepared)
        semantic = prepared["semantic_binding"]
        attempt = prepared["attempt_id"]
        if type(attempt) is not str or len(attempt) != 64 or any(c not in "0123456789abcdef" for c in attempt):
            raise ValueError("complete prepared semantic attempt")
        report["gates"]["fixed_source_prepared_without_compute"] = (
            prepared["status"] == "SOURCE_PREPARED_NO_COMPUTE"
            and prepared["attempt_claimed"] is False and prepared["graph_calls"] == 0
            and prepared["plan_sweeps"] == 0 and prepared["artifact_publications"] == 0
            and semantic["original_gzip_sha256"] == source.PARENT_PIN[1]
            and semantic["original_checkpoint_json_sha256"] == parts["parent_json_sha256"]
            and semantic["public_json_sha256"] == auth["decoded_sources"]["public_json_sha256"]
            and semantic["coordinate"] == "network.b2[1]" and semantic["gen_list_index"] == 0
            and semantic["objective_weights"] == [1.0] and semantic["method"] == METHOD)
        wrong = "0" * 64 if attempt != "0" * 64 else "1" * 64
        denied = call(client, "rea_model_session_weight",
            request("renewal_bias_roundtrip", source=admitted, expected_attempt_id=wrong), refuse=True)
        journal_root = root / "state" / "weight-cohort-journal-v1"
        report["gates"]["changed_semantic_attempt_rejected_before_claim"] = (
            "prepared native attempt differs" in denied and not journal_root.exists())
        if not all(report["gates"].values()):
            raise ValueError("pre-compute source gates failed")
        report["phase"] = "ONE_SERVER_NATIVE_PLAN_AND_MANDATORY_INVERSE"
        report["actual_roundtrip_submissions"] = 1
        completed = call(client, "rea_model_session_weight",
            request("renewal_bias_roundtrip", source=admitted, expected_attempt_id=attempt))
        io.save(root / "COMPLETED.json", completed)
        trial = completed["trial"]
        execution = completed["native_execution"]
        report["native_execution"] = execution
        report["gates"]["actual_source_generated_verified_native_plan"] = (
            completed["status"] == "NATIVE_PLAN_TRIAL_COMPLETED"
            and execution["complete"] is True and execution["original_five_pin_authentication"] is True
            and execution["source_authenticated_by_retained_owner"] is True
            and execution["native_generated_h_scores_and_graph_only"] is True
            and execution["native_thread_rn_gradual_verified"] is True
            and execution["graph_calls_attempted"] == 1 and execution["exact_envelopes_attempted"] == 1
            and trial["native_verified_plan_consumed"] is True)
        report["gates"]["mandatory_full_inverse_completed"] = (
            trial["status"] == "RESTORED" and trial["candidate_bytes_and_scope_verified"] is True
            and trial["restoration_verified"] is True and trial["errors"] == [])
        report["gates"]["no_quality_or_compatibility_or_production_promotion"] = all(
            trial[key] is False for key in ("quality_verified", "numeric_parity_verified",
                "source_modified", "live_pointer_modified", "production_eligible", "promotion", "automatic_retry"))
        directory = journal_root / attempt
        plan_raw = io.read_bound(directory / "renewal-bias-plan.json",
            completed["portable_plan_sha256"], 65536)
        execution_raw = io.read_bound(directory / "renewal-bias-execution.json",
            trial["native_plan_binding"]["native_execution_record_sha256"], 65536)
        portable = source.parsed(plan_raw)
        report["gates"]["actual_portable_and_execution_bytes_bound"] = (
            source.parsed(execution_raw) == execution
            and io.sha(plan_raw) == execution["portable_plan_sha256"]
            and io.sha(plan_raw) == trial["native_plan_binding"]["portable_plan_sha256"]
            and portable["certificate"]["checkpoint_sha256"] == parts["parent_json_sha256"])
        candidate_path, candidate = retained(trial["candidate"], "candidate", trial)
        restored_path, restored = retained(trial["restoration"], "restored", trial)
        checks, summary = adapter.verify_candidate(source, parts, candidate, portable, work)
        report["gates"].update(checks)
        report["candidate_summary"] = summary
        report["gates"]["original_inverse_complete_byte_exact"] = restored == parts["parent"]
        if not all(report["gates"].values()):
            raise ValueError("native plan/actual parameter/inverse binding failed")
        report["phase"] = "COMPLETED_RECONCILIATION_WITH_SOURCE_DELETED"
        snapshots = root / "state" / "rea-model-sessions-v1"
        if snapshots.is_symlink() or not snapshots.is_dir():
            raise ValueError("original owned retained source directory")
        shutil.rmtree(snapshots)
        wrapper_path.unlink()
        first, repeated = recover(), recover()
        io.save(root / "RECOVERED.json", first)
        report["gates"]["completed_recovery_is_immutable_without_source"] = (
            first == repeated and first["trial"]["restoration_verified"] is True
            and first["native_evidence_bytes_reverified"] is True
            and restored_path.read_bytes() == parts["parent"]
            and io.read_bound(directory / "renewal-bias-execution.json", io.sha(execution_raw), 65536) == execution_raw
            and not snapshots.exists() and not wrapper_path.exists())
        # The controller state lock is exclusive. The new transport has a different owner.
        report["first_shutdown_before_foreign"] = clients.close_before_next(client)
        foreign = start("client-two")
        denied = call(foreign, "rea_model_session_weight",
            request("renewal_bias_recover", attempt_id=attempt), refuse=True, recovery=True)
        report["gates"]["foreign_owner_refused_without_evidence_leak"] = (
            "unavailable or not authorized" in denied and str(root) not in denied
            and source.PARENT_PIN[1] not in denied and io.sha(parts["original_head"]) not in denied)
        report["foreign_refusal_sha256"] = io.sha(denied.encode())
        for path, pin, cap in parts["input_pins"]:
            source.checked_file(path, pin, cap, work)
        report["original_inputs_unchanged"] = True
        report["gates"]["all_original_inputs_unchanged"] = True
        report["all_pass"] = all(report["gates"].values())
        report["phase"] = "FINISHED"
    except BaseException as error:
        report["all_pass"] = False
        report["failure_type"] = type(error).__name__
        report["failure_message_sha256"] = io.sha(str(error).encode())
        if (client is not None and prepared is not None and report["actual_roundtrip_submissions"]
                and not clients.was_closed(client)):
            report["failure_recover_attempted"] = True
            try:
                recovered = recover()
                io.save(root / "FAILURE_RECOVERY.json", recovered)
                report["failure_recovery_status"] = recovered.get("status")
                recovered_trial = recovered.get("trial")
                if recovered_trial and recovered_trial.get("restoration_verified") is True:
                    _, inverse = retained(recovered_trial["restoration"], "restored", recovered_trial)
                    report["failure_inverse_verified"] = parts is not None and inverse == parts["parent"]
                else:
                    report["failure_cleanup_unknown"] = True
            except BaseException as recovery_error:
                report["failure_cleanup_unknown"] = True
                report["failure_recovery_error_type"] = type(recovery_error).__name__
        elif client is not None and clients.was_closed(client) and trial is not None:
            report["failure_recover_attempted"] = False
            report["failure_recovery_scope"] = "Original stdio owner is closed; no impersonation or new restore."
            try:
                if not sequence.clean_shutdown(clients.close(client)):
                    raise RuntimeError("original controller cleanup remains uncertain")
                _, inverse = retained(trial["restoration"], "restored", trial)
                report["failure_inverse_verified"] = inverse == parts["parent"]
                if not report["failure_inverse_verified"]:
                    report["failure_cleanup_unknown"] = True
            except BaseException as inverse_error:
                report["failure_cleanup_unknown"] = True
                report["failure_inverse_error_type"] = type(inverse_error).__name__
    finally:
        closes = clients.close_all()
        report["mcp_shutdowns"] = closes
        report["gates"]["both_actual_mcp_owners_reaped"] = len(closes) == 2 and all(
            row.get("owner_reaped") is True and row.get("reader_threads_joined") is True
            and not row.get("reader_errors") and row.get("exit_code") == 0 for row in closes)
        report["all_pass"] = report["all_pass"] and all(report["gates"].values())
        children = resource.getrusage(resource.RUSAGE_CHILDREN)
        report["waited_children_cpu_cumulative_at_body_end"] = children.ru_utime + children.ru_stime
        report["body_wall_seconds"] = time.monotonic() - origin
        report["cost_scope"] = "Body only; original outer owner must cover imports, installation, planning, inverse, packaging and cleanup."
        report["whole_budget_verified_by_outer"] = False
        report["qualification_requires"] = "Official exit0, complete private closure, full owner CPU<=90/wall<=240 and cleanup certain."
        io.save(root / "RESULT.json", report)
        signal.signal(signal.SIGTERM, previous)
    if not report["all_pass"]:
        raise RuntimeError("source-native trial failed; preserve original attempt and inverse, never retry planning")
    return dict(output=str(root), result_sha256=io.sha((root / "RESULT.json").read_bytes()),
        all_pass=True, production_promotion=False)
