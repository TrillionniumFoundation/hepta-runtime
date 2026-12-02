# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One new authenticated HTTP trial of the frozen nonzero Q147 proposal, without planning."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import secrets
import shutil
import signal
import stat
import time

PROFILE = "renewal_q147_unverified_research_trial_v1"
SOURCE_SHA = "7713d2dd5aae6284768fbcf3ffd1b6ab1ada1676684db3189f83b4d6527c2d1a"
HTTP_SHA = "b6fb30835c26739b0982acd607763242d1db407d91083d53162dca0f1aee3818"
ELF_SHA = "0c2e0a4f43d76ae8c2e161c3d6dac9309ed30ef9b0a92be0f9a78100a3878378"


def bootstrap(path, expected, cap):
    with Path(path).open("rb") as stream:
        raw = stream.read(cap + 1)
    if len(raw) > cap or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("complete frozen source identity")
    return raw


def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    if Path(value.__file__).resolve() != Path(path).resolve():
        raise ValueError("frozen module origin")
    return value


def execute(config, protocol_sha):
    origin, initial_cpu = time.monotonic(), time.process_time()
    children_start = resource.getrusage(resource.RUSAGE_CHILDREN)
    os.umask(0o077)
    protocol = json.loads(bootstrap(config["protocol"], protocol_sha, 65536))
    if protocol["status"] != "SEALED_BEFORE_SINGLE_HTTP_TRIAL":
        raise ValueError("draft HTTP trial cannot execute")
    here = Path(__file__).resolve().parent
    for name, digest in protocol["source_sha256"].items():
        bootstrap(here / name, digest, 131072)
    if protocol["source_sha256"]["source_bytes.py"] != SOURCE_SHA:
        raise ValueError("unchanged original three-source and frozen candidate contract")
    if protocol["http_helper_sha256"] != HTTP_SHA or protocol["runtime"]["sha256"] != ELF_SHA:
        raise ValueError("fixed actual HTTP helper and Runtime ELF required")
    io = module(here / "http_io.py", "_q147_http_authenticated_io")
    source = module(here / "source_bytes.py", "_q147_http_original_source_bytes")
    helper = io.load(config["http_helper"], "_q147_http_original_transport", HTTP_SHA)
    runtime_raw = io.read(config["runtime"], ELF_SHA, 128 << 20)
    if len(runtime_raw) != protocol["runtime"]["bytes"]:
        raise ValueError("fixed complete executable length")
    root = Path(config["owned_root"]).resolve()
    root.mkdir(mode=0o700)  # A failed or uncertain invocation never reopens this identity.
    for name in ("workspace", "state", "installed", "credentials"):
        (root / name).mkdir(mode=0o700)
    runtime = root / "installed/hepta-runtime"
    io.put(runtime, runtime_raw)
    runtime.chmod(0o500)
    io.save(root / "INSTALL.json", dict(bytes=len(runtime_raw), sha256=io.sha(runtime_raw)))
    report = dict(schema="hepta.renewal.q147.actual-http-byte-trial.v1",
        protocol_sha256=protocol_sha, runtime_sha256=ELF_SHA, gates={}, work={},
        phase="ORIGINAL_SOURCE_AUTHENTICATION", actual_roundtrip_submissions=0,
        completed_trial_receipt_observed=False, independent_inverse_verified=False,
        all_pass=False, hidden_forwards=0, head_forwards=0, graph_constructions=0,
        dp_calls=0, neural_gradients=0, optimizer_calls=0, new_candidate_selection=0,
        native_verified_plan_consumed=False, source_to_verified_plan_executed=False,
        scientific_quality_remeasured=False, production_promotion=False,
        original_stdio_attempt_reused_or_migrated=False,
        original_five_parent_numeric_gate="0/5_UNCHANGED",
        mid_transaction_process_crash_exercised=False,
        cold_recovery_scope="Completed new HTTP trial only; earlier native18 crash controls remain separate.",
        credentials_retained_privately_for_same_owner_recovery=True,
        credential_bytes_may_be_archived_or_published=False)
    work = report["work"]
    tokens = [secrets.token_hex(32), secrets.token_hex(32)]
    for name, token in zip(("owner-a.token", "owner-b.token"), tokens):
        io.put(root / "credentials" / name, token.encode())
    policy = root / "runtime.json"
    io.save(policy, dict(state_dir=str(root / "state"),
        controller_workspace_roots=[str(root / "workspace")],
        hosts={"denied": dict(ssh_target="never-connect-q147-http-trial",
            remote_state_dir=str(root / "no-remote"), allow_execute=False,
            allow_write=False, allow_pty=False, allow_job_network=False)}))
    policy_raw = io.read(policy)
    chain = io.Controllers(helper, runtime, root, policy, report)
    prepared = trial = parts = None

    def deadline(recovery=False):
        remaining = (125 if recovery else 85) - (time.monotonic() - origin)
        if remaining < 5:
            raise TimeoutError("no new request after fixed HTTP phase reserve")
        return min(65, remaining)

    transport = io.Transport(root / "rpc", work, deadline)

    def request(kind, **fields):
        return dict(profile=PROFILE, operation=dict(kind=kind, **fields))

    def recover(current):
        return transport.call(current.client, "rea_model_session_weight",
            request("renewal_q147_research_recover", journal_id=prepared["journal_id"],
                expected_intent_sha256=prepared["intent_sha256"]), recovery=True)

    def artifact(receipt, inverse):
        identifier = receipt["artifact_id"]
        if (type(identifier) is not str or len(identifier) != 68 or not identifier.startswith("wr1_")
                or any(c not in "0123456789abcdef" for c in identifier[4:])):
            raise ValueError("closed retained artifact identity")
        directory = root / "state/weight-artifacts-v1" / identifier
        path = directory / "model.json.gz"
        if Path(receipt["artifact_path"]) != path or directory.is_symlink() or path.is_symlink():
            raise ValueError("only this new owned trial artifact")
        if stat.S_IMODE(path.stat().st_mode) != 0o600:
            raise ValueError("private retained artifact mode")
        if set(p.name for p in directory.iterdir()) != {"model.json.gz", "manifest.json"}:
            raise ValueError("complete retained artifact directory")
        raw = source.checked_file(path, (None, receipt["sha256"]), source.GZIP_CAP, work)
        manifest_raw = io.read(directory / "manifest.json", cap=524288)
        manifest = source.parsed(manifest_raw)
        if (manifest["intent_sha256"] != prepared["intent_sha256"]
                or manifest["artifact_id"] != identifier or manifest["target_sha256"] != io.sha(raw)
                or manifest["journal_id"] != prepared["journal_id"] or manifest["inverse"] is not inverse):
            raise ValueError("retained manifest intent and actual bytes")
        return raw, dict(artifact_sha256=io.sha(raw), manifest_sha256=io.sha(manifest_raw))

    def require_gates():
        if not all(report["gates"].values()):
            raise ValueError("a fixed HTTP byte-trial gate failed")

    def terminate(_signum, _frame):
        raise TimeoutError("outer shutdown: preserve the new inverse obligation")

    previous = signal.signal(signal.SIGTERM, terminate)
    try:
        parts = source.original_inputs(config["original_root"], config["original_result_zip"], work)
        report.update(original_candidate_member=parts["original_member"],
            original_checkpoint_json_sha256=parts["parent_json_sha256"],
            frozen_candidate196_f64_le_sha256=io.sha(parts["candidate_head"]),
            original_gen_identity=parts["selected_gen_identity"])
        capsule = source.capsule(parts)
        capsule_path = root / "workspace/proposal.safetensors"
        io.put(capsule_path, capsule)
        report["capsule_sha256"] = io.sha(capsule)
        deadline()
        current = chain.start("first-a", tokens[0])
        report["gates"]["real_middleware_rejects_missing_and_wrong_credentials"] = (
            io.unauthenticated(current.port) == 401 and io.unauthenticated(current.port, tokens[1]) == 401)
        opened = transport.call(current.client, "rea_model_session_open",
            dict(path=str(capsule_path), expected_sha256=io.sha(capsule)))
        session = opened["session_id"]
        if type(session) is not str or len(session) != 69 or not session.startswith("rms1_") or any(c not in "0123456789abcdef" for c in session[5:]):
            raise ValueError("closed retained capsule session")
        snapshot = root / "state/rea-model-sessions-v1" / session
        retained_manifest = source.parsed(io.read(snapshot / "manifest.json"))
        expected_owner = io.owner_sha(tokens[0])
        report["gates"]["source_owner_is_actual_verified_http_credential"] = (
            retained_manifest["owner_sha256"] == expected_owner)
        admitted = dict(session_id=session, capsule_sha256=io.sha(capsule))
        prepared = transport.call(current.client, "rea_model_session_weight",
            request("renewal_q147_research_prepare", source=admitted))
        io.save(root / "PREPARED.json", prepared)
        transform = prepared["byte_transform"]
        report["gates"]["original_source_and_nonzero_frozen_words_bound"] = (
            prepared["status"] == "RESEARCH_BYTES_PREPARED"
            and transform["parent_gzip_sha256"] == source.PARENT_PIN[1]
            and transform["parent_head196_f64_le_sha256"] == io.sha(parts["original_head"])
            and transform["candidate_head196_f64_le_sha256"] == source.HEAD_SHA
            and transform["candidate_q147_f64_le_sha256"] == io.sha(parts["candidate_head"][:1176])
            and transform["nonhead_and_b49_preserved"] is True
            and transform["exact_radius"]["within_budget"] is True
            and parts["candidate_head"][:1176] != parts["original_head"][:1176])
        report["gates"]["prepare_grants_no_plan_publication_or_adoption"] = (
            prepared["journal_written"] is False and prepared["artifact_published"] is False
            and all(prepared[k] is False for k in ("compiler_execution_authenticated",
                "native_verified_plan_consumed", "quality_verified", "write_authority_granted", "promotion")))
        require_gates()
        report["phase"] = "ONE_NEW_RESEARCH_ROUNDTRIP"
        report["actual_roundtrip_submissions"] = 1
        trial = transport.call(current.client, "rea_model_session_weight",
            request("renewal_q147_research_roundtrip", source=admitted,
                expected_journal_id=prepared["journal_id"], expected_intent_sha256=prepared["intent_sha256"]))
        io.save(root / "COMPLETED.json", trial)
        report["completed_trial_receipt_observed"] = True
        report["gates"]["actual_roundtrip_and_mandatory_inverse_verified"] = (
            trial["status"] == "RESTORED" and trial["candidate_bytes_and_scope_verified"] is True
            and trial["restoration_verified"] is True and trial["errors"] == [])
        report["gates"]["research_proposal_never_promoted_to_verified_plan_or_quality"] = all(
            trial[k] is False for k in ("source_modified", "live_pointer_modified",
                "compiler_execution_authenticated", "native_verified_plan_consumed", "quality_verified",
                "numeric_parity_verified", "production_eligible", "promotion", "automatic_retry"))
        candidate, candidate_pins = artifact(trial["candidate"], False)
        restored, inverse_pins = artifact(trial["restoration"], True)
        _, model = source.decoded(candidate, work)
        represented = source.words(model)
        report["gates"]["independent_all196_words_and_b49_unchanged"] = (
            represented == parts["candidate_head"] and represented[1176:] == parts["original_head"][1176:])
        report["gates"]["independent_nonhead_and_exact147_radius"] = (
            source.protected(model) == source.protected(parts["parent_model"])
            and source.exact_radius(parts["original_head"], represented, work))
        report["gates"]["original_whole_gzip_inverse_is_bitexact"] = restored == parts["parent"]
        report["independent_inverse_verified"] = restored == parts["parent"]
        report["candidate_encoding_equals_old_scientific_gzip"] = io.sha(candidate) == source.CANDIDATE_SHA
        report["candidate_gzip_encoding_equality_is_not_required"] = True
        journal = root / "state/weight-cohort-journal-v1" / prepared["journal_id"]
        intent_raw = io.read(journal / "renewal-q147-intent.json")
        intent = source.parsed(intent_raw)
        report["gates"]["durable_trial_bound_to_current_credential_and_policy"] = (
            intent["authority"]["owner_sha256"] == expected_owner
            and intent["authority"]["credential_bound"] is True
            and intent["authority"]["policy_sha256"] == retained_manifest["policy_sha256"])
        report["trial_authority_owner_sha256"] = expected_owner
        require_gates()
        chain.stop()
        report["phase"] = "REAPED_THEN_SOURCE_DELETED_COLD_RECONCILIATION"
        if snapshot.is_symlink() or not snapshot.is_dir() or snapshot.parent.is_symlink():
            raise ValueError("only this owned retained source may be removed")
        shutil.rmtree(snapshot)
        capsule_path.unlink()
        deadline(recovery=True)
        current = chain.start("cold-a", tokens[0])
        recovered = recover(current)
        io.save(root / "RECOVERED.json", recovered)
        repeated = recover(current)
        io.save(root / "RECOVERED_REPEAT.json", repeated)
        after_inverse, after_inverse_pins = artifact(recovered["restoration"], True)
        after_candidate, after_candidate_pins = artifact(recovered["candidate"], False)
        report["gates"]["same_credential_cold_recovery_is_immutable_and_source_absent"] = (
            recovered == repeated and recovered["status"] == "RESTORED"
            and recovered["restoration_verified"] is True
            and not snapshot.exists() and not capsule_path.exists()
            and io.read(policy) == policy_raw and io.read(journal / "renewal-q147-intent.json") == intent_raw)
        report["gates"]["cold_recovery_preserves_complete_candidate_and_original_inverse"] = (
            after_inverse == parts["parent"] == restored and after_candidate == candidate
            and after_inverse_pins == inverse_pins and after_candidate_pins == candidate_pins)
        require_gates()
        chain.stop()
        deadline(recovery=True)
        current = chain.start("foreign-b", tokens[1])
        denied = transport.call(current.client, "rea_model_session_weight",
            request("renewal_q147_research_recover", journal_id=prepared["journal_id"],
                expected_intent_sha256=prepared["intent_sha256"]), denied=True, recovery=True)
        io.save(root / "FOREIGN_DENIAL.json", dict(message_sha256=io.sha(denied.encode())))
        report["gates"]["different_authenticated_credential_cannot_read_or_restore"] = (
            "unavailable or not authorized" in denied and str(root) not in denied
            and source.PARENT_PIN[1] not in denied and source.HEAD_SHA not in denied)
        report["gates"]["unauthenticated_and_old_token_rejected_after_reconfiguration"] = (
            io.unauthenticated(current.port) == 401 and io.unauthenticated(current.port, tokens[0]) == 401)
        final_inverse, _ = artifact(recovered["restoration"], True)
        report["gates"]["negative_owner_did_not_change_inverse_or_intent"] = (
            final_inverse == parts["parent"] and io.read(journal / "renewal-q147-intent.json") == intent_raw
            and io.read(policy) == policy_raw)
        for path, pin, cap in parts["input_pins"]:
            source.checked_file(path, pin, cap, work)
        report["gates"]["all_four_original_input_files_unchanged"] = True
        require_gates()
        report["all_pass"] = True
        report["phase"] = "FINISHED"
    except BaseException as error:
        report["all_pass"] = False
        report["failure"] = dict(type=type(error).__name__, message_sha256=io.sha(str(error).encode()))
        if (report["actual_roundtrip_submissions"] and not report["independent_inverse_verified"]
                and prepared is not None and parts is not None):
            report["failure_compensation_attempted"] = True
            try:
                if chain.current is None:
                    deadline(recovery=True)
                    chain.start("failure-a", tokens[0])
                if chain.current.client.token != tokens[0]:
                    raise ValueError("no recovery with a foreign credential")
                recovered = recover(chain.current)
                io.save(root / "FAILURE_RECOVERY.json", recovered)
                inverse, _ = artifact(recovered["restoration"], True)
                report["failure_inverse_verified"] = (
                    recovered["restoration_verified"] is True and inverse == parts["parent"])
                report["compensation_unknown"] = not report["failure_inverse_verified"]
            except BaseException as failure:
                report["compensation_unknown"] = True
                report["failure_compensation_error"] = dict(type=type(failure).__name__,
                    message_sha256=io.sha(str(failure).encode()))
    finally:
        try:
            chain.stop()
        except BaseException as error:
            report["close_error"] = dict(type=type(error).__name__)
        rows = report["controllers"]
        report["cleanup_certain"] = report["cleanup_certain"] and all(row["reaped"] is True for row in rows)
        report["gates"]["three_controllers_sequentially_killed_and_actually_reaped"] = (
            report["cleanup_certain"] and [row["label"] for row in rows] == ["first-a", "cold-a", "foreign-b"])
        report["all_pass"] = report["all_pass"] and all(report["gates"].values())
        child = resource.getrusage(resource.RUSAGE_CHILDREN)
        report["observed_waited_child_cpu_prefix_seconds"] = child.ru_utime + child.ru_stime - children_start.ru_utime - children_start.ru_stime
        report["complete_waited_child_cpu_seconds"] = (
            report["observed_waited_child_cpu_prefix_seconds"] if report["cleanup_certain"] else None)
        report["body_process_cpu_seconds"] = time.process_time() - initial_cpu
        report["body_wall_seconds"] = time.monotonic() - origin
        report["body_cost_scope"] = "Body includes source verification, ELF install, one transaction, inverse, HTTP restarts, readback and cleanup; initial imports/final RESULT write excluded. Outer owner must count complete process/group and archive."
        report["whole_budget_verified_by_outer"] = False
        io.save(root / "RESULT.json", report)
        signal.signal(signal.SIGTERM, previous)
    if not report["all_pass"]:
        raise RuntimeError("new HTTP trial failed; retain its private credential and inverse, no replay")
    return dict(output=str(root), result_sha256=io.sha(io.read(root / "RESULT.json")),
        all_pass=True, native_verified_plan_consumed=False, quality_verified=False, production_promotion=False)
