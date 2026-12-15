# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One isolated accept-local then inverse transaction; no new model or DP invocation."""
import argparse
import os
from pathlib import Path
import platform
import resource
import signal
import struct
import sys
import time
from axis1_io import (MiB, need, parse, canonical, identity, sha, checked_read,
                    write_new, new_directory, read_current)
from axis1_retained import Authority, copy_native

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--publication-commit", required=True)
    args = parser.parse_args()
    need(len(args.publication_commit) == 40 and all(c in "0123456789abcdef" for c in args.publication_commit),
         "root-verified publication commit recorded, not remotely fetched")
    source = Path(__file__).resolve().parent
    seal = parse((source/"SOURCE_SEAL.json").read_bytes())
    for name, pin in seal["files"].items():
        checked_read(source/name, pin, 1024*1024)
    binding = parse((source/"INPUT_BINDING.json").read_bytes())
    protocol_raw = (source/"PROTOCOL_FROZEN.json").read_bytes()
    goal_raw = (source/"GOAL_RECIPE.json").read_bytes()
    protocol, goal = parse(protocol_raw), parse(goal_raw)
    need(source == Path(binding["root"])/"source_v1", "exact source namespace")
    need(platform.machine() == "x86_64" and sys.byteorder == "little"
         and struct.calcsize("P") == 8 and list(sys.version_info[:3]) == [3,12,16],
         "qualified platform/CPython ABI")
    checked_read(binding["python"]["path"], binding["python"], 32*MiB)
    need(os.path.realpath(sys.executable) == binding["python"]["path"], "actual interpreter executable")
    need(sorted(os.sched_getaffinity(0)) == [0], "one prebound CPU")
    resource.setrlimit(resource.RLIMIT_AS, (512*MiB,512*MiB))
    resource.setrlimit(resource.RLIMIT_CPU, (30,30))
    resource.setrlimit(resource.RLIMIT_FSIZE, (32*MiB,32*MiB))
    resource.setrlimit(resource.RLIMIT_CORE, (0,0))
    def alarm(_sig, _frame):
        raise TimeoutError("60-second child wall guard")
    signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(signal.ITIMER_REAL, 60)
    began, cpu = time.monotonic(), time.process_time()
    def check():
        need(time.monotonic()-began < 45, "45-second verification acceptance boundary; reserve rollback/finalization")
    attempt = Path(binding["root"])/"attempt_v1"
    parent_intent = parse(read_current(attempt/"OWNER_INTENT.json",MiB))
    need(parent_intent["owner"]["pid"] == os.getppid()
         and parent_intent["source_seal"] == identity((source/"SOURCE_SEAL.json").read_bytes())
         and parent_intent["publication_commit"] == args.publication_commit
         and parent_intent["child_limit"] == 1 and parent_intent["retry"] is False,
         "exact live direct-child owner intent")
    output = attempt/"evidence"
    new_directory(output)
    new_directory(output/"private")
    ledger = tx = authority = None
    counts = {"controller":0,"patch":0}
    result = None
    accepted_local_observed = False
    try:
        write_new(output/"STARTED.json", canonical({"publication_commit":args.publication_commit,
            "protocol":identity(protocol_raw), "source_seal":identity((source/"SOURCE_SEAL.json").read_bytes()),
            "new_model_DP_riskDP_training_solver_build_calls":0,
            "native_call_caps":{"controller":11,"patch":2}}))
        authority = Authority(source,binding,output,check)
        native_reads = []
        native_root, native_copies = copy_native(binding,output,native_reads)
        write_new(output/"NATIVE_DEPENDENCIES.json", canonical({"copies":native_copies,"original_reads":native_reads}))
        core = native_root/"core"/"wsp_native_candidate_transaction"
        sys.path.insert(0, str(core))
        from integrity import verify_sources, verify_build
        core_protocol = verify_sources(core/"SOURCE_PROTOCOL.json", binding["native"]["core_protocol"]["sha256"])
        kernel_binding, build = verify_build(native_root/"controller_target",
            native_root/"controller_target"/"BUILD_BINDING.json",
            binding["native"]["controller_binding"]["sha256"],
            binding["native"]["core_protocol"]["sha256"],core_protocol)
        patch_receipt = parse((native_root/"patch_target"/"build.json").read_bytes())
        need(kernel_binding["entry"] == binding["native"]["controller_entry"]
             and patch_receipt["entry"] == binding["native"]["patch_entry"],
             "both exact already-qualified exports")
        from fit53_adapter import Snapshot
        from controller import OfflineTransaction
        from artifact_store import OfflineArtifactStore
        import contract as c
        from api import state_view
        from axis1_verifier import facts, bundles, Axis1Owner
        from axis1_ledger import Ledger, BudgetController, BudgetPatch
        need(not any(k in sys.modules for k in ("numpy","scipy","torch")), "no numerical/model imports")
        parent = Snapshot.read(authority.raw["B/private/ORIGINAL_A.json.gz"],"gzip")
        candidate = Snapshot.read(authority.raw["B/private/candidate_01.json.gz"],"gzip")
        program, physical = facts(parent,candidate,authority)
        write_new(output/"private"/"STORED_WORD_EDIT_FACTS.json",canonical(physical))
        write_new(output/"PLAN.json",program.document)
        write_new(output/"private"/"FORWARD_PATCH.bin",program.forward)
        write_new(output/"private"/"INVERSE_PATCH.bin",program.inverse)
        archive = authority.archive()
        write_new(output/"ORIGINAL_READ_IDENTITIES.json",canonical(authority.reads))

        verifier_manifest = canonical({"schema":"axis1-original-retained-verifier-binding-v1",
            "source_seal":identity((source/"SOURCE_SEAL.json").read_bytes()),
            "native_core_protocol":binding["native"]["core_protocol"],
            "goal_recipe":identity(goal_raw), "original_root_GO":identity(authority.trusted["ORIGINAL_ROOT_GO.json"]),
            "historical_H_status":identity(authority.trusted["ORIGINAL_H_STATUS.json"]),
            "trust":"source-bound original executor and complete retained bytes, not a hash-as-signature assertion"})
        owner_context = canonical({"schema":"axis1-isolated-owned-evidence-context-v1",
            "verifier_manifest":identity(verifier_manifest), "originals_zip":identity(archive),
            "original_owner":identity(authority.raw["owner/OWNER_RESULT.json"]),
            "candidate_reference_proposal_index":1, "whole_original_parent":parent.triplet[0],
            "production_registry_or_watermarks_changed":False})
        members = {"ORIGINALS_ZIP":archive, "H_STATUS":authority.trusted["ORIGINAL_H_STATUS.json"],
            "H_REQUEST":authority.trusted["ORIGINAL_H_REQUEST.json"],
            "ORIGINAL_ROOT_GO":authority.trusted["ORIGINAL_ROOT_GO.json"],
            "INPUT_BINDING":(source/"INPUT_BINDING.json").read_bytes(),
            "GOAL_RECIPE":goal_raw, "VERIFIER_MANIFEST":verifier_manifest}
        proof_bundles = bundles(members)
        context = {"transaction":sha(canonical({"root":binding["root"],"publication_commit":args.publication_commit,
                                              "idempotency_key":protocol["idempotency_key"]})),
            "protocol":sha(protocol_raw), "goal_recipe":sha(goal_raw), "data_manifest":sha(archive),
            "model_schema":sha(canonical({"schema":"joint-policy-v1","public_dimensions":43,
                                         "head_dimensions":[85,48,4],"physical_head_bytes":1568})),
            "allowed_support":sha(program.support_document),
            "verifier_manifest":sha(verifier_manifest),"owner_context":sha(owner_context)}
        write_new(output/"OWNER_CONTEXT.json",owner_context)
        write_new(output/"VERIFIER_MANIFEST.json",verifier_manifest)
        for gate,bundle in proof_bundles.items():
            write_new(output/("GATE_"+str(gate)+"_MANIFEST.json"),bundle.manifest)
        native_ledger = output/"private"/"native"
        ledger = Ledger(native_ledger)
        check()
        kernel = BudgetController(native_root/"controller_target",kernel_binding,ledger)
        patch = BudgetPatch(native_root/"patch_target",binding["native"]["patch_files"]["build.json"]["sha256"],ledger)
        evidence_owner = Axis1Owner(authority,physical,context,proof_bundles,members,output)
        parent_path = binding["originals"]["B/private/ORIGINAL_A.json.gz"]["path"]
        def fresh_parent():
            return checked_read(parent_path,binding["parent"]["gzip"],MiB)
        store = OfflineArtifactStore(output/"private"/"artifacts")
        tx = OfflineTransaction(kernel,patch,evidence_owner,parent,context,fresh_parent,store)
        evidence_owner.bind(tx)
        tx.inspect()
        tx.plan(program)
        tx.edit()
        tx.verify(proof_bundles)
        if state_view(tx.state)["phase"] == c.Phase.VERIFIED:
            accepted = tx.accept_local()
            accepted_state = state_view(tx.state)
            need(accepted == tx.staged and accepted_state["phase"] == c.Phase.ACCEPTED_LOCAL
                 and accepted_state["sequence"] == 9 and accepted_state["passed_gate_mask"] == 7,
                 "actual HIA accepted-local state and exact retained candidate handle")
            accepted_local_observed = True
            write_new(output/"private"/"ACCEPTED_LOCAL_NATIVE_STATE.bin",tx.state)
            write_new(output/"ACCEPTED_LOCAL_HANDLE.json",canonical({
                "state_sha256":sha(tx.state),"candidate_triplet":list(accepted.triplet),
                "sequence":9,"scope":"isolated retained artifact handle only",
                "no_live_pointer":True,"production_adoption":False}))
            tx.rollback()
        state = state_view(tx.state)
        need(accepted_local_observed and state["phase"] == c.Phase.ROLLED_BACK
             and not tx.host_quarantined and tx.accepted_snapshot is None
             and state["gate_status"] == {"1":"PASS","2":"PASS","4":"PASS"}
             and state["failed_gate"] == 0 and state["failure"] == 0 and state["sequence"] == 11,
             "expected actual accept-local followed by exact native inverse")
        need(evidence_owner.objective["failed_CVaR_groups"] == []
             and all(evidence_owner.objective["gates"].values())
             and evidence_owner.objective["status"] == "LOCAL_RESEARCH_ACCEPT",
             "same original five quality gates pass; no newly loosened goal")
        need(ledger.upper == ledger.returned == {"controller":11,"patch":2}
             and ledger.pending is None, "exact thirteen returned native calls")
        restored = store._read("returned_parent.bin",parent.triplet[0])
        restored_model = Snapshot.read(restored,"gzip")
        need(restored == parent.artifact == fresh_parent()
             and restored_model.canonical == parent.canonical
             and restored_model.payload == parent.payload, "full196/canonical/originalgzip restoration")
        for kind in ("controller","patch"):
            for name,pin in binding["native"][kind+"_files"].items():
                checked_read(native_root/(kind+"_target")/name,pin,MiB)
        need(not any(k in sys.modules for k in ("numpy","scipy","torch")), "no hidden model imports")
        result = {"status":"PASS_ACCEPTED_AXIS1_NATIVE_RESTORATION",
            "scope":"retrospective isolated transaction, not new model quality or production adoption",
            "candidate_reference_proposal_index":1, "final_phase":state["phase"].name,
            "gate_status":state["gate_status"], "failed_gate":state["failed_gate"],
            "native_counts_upper":dict(ledger.upper), "native_returned":dict(ledger.returned),
            "native_pending":ledger.pending, "changed_indices":[97],
            "restored_words":196, "restored_canonical":identity(restored_model.canonical),
            "original_gzip_bytes":len(restored), "original_gzip_sha256":sha(restored),
            "whole_original_gzip_equal":True, "recompression":False,
            "source_parent_path_never_written":True, "original_source_parent_fresh_equal":True,
            "production_adoption":False, "accept_local_called":True,
            "accepted_local_observed_before_inverse":accepted_local_observed,
            "accepted_handle_cleared_after_inverse":tx.accepted_snapshot is None,
            "reference_action_disagreements_preserved":1,
            "cache_generation_or_revocation_watermark_changes":False,
            "new_model_DP_riskDP_training_solver_build_calls":0,
            "verification_counts":dict(authority.counts), "prior_qualified_scope":authority.prior_scope,
            "original_H_job":binding["original_science"]["job_id"],
            "original_H_status":identity(authority.trusted["ORIGINAL_H_STATUS.json"]),
            "retained_original_archive":identity(archive),
            "objective_recomputation":identity(canonical(evidence_owner.objective)),
            "semantic_failure_groups":evidence_owner.objective["failed_CVaR_groups"],
            "old_B4_native_certificate_reused":False,
            "native192_certificate_not_consumed_by_this_transaction":True,
            "controller_image_sha256":kernel_binding["native_image_sha256"],
            "patch_image_sha256":patch.image_sha256}

        check()
        result["verification_acceptance_elapsed_seconds"] = time.monotonic()-began
    except BaseException as exc:
        result = {"status":"FAIL_RETAIN_ALL_NO_RETRY",
            "error":{"type":type(exc).__name__,"message":str(exc)[:2048]},
            "native_counts_upper":dict(ledger.upper) if ledger else {"controller":0,"patch":0},
            "native_returned":dict(ledger.returned) if ledger else {"controller":0,"patch":0},
            "native_pending":ledger.pending if ledger else None,
            "new_model_DP_riskDP_training_solver_build_calls":0,
            "source_parent_path_never_written":True,"production_adoption":False,
            "retry_permitted":False,"accepted_local_observed_before_failure":accepted_local_observed}
        if tx is not None:
            result["native_state"] = dict(tx.status)
            result["native_state"]["phase"] = tx.status["phase"].name
        if authority is not None:
            result["verification_counts"] = dict(authority.counts)
    finally:
        if ledger is not None:
            ledger.close()
        if tx is not None:
            write_new(output/"CONTROL_HISTORY.json",canonical(tx.history))
            write_new(output/"private"/"FINAL_NATIVE_STATE.bin",tx.state)
            write_new(output/"private"/"CONTROL_RECEIPTS.json",
                      canonical({key:parse(raw) for key,raw in tx.receipts.items()}))
            write_new(output/"ARTIFACT_STORE_HISTORY.json",canonical(tx.artifact_store.records))
        if authority is not None:
            write_new(output/"FINAL_READ_COUNTERS.json",canonical(authority.counts))
        result["total_child_CPU_seconds_before_finalization"] = time.process_time()-cpu
        result["whole_child_elapsed_before_finalization_seconds"] = time.monotonic()-began
        raw = canonical(result)
        write_new(output/"RESULTS.json",raw)
        records = {}
        for path in sorted(output.rglob("*")):
            if path.is_file():
                need(not path.is_symlink(), "no output symlink")
                name = path.relative_to(output).as_posix()
                need(name not in ("MANIFEST.json","COMPLETE.json"), "single final manifest publication")
                data = path.read_bytes()
                need(len(data) <= 32*MiB, "bounded generated file")
                records[name] = {**identity(data), "visibility":"private" if name.startswith("private/") else "public"}

        need(len(records) <= 128 and sum(v["bytes"] for v in records.values()) <= 32*MiB,
             "fixed transaction evidence volume")
        manifest_raw = canonical({"schema":"axis1-native-transaction-original-output-manifest-v1",
            "files":records, "bytes":sum(v["bytes"] for v in records.values()),
            "private_word_transcripts_must_not_be_published":True})
        write_new(output/"MANIFEST.json",manifest_raw)
        if result["status"] == "PASS_ACCEPTED_AXIS1_NATIVE_RESTORATION":
            write_new(output/"COMPLETE.json",canonical({"status":result["status"],
                "results":identity(raw),"manifest":identity(manifest_raw),
                "native_counts":result["native_returned"],
                "verification_acceptance_elapsed_seconds":result["verification_acceptance_elapsed_seconds"],
                "COMPLETE_alone_is_insufficient_requires_owner_reaped_exit0_and_authoritative_H_succeeded":True,
                "production_adoption":False}))
        signal.setitimer(signal.ITIMER_REAL,0)
        print(canonical({"status":result["status"],"results":identity(raw),
                         "manifest":identity(manifest_raw)}).decode(),flush=True)
    if result["status"] != "PASS_ACCEPTED_AXIS1_NATIVE_RESTORATION":
        raise SystemExit(2)

if __name__ == "__main__":
    main()
