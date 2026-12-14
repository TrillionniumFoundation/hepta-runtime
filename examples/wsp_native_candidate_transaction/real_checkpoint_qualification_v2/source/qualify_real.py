"""Single real-artifact qualification of the frozen HIA transaction controller.

Q26/WSP32 accepts locally, B35 rejects under an explicitly retrospective finite
value recipe, and missing objective evidence triggers ERROR plus full restore.
No original full-forward, solver, training, or scientific value code is called.
"""
import argparse
import copy
import os
from pathlib import Path
import sys
import time
from fixture_io import canonical, load_json, need, read_bound, sha, write_new
from wiring_integrity import BUILD_BINDING, CORE_PROTOCOL, PATCH_IMAGE, PATCH_RECEIPT, core_sources, wiring_protocol

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--protocol", type=Path, required=True)
    ap.add_argument("--protocol-sha256", required=True)
    ap.add_argument("--core", type=Path, required=True)
    ap.add_argument("--controller-target", type=Path, required=True)
    ap.add_argument("--patch-target", type=Path, required=True)
    ap.add_argument("--prepared", type=Path, required=True)
    ap.add_argument("--binding-sha256", required=True)
    ap.add_argument("--output", type=Path, required=True)
    a = ap.parse_args()
    os.umask(0o077); a.output.mkdir(parents=False, exist_ok=False)
    started = time.monotonic(); ledger = None; txs = []; reports = []; failure = None
    write_new(a.output / "QUALIFICATION_STARTED.json", canonical({
        "schema": "wsp-real-transaction-qualification-start-v2", "protocol_sha256": a.protocol_sha256,
        "input_binding_sha256": a.binding_sha256, "pid": os.getpid(), "no_retry": True,
        "native_attempted_upper_bound": 0, "model_solver_training": 0}))
    try:
        protocol, protocol_raw = wiring_protocol(a.protocol, a.protocol_sha256)
        core_sources(a.core)
        sys.path.insert(0, str(a.core.resolve(strict=True)))
        import contract as c
        from api import ZERO, state_view
        from controller import OfflineTransaction, RetainedBundle
        from fit53_adapter import Snapshot
        from artifact_store import OfflineArtifactStore
        import integrity
        from evidence_owner import ScopedRetainedOwner, checkpoint_facts, make_bundles, owner_context_document
        from retained_authority import RetainedAuthority, known_success
        from native_ledger import Ledger, BudgetController, BudgetPatch
        from qualify_refusals import run as refusals
        here = a.protocol.resolve().parent
        pins_raw = read_bound(here/"INPUT_PINS.json", protocol["files"]["INPUT_PINS.json"])
        pins = load_json(pins_raw)
        binding_raw = (a.prepared/"INPUT_BINDING.json").read_bytes()
        need(sha(binding_raw) == a.binding_sha256, "root-reviewed prepared binding differs")
        binding = load_json(binding_raw)
        need(binding["schema"] == "wsp-real-retained-fixture-input-binding-v2" and
             binding["qualification_protocol_sha256"] == a.protocol_sha256 and
             binding["input_pins_sha256"] == sha(pins_raw), "prepared protocol lineage")
        data = {n: read_bound(a.prepared/n, item) for n,item in binding["prepared_private_files"].items()}
        sources = data["private/AUTHORITY_SOURCES.zip"]
        authorities = {k: RetainedAuthority(k, data["private/"+k+"_ARCHIVE.zip"], sources, pins) for k in ("Q26","B35")}
        snapshots = {k: Snapshot.read(data["private/"+k+".json.gz"], "gzip") for k in ("A","Q26","B35")}
        plans = {}
        for kind in ("Q26", "B35"):
            f = binding["fixtures"][kind]
            plans[kind], facts = checkpoint_facts(snapshots["A"], snapshots[kind], f["facts"]["allowed_indices"])
            need(facts == f["facts"], "independent current parameter/support reconstruction")
            need(plans[kind].forward == data["private/"+kind+"/forward_patch.bin"] and
                 plans[kind].inverse == data["private/"+kind+"/inverse_patch.bin"], "retained exact physical program")
        cp = integrity.verify_sources(a.core/"SOURCE_PROTOCOL.json", CORE_PROTOCOL)
        native_binding, build = integrity.verify_build(a.controller_target, a.controller_target/"BUILD_BINDING.json",
                                                       BUILD_BINDING, CORE_PROTOCOL, cp)
        need(sha((a.patch_target/"word_patch.so").read_bytes()) == PATCH_IMAGE and
             sha((a.patch_target/"build.json").read_bytes()) == PATCH_RECEIPT, "original qualified patch image/receipt")
        # All authority and bytes are authenticated before either native image
        # is loaded. A mismatch does not invoke a fallback or rebuild.
        ledger = Ledger(a.output/"private_native")
        kernel = BudgetController(a.controller_target, native_binding, ledger)
        patch = BudgetPatch(a.patch_target, PATCH_RECEIPT, ledger)
        accepted_trace = None; rolled_state = None
        case_specs = (("q26_scoped_accept","Q26",False), ("b35_finite_value_reject","B35",False),
                      ("q26_missing_objective_error","Q26",True))
        for name, kind, omit in case_specs:
            ledger.case = name
            authority = authorities[kind]
            fixture = binding["fixtures"][kind]
            goal_raw = read_bound(here/("GOAL_"+kind+".json"), protocol["files"]["GOAL_"+kind+".json"])
            need(sha(goal_raw) == fixture["goal_sha256"], "prepared goal identity")
            owner_doc = owner_context_document(kind,a.protocol_sha256,
                protocol["files"]["evidence_owner.py"]["sha256"],sha(goal_raw),authority)
            verifier_doc = {"schema":"wsp-real-owner-implementation-v2","files":protocol["files"],
                "trust_mode":"historical executor plus complete byte authentication; not independent per-state recomputation"}
            data_doc = {"world_identity":pins["world_identity"], "snapshot_archive_sha256":pins["snapshot_archive_sha256"],
                        "profile":pins["numeric_profile"], "authority_protocol_sha256":sha(authority.protocol_raw)}
            context = {"transaction":sha(canonical({"qualification":a.protocol_sha256,"binding":a.binding_sha256,"case":name})),
                "protocol":a.protocol_sha256, "goal_recipe":sha(goal_raw), "data_manifest":sha(canonical(data_doc)),
                "model_schema":sha(canonical(protocol["model_schema"])), "allowed_support":fixture["facts"]["support_sha256"],
                "verifier_manifest":sha(canonical(verifier_doc)), "owner_context":sha(canonical(owner_doc))}
            bundles = make_bundles(authority,goal_raw,binding_raw)
            owner = ScopedRetainedOwner(authority,fixture,goal_raw,binding_raw,context,
                                         {str(k):sha(v.manifest) for k,v in bundles.items()})
            if omit:
                damaged = dict(bundles[4].members)
                del damaged["OBJECTIVE_REPORT.json"]
                bundles[4] = RetainedBundle(bundles[4].manifest,damaged)
            store = OfflineArtifactStore(a.output/name)
            tx = OfflineTransaction(kernel,patch,owner,snapshots["A"],context,
                lambda: read_bound(a.prepared/"private/A.json.gz",pins["checkpoints"]["A"]),store)
            owner.bind(tx); txs.append((name,tx)); start_trace = len(kernel.transcripts)
            error = None
            try:
                tx.inspect(); tx.plan(plans[kind]); tx.edit(); tx.verify(bundles)
                if tx.status["phase"] == c.Phase.VERIFIED:
                    if name == "q26_scoped_accept": tx.accept_local()
                    else:
                        tx.rollback()
                        raise ValueError("unexpected objective acceptance; explicitly restored")
            except Exception as e:
                error = {"type":type(e).__name__,"message":str(e)[:2048]}
                if not omit: raise
            finally:
                write_new(a.output/name/"CONTROL_HISTORY.json",canonical(tx.history))
                for digest,raw in tx.receipts.items(): write_new(a.output/name/"receipts"/(digest+".json"),raw)
                write_new(a.output/name/"STORE_HISTORY.json",canonical(store.records))
                write_new(a.output/name/"FINAL_STATE.bin",tx.state)
            status = tx.status
            if name == "q26_scoped_accept":
                need(error is None and status["phase"] == c.Phase.ACCEPTED_LOCAL and
                     status["gate_status"] == {"1":"PASS","2":"PASS","4":"PASS"} and
                     tx.accepted_snapshot == snapshots["Q26"], "scoped Q26 accept path")
                accepted_trace = kernel.transcripts[start_trace:]
            else:
                want = "ERROR" if omit else "FAIL"
                need(status["phase"] == c.Phase.ROLLED_BACK and tx.accepted_snapshot is None and
                     status["gate_status"] == {"1":"PASS","2":"PASS","4":want}, "actual reject/error rollback path")
                returned = store._read("returned_parent.bin",snapshots["A"].triplet[0])
                need(returned == snapshots["A"].artifact and Snapshot.read(returned,"gzip") == snapshots["A"],
                     "all original gzip bytes plus complete canonical/parameter view restored")
                need((error is not None) == omit, "missing-evidence control exception boundary")
                if kind == "B35": rolled_state = tx.state
            reports.append({"case":name,"kind":kind,"phase":status["phase"].name,
                "gate_status":status["gate_status"],"owner_verdicts":owner.verdicts,"error":error,
                "native_calls":dict(ledger.by_case[name]),"production_adoption":False,
                "whole_original_gzip_restored":name!="q26_scoped_accept",
                "new_scientific_evaluation":False})
        refusal_reports = refusals(kernel,accepted_trace,rolled_state)
        unknown_rejected = False
        try: known_success("UNKNOWN","measurement_complete")
        except ValueError: unknown_rejected = True
        need(unknown_rejected, "unknown authority may not pass")
        need(ledger.counts == ledger.returned == {"controller":43,"patch":5}, "exact normal qualification call budget")
        result = {"schema":"wsp-real-native-transaction-qualification-results-v2","status":"PASS",
            "qualification_protocol_sha256":a.protocol_sha256,"input_binding_sha256":a.binding_sha256,
            "controller_image_sha256":native_binding["native_image_sha256"],"patch_image_sha256":PATCH_IMAGE,
            "cases":reports,"refusals":refusal_reports,"host_only_unknown_refusals":1,
            "native_counts":ledger.counts,"native_returned":ledger.returned,
            "model_calls":0,"solver_calls":0,"training_updates":0,"new_value_recomputations":0,
            "whole_original_gzip_restore_cases":2,"retrospective_B35_policy_disclosed":True,
            "trust_original_scientific_executor":True,"new_independent_per_state_scientific_validation":False,
            "no_production_pointer":True,"no_global_optimality":True,"elapsed_seconds":time.monotonic()-started}
        write_new(a.output/"RESULTS.json",canonical(result))
    except BaseException as e:
        failure = {"type":type(e).__name__,"message":str(e)[:4096]}
        # A successfully accepted isolated candidate can be restored within the
        # predeclared upper budget if a later engineering check fails. Unknown
        # native state or a quarantined authority never triggers speculative IO.
        for name,tx in txs:
            if not tx.host_quarantined and tx.status["phase"].name in ("ACCEPTED_LOCAL","VERIFIED"):
                try:
                    ledger.case = name; tx.rollback()
                    write_new(a.output/name/"FAILURE_CLEANUP_STATE.bin",tx.state)
                except BaseException as cleanup:
                    failure.setdefault("cleanup_errors",[]).append({"case":name,"type":type(cleanup).__name__})
        write_new(a.output/"FAILURE.json",canonical({"failure":failure,"reports":reports,
            "native_counts_upper":None if ledger is None else ledger.counts,
            "native_returned":None if ledger is None else ledger.returned,
            "retry_permitted":False,"model_solver_training_calls":0}))
        raise
    finally:
        if ledger is not None: ledger.close()
        print(canonical({"qualification_completed":failure is None,"failure":failure,
              "native_counts":None if ledger is None else ledger.counts}).decode())

if __name__ == "__main__": main()
