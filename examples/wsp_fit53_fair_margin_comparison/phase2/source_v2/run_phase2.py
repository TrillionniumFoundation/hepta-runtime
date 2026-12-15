"""Phase2 retained-readout finite-value observation; no solver/model/provider calls."""
import sys
sys.dont_write_bytecode=True
import argparse
import os
from pathlib import Path
import time
from common import (Ledger,Refusal,canonical,file_manifest,fresh_dir,identity,parse,pin_one_cpu,
    regular_bytes,resource_limits,sha,source_seal,thread_env,wall_limit,write_json)

COUNTERS=(
"metadata_reads_started","metadata_reads_completed","checkpoint_gzip_reads",
"checkpoint_JSON_decodes_started","checkpoint_JSON_decodes_completed","head_words_read",
"actual_Q_word_subtractions","snapshot_whole_reads","snapshot_archive_members_verified",
"snapshot_arrays_decode_started","snapshot_arrays_decode_completed",
"graph_JSON_decodes_started","graph_JSON_decodes_completed","raw_edge_words_decoded",
"retained_baseline_action_checks","normalized_graph_identity_checks",
"readout_matmul_started","readout_matmul_completed","readout_bias_add_started","readout_bias_add_completed",
"binary64_first_tie_state_checks","exact_readout_states_started","exact_readout_states_completed",
"exact_Q_dot_products_completed","normalized_Bellman_passes_started","normalized_Bellman_passes_completed",
"normalized_Bellman_state_updates_completed","normalized_Bellman_edge_terms_completed",
"full_85_input_forwards","H_recomputations","world_generations","optimizer_calls","native_calls",
"candidate_writes","provider_calls","new_holdout_reads","raw_probability_DP_passes","float_DP_passes")

def no_overlap(out,source,binding):
    parents=[source,Path(binding["phase1_prepared_dir"]).absolute(),Path(binding["phase1_pair_dir"]).absolute()]
    if any(out==p or p in out.parents or out in p.parents for p in parents):
        raise Refusal("Phase2 output overlaps source or Phase1")
    if any(out==Path(binding[k]).absolute() for k in ("snapshot_path","parent_path")):
        raise Refusal("Phase2 output overlaps input")

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--binding",type=Path,required=True)
    ap.add_argument("--binding-sha256",required=True)
    ap.add_argument("--out",type=Path,required=True)
    ap.add_argument("--source-seal-sha256",required=True)
    args=ap.parse_args()
    source=Path(__file__).absolute().parent
    sealed=source_seal(source,args.source_seal_sha256)
    protocol_raw=regular_bytes(source/"SOURCE_PROTOCOL.json",128*1024)
    protocol=parse(protocol_raw)
    phase1_raw=regular_bytes(source/"PHASE1_SOURCE_PROTOCOL.json",128*1024,protocol["phase1"]["protocol_sha256"])
    phase1=parse(phase1_raw)
    request_raw=regular_bytes(args.binding.absolute(),128*1024,args.binding_sha256)
    binding=parse(request_raw)
    if (binding.get("source_seal_sha256")!=sealed or binding.get("protocol_sha256")!=sha(protocol_raw)
        or protocol["status"]!="SOURCE_PREPARED_NOT_EXECUTED"):
        raise Refusal("Phase2 execution/source identity")
    no_overlap(args.out.absolute(),source,binding)
    resource_limits(180,1024*1024*1024)
    cpu=pin_one_cpu();os.environ.update(thread_env())
    out=fresh_dir(args.out.absolute())
    public=fresh_dir(out/"public");private=fresh_dir(out/"private")
    counters={name:0 for name in COUNTERS}
    ledger=Ledger(public/"LEDGER.jsonl",counters)
    started_cpu,started_wall=time.process_time(),time.monotonic()
    try:
        with wall_limit(240):
            write_json(public/"STARTED.json",{"binding":identity(request_raw),"source_seal_sha256":sealed,
                "protocol_sha256":sha(protocol_raw),"CPU":cpu,"maximum_normalized_Bellman_passes":12})
            from environment import capture
            observed_environment=capture(binding["environment"])
            from binding import owners,models
            candidates,phase1_environment,owner_audit=owners(binding,protocol,phase1,counters)
            if canonical(observed_environment)!=canonical(phase1_environment):
                raise Refusal("Phase1/Phase2 small optimizer fingerprint mismatch")
            write_json(public/"ENVIRONMENT.json",observed_environment)
            heads,model_audit=models(binding,candidates,phase1,counters)
            from retained_worlds import load_worlds
            worlds,world_audit=load_worlds(binding["snapshot_path"],phase1,counters,ledger)
            selected=("world_id","states","H_sha256","target_sha256")
            if [{k:x[k] for k in selected} for x in world_audit]!=owner_audit["prepared_H_audit"]:
                raise Refusal("Phase2 retained H differs from prepared Phase1 identity")
            write_json(public/"INPUT_BINDING.json",{"owner":owner_audit,"models":model_audit,
                "worlds":world_audit,"current_phase2_snapshot_H_regenerated":False})
            from measure import evaluate
            measured=evaluate(worlds,heads,private,counters,ledger)
            expected={"metadata_reads_completed":11,"checkpoint_gzip_reads":3,
                "checkpoint_JSON_decodes_completed":3,"head_words_read":588,"actual_Q_word_subtractions":294,
                "snapshot_whole_reads":1,"snapshot_archive_members_verified":19,
                "snapshot_arrays_decode_completed":16,"graph_JSON_decodes_completed":2,
                "retained_baseline_action_checks":1004,"normalized_graph_identity_checks":4,
                "readout_matmul_completed":6,"readout_bias_add_completed":6,
                "binary64_first_tie_state_checks":3012,"exact_readout_states_completed":3012,
                "exact_Q_dot_products_completed":9036,"normalized_Bellman_passes_completed":12,
                "normalized_Bellman_state_updates_completed":6024}
            if any(counters[k]!=v for k,v in expected.items()):
                raise Refusal("Phase2 complete fixed counters")
            if source_seal(source,args.source_seal_sha256)!=sealed:
                raise Refusal("Phase2 source changed")
            ledger.emit("retained_finite_observation_complete");ledger.close()
            phase1_result=owner_audit["phase1_scalar_certificates_and_costs"]
            report={"schema":"fair-margin-phase2-observation-v1",
                "status":"RETAINED_READOUT_FINITE_VALUE_OBSERVATIONS_COMPLETE",
                "binding":identity(request_raw),"source_seal_sha256":sealed,
                "phase1_input_binding":owner_audit["phase1_input_binding"],
                "phase1_pair_results":owner_audit["phase1_pair_results"],
                "measurement":measured,"counters":dict(counters),
                "phase2_CPU_seconds":time.process_time()-started_cpu,
                "phase2_wall_seconds":time.monotonic()-started_wall,
                "cost_accounting":{"shared_preparation":phase1_result["shared_preparation_receipt"],
                    "phase1_parent_CPU_seconds":phase1_result["parent_CPU_seconds"],
                    "phase1_pair_wall_seconds":phase1_result["wall_seconds"],
                    "phase1_workers":phase1_result["supervisor_costs"],
                    "post_failure_LP_recovery_CPU_seconds":owner_audit["post_failure_LP_recovery"]["observation"]["recovery_CPU_seconds"],
                    "post_failure_LP_recovery_wall_seconds":owner_audit["post_failure_LP_recovery"]["observation"]["recovery_wall_seconds"],
                    "original_LP_worker_status":"FAILED_UNCHANGED",
                    "queue_setup_and_prior_checkpoint_training_cost":"NOT_RECORDED_HERE_NOT_ZERO",
                    "scope":"Shared preparation, two workers, certificates, and this retained evaluation are reported separately; no arbitrary division of shared cost between arms."},
                "scope":"Already-exposed 1004-state cohort, retained H and terminal scores, two fixed normalized laws. No full model or original numeric profile claim.",
                "original_parent_or_candidate_written":False,"production_adoption":False,
                "model_quality_acceptance":False}
            rid=write_json(public/"RESULTS.json",report)
            mid=write_json(public/"MANIFEST.json",{"files":file_manifest(out,
                omit=("public/MANIFEST.json","public/COMPLETE.json"))})
            write_json(public/"COMPLETE.json",{"status":report["status"],"results":rid,"manifest":mid})
            print(canonical({"status":report["status"],"results":rid,"model_quality_acceptance":False}).decode(),flush=True)
    except BaseException as error:
        try:ledger.emit("phase2_failed",exception=type(error).__name__)
        except Exception:pass
        ledger.close()
        try:
            write_json(public/"FAILURE.json",{"status":"FAILED_OR_UNRESOLVED_NO_RETRY",
                "exception":type(error).__name__,"message":str(error)[:600],"counters":dict(counters),
                "partial_pass_may_have_performed_uncompleted_state_arithmetic":True,
                "maximum_normalized_Bellman_passes":12,"model_quality_acceptance":False})
        except Exception:pass
        raise
    finally:ledger.close()

if __name__=="__main__":
    main()
