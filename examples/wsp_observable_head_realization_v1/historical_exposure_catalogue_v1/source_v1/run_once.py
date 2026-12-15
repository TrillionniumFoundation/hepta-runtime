"""One bounded original-byte recovery and exposure-signature scan."""
from pathlib import Path
import argparse, json, os, platform, resource, signal, sys, time, traceback
from catalog_common import (LIMITS, Budget, need, canonical, identity, checked_file,
                            parse, put, verify_source, install_alarm, output_manifest)
from recover import validate_pins, acquire_all, audit_tar, audit_public_zip
from catalogue import build_catalogue

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--request",type=Path,required=True)
    p.add_argument("--bytes",type=int,required=True)
    p.add_argument("--sha256",required=True)
    args=p.parse_args()
    raw=checked_file(args.request,dict(bytes=args.bytes,sha256=args.sha256),1024**2)
    request=parse(raw)
    need(request["schema"]=="history-exposure-one-attempt-request-v1","request schema")
    source=Path(request["source_directory"])
    need(source==Path(__file__).resolve().parent,"exact source directory")
    verify_source(source,request["source_seal"])
    pins_raw=checked_file(source/"INPUT_PINS.json",request["input_pins"],1024**2)
    pins=parse(pins_raw,1024**2); source_pins=validate_pins(pins)
    need(request["limits"]==LIMITS,"frozen limits")
    root=Path(request["evidence_directory"])
    need(root==Path(request["run_root"])/"evidence","owned evidence directory")
    root.mkdir(mode=0o700,exist_ok=False)
    budget=Budget(pins["count_bounds"]); install_alarm()
    put(root/"STARTED.json",dict(request=identity(raw),input_pins=identity(pins_raw),
        started_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),
        pid=os.getpid(),python=sys.version,platform=platform.platform(),
        limits=LIMITS,affinity=sorted(os.sched_getaffinity(0)),
        original_archives_previous_runs=0,new_entropy_permitted=False,
        new_model_DP_or_world_generation_permitted=False))
    status="FAILED_OR_UNRESOLVED"; error=None; proof=None; stage="before_fetch"
    try:
        objects=acquire_all(pins,root,budget)
        stage="full_original_archive_member_hash_audit"
        archive_publics={}
        for archive in pins["archives"]:
            archive_publics[archive["id"]]=audit_tar(archive,objects,root,source_pins,budget)
        stage="current32_public_ZIP_byte_audit"
        current32_path=audit_public_zip(pins["current32_zip"],objects,root,budget)
        stage="bound_existing_public_signature_scan"
        proof=build_catalogue(pins,objects,archive_publics,current32_path,root,budget)
        need(budget.counts["HTTP_attempts"]==91 and budget.counts["HTTP_objects_verified"]==91
             and budget.counts["HTTP_received_bytes"]==43342798
             and budget.counts["archives_verified"]==2
             and budget.counts["tar_regular_members_verified"]==8224
             and budget.counts["selected_public_members_verified"]==800
             and budget.counts["public_ZIP_members_verified"]==40
             and budget.counts["schedule_signature_calls_started"]==4160
             and budget.counts["public_signatures_completed"]==4160
             and budget.counts["public_record_attempts"]==4160,
             "all work counters complete")
        budget.check()
        stage="output_manifest"
        retained=output_manifest(root)
        put(root/"RETAINED_INPUT_AND_CATALOGUE_MANIFEST.json",retained)
        budget.check()
        status="COMPLETE_BOUND_HISTORY_CATALOGUE"
    except BaseException as exc:
        error=dict(type=type(exc).__name__,message=str(exc),stage=stage,
                   traceback=traceback.format_exc())
        put(root/"FAILURE.json",error)
    finally:
        signal.alarm(0)
    results=dict(schema="history-exposure-catalogue-result-v1",status=status,stage=stage,
       request=identity(raw),input_pins=identity(pins_raw),counts=budget.snapshot(),
       error=error,original_source_union=pins["scope"],
       source_union_complete=status=="COMPLETE_BOUND_HISTORY_CATALOGUE",
       arbitrary_external_history_coverage=False,
       original_public_occurrences=None if proof is None else proof["original_occurrences"],
       unique_physical_signatures=None if proof is None else proof["unique_physical_signatures"],
       duplicate_occurrences=None if proof is None else proof["duplicate_occurrences"],
       catalogue_outputs=None if proof is None else proof["outputs"],
       all_partial_files_preserved=True,original_files_modified=0,
       original_generator_calls=0,old_worlds_reconstructed=0,new_seed_draws=0,
       new_models=0,forward_calls=0,DP_calls=0,LP_QP_calls=0,
       checkpoint_deserializations=0,NPZ_decodes=0,random_draws=0,
       new_holdout_generated=False,final_PG3_identity_frozen_by_this_task=False,
       fresh_holdout_admission=False)
    result_pin=put(root/"RESULTS.json",results)
    put(root/"COMPLETE.json",dict(status=status,results=result_pin,
         work_completed=status=="COMPLETE_BOUND_HISTORY_CATALOGUE",
         source_union_scope_only=True))
    print(json.dumps(dict(status=status,results=result_pin,counts=results["counts"])),flush=True)
    if status!="COMPLETE_BOUND_HISTORY_CATALOGUE":raise SystemExit(1)

if __name__=="__main__": main()
