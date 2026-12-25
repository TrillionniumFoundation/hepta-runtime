"""Freeze only source, exact diff, and aggregate evidence for parent publication."""
import hashlib,json,shutil
from pathlib import Path
HERE=Path(__file__).resolve().parent
BASE="experiments/weight/hia_ndu_owner_20261225_7b12/cloud_preflight_v1"
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def save(name,value):
    raw=(json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
    (HERE/name).write_bytes(raw);return pin(raw)
def main():
    pub=HERE/"publish";pub.mkdir(exist_ok=False)
    build=json.loads((HERE/"patch_v2/BUILD_RECEIPT.json").read_bytes())
    qual=json.loads((HERE/"qualification_v2/RESULT.json").read_bytes())
    assert qual["completed"] and len(qual["cases"])==19
    assert qual["live_cloud_ledger_writes"]==qual["real_provider_calls"]==0
    for n,x in build["files"].items():assert pin((HERE/"patch_v2"/n).read_bytes())=={k:x[k] for k in ("bytes","sha256")}
    shutil.copyfile(HERE/"qualification_v2/RESULT.json",pub/"QUALIFICATION.json")
    names=["bootstrap_fixed.py","hepta-colab-account","release_dispatcher.py","manage_colab.py","account_launcher.py",
           "hepta_compute_base.py","authorize_colab.py","resource_profiles.py","hepta_colab.py",
           "reservation_retirement.py","stage_absence_router.py","stale_bound_contract.py"]
    audit={"schema":"wsp-colab-current-source-audit-v1","runtime_git_context":"4e0225bf4d426743ee800189d326e4d68fed0a59",
           "scope":"targets are pinned installed private release sources; not asserted identical to Git context",
           "source_pins":{n:pin((HERE/n).read_bytes()) for n in names},
           "release_map_identity":pin((HERE/"release-map.private.json").read_bytes()),
           "current_control_release":"private-owned-encoder-control-v1","current_job_release":"private-owned-encoder-v1",
           "dispatcher_observation_release":"artifact-observation-dispatch-v336r1",
           "source_read_mode":"version-pinned binary reads; remote modules never imported or executed for source inspection",
           "generated_sources":build["files"]}
    save("SOURCE_AUDIT.json",audit)
    process=json.loads((HERE/"ORIGINAL_PROCESS_RECEIPTS.json").read_bytes());original={}
    for role,item in process.items():
        body=item["stdout"]["text"].encode();record=json.loads(body)["result"]
        original[role]={"stdout_identity":pin(body),"stderr_identity":pin(item["stderr"]["text"].encode()),
                        "state":record["state"],"effects":record["effects"],"last_error":record.get("last_error"),
                        "observation_error":record.get("observation_error"),"receipts_empty":record["receipts"]=={}}
    assert all(x["state"]=="RECONCILIATION_REQUIRED" and x["receipts_empty"] for x in original.values())
    current=json.loads(json.loads((HERE/"ORIGINAL_KEY_READONLY_SCOPE.json").read_bytes())["stdout"])
    assert current["provider_calls"]==current["state_writes"]==0 and any(x.get("observed_not_found") for x in current["paths"])
    path=HERE.parents[1]/"root/runs/pocket_capacity_c_cloud_v1/SCIENTIFIC_NOT_DISPATCHED_FENCE.private.json"
    raw=path.read_bytes();fence=json.loads(raw);cancel=fence["original_cancel"]
    assert fence["fenced"] and fence["science_dispatched"] is False and fence["router_terminal"] is False
    assert cancel["state"]=="cancelled" and type(cancel["submit_attempts"]) is int and cancel["submit_attempts"]==0
    assert cancel["local_only_cancel"] is True and cancel["dispatched_at"] is None
    diagnosis={"schema":"wsp-colab-layered-diagnosis-v1",
        "original_shard_request_sha256":hashlib.sha256(b"wsp25-7b12-adam44-v4-shard1").hexdigest(),
        "original_outputs":original,"current_local_observation":{"matching_account_identity":True,"target_record_not_found":True,
            "current_available_bytes":current["current_storage"]["available_bytes"],"historical_storage_failure_excluded":False,
            "provider_calls":0,"state_writes":0},
        "exact_historical_exception_recovered":False,"historical_absence_proven":False,"original_reservation_closed":False,
        "causal_code_gap":["first manager write follows inventory and selection","generic exception handler discards stage and class",
                          "current manager emits no allocation_evidence"],
        "prospective_patch_deployed":False,"legacy_record_migrated":False,
        "independent_stage_c":{"private_fence_file_identity":pin(raw),"scientific_owner_fenced":True,
            "state":cancel["state"],"submit_attempts":0,"local_only_cancel":True,"dispatched_at":None,
            "cloud_execution_stopped":cancel["cloud_execution_stopped"],"resource_released_proven":False,"router_terminal":False,
            "parent_reported_close_error":"FIXED_RUNTIME_NOT_FOUND","close_error_retrieved_directly_by_this_agent":False,
            "correct_close_argv_uses_global_provision_key":False,
            "generic_retirement_with_run_requires_cloud_receipt_and_outputs":True,
            "stage_absence_retirement_requires_unknown_with_attempts_one":True,
            "fixed_stale_bound_scope_authority_for_stage_c_established":False}}
    save("DIAGNOSIS.json",diagnosis)
    names=["preflight_contract.py","manager_preflight_methods.py.in","router_preflight_methods.py.in",
           "build_preflight_patch.py","qualify_preflight.py","publish_package.py","README.md","SOURCE_AUDIT.json","DIAGNOSIS.json",
           "patch_v2/manage_colab.py.diff","patch_v2/hepta_compute_base.py.diff","patch_v2/BUILD_RECEIPT.json","publish/QUALIFICATION.json"]
    manifest={"schema":"wsp-publication-allowlist-v1","repository":"hepta-runtime","base_path":BASE,
              "files":[{"source":str(HERE/n),"repository_path":BASE+"/"+n,**pin((HERE/n).read_bytes())} for n in names],
              "exclusions":["complete installed source copies","private release-map and account scopes","raw process outputs",
                  "private scientific fence","local synthetic journals/SQLite stores","fixture logs","weights/statistics","compiled artifacts"],
              "deployed":False,"old_cloud_requests_closed_by_patch":False}
    identity=save("PUBLISH_MANIFEST_PREFLIGHT_V2.json",manifest)
    print(json.dumps({"manifest":str(HERE/"PUBLISH_MANIFEST_PREFLIGHT_V2.json"),"files":len(names),
                      "payload_bytes":sum(x["bytes"] for x in manifest["files"]),**identity}))

if __name__=="__main__":main()
