# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Two saved A-factor candidates through the original native owner and inverse."""
import importlib,json,sys,types
from pathlib import Path
from sdk_route_common import need,sha,wire,create,path_check,stable_installation
SLOTS={"page":"pocket768-bd719729-isolated-sdk-v1/page",
       "transition":"pocket768-bd719729-isolated-sdk-v1/transition"}
ORDER=("DIRECT_RIDGE","BP_FIXED_BRIER")

def original_modules(b):
    root=b.owner_root/"upstream_pocket"/"original_source";name="pocket768_original"
    need(name not in sys.modules,"FRESH_ORIGINAL_PACKAGE_NAMESPACE")
    package=types.ModuleType(name);package.__path__=[str(root)];package.__package__=name
    sys.modules[name]=package
    model=importlib.import_module(name+".model");resident=importlib.import_module(name+".resident_model")
    oracle=importlib.import_module("deployed_oracles");parser=importlib.import_module("act_contract")
    for module,path in ((model,root/"model.py"),(resident,root/"resident_model.py"),
       (oracle,b.owner_root/"upstream_pocket"/"bridge"/"deployed_oracles.py"),
       (parser,b.owner_root/"upstream_pocket"/"bridge"/"act_contract.py")):
        need(Path(module.__file__).resolve()==path,"ORIGINAL_METHOD_IMPORT_PATH")
    return model,resident,oracle,parser.Adapter

def snapshots(b):
    directory=Path(b.config["input_binding"]["path"]).parent/"inputs"/"snapshot"
    raw=b.bytes(directory/"MANIFEST.json");value=json.loads(raw);snap={}
    need(len(value["tensors"])==9,"ORIGINAL_NINE_SNAPSHOT_TENSORS")
    for row in value["tensors"]:
        chunks=[];offset=0
        for part in row["parts"]:
            need(part["offset"]==offset,"EXACT_ORDERED_SNAPSHOT_PARTS")
            content=b.bytes(directory/part["name"])
            need(len(content)==part["bytes"] and sha(content)==part["sha256"],"ORIGINAL_PART")
            chunks.append(content);offset+=len(content)
        content=b"".join(chunks)
        need(offset==row["bytes"] and sha(content)==row["sha256"],"ORIGINAL_FULL_MATRIX_ANCHOR")
        snap[row["name"]]=content
    return raw,snap

def run(b):
    q=json.loads(b.bytes(b.config["qualification_result"]["path"]))
    review=json.loads(b.bytes(b.config["qualification_independent_review"]["path"]))
    terminal=json.loads(b.bytes(b.config["qualification_external_terminal"]["path"]))
    need(q["status"]=="completed_isolated_code_qualification"
         and q["all_qualification_leases_released"] is True
         and q["new_target_native_calls"]==4 and q["new_reference_cases"]==4,"ACTUAL_PRIOR_CODE_QUALIFICATION")
    need(review["schema"]=="hepta.pocket768.sdk-code-qualification-review.v1"
         and review["review_pass"] is True
         and review["qualification_result_sha256"]==b.config["qualification_result"]["sha256"],
         "INDEPENDENT_ACTUAL_CODE_QUALIFICATION_REVIEW")
    need(terminal["schema"]=="hepta.pocket768.sdk-external-terminal.v1"
         and terminal["phase"]=="qualification" and terminal["exit_code"]==0
         and terminal["deadline_pass"] is True and terminal["worker_reaped"] is True
         and terminal["result"]["sha256"]==b.config["qualification_result"]["sha256"],
         "REAL_QUALIFICATION_EXTERNAL_EXIT")
    need(path_check(q["private_service_root"])==b.service_root,"SAME_RETAINED_PRIVATE_STORE")
    b.activate_import_paths();service=b.make_service(fresh=False);b.compare_preflight()
    need(stable_installation(q["installation"])==stable_installation(b.installation()),"SAME_QUALIFIED_SOURCE_EPOCH")
    from leased_backend import LeasedBackend
    from pocket_scorer3_bytes import make_fixed_plan,PARSER_SHA
    from qualify_saved_roundtrip import prepare_and_qualify_case
    import torch
    need(torch.__version__=="2.9.1+cpu","ORIGINAL_TORCH_VERSION")
    torch.set_num_threads(1);torch.set_num_interop_threads(1)
    need(torch.get_num_threads()==1 and torch.get_num_interop_threads()==1,"ONE_TORCH_THREAD")
    model,resident,oracle,parser=original_modules(b);manifest,snap=snapshots(b)
    directory=Path(b.config["input_binding"]["path"]).parent/"inputs"
    child=b.bytes(directory/"CHILD.adapter.safetensors")
    backend=LeasedBackend(service);leases={};results=[];known_complete=False
    try:
        for label in ("page","transition"):
            subject=q["subjects"][label]
            need(subject["slot"]==SLOTS[label],"FIXED_NEW_RESEARCH_SLOT")
            prior=subject["released_qualification_lease"]
            row=service.store.db.execute("SELECT active FROM leases WHERE id=?",(prior["id"],)).fetchone()
            need(row is not None and row["active"]==0,"OLD_RELEASED_LEASE_NEVER_REUSED")
            retained,_=service.store.get(subject["qualification_receipt"]);receipt=json.loads(retained)
            need(sha(retained)==subject["qualification_receipt"]["sha256"]
                 and receipt["evaluation"]==subject["evaluation"]
                 and receipt["release"]["released"] is True,"REAL_RETAINED_SUBJECT_RECEIPT")
            lease=b.acquire(SLOTS[label])
            need(lease["id"]!=prior["id"] and lease["artifact"]==subject["qualified_artifact"]
                 and lease["generation"]=="1","NEW_VALID_QUALIFIED_LEASE")
            leases[label]=lease
        for name in ORDER:
            b.due(7)
            selected=b.bytes(directory/(name+".adapter.safetensors"))
            plan=make_fixed_plan(parser,child,selected,name,manifest,parser_source_sha256=PARSER_SHA)
            admission=b.config["candidate_admissions"][name];contract=b.config["numeric_contracts"][name]
            result=prepare_and_qualify_case(database=str(b.out/(name+".owner.sqlite")),
                backend=backend,parameter_lease=leases["page"],transition_lease=leases["transition"],
                transition_qualification_receipt=q["subjects"]["transition"]["qualification_receipt"],
                torch=torch,model_module=model,resident_module=resident,oracle_module=oracle,
                adapter_parser=parser,plan=plan,snapshot_tensors=snap,
                numeric_contract_raw=b.bytes(contract["path"]),independent_admission=b.bytes(admission["path"]),
                expected_admission_sha256=admission["sha256"],
                key_prefix="pocket768-bd719729-sdk-roundtrip-v1/"+name,deadline=b.deadline_ns/1e9)
            need(result["exact_native_adapter_artifact_bytes_restored"] is True
                 and result["private_budget_receiver_restored"] is True,"KNOWN_COMPLETE_EXACT_RESTORE")
            create(b.out/(name+".ROUNDTRIP.json"),wire(result));results.append(result)
        need(len(backend.log)==10 and all(x["native_calls"]==1 for x in backend.log)
             and b.counts["compile_entries"]==0 and b.counts["reference_runner_entries"]==0
             and b.counts["native_runner_entries"]==10,"EXACT_ORIGINAL_TEN_NATIVE_TRANSACTION_CALLS")
        b.counts["target_native_confirmed_calls"]=10;known_complete=True
        releases={label:b.release(leases[label]) for label in ("page","transition")}
        need(service.store.db.execute("SELECT COUNT(*) FROM leases WHERE active=1").fetchone()[0]==0,
             "ALL_NEW_TRANSACTION_LEASES_RELEASED")
        norm_ok=all(x["status"]=="completed_native_byte_and_original_budget_qualification" for x in results)
        return {"schema":"hepta.pocket768.sdk-transaction-result.v1",
            "status":"completed_native_factor_transactions" if norm_ok else "completed_restore_with_budget_rejection",
            "all_cases_qualified":norm_ok,"always_restore_pass":True,"case_results":results,
            "actual_backend_log":backend.log,"new_leases":leases,"releases":releases,"counts":dict(b.counts),
            "native_parameter_page_calls":4,"native_transition_calls":6,"native_acceptance_calls":0,
            "original_parent_norm_calls":2,"prior_code_qualification_calls_this_phase":0,
            "total_target_calls_across_successful_new_stages":14,
            "full_adapter_artifact_restore":True,"in_process_budget_receiver_restore":True,
            "live_native_tensor_pointer_patch_claimed":False,"production_adoption_count":0,
            "training_steps":0,"model_forward_calls":0,"heldout_or_WATCH_rows_read":0,
            "new_candidates_selected":0,"native_budget_computation":False,
            "model_quality_improvement_claimed":False}
    finally:
        if not known_complete:
            b.unknown=True
            b.record({"event":"FAILED_SCOPE_PRESERVES_ORIGINAL_LEASES",
                "newly_observed_leases":leases,"backend_completed_returns":len(backend.log)})
        b.close_service()
