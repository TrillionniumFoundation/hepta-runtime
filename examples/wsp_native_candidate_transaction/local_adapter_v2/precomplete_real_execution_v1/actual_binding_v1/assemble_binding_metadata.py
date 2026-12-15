"""Metadata-only assembly from immutable Git text; never imports any execution source."""
import copy, hashlib, json, os
from pathlib import Path

ROOT=Path(__file__).resolve().parent
OUT=ROOT/"bound_output"
REPO="TrillionniumFoundation/hepta-runtime"
PREFIX="examples/wsp_native_candidate_transaction/local_adapter_v2/"
SOURCE_COMMIT="dc1314bbe6e9edb1f2612c991030da7ee4b786b0"
READY_COMMIT="6739845064fa5f7718ba3a45b039b1dc19ed22e9"
NATIVE_KEY="wsp-local-hia-real-precomplete-window-5177-v1"
def need(ok,msg):
    if not ok: raise ValueError(msg)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def raw(text): return text.encode("utf-8")
def pin(text): return {"bytes":len(raw(text)),"sha256":sha(raw(text))}
def encode(value): return json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+"\n"
def canonical(value): return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)
def unique(pairs):
    out={}
    for k,v in pairs:
        need(k not in out,"duplicate JSON key")
        out[k]=v
    return out
def parse(text):
    return json.loads(text,object_pairs_hook=unique,parse_constant=lambda v: (_ for _ in ()).throw(ValueError(v)))
def write(name,text):
    p=OUT/name
    need(p.parent==OUT,"flat artifact")
    with p.open("x",encoding="utf-8",newline="") as f:
        f.write(text);f.flush();os.fsync(f.fileno())
    return pin(text)
def ref(commit,path,text):
    return {"repository_full_name":REPO,"commit":commit,"path":path,**pin(text)}
def main():
    texts=parse((ROOT/"INPUT_TEXTS.json").read_text())
    parts=[texts["native_source_part1"],texts["native_source_part2"]]
    need(pin(parts[0])=={"bytes":45246,"sha256":"9fb5d5eccf982dd47f1005a8bc09818ec7a5944cb8c77e1b844ded6e4adbb654"},"source part1")
    need(pin(parts[1])=={"bytes":30158,"sha256":"0b0de3ba3d7e7ddcde42fdf73ff852388285a4019e224ea96862eabcd0221227"},"source part2")
    sources={}
    for part in parts:
        for record in parse(part)["files"]:
            need(pin(record["content"])=={k:record[k] for k in ("bytes","sha256")},"source member identity")
            need(record["path"] not in sources,"unique source path")
            sources[record["path"]]=record["content"]
    need(len(sources)==9,"nine unchanged sources")
    protocol=parse(sources["PROTOCOL_FROZEN.json"])
    need(pin(sources["PROTOCOL_FROZEN.json"])["sha256"]=="d796de2062a963afaa2b3d228c87471fde11c3b34d56b666da8cc9a10b15719d","protocol")
    for name,spec in protocol["source_files"].items(): need(pin(sources[name])==spec,"protocol source pin")
    need(protocol["native_hard_cap"]=={"controller":11,"patch":2},"fixed 11/2")
    metadata_part=texts["metadata_receipts_part1"]
    need(pin(metadata_part)=={"bytes":55790,"sha256":"4237934c6bbd60814313fcaa7971d827049a0c076011d6614b2891ef46f72dbe"},"metadata actual part")
    metadata={}
    for record in parse(metadata_part)["files"]:
        need(pin(record["content"])=={k:record[k] for k in ("bytes","sha256")},"metadata actual member")
        name=Path(record["path"]).name
        need(name not in metadata,"unique metadata basename")
        metadata[name]=record["content"]
    binding=parse(sources["ACTUAL_BINDING_PENDING.json"])
    role_names={"restoration_receipt":"TRANSPORT_COMPLETE.json","proposal_receipt":"PROPOSAL_RECEIPT.json",
        "not_ready_profile":"PROFILE_NOT_READY.json","review_required":"REVIEW_REQUIRED.json",
        "pipeline":"FEATURE_PIPELINE.json","registry":"OWNER_REGISTRY.json"}
    for role,name in role_names.items():
        need(pin(metadata[name])=={k:binding["files"][role][k] for k in ("bytes","sha256")},"original metadata slot")
    expected_actual={
      "PROFILE_READY.json":(8922,"3c99069ab896c393a5069621b7cbffdfdd3b1e39889eb1da8ced6446a82cd5d6"),
      "OPERATOR_REVIEW_APPROVED.json":(604,"e3e031d5dd097632e27f8ba17c868b09ee3d7c30bafc2e5929e9db3400a80224"),
      "ACTIVATION_EXEC_INTENT.json":(2627,"d6a306ad8b10f47847cd1781f6128ad5ef83de2204642739a697ccb435cadebf")}
    for name,(n,h) in expected_actual.items(): need(pin(texts[name])=={"bytes":n,"sha256":h},"root-read actual "+name)
    readback=parse(texts["ROOT_READBACK.json"])
    need(readback["status"]=="PASS_FULL_ACTUAL_READY_READBACK" and
         readback["job_id"]=="1a2777e367f-10ced-1c1b1" and
         readback["registered_roles"]==27 and readback["actual_native_model_solver_DP_build_calls"]==0 and
         readback["effect_admission_still_required"] is True,"root actual completion boundary")
    for r in readback["files"]:
        name=Path(r["path"]).name
        need(pin(texts[name])=={k:r[k] for k in ("bytes","sha256")},"root whole-file pin")
    for role,name in (("operator_review","OPERATOR_REVIEW_APPROVED.json"),("ready_profile","PROFILE_READY.json")):
        binding["files"][role].update(pin(texts[name]))
    ready=parse(texts["PROFILE_READY.json"]);pending=parse(metadata["PROFILE_NOT_READY.json"])
    expected=copy.deepcopy(pending)
    expected["files"]["review"]=binding["files"]["operator_review"]
    expected.update(status="READY",unresolved=[])
    need(ready==expected and len(ready["files"])==27 and ready["production_eligible"] is False,"only allowed activation delta")
    semantic=parse(texts["root_semantic_review"])
    need(semantic["proof_input_reads"]==22 and semantic["registered_proof_roles"]==27 and
         semantic["proof_input_bytes"]==1236788 and semantic["registered_role_bytes"]==1338667 and
         semantic["typed_not_applicable"]==["tokenizer"] and semantic["production_eligible"] is False,
         "root semantics and input-vs-role count")
    operator=parse(texts["OPERATOR_REVIEW_APPROVED.json"])
    expected_operator=dict(parse(metadata["REVIEW_REQUIRED.json"]),claims_reviewed=True,
        reviewed_components=["weights","encoder","tokenizer","preprocessor","projection","features","input_world_law","numeric_profile","generation"],
        typed_na_claims=["tokenizer"])
    need(operator==expected_operator,"root original explicit operator review schema")
    metadata_request=parse(texts["metadata_actual_request"])
    activation_request=parse(texts["activation_actual_request"])
    need(metadata_request["host"]==activation_request["host"]=="mac" and
         metadata_request["args"][-1]=="f31a05a26d3a01f985839097d44d476d211fb20a" and
         activation_request["args"][-1]=="d44203fde01204bad3f7db15653630e21a967f1a","actual request publication args")
    need(metadata_request["idempotency_key"]=="wsp-local-hia-metadata-after-app-fence-5177-v1" and
         activation_request["idempotency_key"]=="wsp-local-hia-profile-activation-after-fence-5177-v1","original actual request keys")
    binding["status"]="ROOT_REVIEWED_READY_AND_EFFECT_APPROVED"
    binding["metadata_authority"]={"publication_commit":metadata_request["args"][-1],
        "request_sha256":pin(texts["metadata_actual_request"])["sha256"],
        "receipt_sha256":pin(metadata["PROPOSAL_RECEIPT.json"])["sha256"],"status":"ROOT_REVIEWED_COMPLETE"}
    binding["activation_authority"]={"publication_commit":activation_request["args"][-1],
        "request_sha256":pin(texts["activation_actual_request"])["sha256"],
        "receipt_sha256":pin(texts["ROOT_READBACK.json"])["sha256"],"status":"ROOT_REVIEWED_COMPLETE"}
    txraw=texts["transaction"];adraw=texts["admission"]
    need(pin(txraw)=={"bytes":1236,"sha256":"c36ffdcd862a9329854223d79e4cbcae0a7a24a8570566e41a9a71a58ea57137"},"preserve transaction bytes")
    need(pin(adraw)=={"bytes":436,"sha256":"d345b93849f0f42b01c6f47f1a9a392e6fa3e5a3eb4a943dba036ce09bc3c1ab"},"preserve proposed admission bytes")
    tx=parse(txraw);ad=parse(adraw);recipe=parse(metadata["OWNER_REGISTRY.json"])["recipes"]["q26_wsp32_current_profile"]
    seed={"purpose":NATIVE_KEY,"profile_sha256":pin(texts["PROFILE_READY.json"])["sha256"],
          "adapter_protocol_sha256":protocol["adapter_protocol_sha256"]}
    expected_tx={"session_id":ready["session_id"],"request_id":sha(raw(canonical(seed))),"op":"patch",
      "params":{"schema":"hepta.weight.local-hia-retained-request.v1","profile_id":ready["profile_id"],
        "recipe_id":"q26_wsp32_current_profile","registry_sha256":pin(metadata["OWNER_REGISTRY.json"])["sha256"],
        "input_binding_sha256":protocol["fixed_dependencies"]["input_binding"],
        "parent_artifact_sha256":recipe["parent_triplet"][0],"expected_goal_sha256":protocol["expected_goal_sha256"],
        "identity":recipe["identity"],"feature_pipeline_manifest_sha256":pin(metadata["FEATURE_PIPELINE.json"])["sha256"],
        "training":{"policy":"inference_only"}}}
    need(tx==expected_tx,"actual registry/READY deterministic envelope")
    need(ad=={"schema":"wsp-local-hia-effect-admission-v1","request_sha256":pin(txraw)["sha256"],
      "profile_sha256":pin(texts["PROFILE_READY.json"])["sha256"],"adapter_protocol_sha256":protocol["adapter_protocol_sha256"],
      "effect":"one_isolated_retained_transaction","native_hard_cap":{"controller":11,"patch":2},
      "retry":0,"production_eligible":False},"exact single-window admission proposal")
    binding["transaction_request"]=pin(txraw);binding["effect_admission"]=pin(adraw)
    binding_raw=encode(binding)
    packet=encode({"schema":"wsp-local-hia-precomplete-execution-packet-v1",
      "remote_source":sources["remote_native.py"],"protocol":sources["PROTOCOL_FROZEN.json"],
      "actual_binding":binding_raw,"transaction_request":txraw,"effect_admission":adraw})
    need(len(raw(packet))<=196608,"frozen packet ceiling")
    request=parse(sources["H_REQUEST_TEMPLATE.json"])
    need(request["args"]==["-B","-c",sources["mac_native.py"],pin(sources["mac_native.py"])["sha256"],
      "__ACTUAL_EXECUTION_PACKET_SHA256__","__PUBLICATION_COMMIT__"],"literal original request template")
    need(request["host"]=="mac" and request["executable"]=="/usr/bin/python3" and
         request["timeout_seconds"]==100 and request["idempotency_key"]==NATIVE_KEY,"original limited transport")
    request["args"][-2]=pin(packet)["sha256"];request["stdin"]=packet
    request_raw=encode(request)
    provenance={
      "schema":"wsp-precomplete-actual-binding-provenance-v1",
      "status":"ACTUAL_READY_BOUND_REQUEST_PREPARED_ROOT_EFFECT_GO_AND_FINAL_COMMIT_PENDING",
      "immutable_source_commit":SOURCE_COMMIT,"immutable_source_prefix":PREFIX+"precomplete_real_execution_v1/",
      "frozen_native_protocol":pin(sources["PROTOCOL_FROZEN.json"]),
      "metadata_actual_request":{**ref("0a1ff79d71e519104403ae04b2785c920450b823",PREFIX+"post_fence_metadata_v1/ACTUAL_REQUEST.json",texts["metadata_actual_request"]),
        "source_GO_commit_carried_in_args":metadata_request["args"][-1],"job_id":"1a277503d8e-10ced-1bed0",
        "whole_file_sha_not_service_request_digest":True,
        "completion_receipt":pin(metadata["PROPOSAL_RECEIPT.json"]),"completion_status":"NOT_READY"},
      "activation_actual_request":{**ref("9f32ad2e97e9209f3b8dd96890dae4038c92bf10",PREFIX+"metadata_activation_v1/ACTUAL_REQUEST.json",texts["activation_actual_request"]),
        "source_GO_commit_carried_in_args":activation_request["args"][-1],"job_id":"1a2777e367f-10ced-1c1b1",
        "whole_file_sha_not_service_request_digest":True,
        "original_stdout_sha256":"cda13f668124cf1f3f3c041454f832c3afbd1ad5bd6e31e0d1e8b920cb16702b",
        "completion_receipt":ref(READY_COMMIT,PREFIX+"metadata_activation_v1/evidence/actual_ready/ROOT_READBACK.json",texts["ROOT_READBACK.json"]),
        "completion_status":"PASS_FULL_ACTUAL_READY_READBACK","receipt_is_root_readback_not_pre_execution_intent":True},
      "actual_ready_files":[ref(READY_COMMIT,PREFIX+"metadata_activation_v1/evidence/actual_ready/"+n,texts[n])
         for n in ("PROFILE_READY.json","OPERATOR_REVIEW_APPROVED.json","ACTIVATION_EXEC_INTENT.json")],
      "semantic_review":ref(SOURCE_COMMIT,PREFIX+"post_fence_metadata_v1/evidence/actual_not_ready/ROOT_SEMANTIC_REVIEW.json",texts["root_semantic_review"]),
      "actual_binding":pin(binding_raw),"transaction_request":pin(txraw),"effect_admission_proposal":pin(adraw),
      "execution_packet":pin(packet),"H_request_commit_pending":pin(request_raw),
      "only_remaining_request_substitution":"args[-1] __PUBLICATION_COMMIT__ -> root's full40 final native GO publication; serialize with original materializer encode",
      "binding_status_literal_scope":"Required launcher status is sealed proposed effect authorization; it becomes authoritative only after root explicitly publishes native GO. This metadata assembly grants no authority.",
      "effect_admission_created_on_remote":False,"native_dispatch_GO":False,
      "transport_status":"Root reports ROG health false and Mac SSH preconnection no endpoint; preparation only, no new probe.",
      "original_operator_history":"UNKNOWN","original_operator_retirement_claim":False,
      "application_fence_scope":"Fixed original source, stable directory identity, no external deletion; application output exclusion only.",
      "counts":{"prior_proposal_input_file_reads":22,"registered_roles":27,"registered_roles_are_not_input_reads":True,
        "new_remote_reads":0,"new_dispatch":0,"native":0,"model":0,"solver":0,"DP":0,"training":0,"build":0},
      "target_execution":{"native_hard_cap":{"controller":11,"patch":2},"fault_windows":1,
        "checkpoint_JSON_parses_normal_path":21,"checkpoint_facts_passes":4,"full_head_words":196,"sparse_forward_and_inverse_records_each":147,
        "retained_archive_members_authenticated_as_bytes":59,"new_model_solver_DP_training_build_calls":0,"production_eligible":False},
      "unchanged_historical_source_state":"Frozen protocol still records pending metadata at its original source-freeze date; this additive actual binding resolves fields without rewriting that history."
    }
    OUT.mkdir(mode=0o700,exist_ok=False)
    artifacts={}
    for name,value in (("ACTUAL_BINDING.json",binding_raw),("TRANSACTION_REQUEST.json",txraw),
       ("EFFECT_ADMISSION.json",adraw),("EXECUTION_PACKET.json",packet),("H_REQUEST_COMMIT_PENDING.json",request_raw),
       ("BINDING_PROVENANCE.json",encode(provenance))):
        artifacts[name]=write(name,value)
    receipt={"schema":"wsp-precomplete-binding-preparation-receipt-v1","status":"METADATA_ASSEMBLY_AND_CROSSLINK_CHECKS_PASS_NOT_EXECUTED",
      "assembly_source_sha256":sha(Path(__file__).read_bytes()),"artifacts":artifacts,"frozen_source_files_verified":9,
      "actual_metadata_members_verified":8,"actual_ready_members_verified":3,"root_readback_verified":True,
      "literal_original_sources_imported":False,"frozen_materializer_executed":False,"serializer_matches_frozen_materializer":True,
      "request_final_publication_commit_pending":True,"native_GO":False,"dispatch_native_model_solver_DP_build_calls":0,
      "new_remote_read_or_live_source_validation":False,"new_runtime_profile_validation":False}
    write("BINDING_PREPARATION_RECEIPT.json",encode(receipt))
    fd=os.open(OUT,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
    print(encode({"output":str(OUT),"artifacts":artifacts,"root_readback_pin":pin(texts["ROOT_READBACK.json"])}),end="")
if __name__=="__main__":main()

