"""Actual Rust-owner / HIA byte-output integration on synthetic safetensors.

No model inference, provider allocation, trading, optimizer or science entropy
is involved. The original owner executes patch/retry/reverse transactions in
one task-owned state directory and retains every raw request/response.
"""
from pathlib import Path
import argparse
import copy
import hashlib
import json
import os
import struct
import subprocess
import time


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()


def write(path,value):
    raw=value if isinstance(value,bytes) else encoded(value)
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as out:
        out.write(raw);out.flush();os.fsync(out.fileno())
    return {"bytes":len(raw),"sha256":sha(raw)}


def main():
    p=argparse.ArgumentParser()
    p.add_argument("--owner",type=Path,required=True)
    p.add_argument("--owner-sha256",required=True)
    p.add_argument("--kernel-output",type=Path,required=True)
    p.add_argument("--protocol",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--legacy-owner",type=Path)
    p.add_argument("--legacy-owner-sha256")
    args=p.parse_args();os.umask(0o077);started=time.monotonic()
    owner=args.owner.resolve(strict=True)
    assert sha(owner.read_bytes())==args.owner_sha256
    protocol_bytes=args.protocol.read_bytes();protocol=json.loads(protocol_bytes)
    assert sha(Path(__file__).read_bytes())==protocol["source_sha256"]["qualify_owner.py"]
    root=args.output.resolve();root.mkdir(parents=True,exist_ok=False,mode=0o700)
    inputs=root/"inputs";inputs.mkdir(mode=0o700)
    header={"weight":{"dtype":"F32","shape":[4],"data_offsets":[0,16]},
            "bias":{"dtype":"F32","shape":[2],"data_offsets":[16,24]}}
    raw_header=json.dumps(header,sort_keys=True,separators=(",",":")).encode()
    raw_header+=b" "*((-len(raw_header))%8)
    baseline=struct.pack("<Q",len(raw_header))+raw_header+b"\0"*24
    baseline_path=inputs/"baseline.safetensors";write(baseline_path,baseline)
    config={"state_dir":str(root/"owner-state"),"controller_workspace_roots":[str(inputs)],
        "hosts":{"fixture":{"ssh_target":"unused-never-contacted","remote_state_dir":str(root/"unused-host-state"),"allow_execute":False,"allow_write":False}}}
    config_path=root/"runtime-config.json";write(config_path,config)
    profiles={}
    for label,name in (("primary","f32_patch_batch"),("alternate","f32_patch_batch_alternate")):
        profile=(args.kernel_output/(name+".profile.json")).resolve(strict=True)
        lib=(args.kernel_output/(name+".so")).resolve(strict=True)
        doc=json.loads(profile.read_bytes())
        assert sha(lib.read_bytes())==doc["kernel_sha256"]
        profiles[label]=(profile,sha(profile.read_bytes()),lib)
    narrow_doc=json.loads(profiles["primary"][0].read_bytes())
    narrow_doc.update(lower_f32_word=0,upper_f32_word=0x3F800000)
    narrow=root/"narrow.profile.json";write(narrow,narrow_doc)
    profiles["narrow"]=(narrow,sha(narrow.read_bytes()),profiles["primary"][2])
    if args.legacy_owner:
        assert args.legacy_owner_sha256 and sha(args.legacy_owner.read_bytes())==args.legacy_owner_sha256
    frozen={"schema":"hepta.weight.hia-f32-owner-fixture-freeze.v1","protocol_sha256":sha(protocol_bytes),
        "owner_sha256":args.owner_sha256,"legacy_owner_sha256":args.legacy_owner_sha256,
        "baseline_sha256":sha(baseline),"config_sha256":sha(config_path.read_bytes()),
        "profiles":{k:{"profile_sha256":v[1],"kernel_sha256":sha(v[2].read_bytes())} for k,v in profiles.items()},
        "case_order":["success","exact_retry","different_kernel_same_request","wrong_profile_pin","expected_last_word_mismatch", "nan_replacement", "tensor_index_boundary", "duplicate_tensor", "native_common_range_rejection", "wrong_kernel_restore", "exact_native_restore", "restore_retry", "legacy_reconciliation_if_binary_supplied"],
        "maximum_owner_calls":32,"per_call_timeout_seconds":20,"outer_wall_seconds":180,
        "fixtures":"fixed synthetic six-word F32 checkpoint; no Actor, random tape, world, holdout or provider"}
    write(root/"OWNER_FIXTURE_FROZEN.json",frozen)
    transcript=[]
    def inventory():
        state=root/"owner-state"
        result={}
        for family in ("weight-artifacts-v1","weight-cohort-journal-v1"):
            path=state/family
            result[family]=sorted(x.name for x in path.iterdir() if x.is_dir()) if path.exists() else []
        return result
    def call(label,request,profile="primary",expect=True,pin=None,legacy=False):
        if len(transcript)>=32:raise RuntimeError("owner call budget exceeded")
        if time.monotonic()-started>170:raise RuntimeError("owner soft total budget exceeded")
        pr,profile_sha,lib=profiles[profile]
        command=([str(args.legacy_owner),str(config_path)] if legacy else
                 [str(owner),str(config_path),str(pr),pin or profile_sha,str(lib)])
        raw=encoded(request);write(root/"calls"/(label+".request.json"),raw)
        before=inventory();t=time.monotonic()
        process=subprocess.run(command,input=raw,capture_output=True,timeout=20)
        write(root/"calls"/(label+".stdout"),process.stdout);write(root/"calls"/(label+".stderr"),process.stderr)
        doc=json.loads(process.stdout.decode("utf-8"))
        assert isinstance(doc,dict) and doc.get("ok") is expect
        assert (process.returncode==0) is expect
        row={"label":label,"argv":command,"request_sha256":sha(raw),"exit_code":process.returncode,
            "wall_seconds":time.monotonic()-t,"stdout_sha256":sha(process.stdout),"stderr_sha256":sha(process.stderr),
            "before":before,"after":inventory(),"response":doc}
        transcript.append(row);write(root/"calls"/(label+".receipt.json"),row)
        assert baseline_path.read_bytes()==baseline
        return doc.get("result"),row
    identity={key:sha(("synthetic-"+key).encode()) for key in
        ("code_sha256","tensor_map_sha256","data_manifest_sha256","objective_sha256","dependency_manifest_sha256")}
    def member(name,index,value):
        return {"tensor_name":name,"edits":[{"index":index,"expected_hex":"00000000","replacement_hex":struct.pack("<f",value).hex()}],"maximum_update_l2_norm":2.0}
    params={"request_id":sha(b"hia-f32-owner-primary"),"path":str(baseline_path),"expected_sha256":sha(baseline),
        "identity":identity,"members":[member("weight",2,0.5),member("bias",1,-0.25)],
        "maximum_update_l2_norm":3.0,"training":{"policy":"inference_only"}}
    request={"op":"patch","params":params}
    good,_=call("success",request)
    assert good["hia_patch"]["ffi_return_word"]==0 and good["hia_patch"]["batch_records"]==2
    assert good["hia_patch"]["identity"]["profile_sha256"]==profiles["primary"][1]
    candidate=Path(good["artifact_path"]).read_bytes()
    expected=bytearray(baseline);data_at=8+len(raw_header)
    expected[data_at+8:data_at+12]=struct.pack("<f",0.5)
    expected[data_at+20:data_at+24]=struct.pack("<f",-0.25)
    assert candidate==bytes(expected) and sha(candidate)==good["sha256"]
    retry,_=call("exact_retry",request)
    assert retry["artifact_id"]==good["artifact_id"] and retry["reused"] is True
    _,wrong=call("different_kernel_same_request",request,profile="alternate",expect=False)
    assert wrong["before"]==wrong["after"]
    _,wrong=call("wrong_profile_pin",request,expect=False,pin="0"*64)
    assert wrong["before"]==wrong["after"]
    for label,mutate in [
        ("expected_last_word_mismatch",lambda x:x["members"][1]["edits"][0].update(expected_hex="01000000")),
        ("nan_replacement",lambda x:x["members"][1]["edits"][0].update(replacement_hex="0000c07f")),
        ("tensor_index_boundary",lambda x:x["members"][1]["edits"][0].update(index=2)),
        ("duplicate_tensor",lambda x:x["members"].append(copy.deepcopy(x["members"][0]))),
    ]:
        bad=copy.deepcopy(params);bad["request_id"]=sha(label.encode());mutate(bad)
        _,row=call(label,{"op":"patch","params":bad},expect=False)
        assert row["before"]==row["after"]
    bad=copy.deepcopy(params);bad["request_id"]=sha(b"native-common-range-rejection")
    _,row=call("native_common_range_rejection",{"op":"patch","params":bad},profile="narrow",expect=False)
    assert row["before"]==row["after"]
    restore={"op":"restore","params":{"request_id":sha(b"hia-f32-owner-restore"),"artifact_id":good["artifact_id"]}}
    _,wrong=call("wrong_kernel_restore",restore,profile="alternate",expect=False)
    assert wrong["before"]==wrong["after"]
    restored,_=call("exact_native_restore",restore)
    assert Path(restored["artifact_path"]).read_bytes()==baseline
    assert restored["hia_patch"]["identity"]==good["hia_patch"]["identity"]
    restored_retry,_=call("restore_retry",restore)
    assert restored_retry["artifact_id"]==restored["artifact_id"] and restored_retry["reused"] is True
    legacy_status="not_executed_no_legacy_binary_supplied"
    if args.legacy_owner:
        legacy=copy.deepcopy(params);legacy["request_id"]=sha(b"frozen-v4-legacy-owner-request")
        legacy_request={"op":"patch","params":legacy}
        original,_=call("legacy_original_patch",legacy_request,legacy=True)
        _,refused=call("legacy_new_binary_refuses_reinterpretation",legacy_request,expect=False)
        assert refused["before"]==refused["after"]
        retried,_=call("legacy_original_binary_reconciliation",legacy_request,legacy=True)
        assert retried["artifact_id"]==original["artifact_id"] and retried["reused"] is True
        legacy_status="original_v4_binary_reconciles_original_request_after_new_binary_refusal"
    result={"schema":"hepta.weight.hia-f32-original-owner-qualification.v1","ok":True,
        "owner_sha256":args.owner_sha256,"fixture_freeze_sha256":sha((root/"OWNER_FIXTURE_FROZEN.json").read_bytes()),
        "protocol_sha256":sha(protocol_bytes),"owner_calls":len(transcript),"native_output_consumed":True,
        "exact_candidate_bytes_verified":True,"same_request_other_kernel_rejected":True,
        "exact_native_reverse_verified":True,"same_request_retries_preserve_artifact_identity":True,
        "failed_batches_publish_no_new_artifacts_or_journals":True,"source_unchanged":True,
        "legacy_scope":legacy_status,"model_calls":0,"new_scientific_entropy":0,"wall_seconds":time.monotonic()-started,
        "full_dev_gates_run":False,"production_changed":False,
        "scope":"Actual isolated original Rust cohort owner consuming HIA packed F32 output, synthetic bytes only; no scientific/model quality or deployment qualification."}
    assert sha(owner.read_bytes())==args.owner_sha256
    write(root/"OWNER_QUALIFICATION.json",result)
    print(json.dumps(result,sort_keys=True))


if __name__=="__main__":main()
