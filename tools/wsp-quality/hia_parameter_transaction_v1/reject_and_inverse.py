"""Research-only native write -> actual HIA rejection -> native inverse demonstration."""
import argparse,fcntl,hashlib,json,time
from pathlib import Path
from native_parameter_transaction import NativeParameterTransaction
from native_quality import NativeQualityGate
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    ap=argparse.ArgumentParser()
    for n in ["native","parent","candidate","quality-native","quality-observation","output-dir"]:ap.add_argument("--"+n,required=True)
    args=ap.parse_args();out=Path(args.output_dir);out.mkdir(parents=True,exist_ok=False)
    parent=Path(args.parent).read_bytes();child=Path(args.candidate).read_bytes()
    assert sha(parent)=="06963666c48236b351659a94a2ca68d57a7beb044a61b45ac0f3687210f1b951"
    assert sha(child)=="5148de5ad9a89ffa63f97207006ff05f1b8990faa959dddc2d5623b5ed0587c1"
    raw=Path(args.quality_observation).read_bytes()
    assert sha(raw)=="85a0d4ffd8bd53d4e31d0905315906e5c433db9954be52d2dd926d50e81d5c1b"
    evidence=json.loads(raw);words=[int(x,16) for x in evidence["argument_hex"]]
    assert evidence["native_mask"]==30 and evidence["external_statistical_validity_verified"] is False
    # Stable Linux UAPI names for CPython builds that omit these symbolic constants.
    added=[]
    for name,value in {"F_ADD_SEALS":1033,"F_GET_SEALS":1034,"F_SEAL_SEAL":1,"F_SEAL_SHRINK":2,"F_SEAL_GROW":4,"F_SEAL_WRITE":8}.items():
        if hasattr(fcntl,name):assert getattr(fcntl,name)==value
        else:setattr(fcntl,name,value);added.append(name)
    artifact=bytearray(parent);start=time.perf_counter();cpu=time.process_time()
    patch_sha="3507d518815d36aaab6ef3b9665a90a726b9d5ed0d41040dac27bcab1b1081fb"
    with NativeQualityGate(args.quality_native,evidence["native_sha256"]) as quality:
        with NativeParameterTransaction(args.native,patch_sha) as patch:
            forward=patch.apply(artifact,parent[480:],child[480:]);forward_args=patch.last_arguments_hex
            assert forward==0 and bytes(artifact)==child
            try:
                rejection=quality.evaluate_words(words)
                assert rejection==30
            finally:
                inverse=patch.apply(artifact,child[480:],parent[480:]);inverse_args=patch.last_arguments_hex
                assert inverse==0 and bytes(artifact)==parent
            patch_calls=patch.calls;quality_calls=quality.calls
    assert patch_calls==2 and quality_calls==1
    assert Path(args.parent).read_bytes()==parent and Path(args.candidate).read_bytes()==child
    private={"schema":"hepta.wsp.hia-memory-reject-inverse.v1","status":"passed",
        "parent_typed_sha256":sha(parent),"candidate_typed_sha256":sha(child),"restored_typed_sha256":sha(artifact),
        "full_bytes":1656,"patch_native_sha256":patch_sha,"quality_native_sha256":evidence["native_sha256"],
        "quality_source_observation_sha256":sha(raw),"source_comparison":evidence["source_comparison"],
        "source_quality_receipt_sha256":evidence["source_receipt_sha256"],
        "quality_argument_words_hex":evidence["argument_hex"],"native_rejection_mask":rejection,
        "forward_packed_status":forward,"inverse_packed_status":inverse,
        "forward_argument_words_hex":forward_args,"inverse_argument_words_hex":inverse_args,
        "additional_native_patch_calls":patch_calls,"additional_native_quality_calls":quality_calls,
        "python_seal_constant_names_added":added,
        "wall_seconds":time.perf_counter()-start,"host_cpu_seconds":time.process_time()-cpu,
        "external_statistical_validity_verified":False,"deployment_authorized":False,
        "scope":"Host orchestration of three actual HIA machine-code calls on an isolated memory copy; no persistent file transaction, active service, new model evaluation or machine-refinement proof."}
    (out/"AUDIT.private.json").write_text(json.dumps(private,sort_keys=True,indent=2)+"\n")
    public={k:v for k,v in private.items() if k not in ["forward_argument_words_hex","inverse_argument_words_hex"]}
    (out/"AUDIT.json").write_text(json.dumps(public,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"status":"passed","additional_patch_calls":patch_calls,"additional_quality_calls":quality_calls,
        "quality_mask":rejection,"restored_sha256":sha(artifact),"public_audit_sha256":sha((out/"AUDIT.json").read_bytes())},sort_keys=True))
if __name__=="__main__":main()
