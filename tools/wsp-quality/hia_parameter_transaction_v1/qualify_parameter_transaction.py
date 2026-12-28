"""Qualify actual HIA two-pass writes on the real E6 F64 head147 projection."""
import argparse,ctypes,hashlib,json,platform,struct,time
from pathlib import Path
from native_parameter_transaction import NativeParameterTransaction
PARENT="06963666c48236b351659a94a2ca68d57a7beb044a61b45ac0f3687210f1b951"
CHILD="5148de5ad9a89ffa63f97207006ff05f1b8990faa959dddc2d5623b5ed0587c1"
WORDS="441e70db1e32889a1b8fa5c981ce7df2da15b032e1da80735b3272194239edb5"
def sha(b):return hashlib.sha256(b).hexdigest()
def dump(path,value):
    raw=(json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode()
    path.write_bytes(raw);return {"name":path.name,"bytes":len(raw),"sha256":sha(raw)}
def main():
    ap=argparse.ArgumentParser()
    for n in ["native","sha256","parent","candidate","word-identities","output-dir"]:ap.add_argument("--"+n,required=True)
    args=ap.parse_args();out=Path(args.output_dir);out.mkdir(parents=True,exist_ok=False)
    parent=Path(args.parent).read_bytes();child=Path(args.candidate).read_bytes();identities=Path(args.word_identities).read_bytes()
    assert sha(parent)==PARENT and sha(child)==CHILD and sha(identities)==WORDS
    assert len(parent)==len(child)==1656 and parent[:480]==child[:480]
    old=parent[480:];new=child[480:];assert len(old)==len(new)==1176
    assert sum(old[i:i+8]!=new[i:i+8] for i in range(0,1176,8))==87
    start=time.perf_counter();cpu=time.process_time();rows=[]
    with NativeParameterTransaction(args.native,args.sha256) as native:
        def call(label,artifact,expected,replacement,status,after=None,coordinate=None):
            before=bytes(artifact);required=before if after is None else after
            actual=native.apply(artifact,expected,replacement)
            row={"label":label,"coordinate":coordinate,"argument_words_hex":native.last_arguments_hex,
                 "expected_status_word":str(status),"actual_status_word":str(actual),
                 "before_sha256":sha(before),"after_sha256":sha(artifact),
                 "expected_input_sha256":sha(expected),"replacement_input_sha256":sha(replacement),
                 "artifact_bytes":len(artifact),"artifact_matches_required_bytes":bytes(artifact)==required}
            rows.append(row)
            if actual!=status or bytes(artifact)!=required:
                dump(out/"FAILED_OBSERVATIONS.private.json",rows);raise AssertionError(row)
        artifact=bytearray(parent)
        call("actual_forward",artifact,old,new,0,child)
        assert all(artifact[480+i:480+i+8]==new[i:i+8] for i in range(0,1176,8))
        call("actual_inverse",artifact,new,old,0,parent)
        for i in range(147):
            bad=bytearray(old);bad[i*8]^=1
            call("expected_old_mismatch",bytearray(parent),bytes(bad),new,2,coordinate=i)
        nan=struct.pack("<Q",0x7ff8000000000001)
        for i in range(147):
            bad=bytearray(new);bad[i*8:i*8+8]=nan
            call("replacement_nan",bytearray(parent),old,bytes(bad),3,coordinate=i)
        for i in range(147):
            bad=bytearray(old);bad[i*8:i*8+8]=nan
            current=bytearray(parent);current[480+i*8:480+i*8+8]=nan
            call("existing_and_expected_nan",current,bytes(bad),new,3,coordinate=i)
        finite=[0,0x8000000000000000,1,0x8000000000000001,0x7fefffffffffffff,0xffefffffffffffff]
        for i in [0,73,146]:
            for word in finite:
                replacement=bytearray(new);replacement[i*8:i*8+8]=struct.pack("<Q",word);replacement=bytes(replacement)
                artifact=bytearray(parent)
                call("finite_forward_"+f"{word:016x}",artifact,old,replacement,0,parent[:480]+replacement,i)
                call("finite_inverse_"+f"{word:016x}",artifact,replacement,old,0,parent,i)
        for i in [0,73,146]:
            for word in [0x7ff0000000000000,0xfff0000000000000,0x7ff0000000000001,0xfff0000000000001]:
                replacement=bytearray(new);replacement[i*8:i*8+8]=struct.pack("<Q",word)
                call("nonfinite_"+f"{word:016x}",bytearray(parent),old,bytes(replacement),3,coordinate=i)
        for length in [0,480,1655,1657]:
            call("artifact_length_"+str(length),bytearray((parent+b"\0")[:length]),old,new,(1<<32) if length>1656 else 1)
        for which in ["expected","replacement"]:
            base=old if which=="expected" else new
            for length in [0,1175,1177]:
                value=(base+b"\0")[:length]
                call(which+"_length_"+str(length),bytearray(parent),value if which=="expected" else old,value if which=="replacement" else new,1)
        def raw_case(label,mutate,status):
            artifact=bytearray(parent)
            a=(ctypes.c_ubyte*1656).from_buffer(artifact)
            e=(ctypes.c_ubyte*1176).from_buffer_copy(old)
            n=(ctypes.c_ubyte*1176).from_buffer_copy(new)
            words=[ctypes.addressof(a),1656,ctypes.addressof(e),1176,ctypes.addressof(n),1176]
            mutate(words);actual=native._invoke_u64_words(words)
            row={"label":label,"argument_words_hex":native.last_arguments_hex,"expected_status_word":str(status),
                 "actual_status_word":str(actual),"before_sha256":PARENT,"after_sha256":sha(artifact),
                 "artifact_matches_required_bytes":bytes(artifact)==parent,
                 "readonly_inputs_unchanged":bytes(e)==old and bytes(n)==new}
            rows.append(row)
            if actual!=status or bytes(artifact)!=parent or bytes(e)!=old or bytes(n)!=new:
                dump(out/"FAILED_OBSERVATIONS.private.json",rows);raise AssertionError(row)
        for ptr_index in [0,2,4]:
            raw_case("null_pointer_"+str(ptr_index),lambda w,j=ptr_index:w.__setitem__(j,0),2<<32)
            raw_case("address_wrap_"+str(ptr_index),lambda w,j=ptr_index:w.__setitem__(j,(1<<64)-1024),3<<32)
        raw_case("mutable_expected_alias",lambda w:w.__setitem__(2,w[0]+480),4<<32)
        raw_case("mutable_replacement_alias",lambda w:w.__setitem__(4,w[0]+480),4<<32)
        raw_case("readonly_alias_allowed",lambda w:w.__setitem__(4,w[2]),0)
        calls=native.calls
    assert calls==510 and len(rows)==510
    assert Path(args.parent).read_bytes()==parent and Path(args.candidate).read_bytes()==child
    observations=dump(out/"OBSERVATIONS.private.json",{"schema":"hepta.wsp.hia-parameter-memory-observations.v1","native_sha256":args.sha256,"rows":rows})
    root=Path(__file__).resolve().parent;success=sum(int(x["actual_status_word"])==0 for x in rows)
    result={"schema":"hepta.wsp.hia-f64-147-memory-qualification.v1","status":"passed",
       "native_calls":calls,"successful_calls":success,"rejected_calls":calls-success,"unexpected_statuses":0,
       "all_rejections_left_artifact_unchanged":True,"all_readonly_input_buffers_unchanged":True,
       "actual_projection":{"parent_typed_sha256":PARENT,"candidate_typed_sha256":CHILD,"typed_bytes":1656,
          "preserved_header_bytes":480,"target_words":147,"changed_words":87,"unchanged_words":60,"changed_bytes":606,
          "all147_candidate_words_matched":True,"forward_full_artifact_matched":True,"inverse_full_artifact_restored":True,
          "word_identity_manifest_sha256":WORDS},
       "case_counts":{"actual_forward_inverse":2,"every_word_expected_mismatch":147,"every_word_new_nan":147,
          "every_word_existing_expected_nan":147,"finite_pattern_forward_inverse":36,"signed_infinity_signaling_nan":12,
          "length_failures":10,"null_address_alias_guards":8,"readonly_alias_success":1},
       "abi":"existing HIA direct borrowed-byte profile; three pointer/u64-length pairs; u64 packed ABI/Core status",
       "native":{"name":Path(args.native).name,"bytes":Path(args.native).stat().st_size,"sha256":args.sha256},
       "sources":{n:sha((root/n).read_bytes()) for n in ["generate.py","PARAMETER_TRANSACTION.core.json","native_parameter_transaction.py","qualify_parameter_transaction.py","CONTRACT.json"]},
       "observations":observations,"wall_seconds":time.perf_counter()-start,"host_cpu_seconds":time.process_time()-cpu,
       "environment":{"python":platform.python_version(),"system":platform.system(),"machine":platform.machine()},
       "scope":{"parameter_byte_writes_and_inverse_in_hia_machine_code":True,"host_orchestration_and_hashing":True,
          "whole_file_transaction_in_hia":False,"safetensors_parser_in_hia":False,
          "persistent_storage_locking_fsync_crash_recovery":False,"independent_machine_refinement_proved":False,
          "statistical_or_deployment_authority":False,"production_model_or_service_modified":False,
          "model_training_or_full_actor_calls":0}}
    pin=dump(out/"QUALIFICATION.json",result)
    print(json.dumps({"status":"passed","native_calls":calls,"successes":success,"rejects":calls-success,"result":pin,"observations":observations},sort_keys=True))
if __name__=="__main__":main()
