"""Byte-only accounting for separately authorized cumulative8 reproduction.
No ELF, floating interpretation, shared decoder, posterior or model calls here.
"""
from pathlib import Path
import hashlib,json
OLD="wsp601614-q147-native-cumulative8-continuation-20261220-v1"
NEW="wsp601614-q147-native-cumulative8-recovery-reproduction-20261220-v1"
PROTO="31b287cb9202af25bf7f4a4ad9d31107730ff65e5d6c11707232bad61fd103a0"
FINAL="4198387d25f3734fdf67acea76b4eccbfe2abeb5ba40aeb5bb722b8572f8c140"
POINT="8ce44dd3633bbf11641ba52cd260da69955d14dc1bc5d83e5eabd43eb9d16355"
LAM="cf116f4941406803fdea49cdeabdf2dfa19f6a43d57f0fbb8231fa517539f726"
POST="95bf53057d3e9819ea02e602e78f89c2db24028ddf493dd74643d9174b3da60f"
PINS={"result":(7252,"eb3ca6d0c99eac1eadbc5e38bca6d09b7ce02363496e645b6b8cd594e5814148"),
      "postcheck":(12730,POST),
      "process":(2036,"9020e2042b9d1abb7742290175e8b3b73cbab7461a74fd48c5f000d035888ced")}
def need(ok,why):
    if not ok:raise ValueError(why)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def parse(raw):
    def unique(pairs):
        d={}
        for k,v in pairs:
            need(k not in d,"duplicate JSON");d[k]=v
        return d
    def bad(_):raise ValueError("nonfinite JSON")
    return json.loads(raw,object_pairs_hook=unique,parse_constant=bad)
def admit_template(e,checked):
    need(e["schema"]=="hepta.q147.native-cumulative8.recovery-envelope.v1"
         and e["scientific_key"]==NEW and e["payload_scientific_key"]==OLD
         and e["reproduction_of_completed_run"] is True
         and e["original_artifact_recovery_claimed"] is False
         and e["additional_duplicate_native_calls"]==189
         and e["historical_native_calls_already_completed"]==216
         and e["protocol"]["sha256"]==PROTO,"separate identity, exact historical template")
    d={}
    for role,(size,digest) in PINS.items():
        item=e["original_observations"][role]
        need((item["bytes"],item["sha256"])==(size,digest),"old original observation pin")
        d[role]=parse(checked(item,131072,private=True))
    r,p=d["result"],d["process"]
    need(r["scientific_key"]==p["scientific_key"]==OLD and r["protocol_sha256"]==PROTO
         and r["execution_completed"] is True and r["evidence_complete"] is True
         and r["exit_code"]==0 and r["native_counts"]["target_calls_returned"]==189
         and r["proposal"]["last_actual_output_sha256"]==FINAL
         and r["proposal"]["point_x_sha256"]==POINT and r["proposal"]["lambda_sha256"]==LAM
         and p["parent_exit_code"]==p["child_exit_code"]==0
         and p["child_terminal_confirmed"] is True
         and p["original_worker_result"]==dict(bytes=7252,sha256=PINS["result"][1]),
         "old complete execution retained as such")
    t=parse(checked(e["original_observations"]["external_tool"],65536,private=True))
    need(t["terminal"]["exit_code"]==0,"old actual external terminal")
    t=parse(t["terminal"]["output"].encode())
    need(t["key"]==OLD and t["exit_code"]==t["child_exit_code"]==0
         and t["child_terminal_confirmed"] is True
         and t["receipt"]==dict(bytes=2036,sha256=PINS["process"][1]),"old process binding")
    return {"old_execution_completed":True,"old_raw_artifact_recovery_claimed":False,
            "old_child_wait4_resources":p["child_wait4_resources"],
            "old_child_wall_seconds":p["child_wall_seconds"],
            "old_whole_wrapper_wall_seconds":p["whole_wrapper_wall_seconds"],
            "new_duplicate_native_calls_if_complete":189,
            "cumulative_native_calls_if_complete_including_original27":405,
            "old_template_key":OLD,"new_execution_key":NEW}

def verify_collected_outputs(e,work,checked,read_regular,write):
    source=checked(e["retained_byte_codec"],65536,private=True)
    need(sha(source)=="25ab8d1d579b39719484f9378d121ebb95f2b441ddb311fe8fed14bd9b4c90f4",
         "unchanged qualified byte codec")
    ns={"__name__":"retained_recovery_byte_codec","__file__":e["retained_byte_codec"]["path"]}
    exec(compile(source,ns["__file__"],"exec"),ns)
    science=work/"scientific"
    r=parse(read_regular(science/"RESULT.json",131072,private=True))
    need(r["scientific_key"]==OLD and r["protocol_sha256"]==PROTO
         and r["execution_completed"] is True and r["evidence_complete"] is True
         and r["resource_gate_passed"] is True and r["exit_code"]==0
         and r["native_counts"]["target_calls_returned"]==189,"new actual completion")
    raw=read_regular(science/"PACK_MANIFEST.json",131072,private=True);pin=r["pack_manifest"]
    need(pin["path"]=="PACK_MANIFEST.json" and (pin["bytes"],pin["sha256"])==(len(raw),sha(raw)),
         "new complete pack binding")
    pack=parse(raw)
    need(pack["all_objects_complete"] is True
         and pack["completed_objects"]==pack["expected_objects"]==pack["completed_normal_objects"]==379
         and pack["actual_raw_bytes"]==pack["logical_raw_bytes_reserved"]==18810440
         and pack["metadata_failures"]=={} and pack["event_tail_may_be_partial"] is False
         and pack["full_failure_ordinal"] is None
         and pack["partial_final_object_may_exist_after_IO_failure"] is False,
         "complete raw prefix and no metadata failure")
    parts={};need(len(pack["parts"])==7,"seven parts")
    for i,item in enumerate(pack["parts"]):
        name="DATA_%02d.bin"%i
        need(item["path"]==name and 0<=item["bytes"]<=4194304,"part identity and bound")
        raw=read_regular(science/name,4194304,private=True)
        need((len(raw),sha(raw))==(item["bytes"],item["sha256"]),"complete part bytes")
        parts[name]=raw
    need(sum(map(len,parts.values()))==18810440,"complete part total")
    item=next(x for x in e["private_inputs"] if x["name"]=="SEED_FIRST_ROUND_26.bin")
    seed=checked(dict(item,path=str(Path(e["private_input_root"])/item["name"])),4<<20,private=True)
    need(len(seed)==129224 and sha(seed)=="9860c4605d92e37e019dc6ca9142b685e4e166ac5fb9deca9011852c81ccc822",
         "original seed is a byte-state source")
    previous=seed[1560:109232];cursor=0;decoded=0;framed=0;last=None
    need(len(pack["objects"])==379,"all logical objects")
    for index,obj in enumerate(pack["objects"]):
        if index<378:
            ordinal=27+index//2;kind=1 if index%2==0 else 2
            name=("compact/native_inputs/%03d.wire.rec" if kind==1 else
                  "compact/native_outputs/%03d.bin.rec")%ordinal
            size=64+ns["sizes"](ordinal)[2 if kind==1 else 3]
        else:name,size="exact/all_slacks.signed3200le",5383600
        need(obj["path"]==name and obj["bytes"]==size and 1<=len(obj["segments"])<=3,
             "complete fixed-order object")
        pieces=[]
        for seg in obj["segments"]:
            part,offset=divmod(cursor,4194304);pname="DATA_%02d.bin"%part
            need(seg["artifact"]==pname and seg["offset"]==offset
                 and type(seg["bytes"]) is int and seg["bytes"]>0
                 and offset+seg["bytes"]<=len(parts[pname]),"contiguous complete segment")
            piece=parts[pname][offset:offset+seg["bytes"]];pieces.append(piece);cursor+=len(piece)
        raw=b"".join(pieces)
        need(len(raw)==size and sha(raw)==obj["sha256"],"all379 logical record SHA")
        if index<378:
            if kind==1:ns["unframe"](raw,1,ordinal);framed+=1
            else:
                last=ns["decode_output"](raw,ordinal,previous)
                previous=last[1560:109232];decoded+=1
    need(cursor==18810440 and framed==decoded==189 and type(last) is bytes and len(last)==129224,
         "complete output byte reconstruction")
    x,lam=last[384:1560],last[1560:109232]
    need(r["proposal"]["last_actual_output_sha256"]==sha(last)
         and r["proposal"]["point_x_sha256"]==sha(x)
         and r["proposal"]["lambda_sha256"]==sha(lam),"actual terminal output bound")
    post=read_regular(science/"POSTCHECK.json",524288,private=True)
    dest=work.parent/"reproduced_bytes";dest.mkdir(mode=0o700,exist_ok=False)
    final_pin=write(dest/"FINAL_215.bin",last,131072)
    x_pin=write(dest/"FINAL_X147.f64le",x,131072)
    same=(sha(last)==FINAL and sha(x)==POINT and sha(lam)==LAM and sha(post)==POST)
    report={"schema":"hepta.q147.cumulative8.reproduction.byte-comparison.v1",
        "new_execution_key":NEW,"historical_template_key":OLD,
        "old_execution_completed":True,"new_execution_is_duplicate_work":True,
        "old_raw_artifact_recovery_claimed":False,
        "all379_retained_logical_record_SHA_verified":True,"all189_full_output_SHA_verified":True,
        "input_frame_checks":framed,"output_byte_reconstructions":decoded,
        "input_full_wire_SHA_recomputed_by_this_comparator":False,
        "shared_decoder_posterior_native_model_calls_in_this_comparator":0,
        "retained_final_output":final_pin,"retained_final_x":x_pin,
        "new_final_output_sha256":sha(last),"new_point_x_sha256":sha(x),
        "new_lambda_sha256":sha(lam),"new_postcheck_sha256":sha(post),
        "old_final_output_sha256":FINAL,"old_point_x_sha256":POINT,
        "old_lambda_sha256":LAM,"old_postcheck_sha256":POST,
        "whole_final_output_same_as_original_observed_SHA":sha(last)==FINAL,
        "all_required_original_observed_byte_identities_match":same,
        "new_quality_or_NDU_admission":False,"numeric_reconstruction_from_scalars":False}
    pin=write(dest/"BYTE_COMPARISON.json",report,65536)
    return {"byte_identity_passed":same,"comparison":pin,
            "new_retained_final_output":final_pin,"new_retained_x":x_pin,
            "additional_recovery_file_bytes":len(last)+len(x)+pin["bytes"],
            "raw_provenance":"new authorized reproduction, not original artifacts"}

