"""Independent after-only byte review; stdlib only, no target or numerical import."""
from pathlib import Path
import hashlib,json,struct,time
P=Path("/tmp/wsp601614-fixed-rows-real319-composition-preparation-20261221-v3")
E=Path("/tmp/wsp601614-fixed-rows-real319-composition-execution-20261221-v3")
W=E/"worker"
O=Path("/tmp/wsp601614-real319-v3-actual-retention-20261221-v1")
def sha(b): return hashlib.sha256(b).hexdigest()
def getj(path): return json.loads(Path(path).read_bytes())
def pin(b): return {"bytes":len(b),"sha256":sha(b)}
def main():
    start=time.process_time_ns()
    p=getj(P/"PROTOCOL_FROZEN.json")
    raw={str(f.relative_to(E)):f.read_bytes() for f in sorted(E.rglob("*")) if f.is_file()}
    assert len(raw)==29
    manifest=getj(E/"ACTUAL_FILE_MANIFEST.json")
    assert manifest["count"]==len(manifest["files"])==26 and manifest["complete_readback"] is True
    assert manifest["numerical_calls"]==0
    for x in manifest["files"]: assert pin(raw[x["path"]])=={k:x[k] for k in ("bytes","sha256")}
    assert manifest["bytes"]==sum(x["bytes"] for x in manifest["files"])
    assert set(raw)-{x["path"] for x in manifest["files"]}=={"ACTUAL_FILE_MANIFEST.json","LAUNCH_RESULT.json","COMPLETION.json"}
    result=json.loads(raw["worker/RESULT.json"])
    launch=json.loads(raw["LAUNCH_RESULT.json"])
    completion=json.loads(raw["COMPLETION.json"])
    assert result["passed"] is launch["passed"] is completion["passed"] is True
    assert launch["child_returncode"]==0 and launch["unknown_execution_prefix"] is False
    assert launch["full_collection"] is True and launch["cleanup_actions"]==[]
    assert completion["launch_result"]==pin(raw["LAUNCH_RESULT.json"])
    assert completion["actual_files_manifest"]==pin(raw["ACTUAL_FILE_MANIFEST.json"])
    assert result["counts"]==launch["worker_counters"]==p["expected_counts"]
    assert result["pending"] is launch["worker_pending"] is None
    assert result["protocol_sha256"]==launch["protocol_sha256"]==sha((P/"PROTOCOL_FROZEN.json").read_bytes())
    assert result["fenv_counts"]=={"fegetenv_intents":6,"fegetenv_returns":6,"fesetenv_intents":2,"fesetenv_returns":2}
    assert result["buffer_counts"]=={"allocations":3,"readonly_intents":2,"readonly_returns":2,"closed":3,"close_errors":[]}
    pack=json.loads(raw["worker/PACK_MANIFEST.json"])
    assert set(pack["objects"])==set(p["worker_file_limits"])-{"PACK_MANIFEST.json"}
    assert pack["event_rows"]==12 and pack["poisoned"]==[] and pack["result_passed"] is True
    for name,x in pack["objects"].items(): assert pin(raw["worker/"+name])==x
    assert pack["total_actual_written"]==sum(x["bytes"] for x in pack["objects"].values())
    before=result["evidence_before_terminal"]
    assert before["event_rows"]==12 and before["poisoned"]==[]
    for name,x in before["objects"].items(): assert pin(raw["worker/"+name])==x
    assert before["total_actual_written"]==sum(x["bytes"] for x in before["objects"].values())
    events=[json.loads(x) for x in raw["worker/EVENTS.jsonl"].splitlines()]
    phases=("all_inputs_checked","before_history_binding","history_bound","before_saved_row_decode",
      "saved_row_decode_returned","before_ELF_load","ELF_load_returned","before_target","after_target",
      "before_saved_native_join","saved_native_join_returned","worker_complete")
    assert [x["event_ordinal"] for x in events]==list(range(12))
    assert tuple(x["phase"] for x in events)==phases
    assert events[7]["next_target_intent"]==events[8]["target_returns"]==1 and events[8]["passed"] is True
    calls=[json.loads(x) for x in raw["worker/CALL_RESULTS.jsonl"].splitlines()]
    assert len(calls)==1
    c=calls[0]
    assert c["return_u64"]==c["high32"]==c["expected_return"]==c["ordinal"]==0
    assert c["passed"] is c["whole_three_mappings_equal"] is True
    assert c["mxcsr_before"]==c["mxcsr_after"]==0x1f80
    assert c["mxcsr_original"]==c["mxcsr_restored"]==0x1fa0
    for k in ("before","after","original","restored"):
        b=bytes.fromhex(c["fenv_"+k+"_hex"])
        assert len(b)==32 and struct.unpack_from("<I",b,28)[0]==c["mxcsr_"+k]
    a=raw["worker/00.actual.frame"];x=raw["worker/00.expected.frame"];i=raw["worker/00.input.frame"]
    assert a==x and len(a)==len(i)==974912
    for name,b in (("actual",a),("expected",x),("input",i)): assert c[name+"_frame"]==pin(b)
    sizes=(135168,4096,835584);lengths=(134136,256,832016)
    assert struct.unpack_from("<8Q",i)==(0x3146525746494148,0,*lengths,*sizes)
    maps_a=[];maps_i=[];off=64
    for size,length in zip(sizes,lengths):
        aa=a[off:off+size];ii=i[off:off+size]
        assert aa[:32]==ii[:32]==bytes([0xcc])*32
        assert aa[32+length:]==ii[32+length:]==bytes([0xcc])*(size-32-length)
        maps_a.append(aa);maps_i.append(ii);off+=size
    assert maps_a[:2]==maps_i[:2]
    assert maps_i[2][32:32+832016]==bytes([0xa5])*832016
    output=maps_a[2][32:32+832016]
    assert struct.unpack_from("<8Q",output)==(0x3154554f57524648,1,319,2608,64,0,319,1)
    assert raw["worker/INPUT_BYTE_CHECK_BEFORE.json"]==raw["worker/INPUT_BYTE_CHECK_AFTER.json"]
    inputs=json.loads(raw["worker/INPUT_BYTE_CHECK_BEFORE.json"])
    expected={q["resolved"]:{k:q[k] for k in ("role","bytes","sha256")} for q in p["inputs"]}
    assert len(inputs)==len(expected)==167
    assert {q["path"]:{k:q[k] for k in ("role","bytes","sha256")} for q in inputs}==expected
    closure=json.loads(raw["worker/IMPORTED_SOURCE_CLOSURE.json"])
    for q in closure:
        assert q["path"] in expected and q["sha256"]==expected[q["path"]]["sha256"]
        assert sha(Path(q["path"]).read_bytes())==q["sha256"]
    assert pin(raw["worker/fixed_rows.so"])=={"bytes":38432,"sha256":p["row_elf"]["sha256"]}
    # Every retained old record is compared as complete bytes. No numerical payload is evaluated.
    old_pins=[]
    def prior(group,name):
        q=p["evidence_groups"][group][name];b=Path(q["path"]).read_bytes()
        assert pin(b)=={k:q[k] for k in ("bytes","sha256")}
        old_pins.append({"group":group,"name":name,**pin(b)})
        return b
    inv=raw["worker/JOIN_INVERSE18117.bin"]
    pro=raw["worker/JOIN_PROJECTION9093.bin"]
    assert len(inv)==2319040 and len(pro)==1163968
    index=json.loads(raw["worker/SOURCE_STATE_INDEX.json"])
    assert len(index)==319
    def rowword(s,row,offset):
        assert 0<=s<319 and 0<=row<3
        return struct.unpack_from("<Q",output,64+s*2608+64+row*848+offset)[0]
    n=0;ph=[0,0,0];dependency=0;suffix={}
    for part in range(5):
        b=prior("inverse18117","part_%02d"%part);count=min(4095,18117-part*4095)
        assert len(b)==64+count*1024
        for j in range(count):
            old=b[64+j*1024:64+(j+1)*1024]
            q=struct.unpack_from("<8Q32s32s",inv,64+n*128)
            ordinal,s,row,phase,feature,t,cc,returned,state_sha,old_sha=q
            hdr=struct.unpack_from("<8s11Q",old)
            assert hdr[:2]==(b"I64CMP01",1) and hdr[2:10]==q[:8]
            assert hdr[10:]==(0,12352) and ordinal==n and old_sha==hashlib.sha256(old).digest()
            assert state_sha.hex()==index[s]["sha256"]
            assert struct.unpack_from("<4Q",old,128)==(0x0031523436414948,1,1,returned)
            if phase==0:
                assert feature==48 and t==rowword(s,row,40) and cc==rowword(s,row,840)
                suffix[(s,row,47)]=returned
            else:
                assert suffix[(s,row,feature)]==t
                dependency+=1
                if phase==1:
                    assert 1<=feature<=47 and cc==rowword(s,row,64+feature*8)
                    suffix[(s,row,feature-1)]=returned
                else:
                    assert phase==2 and 0<=feature<48 and cc==rowword(s,row,448+feature*8)
            ph[phase]+=1;n+=1
    assert n==18117 and ph==[192,9024,8901] and dependency==17925 and len(suffix)==9216
    row_data_pins=[]
    def rowdata(name):
        q=p["row_data"][name];b=Path(q["path"]).read_bytes()
        assert pin(b)=={k:q[k] for k in ("bytes","sha256")}
        row_data_pins.append({"name":name,**pin(b)})
        return b
    geometry=json.loads(rowdata("geometry"))
    active={f["coordinate"]:i for i,f in enumerate(f for f in geometry["families"] if f["original_rank_interval"] is not None)}
    assert tuple(active)==tuple(c for c in range(98) if c not in (25,29,78))
    pages=[rowdata("state_%02d"%i) for i in range(10)]
    n=0;kinds={1:0,3:0}
    for part in range(5):
        b=prior("project9093","part_%02d"%part);count=min(2048,9093-part*2048)
        assert len(b)==64+count*1648
        for j in range(count):
            old=b[64+j*1648:64+(j+1)*1648]
            q=struct.unpack_from("<8Q32s32s",pro,64+n*128)
            ordinal,s,coord,kind,control,packed,lo,hi,fr_sha,old_sha=q
            assert ordinal==n and kind in (1,3) and old_sha==hashlib.sha256(old).digest()
            assert old[:64]==struct.pack("<8sQHHBBHQ32s",b"H26R1471",n,s,coord,kind,control,0,0,bytes.fromhex(index[s]["sha256"]))
            assert struct.unpack_from("<8Q",old,64)==(0x0031563632504648,1,480,26,control,lo,hi,0)
            assert struct.unpack_from("<4Q",old,544)==(0x0031523632504648,1,1,packed)
            page,within=divmod(s,32)
            offset=64+within*28416+4096+active[coord]*256
            family=pages[page][offset:offset+256]
            assert fr_sha==hashlib.sha256(family).digest() and old[128:336]==family[44:247]+bytes(5)
            row,feature=divmod(coord,49)
            assert struct.unpack_from("<Q",family,28)[0]==rowword(s,row,448+feature*8)
            if kind==3: assert struct.unpack_from("<Q",family,36)[0]==rowword(s,row,40)
            kinds[kind]+=1;n+=1
    assert n==9093 and kinds=={1:8901,3:192}
    report={"passed":True,"scope":"after-only full raw identity, mapping equality, retained old-record joins and metadata; no target/math import",
       "actual_file_count":len(raw),"actual_bytes":sum(map(len,raw.values())),
       "manifest_payload_files":26,"worker_files":len(p["worker_file_limits"]),"full_actual_equals_expected":True,
       "frames_bytes":974912*3,"frame_sha256":sha(a),
       "complete_old_inverse_records_hashed":18117,"actual_saved_suffix_dependencies":dependency,
       "complete_old_projection_records_hashed":9093,"old_raw_parts":old_pins,"original_family_row_data":row_data_pins,
       "observed_events":12,"observed_target_return_records":1,"fenv_counts":result["fenv_counts"],
       "buffer_counts":result["buffer_counts"],"before_after_input_records":167,
       "new_target_calls_during_review":0,"new_decoder_reference_inverse_projection_math_calls":0,
       "actual_result":pin(raw["worker/RESULT.json"]),"actual_launch":pin(raw["LAUNCH_RESULT.json"]),
       "all_files":[{"path":k,**pin(v)} for k,v in sorted(raw.items())],
       "review_cpu_ns":time.process_time_ns()-start}
    data=(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()
    with (O/"INDEPENDENT_ACTUAL_BYTE_REVIEW.json").open("xb") as f:f.write(data)
    print(json.dumps({"review_bytes":len(data),"review_sha256":sha(data),"actual_files":len(raw),
       "actual_bytes":report["actual_bytes"],"old_inverse":18117,"old_projection":9093,"review_cpu_ns":report["review_cpu_ns"],"passed":True}))
if __name__=="__main__":main()
