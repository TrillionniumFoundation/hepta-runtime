"""Postcompletion saved-byte inspection only; no target imports or calls."""
from pathlib import Path
import hashlib,json,os,stat,struct,time
ROOT=Path("/workspace/scratch/601614ff46a5/hia_v57_recovery")
PREP=ROOT/"execution_preparation_v1";EXEC=ROOT/"execution_v1"
OUT=ROOT/"actual_closeout_v1"
def sha(b):return hashlib.sha256(b).hexdigest()
def read(p):
    b=p.read_bytes();return b,{"path":str(p),"bytes":len(b),"sha256":sha(b)}
def load(p):return json.loads(p.read_bytes())
wall,cpu=time.monotonic_ns(),time.process_time_ns()
assert not OUT.exists();OUT.mkdir(mode=0o700)
protocol=load(PREP/"PROTOCOL_FROZEN.json")
result=load(EXEC/"scientific/RESULT.json")
launch=load(EXEC/"LAUNCH_RESULT.json")
completion=load(EXEC/"COMPLETION.json")
manifest=load(EXEC/"OUTPUT_MANIFEST.json")
assert result["passed"] is True and launch["passed"] is True and completion["passed"] is True
assert launch["unknown_execution_prefix"] is False and launch["ordinary_cleanup_signals"]==[]
assert launch["error"] is launch["collection_error"] is launch["budget_violation"] is None
assert launch["exit_code"]==launch["raw_wait_status"]==0
assert completion["actual_files"]==len(manifest["files"])==18
assert completion["actual_bytes"]==sum(x["bytes"] for x in manifest["files"].values())
rows=[]
for p in sorted(EXEC.rglob("*")):
    if not p.is_file():continue
    assert not p.is_symlink() and p.stat().st_nlink==1
    b,info=read(p);info["relative"]=str(p.relative_to(EXEC));rows.append(info)
    if info["relative"] in manifest["files"]:
        q=manifest["files"][info["relative"]];assert (len(b),sha(b))==(q["bytes"],q["sha256"])
assert len(rows)==21
for n,key in [("LAUNCH_RESULT.json","launch_result"),("OUTPUT_MANIFEST.json","output_manifest")]:
    b,_=read(EXEC/n);assert (len(b),sha(b))==(completion[key]["bytes"],completion[key]["sha256"])
b,claim=read(ROOT/"CLAIM_REAL9093.json")
assert (len(b),sha(b))==(launch["claim"]["bytes"],launch["claim"]["sha256"])
checked=[]
for p in protocol["all_input_pins"]:
    q=Path(p["resolved"]);b=q.read_bytes()
    assert len(b)==p["bytes"] and sha(b)==p["sha256"]
    checked.append({"path":p["resolved"],"bytes":len(b),"sha256":sha(b)})
catalog=(EXEC/"scientific/CATALOG.bin").read_bytes()
assert len(catalog)==872992
index=load(Path(protocol["data_pins"]["state_index"]["resolved"]))
state_pins={r["state"]:r["sha256"] for r in index["locations"]}
count=product=bias=0;controls={};max_n=max_d=0
for part,n in enumerate([2048,2048,2048,2048,901]):
    b=(EXEC/"scientific"/("FRAMES%02d.bin"%part)).read_bytes()
    assert len(b)==64+n*1648
    assert b[:64]==struct.pack("<8sIIII32s8x",b"H26PRT01",1,1648,part*2048,n,
                              bytes.fromhex(result["protocol_sha256"]))
    for j in range(n):
        frame=b[64+j*1648:64+(j+1)*1648]
        c=struct.unpack_from("<HHHBBIIHHI32s32s8x",catalog,64+count*96)
        state,coordinate,family,kind,control,lo,hi,nb,db,res,family_sha,wire_sha=c
        assert res==0 and 0<=family<95 and kind in (1,3)
        assert frame[:64]==struct.pack("<8sQHHBBHQ32s",b"H26R1471",count,state,coordinate,
                                       kind,control,0,0,bytes.fromhex(state_pins[state]))
        assert hashlib.sha256(frame[64:544]).digest()==wire_sha
        out=struct.unpack("<8Q",frame[544:608])
        expected=1 if (lo,hi)==(0xffffffff,0xffffffff) else (hi<<32)|lo
        assert out[:4]==(0x0031523632504648,1,1,expected)
        assert out[5:]==(nb,db,0) and out[4]<=0xfeffffff
        assert frame[608:1024]==frame[128:544] and len(frame[1024:])==624
        controls[str(control)]=controls.get(str(control),0)+1
        max_n=max(max_n,nb);max_d=max(max_d,db)
        product+=kind==1;bias+=kind==3;count+=1
assert (count,product,bias)==(9093,8901,192)
events=(EXEC/"scientific/EVENTS.bin").read_bytes()
assert len(events)==582080 and events[:32]==struct.pack("<8sIIQQ",b"H26EVR01",1,32,0,0)
tags={}
for j in range(18189):
    tag,res,o,st,coord,w,cpu_t=struct.unpack_from("<HHIIIQQ",events,32+32*j)
    tags[str(tag)]=tags.get(str(tag),0)+1
    if j<3:assert (tag,res,o,st,coord)==((5,1,2)[j],0,0xffffffff,0xffffffff,0xffffffff)
    else:
        k,phase=divmod(j-3,2);meta=struct.unpack_from("<HH",catalog,64+k*96)
        assert (tag,res,o,st,coord)==((3,4)[phase],0,k,*meta)
control=Path("/workspace/scratch/601614ff46a5/root_wsp_v57_recovery")
tool=load(control/"HIA_REAL9093_EXECUTE_TOOL_ORIGINAL.json")
request=load(PREP/"REQUEST_FROZEN.json")
assert tool["request"]==request["tool_request"] and tool["terminal"]["exit_code"]==0
terminal=json.loads(tool["terminal"]["output"])
b,_=read(EXEC/"COMPLETION.json")
assert terminal["passed"] is True and terminal["root"]==str(EXEC)
assert (len(b),sha(b))==(terminal["completion"]["bytes"],terminal["completion"]["sha256"])
review={"schema":"hia26-real147-postcompletion-byte-review-v1","passed":True,
 "execution_files":rows,"execution_files_count":len(rows),
 "execution_files_bytes":sum(x["bytes"] for x in rows),"claim":claim,
 "all82_inputs_still_exact":True,"input_files":len(checked),
 "input_bytes":sum(x["bytes"] for x in checked),
 "actual_complete_frames":count,"actual_product_cuts":product,"actual_bias_cuts":bias,
 "actual_controls":controls,"stored_max_numerator_bits":max_n,"stored_max_denominator_bits":max_d,
 "actual_complete_events":18189,"event_tags":tags,
 "all_actual_inputs_match_saved_catalog_hashes":True,
 "all_actual_outputs_match_saved_catalog_intervals":True,
 "all_actual_workspace_N_D_copy_bytes_match":True,
 "scratch_words_retained_but_no_extra_bigint_reference":True,
 "original_root_request_and_terminal_exact":True,
 "new_model_inverse_projection_reference_native_calls":0,
 "this_separate_saved_byte_review_CPU_ns":time.process_time_ns()-cpu,
 "this_separate_saved_byte_review_wall_ns":time.monotonic_ns()-wall}
p=OUT/"SAVED_ACTUAL_BYTE_REVIEW.json";p.write_text(json.dumps(review,indent=2)+"\n");os.chmod(p,0o600)
print(json.dumps({"review":str(p),"bytes":p.stat().st_size,"sha256":sha(p.read_bytes()),
 "files":len(rows),"raw_execution_bytes":review["execution_files_bytes"],
 "frames":count,"max_bits":[max_n,max_d],"controls":controls,"new_calls":0}))

