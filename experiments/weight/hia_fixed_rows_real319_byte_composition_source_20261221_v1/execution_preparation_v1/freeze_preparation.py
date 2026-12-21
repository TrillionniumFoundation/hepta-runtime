"""Preparation-only: exact file identities and AST syntax, no target imports.
This file never invokes a scientific decoder, reference, ELF or child.
"""
from pathlib import Path
import ast
import hashlib
import json
import os
import shlex
import stat

P=Path(__file__).resolve().parent
B=Path("/workspace/scratch/601614ff46a5/hia_v57_recovery")
R=Path("/tmp/wsp601614-fixed-rows-real319-recovery2-20261221-v1")
A=R/"all147_original"
I=R/"inverse18117_original"
Q=R/"row36_original"
H=B/"execution_v1"
KEY="wsp601614-hia-fixed-q147-rows-real319-saved-composition-20261221-v1"

def need(v,m):
    if not v:raise ValueError(m)
def enc(v):
    return (json.dumps(v,indent=2,sort_keys=True)+"\n").encode()
def readj(path):
    return json.loads(Path(path).read_bytes())
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def save(name,value):
    data=enc(value)
    with (P/name).open("xb") as f:f.write(data)
    (P/name).chmod(0o600)
    need((P/name).read_bytes()==data,"complete preparation readback")
    return {"bytes":len(data),"sha256":sha(data)}
def pin(path,role,private=True,json_file=False):
    path=Path(path);raw=path.read_bytes();s=path.lstat()
    need(path.is_absolute() and path.resolve()==path and stat.S_ISREG(s.st_mode)
         and s.st_nlink==1,"ordinary nonaliased pinned path")
    if private:
        need(s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600,"private input mode")
    v={"path":str(path),"resolved":str(path),"bytes":len(raw),"sha256":sha(raw),
       "role":role,"private":private,"metadata":{"uid":s.st_uid,"gid":s.st_gid,
         "mode":stat.S_IMODE(s.st_mode),"nlink":s.st_nlink}}
    if json_file:v["json"]=True
    return v
def same(raw,p):
    need(len(raw)==p["bytes"] and sha(raw)==p["sha256"],"original full byte identity")

def main():
    for f in P.glob("*.py"):
        f.chmod(0o600)
        ast.parse(f.read_bytes(),filename=str(f))
    old=readj(A/"preparation/PROTOCOL_FROZEN.json")
    original59={}
    for role,expected in old["inputs"].items():
        options=list((A/"preparation/inputs59").glob(role+"__*"))
        need(len(options)==1,"one already extracted original role")
        same(options[0].read_bytes(),expected)
        original59[role]=pin(options[0],"original59:"+role)
    need(len(original59)==59 and sum(x["bytes"] for x in original59.values())==3645400,
         "same entire original59 byte set")
    source=A/"actual/scientific"
    row_data={"geometry":pin(source/"GEOMETRY_DOMAINS.json","data:geometry"),
        "state_index":pin(source/"STATE_PAGE_INDEX.json","data:state_index"),
        "parent_q32":original59["family_base_q147_f32"],"hidden":original59["H48"],
        "forward50":original59["forward50"],"world":original59["world_gzip"]}
    row_data.update({"state_%02d"%i:pin(source/("STATE_%02d.bin"%i),"data:state_%02d"%i)
                     for i in range(10)})
    def g(root,names):
        return {name:pin(root/path,"prior:"+name,True,path.endswith(".json"))
                for name,path in names.items()}
    groups={
      "all147":g(A,{"result":"actual/scientific/RESULT.json",
          "process":"actual/PROCESS_RECEIPT.json","entry":"actual/entry/ENTRY_RECEIPT.json",
          "admission":"actual/scientific/ADMISSION.json","protocol":"preparation/PROTOCOL_FROZEN.json",
          "profile":"preparation/EXACT_SOFTWARE_PROFILE.json"}),
      "inverse18117":g(I,{"result":"actual/scientific/RESULT.json",
          "launch":"actual/LAUNCH_RESULT.json","completion":"actual/COMPLETION.json",
          "binding":"actual/scientific/INPUT_BINDING.json","protocol":"frozen/PROTOCOL_FROZEN.json",
          **{"part_%02d"%i:"actual/scientific/CALLS_%02d.bin"%i for i in range(5)}}),
      "project9093":g(H,{"result":"scientific/RESULT.json","launch":"LAUNCH_RESULT.json",
          "completion":"COMPLETION.json","binding":"scientific/BINDING.json",
          **{"part_%02d"%i:"scientific/FRAMES%02d.bin"%i for i in range(5)}}),
      "row36":g(Q,{"result":"actual/worker/RESULT.json","launch":"actual/LAUNCH_RESULT.json",
          "completion":"actual/COMPLETION.json",
          "protocol":"frozen_preparation/preparation/PROTOCOL_FROZEN.json"})}
    groups["project9093"]["protocol"]=pin(B/"execution_preparation_v1/PROTOCOL_FROZEN.json",
                                        "prior:project_protocol",True,True)
    elf=pin(Q/"actual/worker/fixed_rows.so","retained_row_ELF")
    need(elf["bytes"]==38432 and elf["sha256"]==
         "02ef2d7c2bb244361ff5d1ca060723ac2fe43a78d6cdd960c19e8c8dbea28739",
         "complete already-qualified ELF")
    pins={}
    def add(p):
        if p["resolved"] in pins:
            need(pins[p["resolved"]]["bytes"]==p["bytes"] and
                 pins[p["resolved"]]["sha256"]==p["sha256"],"one physical byte identity")
        else:pins[p["resolved"]]=p
    for p in original59.values():add(p)
    for p in row_data.values():add(p)
    for group in groups.values():
        for p in group.values():add(p)
    add(elf)
    for p in sorted(P.glob("*.py")):
        if p.name=="freeze_preparation.py":continue
        add(pin(p,"source"))
    historical=list(sorted((A/"preparation/source").glob("*.py")))
    need(len(historical)==old["source_files"],"all original executed source modules")
    for path in historical:
        expected=[v for v in old["sources"].values() if Path(v["path"]).name==path.name]
        need(len(expected)==1,"one original source declaration")
        same(path.read_bytes(),expected[0])
        add(pin(path,"historical_source"))
    row_protocol=readj(Q/"frozen_preparation/preparation/PROTOCOL_FROZEN.json")
    host={k:v for k,v in row_protocol["host"].items() if k!="linker"}
    platform=[]
    for name,path in host.items():
        now=pin(path,"host:"+name,False)
        prior=[v for v in row_protocol["inputs"] if v["resolved"]==path]
        need(len(prior)==1 and prior[0]["bytes"]==now["bytes"] and
             prior[0]["sha256"]==now["sha256"],"same qualified platform bytes")
        platform.append({"name":name,"prior":prior[0],"current":now})
        add(now)
    need(8 in os.sched_getaffinity(0),"approved unchanged CPU8 available")
    source_counts=None
    for node in ast.parse((P/"run_real319.py").read_bytes()).body:
        if isinstance(node,ast.Assign) and any(isinstance(x,ast.Name) and x.id=="COUNTS"
                                              for x in node.targets):
            source_counts=ast.literal_eval(node.value)
    need(source_counts is not None and all(v==0 for v in source_counts.values()),
         "literal zero initial source counters")
    expected_counts=dict(source_counts)
    for name in ("history_intents","history_returns","saved_decoder_intents","saved_decoder_returns",
                 "saved_join_intents","saved_join_returns","ELF_load_intents","ELF_load_returns",
                 "target_intents","target_returns","libc_handle_acquisitions"):
        expected_counts[name]=1
    limits={"INPUT_BYTE_CHECK_BEFORE.json":131072,"INPUT_BYTE_CHECK_AFTER.json":131072,
        "HOST_PROFILE_BEFORE.json":8192,"HOST_PROFILE_AFTER.json":8192,
        "PROVENANCE.json":16384,"SOURCE_STATE_INDEX.json":131072,"ADAPTER_COUNTS.json":4096,
        "fixed_rows.so":38432,"00.input.frame":974912,"00.expected.frame":974912,
        "00.actual.frame":974912,"JOIN_INVERSE18117.bin":2319040,
        "JOIN_PROJECTION9093.bin":1163968,"JOIN_RESULT.json":8192,
        "CALL_RESULTS.jsonl":16384,"EVENTS.jsonl":65536,
        "IMPORTED_SOURCE_CLOSURE.json":32768,"RESULT.json":65536,
        "PACK_MANIFEST.json":32768}
    need(len(limits)==19 and max(limits.values())<4<<20 and sum(limits.values())<=8<<20,
         "entire raw+metadata worst case, no compression assumption")
    execution=Path("/tmp/wsp601614-fixed-rows-real319-composition-execution-20261221-v1")
    claim=B/"fixed_rows_real319_composition_claim_v1"
    need(not execution.exists() and not claim.exists(),"new science has not dispatched")
    p={"schema":"hepta.fixed-rows.real319.saved-composition-protocol.v1","key":KEY,
       "preparation_root":str(P),"execution_root":str(execution),"worker_root":str(execution/"worker"),
       "claim_root":str(claim),"cpu":8,"host":host,"inputs":list(pins.values()),
       "evidence_groups":groups,"original59":original59,"row_data":row_data,"row_elf":elf,
       "source_call_caps":{"row_target":1,"inverse_target":0,"projection_target":0,
                           "reference":0,"compiler":0},
       "expected_counts":expected_counts,"worker_file_limits":limits,
       "worker_output_cap":8<<20,"terminal_reserve_bytes":131072,"entire_output_cap":16<<20,
       "first_four_commitments":[
         "563ac58c18ffc34e9f5914ec3ad02fa324622e734f8fb55efc266d69ed748a86",
         "9ddbf252b21a1d1268279c99503bfc33693d146a2885f702a83f73f9a30dd556",
         "f9f118b5931dd7f1e57854c8b02893d08b9fe9657cd6a95c60bc84fc6b67206f",
         "09ffb448197cd1eb9dd7fb709656f3c7fda5be78797baeb7322f1b2228dcb12a"],
       "fifth_commitment":"exact bytes of this frozen protocol",
       "resources":{"CPU_per_process":[45,46],"aggregate_parent_plus_wait4_CPU_seconds":45,
          "AS_per_process":1<<30,"child_FSIZE":4<<20,"parent_FSIZE":32<<20,
          "core":0,"child_alarm_seconds":55,"parent_watchdog_seconds":60,"outer_timeout_seconds":70,
          "required_output_free_bytes":64<<20,"required_claim_free_bytes":1<<20},
       "scope":{"new_target_states":319,"new_RN64_mul":45936,"new_RN64_add":46893,
          "new_reference_or_old_math":0,"old_inverse_byte_records":18117,
          "old_suffix_dependencies":17925,"old_H26_byte_frames":9093,
          "F32_bit_lifts":147,"product_D_word_encodings":8901,"bias_D_word_encodings":192,
          "all_constructor_expected_bytes_from_saved_STATE":True,
          "historical_evidence_composition_only":True,"midpoint_N_native":False,
          "global_aggregation_native":False,"whole_planner_native":False,
          "new_Actor_DP_training":0,"NDU_or_production_admission":False},
       "parent_scope":{"after_only_checker":"all complete frames/events/old logical record joins",
          "after_only_no_decoder_or_denominator_or_midpoint_reexecution":True,
          "source_template":"qualified fixed-row V2 normal parent; no intentional anomaly path"},
       "metadata_preparation_only":True}
    protocol_pin=save("PROTOCOL_FROZEN.json",p)
    argv=[host["timeout"],"--signal=KILL","70s",host["python"],"-I","-S","-B",
          str(P/"launch_once.py"),str(P/"PROTOCOL_FROZEN.json"),protocol_pin["sha256"],str(execution)]
    request={"schema":"hepta.local.unique-normal-request.v1","key":KEY,
        "protocol_sha256":protocol_pin["sha256"],"argv":argv,
        "tool":"exec_command","tool_request":{"cmd":shlex.join(argv),"workdir":"/",
        "shell":"/bin/bash","login":False,"yield_time_ms":1000,"max_output_tokens":3000},
        "requires_root_admission_before_dispatch":True,"scientific_dispatches_at_freeze":0}
    request_pin=save("REQUEST_FROZEN.json",request)
    receipt={"input_files":len(pins),"input_bytes":sum(v["bytes"] for v in pins.values()),
       "worker_declared_outputs":len(limits),"sum_all_worker_file_caps":sum(limits.values()),
       "protocol":protocol_pin,"request":request_pin,"platform":platform,
       "AST_only":True,"target_imports":0,"target_calls":0,"scientific_child_created":False,
       "new_execution_absent":True,"new_claim_absent":True,
       "raw_and_metadata_caps_do_not_depend_on_compression":True}
    save("STATIC_FREEZE_RECEIPT.json",receipt)
    print(json.dumps({k:v for k,v in receipt.items() if k!="platform"},sort_keys=True))

if __name__=="__main__":main()
