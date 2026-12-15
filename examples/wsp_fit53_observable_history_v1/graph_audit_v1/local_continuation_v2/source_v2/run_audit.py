"""One bounded, create-only audit of the original two retained GRAPH members."""
import os
import resource
import signal
import time
START = time.monotonic()
FINALIZING = False

def alarm(signum, frame):
    if FINALIZING:
        os._exit(124)
    raise TimeoutError("Frozen work deadline")
available = os.sched_getaffinity(0)
os.sched_setaffinity(0, {min(available)})
resource.setrlimit(resource.RLIMIT_AS, (536870912,536870912))
resource.setrlimit(resource.RLIMIT_CPU, (60,60))
resource.setrlimit(resource.RLIMIT_FSIZE, (8388608,8388608))
signal.signal(signal.SIGALRM, alarm)
signal.setitimer(signal.ITIMER_REAL, max(.001,55-(time.monotonic()-START)))

import argparse
from dataclasses import asdict
import hashlib
import io
import json
from pathlib import Path
import sys
import traceback
import zipfile
import zlib

HERE=Path(__file__).resolve().parent
os.chdir(HERE)
OUT_FIXED=Path("/workspace/scratch/51771058d29e/pending_sources/wsp_graph_local_continuation_v2/run_v2")
TOTAL_WRITTEN=0

def sha(data):return hashlib.sha256(data).hexdigest()
def identity(data):return {"bytes":len(data),"sha256":sha(data)}
def need(ok,message):
    if not ok:raise ValueError(message)
def jbytes(obj):
    return (json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
def write(path,obj):
    global TOTAL_WRITTEN
    data=jbytes(obj)
    need(TOTAL_WRITTEN+len(data)<=8388608,"Total output cap")
    with path.open("xb") as f:f.write(data)
    TOTAL_WRITTEN+=len(data)
    return identity(data)
def read_bounded(path,maximum):
    with path.open("rb") as f:data=f.read(maximum+1)
    need(len(data)<=maximum,"Read cap")
    return data
def no_duplicates(pairs):
    out={}
    for k,v in pairs:
        need(k not in out,"Duplicate JSON key")
        out[k]=v
    return out
def decode_json(data):
    return json.loads(data,object_pairs_hook=no_duplicates,
        parse_constant=lambda x:(_ for _ in ()).throw(ValueError("Nonfinite JSON constant")))
def decompress_once(data,limit):
    dec=zlib.decompressobj(16+zlib.MAX_WBITS)
    raw=dec.decompress(data,limit+1)
    need(len(raw)<=limit and dec.eof and not dec.unconsumed_tail and not dec.unused_data,
         "Bounded single gzip stream")
    return raw

def load_inputs(protocol,counters):
    path=Path(protocol["snapshot_archive"]["path"])
    counters["archive_read_started"]+=1
    raw=read_bounded(path,protocol["snapshot_archive"]["bytes"])
    need(identity(raw)=={k:protocol["snapshot_archive"][k] for k in ("bytes","sha256")},
         "Original ZIP identity")
    counters["archive_read_completed"]+=1
    selected={}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names=z.namelist()
        need(len(names)==len(set(names)),"Duplicate ZIP name")
        for name,expected in protocol["members"].items():
            info=z.getinfo(name)
            need(info.file_size==expected["bytes"] and not info.is_dir(),"Fixed member size")
            data=z.read(name)
            need(identity(data)==expected,"Fixed member identity")
            selected[name]=data
            counters["zip_members_read"]+=1
    manifest=decode_json(selected["private/SNAPSHOT_MANIFEST.json"])
    prior=decode_json(selected["run/RESULTS.json"])
    need(manifest["schema"]=="wsp30-private-platform-snapshot-v1"
         and manifest["successfully_completed"] is True
         and manifest["frozen_scientific_inputs_replaced"] is False
         and manifest["protocol_sha256"]==protocol["wsp30_protocol_sha256"]
         and manifest["baseline_canonical_sha256"]==protocol["baseline_canonical_sha256"]
         and manifest["world_ids"]==[w["world_id"] for w in protocol["worlds"]],"Old snapshot provenance")
    for name,expected in protocol["members"].items():
        if name.startswith("private/GRAPH_"):
            need(manifest["files"][name.removeprefix("private/")]==expected,"Old graph manifest binding")
    need(prior["schema"]=="wsp30-platform-identity-diagnostic-results-v1"
         and prior["status"]=="observations_complete" and prior["failure"] is None
         and prior["private_snapshot_manifest_sha256"]==sha(selected["private/SNAPSHOT_MANIFEST.json"])
         and prior["protocol_sha256"]==protocol["wsp30_protocol_sha256"]
         and prior["observations"]["total_states"]==1004,"Old completion provenance")
    for row,expected in zip(prior["observations"]["worlds"],protocol["worlds"],strict=True):
        need(row["world_id"]==expected["world_id"] and row["states"]==expected["states"]
             and row["state_order_observed_sha256"]==expected["state_order_sha256"]
             and row["action_map_observed_sha256"]==expected["action_map_sha256"]
             and all(v for k,v in row["matches"].items() if k!="H")
             and row["H"]["finite"] is True,"Old non-H state/action identity")
    return selected

def conduct(protocol,counters,public_dir,private_dir):
    from qualify_edge_cases import qualify
    from graph_core import audit_world, quotient_nodes, solve_boolean_game, public_counter, digest
    counters["tiny_qualification_started"]+=1
    tiny=qualify()
    counters["tiny_qualification_completed"]+=1
    write(public_dir/"TINY_QUALIFICATION.json",tiny)
    selected=load_inputs(protocol,counters)
    nodes=[];conflicts=[];worlds=[]
    for wi,expected in enumerate(protocol["worlds"]):
        counters["graph_gzip_decodes_started"]+=1
        raw=decompress_once(selected["private/GRAPH_"+str(wi)+".json.gz"],10000000)
        graph=decode_json(raw)
        counters["graph_gzip_decodes_completed"]+=1
        parsed,clashes,stats=audit_world(graph,expected,wi,counters)
        nodes.extend(parsed);conflicts.extend(clashes);worlds.append(stats)
        del raw,graph
    need(len(nodes)==1004 and len(conflicts)==73,"Fixed state/conflict totals")
    need(sum(x["continuation_legal"] for x in conflicts)==45,"Fixed 45 continuation conflicts")
    need(conflicts[0]["context_sha256"]==protocol["original_first_conflict"]["context_sha256"]
         and conflicts[0]["world_index"]==0 and conflicts[0]["state_index"]==20
         and conflicts[0]["labels"]=={"learned":1,"independent":-1},"Original first-conflict identity")
    counters["opposite_pairs_linked_to_shared_state"] = len(conflicts)
    write(private_dir/"ALL_73_CONFLICTS.json",{"schema":"all73-existing-context-witnesses-v1",
        "records":conflicts,"shared_table_semantics":True,"new_selection":False})
    private_nodes=[dict(world_index=n["original"][0],state_index=n["original"][1],
        observation_key=digest(n["view"]),view=n["view"],labels=n["labels"]) for n in nodes]
    write(private_dir/"ALL_1004_PROJECTIONS.json",{"schema":"all1004-observable-projections-v1",
        "rows":private_nodes,"H_read":False,"law_id_input":False})
    quotient_error=None
    try:
        merged,aliases=quotient_nodes(nodes)
    except ValueError as err:
        if str(err)!="UNRESOLVED_PROJECTION_QUOTIENT":raise
        quotient_error=str(err);merged=None;aliases=[]
    if merged is None:
        return dict(status="AUDIT_COMPLETE_PROJECTION_GAME_UNRESOLVED",worlds=worlds,
            projection_quotient_error=quotient_error,continuation_conflicts=45,
            continuation_status_counts={"UNRESOLVED_PROJECTION_QUOTIENT":45},
            immediate_73_obstruction_unchanged=True,deadline_no_continuation_conflicts=28)
    counters["boolean_backward_passes_started"]+=1
    solved=solve_boolean_game(merged)
    counters["boolean_backward_passes_completed"]+=1
    private_game=[]
    for key,node in merged.items():
        rec=solved[key]
        need(rec["max_steps"] is None or rec["max_steps"]<=6-node["tick"],"Deadline certificate")
        private_game.append(dict(observation_key=sha(key.encode()),tick=node["tick"],
            original=list(node["original"]),terminal=node["terminal"],labels=node["labels"],
            status=rec["status"],action=rec["action"],max_steps=rec["max_steps"],
            losing_children={str(a):sha(c.encode()) for a,c in rec["losing_children"].items()},
            arcs={str(a):dict(all_children=[sha(c.encode()) for c in arc["all"]],
                shared_positive_children=[sha(c.encode()) for c in arc["shared"]],
                edge_witness=arc["witness"]) for a,arc in node["arcs"].items()}))
    write(private_dir/"BOOLEAN_CERTIFICATE.json",dict(schema="observable-guarantee-three-state-certificate-v1",
        quotient_nodes=len(merged),consistent_projection_aliases=aliases,nodes=private_game,
        terminal_priority=True,continuation_priority=[1,2,3],STOP_excluded=True,
        original_point_value_DP_executed=False))
    statuses=[]
    key_by_original={n["original"]:n["key"] for n in nodes}
    for row in conflicts:
        rec=solved[key_by_original[(row["world_index"],row["state_index"])]]
        statuses.append(dict(world_index=row["world_index"],state_index=row["state_index"],
            continuation_legal=row["continuation_legal"],status=rec["status"],
            action=rec["action"],max_steps=rec["max_steps"]))
    write(private_dir/"ALL_73_GUARANTEE_STATUS.json",{"records":statuses,
        "scope":"Future common strict submit direction; original instantaneous labels unchanged"})
    return dict(status="AUDIT_COMPLETE",worlds=worlds,observational_quotient_nodes=len(merged),
        consistent_projection_alias_pairs=len(aliases),projection_quotient_error=None,
        all_states_status_counts=public_counter(solved.values()),
        continuation_conflicts=45,
        continuation_status_counts=public_counter([r for r in statuses if r["continuation_legal"]]),
        deadline_conflict_status_counts=public_counter([r for r in statuses if not r["continuation_legal"]]),
        immediate_73_obstruction_unchanged=True,deadline_no_continuation_conflicts=28)

def main():
    global FINALIZING
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--protocol",type=Path,required=True)
    p.add_argument("--protocol-sha256",required=True)
    p.add_argument("--output",type=Path,required=True)
    args=p.parse_args()
    os.umask(0o077)
    need(args.output==OUT_FIXED and args.output.is_absolute(),"Fixed create-only output")
    need(not Path(__file__).is_symlink() and not args.protocol.is_symlink()
         and HERE.is_dir(),"Regular source and protocol")
    pdata=read_bounded(args.protocol,65536)
    need(sha(pdata)==args.protocol_sha256,"Frozen protocol digest")
    protocol=decode_json(pdata)
    need(protocol["schema"]=="fit53-observable-graph-audit-frozen-v1","Frozen protocol schema")
    need(list(sys.version_info[:2])==[3,12],"Fixed Python major/minor")
    need(len(os.sched_getaffinity(0))==1,"One actual remote CPU")
    for name,expected in protocol["source_sha256"].items():
        path=HERE/name
        need(path.is_file() and not path.is_symlink() and path.parent==HERE,"Bound source file")
        need(sha(read_bounded(path,65536))==expected,"Frozen source digest")
    need(os.statvfs(HERE).f_bavail*os.statvfs(HERE).f_frsize>=268435456,"256MiB disk admission")
    args.output.mkdir(mode=0o700,parents=False,exist_ok=False)
    public_dir=args.output/"public";private_dir=args.output/"private"
    public_dir.mkdir(mode=0o700);private_dir.mkdir(mode=0o700)
    write(public_dir/"ATTEMPT_CLAIM.json",dict(schema="observable-graph-one-attempt-claim-v1",
        protocol_sha256=args.protocol_sha256,pid=os.getpid(),attempt=1,
        no_retry=True,scientific_work_started_at_claim=False,
        phase="before_tiny_qualification_and_retained_input",
        CPU_affinity=sorted(os.sched_getaffinity(0)),AS_bytes=resource.getrlimit(resource.RLIMIT_AS)[0],
        source_sha256=protocol["source_sha256"],python=sys.version,
        work_deadline_seconds=55,process_wall_deadline_seconds=60))
    counters=dict(tiny_qualification_started=0,tiny_qualification_completed=0,
        archive_read_started=0,archive_read_completed=0,zip_members_read=0,
        graph_gzip_decodes_started=0,graph_gzip_decodes_completed=0,
        state_projection_started=0,state_projection_completed=0,
        terminal_point_rewards_checked=0,law_labeled_edge_records_checked=0,
        unique_continuation_rows_checked=0,opposite_pairs_linked_to_shared_state=0,
        boolean_backward_passes_started=0,boolean_backward_passes_completed=0,
        checkpoint_loads=0,NPZ_decodes=0,model_calls=0,oracle_calls=0,new_expm=0,
        solver_calls=0,BP=0,parameter_writes=0,new_test_reads=0,original_value_DP=0)
    failure=None;result=None
    sys.path.insert(0,str(HERE))
    try:
        result=conduct(protocol,counters,public_dir,private_dir)
    except BaseException as error:
        failure={"type":type(error).__name__}
        write(private_dir/"FAILURE_TRACE.json",{"type":type(error).__name__,
            "traceback":traceback.format_exc(),"counters":counters})
    finally:
        FINALIZING=True
        signal.setitimer(signal.ITIMER_REAL,max(.001,60-(time.monotonic()-START)))
        body=dict(schema="fit53-observable-graph-actual-results-v1",protocol_sha256=args.protocol_sha256,
            status="FAILED_OR_UNRESOLVED_EXECUTION" if failure else result["status"],
            result=result,failure=failure,counters=counters,
            guarantee_scope="Observable policy reaches a common strict submit direction by tick6 under enlarged/shared-positive retained supports.",
            original_73_instantaneous_labels_repaired=False,
            original_value_DP_executed=False,Bayes_or_NDU_value_claim=False,
            expected_return_or_quality_improvement_claim=False,new_holdout=False,
            unknown_physical_law_support_certified=False,
            model_oracle_training_native_calls=0,
            elapsed_wall_seconds=time.monotonic()-START,output_bytes_before_result=TOTAL_WRITTEN)
        write(public_dir/"RESULTS.json",body)
        members={}
        for folder in (public_dir,private_dir):
            for path in sorted(folder.iterdir()):
                need(path.is_file() and not path.is_symlink(),"Output regular files")
                data=read_bounded(path,8388608)
                members[str(path.relative_to(args.output))]=identity(data)
        write(public_dir/"OUTPUT_MANIFEST.json",dict(schema="observable-graph-output-manifest-v1",
            files=members,complete_result_written=True,all_private_values_stay_private=True,
            claim_directory_create_only=True,file_create_exclusive=True,
            whole_file_atomic_write_claim=False,filesystem_crash_durability_claim=False))
    return 1 if failure else 0

if __name__=="__main__":
    raise SystemExit(main())
