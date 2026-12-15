"""Read only the same retained arrays/graphs; no representation or world generation."""
from fractions import Fraction as F
import io
from pathlib import Path
import numpy as np
from common import Refusal, canonical, identity, parse, regular_bytes, sha
from input_snapshot import snapshot_members, gunzip, observed, normalized_digest
import finite_value as finite

NEEDED=("H","scores","target","baseline_actions","checked_actions","masks",
        "learned__terminal_rewards","independent__terminal_rewards")

def decoded_edges(record,n,counters):
    if not isinstance(record,list) or len(record)!=n:
        raise Refusal("raw edge state count")
    answer=[]
    for row in record:
        if not isinstance(row,list) or len(row)!=3:
            raise Refusal("three continuation edge rows")
        current=[]
        for edges in row:
            if not isinstance(edges,list):raise Refusal("raw edge list")
            outgoing=[]
            for edge in edges:
                if not isinstance(edge,list) or len(edge)!=3:
                    raise Refusal("raw edge triple")
                probability,child,fee=edge
                if not isinstance(probability,str) or not isinstance(fee,str) or type(child)is not int:
                    raise Refusal("stored raw-edge word schema")
                p,f=finite_word(probability),finite_word(fee)
                outgoing.append((p,child,f))
                counters["raw_edge_words_decoded"]+=1
                if counters["raw_edge_words_decoded"]>131072:raise Refusal("raw edge budget")
            current.append(outgoing)
        answer.append(current)
    return answer

def finite_word(word):
    value=float.fromhex(word)
    return finite_number(value)

def finite_number(value):
    # Avoid shadowing the pinned finite_value module.
    import math
    if not math.isfinite(value):raise Refusal("nonfinite stored graph word")
    return value

def normalized_record(world,law):
    rows=[]
    for i,ids in enumerate(world["action_map"]):
        row=[]
        for action in ids:
            if action in (0,4,5):
                reward=F(float(world["raw"][law]["terminal_rewards"][i,action]))
                row.append({"reward_lower":str(reward),"reward_upper":str(reward),"edges":[]})
            else:
                edges=finite.outgoing(world,law,i,action,"normalized")
                row.append({"reward_lower":"0","reward_upper":"0","edges":[
                    {"child":child,"lower":str(p),"upper":str(p),"fee":str(fee)}
                    for p,child,fee in edges]})
        rows.append(row)
    return rows

def load_worlds(path,phase1,counters,ledger):
    raw=regular_bytes(Path(path).absolute(),2*1024*1024,phase1["input"]["snapshot_archive"]["sha256"])
    counters["snapshot_whole_reads"]+=1
    members=snapshot_members(raw,phase1)
    counters["snapshot_archive_members_verified"]+=len(members)
    worlds=[];audits=[]
    for wi,spec in enumerate(phase1["input"]["worlds"]):
        meta=phase1["world_observations"][wi]
        if identity(members[meta["public_member"]])!={"bytes":meta["bytes"],"sha256":meta["sha256"]}:
            raise Refusal("retained public world identity")
        with np.load(io.BytesIO(members["private/WORLD_"+str(wi)+".npz"]),allow_pickle=False) as archive:
            if set(archive.files)!=set(meta["arrays"]) or len(archive.files)!=len(meta["arrays"]):
                raise Refusal("fixed complete NPZ member names")
            arrays={}
            for name in NEEDED:
                counters["snapshot_arrays_decode_started"]+=1
                arrays[name]=archive[name]
                observed(arrays[name],meta["arrays"][name])
                counters["snapshot_arrays_decode_completed"]+=1
        H,masks=arrays["H"],arrays["masks"]
        if sha(H.tobytes())!=spec["chosen_snapshot_H_sha256"] or (abs(H)>1).any():
            raise Refusal("fixed current H")
        if not np.array_equal(H[:,-1].view(np.uint64),np.ones(len(H),dtype=np.float64).view(np.uint64)):
            raise Refusal("bias coordinate")
        counters["graph_JSON_decodes_started"]+=1
        record=parse(gunzip(members["private/GRAPH_"+str(wi)+".json.gz"]))
        counters["graph_JSON_decodes_completed"]+=1
        if (record["schema"]!="wsp30-private-world-graph-observations-v1"
            or record["world_id"]!=spec["world_id"] or record["public"]["id"]!=spec["world_id"]):
            raise Refusal("world graph owner")
        states,action_map=record["states"],record["action_map"]
        if (len(states)!=spec["states"] or len(H)!=len(states)
            or sha(canonical([canonical(s).decode() for s in states]))!=meta["state_order_sha256"]
            or sha(canonical(states[0]))!=meta["root_sha256"]
            or sha(canonical(action_map))!=meta["action_map_sha256"]
            or action_map!=[np.flatnonzero(mask).tolist() for mask in masks]):
            raise Refusal("complete state order/root/mask")
        if (not np.array_equal(arrays["baseline_actions"],arrays["checked_actions"])
            or not np.array_equal(arrays["baseline_actions"],
                 np.argmax(np.where(masks,arrays["scores"],-np.inf),axis=1))):
            raise Refusal("retained baseline first-tie identity")
        counters["retained_baseline_action_checks"]+=len(states)
        if sha(arrays["target"].tobytes())!=spec["target_actions_sha256"]:
            raise Refusal("retained target policy")
        world={"world_id":spec["world_id"],"states":states,"action_map":action_map,"H":H,"masks":masks,
               "base_scores":arrays["scores"],"baseline_actions":arrays["baseline_actions"],
               "target":arrays["target"],"raw":{}}
        if set(record["graphs"])!={"learned","independent"}:
            raise Refusal("fixed two laws")
        checks={}
        for law in ("learned","independent"):
            graph=record["graphs"][law]
            world["raw"][law]={"terminal_rewards":arrays[law+"__terminal_rewards"],
                "edges":decoded_edges(graph["raw_edges"],len(states),counters)}
            checks[law]=finite.validate_graph(world,law)
            rebuilt=normalized_record(world,law)
            if rebuilt!=graph["normalized_point_graph"]:
                raise Refusal("raw words do not reproduce retained normalized graph")
            digest,_=normalized_digest(rebuilt,action_map)
            if digest!=spec["normalized_known_graph_sha256"][law]:
                raise Refusal("normalized graph digest")
            checks[law]["normalized_graph_sha256"]=digest
            counters["normalized_graph_identity_checks"]+=1
        worlds.append(world)
        audits.append({"world_id":spec["world_id"],"states":len(states),
            "H_sha256":sha(H.tobytes()),"target_sha256":sha(arrays["target"].tobytes()),
            "graphs":checks,"H_regenerated":False,"original_85_input_forward":False})
        ledger.emit("retained_world_bound",world=wi)
    if (counters["snapshot_arrays_decode_completed"]!=16
        or counters["retained_baseline_action_checks"]!=1004
        or counters["normalized_graph_identity_checks"]!=4):
        raise Refusal("fixed read count")
    return worlds,audits
