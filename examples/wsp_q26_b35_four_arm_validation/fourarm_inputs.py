"""Load three sealed archives and attach the already-certified B vector."""
import gzip, io, zipfile
from fractions import Fraction as F
import numpy as np
from common import bound,canonical,parse,sha
import snapshot_io
from edit_words import beta_from_witness

def sealed_archive(path,spec):
    raw=bound(path,spec["sha256"])
    if len(raw)!=spec["bytes"]:raise ValueError("archive extent")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names=z.namelist()
        if len(names)!=len(set(names)) or set(names)!=set(spec["members"]):
            raise ValueError("archive exact member set")
        content={}
        for name in names:
            if z.getinfo(name).file_size>16000000:
                raise ValueError("sealed archive member extent")
            data=z.read(name);identity=dict(bytes=len(data),sha256=sha(data))
            if identity!=spec["members"][name]:raise ValueError("archive member identity")
            content[name]=data
    return content

def load(args,protocol,follow,ctx,progress):
    c30,observation,transport=snapshot_io.archive(args.snapshot,protocol)
    c32=sealed_archive(args.Q26_forward_archive,protocol["Q26_forward_archive"])
    c35=sealed_archive(args.B35_archive,protocol["B35_archive"])
    r32=parse(c32["evidence/run/RESULTS.json"])
    t32=parse(c32["evidence/HOST_TRANSPORT_RECEIPT.json"])
    f32=parse(c32["evidence/run/COMPLETE_FORWARD.json"])
    if (r32["protocol_sha256"]!=protocol["Q26"]["protocol_sha256"]
            or not r32["all_declared_gates_pass"]
            or r32["snapshot_archive_sha256"]!=protocol["snapshot"]["archive_sha256"]
            or not f32["all_execution_gates_pass"]
            or t32["scientific_process_return_code"]!=0
            or not t32["all_declared_scientific_gates_pass"]):
        raise ValueError("Q26 prior completion chain")
    r35=parse(c35["evidence/RESULTS.json"])
    if (r35["protocol_sha256"]!=protocol["B35"]["protocol_sha256"]
            or r35["status"]!="diagnosis_complete"
            or r35["independent_capacity"]["status"]!="strictly_affine_separable"
            or not r35["independent_capacity"]["positive_certificate"]["strict_positive"]):
        raise ValueError("B35 prior strict certificate")
    witness=parse(gzip.decompress(c35["private/WITNESS_independent.json.gz"]))
    beta=beta_from_witness(witness,protocol)
    records=witness["row_metadata"]
    if len(records)!=1004:raise ValueError("B35 retained row metadata")
    with np.load(io.BytesIO(c32["private/CANDIDATE_FORWARD.npz"]),allow_pickle=False) as z:
        if set(z.files)!={"world_state","scores","hidden_audit"}:raise ValueError("Q26 NPZ names")
        coords=z["world_state"];q_scores=z["scores"];q_H=z["hidden_audit"]
        progress["cached_arrays_materialized"]+=3
    if (coords.shape!=(1004,2) or coords.dtype.str!="<i8"
            or q_scores.shape!=(1004,6) or q_scores.dtype.str!="<f8"
            or q_H.shape!=(1004,49) or q_H.dtype.str!="<f8"
            or not np.isfinite(q_scores).all() or not np.isfinite(q_H).all()):
        raise ValueError("Q26 cache array domain")
    expected_coords=np.asarray([(wi,si) for wi,w in enumerate(protocol["world_identity"])
        for si in range(w["states"])],dtype="<i8")
    if not np.array_equal(coords,expected_coords):raise ValueError("Q26 cached coordinate order")
    schedules={x["public"]["id"]:x["public"] for x in parse(
        (args.research_root/"fresh_law_audit/FRESH_SCHEDULES.json").read_bytes())}
    worlds=[];offset=0
    for wi,expected in enumerate(protocol["world_identity"]):
        n=expected["states"];obs=parse(c30["run/WORLD_"+str(wi)+".json"])
        if (obs["world_id"]!=expected["world_id"] or obs["states"]!=n
                or obs["H"]["native_bytes_sha256"]!=expected["snapshot_H_sha256"]
                or any(not v for k,v in obs["matches"].items() if k!="H")):
            raise ValueError("WSP30 observed world binding")
        with np.load(io.BytesIO(c30["private/WORLD_"+str(wi)+".npz"]),allow_pickle=False) as z:
            if set(z.files)!=snapshot_io.ARRAY_KEYS:raise ValueError("WSP30 NPZ names")
            arr={name:z[name] for name in z.files}
            progress["cached_arrays_materialized"]+=len(arr)
        for name,shape,dtype in (("H",(n,49),"<f8"),("scores",(n,6),"<f8"),
                ("target",(n,),"<i8"),("baseline_actions",(n,),"<i8"),
                ("checked_actions",(n,),"<i8"),("masks",(n,6),"|b1")):
            snapshot_io.observed_array(arr[name],obs[name],shape,dtype)
        if not np.array_equal(arr["H"][:,-1].view(np.uint64),np.ones(n).view(np.uint64)):
            raise ValueError("fixed positive bias coordinate")
        graph=parse(gzip.decompress(c30["private/GRAPH_"+str(wi)+".json.gz"]))
        public,states,amap=graph["public"],graph["states"],graph["action_map"]
        if (graph["schema"]!="wsp30-private-world-graph-observations-v1"
                or graph["world_id"]!=expected["world_id"] or len(states)!=n or len(amap)!=n
                or canonical(public)!=canonical(schedules[expected["world_id"]])
                or canonical(states[0])!=canonical(ctx.initial(public))):
            raise ValueError("fixed public/state/root identity")
        if (sha(canonical([canonical(s) for s in states]).encode())!=obs["state_order_observed_sha256"]
                or sha(canonical(amap).encode())!=obs["action_map_observed_sha256"]
                or amap!=[np.flatnonzero(mask).tolist() for mask in arr["masks"]]):
            raise ValueError("state/mask/action-map order")
        if not all(ctx.legal(public,s)==mask.tolist() for s,mask in zip(states,arr["masks"],strict=True)):
            raise ValueError("source legality differs from fixed masks")
        raw={}
        for law in ("learned","independent"):
            o=obs["graphs"][law]
            posterior=snapshot_io.observed_array(arr[law+"__posterior"],o["posterior"],(n,),"<f8")
            terminal=snapshot_io.observed_array(arr[law+"__terminal_rewards"],o["terminal_rewards"],(n,6),"<f8")
            edges=[[[(float.fromhex(p),int(child),float.fromhex(fee)) for p,child,fee in row]
                    for row in item] for item in graph["graphs"][law]["raw_edges"]]
            raw[law]=dict(posterior=posterior,terminal_rewards=terminal,edges=edges)
            point,ids,_=follow.normalize_point_graph(raw[law],arr["masks"])
            if (ids!=amap or snapshot_io.point_record(point)!=graph["graphs"][law]["normalized_point_graph"]
                    or follow.graph_digest(point)!=expected["known_graph_sha256"][law]):
                raise ValueError("same frozen normalized point-law graph")
            progress["frozen_point_graph_normalization_checks"]+=1
        qs=np.ascontiguousarray(q_scores[offset:offset+n])
        hh=np.ascontiguousarray(q_H[offset:offset+n])
        if not np.array_equal(hh.view(np.uint64),arr["H"].view(np.uint64)):
            raise ValueError("Q26 cache H words differ")
        cf=f32["worlds"][wi]
        if (cf["world_id"]!=public["id"] or sha(qs.tobytes())!=cf["actual_score_sha256"]
                or sha(hh.tobytes())!=cf["hidden_audit_sha256"]):
            raise ValueError("Q26 score/H cache identity")
        aa=np.argmax(np.where(arr["masks"],arr["scores"],-np.inf),axis=1).astype("<i8")
        qa=np.argmax(np.where(arr["masks"],qs,-np.inf),axis=1).astype("<i8")
        if (not np.array_equal(aa,arr["baseline_actions"]) or not np.array_equal(aa,arr["checked_actions"])
                or not np.array_equal(qa,arr["target"])
                or sha(qa.tobytes())!=cf["actual_action_sha256"]
                or not np.array_equal(qs[:,[0,4,5]].view(np.uint64),arr["scores"][:,[0,4,5]].view(np.uint64))):
            raise ValueError("cached actions or unchanged Q26 terminal words")
        labels=[];exact_logits=[]
        for si,(state,mask) in enumerate(zip(states,arr["masks"],strict=True)):
            row=records[offset+si]
            gap=F(float(raw["independent"]["terminal_rewards"][si,5]))-F(float(raw["independent"]["terminal_rewards"][si,4]))
            if not mask[4] or not mask[5] or gap==0:raise ValueError("fixed strict submit population")
            label=1 if gap>0 else -1
            context=sha(canonical(dict(public=public,state=state,mask=mask.tolist())).encode())
            required=dict(global_state_index=offset+si,world_index=wi,state_index=si,
                world_id=public["id"],law="independent",label=label,context_sha256=context,gap_exact=str(gap))
            if any(row[k]!=v for k,v in required.items()) or row["mask"]!=mask.tolist():
                raise ValueError("B35 retained row-to-state linkage")
            labels.append(label)
            exact_logits.append(F(witness["returned_beta"]["margin_exact"][offset+si])*label)
        worlds.append(dict(public=public,states=states,action_map=amap,H=arr["H"],
            masks=arr["masks"],raw=raw,scores=dict(A=arr["scores"],Q26=qs),
            cached_actions=dict(A=aa,Q26=qa),independent_labels=labels,
            B35_exact_logit=exact_logits,previous_Q26_forward=cf,expected=expected))
        offset+=n
    if offset!=1004 or progress["cached_arrays_materialized"]!=23:
        raise ValueError("fixed cached array or state budget")
    return worlds,beta,c30,transport,dict(
        baseline_full_predict_cache="WSP30 original policy.predict scores",
        Q26_full_predict_cache="WSP32 original policy.predict scores",
        fixed_source_state_mask_profile_word_chain_required=True,
        baseline_or_Q26_predict_calls=0,states=offset,arrays_materialized=23,
        B35_retained_certificate_rows_linked=1004,
        snapshot_archive_sha256=protocol["snapshot"]["archive_sha256"],
        Q26_forward_archive_sha256=protocol["Q26_forward_archive"]["sha256"],
        B35_archive_sha256=protocol["B35_archive"]["sha256"])
