"""Read immutable WSP30 H and endpoint expectations; never reconstruct a model."""
from fractions import Fraction as F
import gzip
import io
import numpy as np
from common import bound, canonical, parse, sha
import snapshot_io as snap
import certificate as cert
from semantics import terminal_label, time_metadata

def load(protocol, snapshot_path, baseline_path):
    content, observed, transport = snap.archive(snapshot_path, protocol)
    original = bound(baseline_path, protocol["baseline_gzip_sha256"])
    if len(original) != protocol["baseline_gzip_bytes"]:
        raise ValueError("mother gzip extent")
    baseline = parse(gzip.decompress(original))
    if sha(canonical(baseline).encode()) != protocol["baseline_canonical_sha256"]:
        raise ValueError("mother canonical identity")
    if (baseline["schema"] != "joint-policy-v1" or baseline["public_dimensions"] != 43
            or baseline["head_dimensions"] != [85,48,4]):
        raise ValueError("original head schema")
    w2 = np.asarray(baseline["network"]["w2"], dtype=np.float64)
    b2 = np.asarray(baseline["network"]["b2"], dtype=np.float64)
    if w2.shape != (4,48) or b2.shape != (4,) or not np.isfinite(w2).all() or not np.isfinite(b2).all():
        raise ValueError("original B extent or domain")
    parent = np.r_[w2[3], b2[3]].tolist()
    features, records = [], []
    law_rows = {law: [] for law in ("learned","independent")}
    by_world = []
    law_counts = {law: dict(strict=0,tie=0,excluded=0) for law in law_rows}
    materialized = 0
    for wi, expected in enumerate(protocol["world_identity"]):
        obs = parse(content["run/WORLD_"+str(wi)+".json"])
        n = expected["states"]
        if obs["world_id"] != expected["world_id"] or obs["states"] != n:
            raise ValueError("snapshot world order or extent")
        if obs["H"]["native_bytes_sha256"] != expected["snapshot_H_sha256"]:
            raise ValueError("separately fixed current H identity")
        if any(not v for k,v in obs["matches"].items() if k != "H"):
            raise ValueError("snapshot non-H source mismatch")
        with np.load(io.BytesIO(content["private/WORLD_"+str(wi)+".npz"]), allow_pickle=False) as z:
            if set(z.files) != snap.ARRAY_KEYS:
                raise ValueError("NPZ member set")
            H = snap.observed_array(z["H"],obs["H"],(n,49),"<f8")
            masks = snap.observed_array(z["masks"],obs["masks"],(n,6),"|b1")
            terminal = {law: snap.observed_array(z[law+"__terminal_rewards"],
                obs["graphs"][law]["terminal_rewards"],(n,6),"<f8") for law in law_rows}
            materialized += 4
        if not np.array_equal(H[:,-1].view(np.uint64),np.ones(n,dtype=np.float64).view(np.uint64)):
            raise ValueError("exact positive bias-one word")
        graph = parse(gzip.decompress(content["private/GRAPH_"+str(wi)+".json.gz"]))
        public, states, amap = graph["public"],graph["states"],graph["action_map"]
        if (graph["schema"] != "wsp30-private-world-graph-observations-v1"
                or graph["world_id"] != expected["world_id"] or public["id"] != expected["world_id"]
                or len(states) != n or len(amap) != n or set(graph["graphs"]) != set(law_rows)):
            raise ValueError("graph identity or population")
        if sha(canonical([canonical(x) for x in states]).encode()) != obs["state_order_observed_sha256"]:
            raise ValueError("original state order")
        if sha(canonical(amap).encode()) != obs["action_map_observed_sha256"]:
            raise ValueError("action-map identity")
        if amap != [np.flatnonzero(m).tolist() for m in masks]:
            raise ValueError("mask and graph action-map linkage")
        points = {law: graph["graphs"][law]["normalized_point_graph"] for law in law_rows}
        if any(len(point) != n for point in points.values()):
            raise ValueError("point graph state extent")
        counts = {law: dict(strict=0,tie=0,excluded=0) for law in law_rows}
        pairs = {str(a)+","+str(b):0 for a in (-1,0,1) for b in (-1,0,1)}
        for si,(state,mask,row,ids) in enumerate(zip(states,masks,H,amap,strict=True)):
            mask = mask.tolist()
            x = tuple(F(float(v)) for v in row)
            context = dict(public=public,state=state,mask=mask)
            context_sha = cert.digest(context)
            record = dict(global_state_index=len(records),world_index=wi,state_index=si,
                world_id=public["id"],state=state,mask=mask,context_sha256=context_sha,
                time=time_metadata(public,state),feature_binary64_le_hex=row.tobytes().hex(),
                feature_binary64_sha256=sha(row.tobytes()),
                feature_mathematical_sha256=cert.digest([str(v) for v in x]),labels={})
            for law in law_rows:
                entries = points[law][si]
                if len(entries) != len(ids):
                    raise ValueError("point graph action extent")
                rewards = {}
                for action in (0,4,5):
                    if not mask[action]:
                        continue
                    entry = entries[ids.index(action)]
                    lower,upper = F(entry["reward_lower"]),F(entry["reward_upper"])
                    if entry["edges"] or lower != upper or lower != F(float(terminal[law][si,action])):
                        raise ValueError("exact terminal reward linkage")
                    rewards[action] = lower
                label = terminal_label(mask,rewards)
                record["labels"][law] = label
                role = {"strict_terminal_direction":"strict","zero_gap_tie":"tie",
                    "excluded_submits_not_both_legal":"excluded"}[label["role"]]
                counts[law][role] += 1; law_counts[law][role] += 1
                if label["label"] is not None:
                    law_rows[law].append(dict(global_state_index=len(records),world_index=wi,
                        state_index=si,world_id=public["id"],law=law,label=label["label"],
                        context_sha256=context_sha,gap_exact=label["gap_exact"],
                        mask=mask,time=record["time"],
                        optimal_submit_set=label["optimal_submit_set"],
                        terminal_optimal_set=label["terminal_optimal_set"]))
            pair = ",".join(str(record["labels"][law]["label"] or 0) for law in ("learned","independent"))
            pairs[pair] += 1
            records.append(record); features.append(x)
        wanted = {law:dict(strict=n,tie=0,excluded=0) for law in law_rows}
        if counts != wanted or pairs != protocol["expected_label_pairs_by_world"][wi]:
            raise ValueError("completed WSP33 population differs")
        by_world.append(dict(world_id=public["id"],states=n,label_counts=counts,label_pairs=pairs))
    if len(features) != 1004 or materialized != 8:
        raise ValueError("fixed snapshot extent")
    parent_bytes = np.asarray(parent,dtype="<f8").tobytes()
    private = dict(schema="wsp35-private-frozen-snapshot-dataset-v1",
        public_worlds=[parse(gzip.decompress(content["private/GRAPH_"+str(i)+".json.gz"]))["public"]
            for i in range(2)],states=records,parent_b_binary64_le_hex=parent_bytes.hex(),
        strict_problem_rows=law_rows)
    population = dict(states=len(records),width=49,worlds=by_world,label_counts=law_counts,
        feature_binary64_sha256=sha(b"".join(bytes.fromhex(r["feature_binary64_le_hex"]) for r in records)),
        feature_mathematical_sha256=cert.digest([[str(v) for v in row] for row in features]),
        parent_B_binary64_sha256=sha(parent_bytes),
        label_record_sha256={law:cert.digest(rows) for law,rows in law_rows.items()},
        masks_and_all_states_retained=True,npz_arrays_materialized=materialized,
        original_model_forward_calls=0,original_prepare_calls=0,hidden_recomputations=0,
        snapshot_archive_sha256=protocol["snapshot"]["archive_sha256"],
        no_new_holdout=True,point_law_is_exact_stored_binary64_expectation=True)
    return features,law_rows,parent,private,population,original
