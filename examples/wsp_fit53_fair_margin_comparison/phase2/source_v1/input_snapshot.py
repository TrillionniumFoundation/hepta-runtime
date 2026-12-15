"""Read the retained WSP30 snapshot once; no model imports, representation, or DP."""
from fractions import Fraction as F
import gzip
import io
import zipfile
import numpy as np
from common import Refusal, canonical, cpu_guard, identity, parse, sha
from exact import finite, pack_words, first_tie_pass
from packet import assemble

ARRAY_KEYS = {"H", "scores", "target", "baseline_actions", "checked_actions", "masks",
              "learned__posterior", "learned__terminal_rewards",
              "independent__posterior", "independent__terminal_rewards"}

def gunzip(raw, maximum=16*1024*1024):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
        body = f.read(maximum+1)
    if len(body) > maximum:
        raise Refusal("gzip expanded extent")
    return body

def head(model):
    network = model["network"]
    w, bias = network["w2"], network["b2"]
    if not isinstance(w, list) or len(w) != 4 or not isinstance(bias, list) or len(bias) != 4:
        raise Refusal("parent head shape")
    if any(not isinstance(row, list) or len(row) != 48 for row in w):
        raise Refusal("parent head width")
    return [[finite(x) for x in row] + [finite(bias[i])] for i, row in enumerate(w)]

def snapshot_members(raw, protocol):
    expected = set(protocol["snapshot_public_members"]) | {
        "private/"+name for name in protocol["snapshot_private_members"]}
    archive = protocol["input"]["snapshot_archive"]
    if identity(raw) != {"bytes": archive["bytes"], "sha256": archive["sha256"]}:
        raise Refusal("retained whole snapshot identity")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names = z.namelist()
        if len(names) != len(set(names)) or set(names) != expected:
            raise Refusal("snapshot exact member set")
        if any(info.is_dir() or info.file_size > 2_000_000 for info in z.infolist()):
            raise Refusal("snapshot member extent")
        members = {name:z.read(name) for name in names}
    result, complete = parse(members["run/RESULTS.json"]), parse(members["run/COMPLETE.json"])
    if (result["status"] != "observations_complete" or result["failure"] is not None
        or result["protocol_sha256"] != protocol["snapshot_protocol_sha256"]
        or complete != {"status":"observations_complete","results_sha256":sha(members["run/RESULTS.json"])}):
        raise Refusal("snapshot completion chain")
    manifest = parse(members["run/MANIFEST.json"])["files"]
    expected_public = {n.removeprefix("run/") for n in protocol["snapshot_public_members"] if n.startswith("run/")}
    if set(manifest) != expected_public - {"MANIFEST.json","COMPLETE.json"}:
        raise Refusal("snapshot public manifest set")
    for name, declared in manifest.items():
        if identity(members["run/"+name]) != declared:
            raise Refusal("snapshot public manifest identity")
    pm = parse(members["private/SNAPSHOT_MANIFEST.json"])
    if (not pm["successfully_completed"] or pm["frozen_scientific_inputs_replaced"]
        or pm["baseline_canonical_sha256"] != protocol["input"]["parent"]["canonical_sha256"]
        or pm["world_ids"] != [w["world_id"] for w in protocol["input"]["worlds"]]
        or pm["protocol_sha256"] != protocol["snapshot_protocol_sha256"]):
        raise Refusal("snapshot private ownership")
    if set(pm["files"]) != set(protocol["snapshot_private_members"]) - {"SNAPSHOT_MANIFEST.json"}:
        raise Refusal("snapshot private manifest set")
    for name, declared in pm["files"].items():
        if identity(members["private/"+name]) != declared:
            raise Refusal("snapshot private member identity")
    if (result["private_snapshot_manifest_sha256"] != sha(members["private/SNAPSHOT_MANIFEST.json"])
        or result["numeric_profile_sha256"] != sha(members["run/NUMERIC_PROFILE.json"])):
        raise Refusal("snapshot result links")
    transport = parse(members["HOST_TRANSPORT_RECEIPT.json"])
    if (not transport["diagnostic_completed"] or transport["child_return_code"] != 0
        or transport["protocol_sha256"] != protocol["snapshot_protocol_sha256"]
        or set(transport["private_result_manifest"]) != set(protocol["snapshot_private_members"])):
        raise Refusal("snapshot transport chain")
    for name, declared in transport["private_result_manifest"].items():
        if identity(members["private/"+name]) != declared:
            raise Refusal("snapshot transport member identity")
    return members

def observed(array, expected):
    if (array.dtype.hasobject or list(array.shape) != expected["shape"]
        or array.dtype.str != expected["dtype"] or not array.flags.c_contiguous
        or list(array.strides) != expected["strides"] or not np.isfinite(array).all()
        or sha(array.tobytes()) != expected["native_bytes_sha256"]
        or float(np.max(abs(array))) != expected["maximum_absolute"]):
        raise Refusal("observed array identity")
    array.flags.writeable = False

def normalized_digest(graph, action_map):
    if len(graph) != len(action_map):
        raise Refusal("point graph state extent")
    compact, edges_seen = [], 0
    for actions, ids in zip(graph, action_map, strict=True):
        if len(actions) != len(ids):
            raise Refusal("point graph action extent")
        row = []
        for action in actions:
            if set(action) != {"reward_lower","reward_upper","edges"}:
                raise Refusal("point graph action schema")
            if F(action["reward_lower"]) != F(action["reward_upper"]):
                raise Refusal("point law interval is not a point")
            outgoing, mass = [], F(0)
            for edge in action["edges"]:
                if set(edge) != {"child","lower","upper","fee"}:
                    raise Refusal("point graph edge schema")
                child = edge["child"]
                if type(child) is not int or not 0 <= child < len(graph):
                    raise Refusal("point graph child index")
                prob = F(edge["lower"])
                if prob != F(edge["upper"]) or not 0 <= prob <= 1:
                    raise Refusal("point graph probability")
                mass += prob; edges_seen += 1
                if edges_seen > 131072:
                    raise Refusal("point graph edge extent")
                outgoing.append([child, str(prob), str(prob), str(F(edge["fee"]))])
            if outgoing and mass != 1:
                raise Refusal("normalized point graph mass")
            row.append([str(F(action["reward_lower"])), str(F(action["reward_upper"])), outgoing])
        compact.append(row)
    return sha(canonical(compact)), edges_seen

def prepare(snapshot_raw, parent_gzip, protocol, source_seal_sha256, protocol_sha256,
            counters, ledger, cpu_start):
    members = snapshot_members(snapshot_raw, protocol)
    if sha(parent_gzip) != protocol["input"]["parent"]["gzip_sha256"]:
        raise Refusal("original parent gzip")
    original = gunzip(parent_gzip)
    counters["original_parent_JSON_decodes"] += 1
    model = parse(original)
    parent = canonical(model)
    if sha(parent) != protocol["input"]["parent"]["canonical_sha256"]:
        raise Refusal("original parent canonical")
    theta = head(model)
    rows, rhs, metas = [], [], []
    fixed_failures, total_edges = [], 0
    world_audits = []
    for wi, spec in enumerate(protocol["input"]["worlds"]):
        cpu_guard(cpu_start, 60)
        binding = protocol["world_observations"][wi]
        obraw = members[binding["public_member"]]
        if identity(obraw) != {"bytes":binding["bytes"],"sha256":binding["sha256"]}:
            raise Refusal("frozen public observation identity")
        obs = parse(obraw)
        if obs["world_id"] != spec["world_id"] or obs["states"] != spec["states"]:
            raise Refusal("world identity")
        if any(value is not True for key, value in obs["matches"].items() if key != "H"):
            raise Refusal("snapshot non-H matches")
        with np.load(io.BytesIO(members["private/WORLD_"+str(wi)+".npz"]), allow_pickle=False) as z:
            if set(z.files) != ARRAY_KEYS or len(z.files) != len(ARRAY_KEYS):
                raise Refusal("snapshot NPZ keys")
            arrays = {}
            for name in sorted(ARRAY_KEYS):
                arrays[name] = z[name]; counters["snapshot_arrays_decoded"] += 1
                observed(arrays[name], binding["arrays"][name])
        H, scores, masks, target = (arrays[name] for name in ("H","scores","masks","target"))
        if ((abs(H) > 1).any() or
            not np.array_equal(H[:,-1].view(np.uint64), np.ones(len(H), dtype=np.float64).view(np.uint64))):
            raise Refusal("tanh/bias coefficient bound")
        if sha(H.tobytes()) != spec["chosen_snapshot_H_sha256"]:
            raise Refusal("current H must not be replaced by original Q26 H")
        graph_record = parse(gunzip(members["private/GRAPH_"+str(wi)+".json.gz"]))
        if (graph_record["schema"] != "wsp30-private-world-graph-observations-v1"
            or graph_record["world_id"] != spec["world_id"]
            or graph_record["public"]["id"] != spec["world_id"]):
            raise Refusal("graph owner")
        states, action_map = graph_record["states"], graph_record["action_map"]
        if (len(states) != spec["states"] or len(action_map) != len(states)
            or sha(canonical([canonical(s).decode() for s in states])) != binding["state_order_sha256"]
            or sha(canonical(states[0])) != binding["root_sha256"]
            or sha(canonical(action_map)) != binding["action_map_sha256"]):
            raise Refusal("state order/root/action map")
        if action_map != [np.flatnonzero(mask).tolist() for mask in masks]:
            raise Refusal("mask/action identity")
        if not np.array_equal(arrays["baseline_actions"], arrays["checked_actions"]):
            raise Refusal("cached checked/original actions")
        if not np.array_equal(arrays["baseline_actions"], np.argmax(np.where(masks, scores, -np.inf), axis=1)):
            raise Refusal("cached first-index argmax")
        counters["cached_argmax_checks"] += len(states)
        if sha(target.tobytes()) != spec["target_actions_sha256"]:
            raise Refusal("fixed oldguard target")
        if set(graph_record["graphs"]) != {"learned","independent"}:
            raise Refusal("fixed law set")
        for law in ("learned","independent"):
            digest, edge_count = normalized_digest(graph_record["graphs"][law]["normalized_point_graph"], action_map)
            total_edges += edge_count
            if digest != spec["normalized_known_graph_sha256"][law] or total_edges > 131072:
                raise Refusal("normalized point graph identity/total extent")
        for si, (h, scored, ids, chosen) in enumerate(zip(H, scores, action_map, target, strict=True)):
            cpu_guard(cpu_start, 60)
            chosen = int(chosen)
            if chosen not in ids:
                raise Refusal("target not legal in retained mask")
            hf = [F(float(x)) for x in h]
            q = {a:sum((x*F(y) for x,y in zip(hf,theta[a-1],strict=True)), F(0)) for a in (1,2,3)}
            def score(a):
                return q[a] if a in q else F(float(scored[a]))
            for rival in ids:
                if rival == chosen:
                    continue
                strict = chosen > rival
                if chosen not in (1,2,3) and rival not in (1,2,3):
                    gap = F(float(scored[chosen])) - F(float(scored[rival]))
                    counters["fixed_terminal_rows_checked"] += 1
                    if not first_tie_pass(chosen, rival, gap):
                        fixed_failures.append({"world":wi,"state":si,"target":chosen,"competitor":rival})
                    continue
                a = np.zeros(147, dtype=np.float64)
                if rival in (1,2,3):
                    a[(rival-1)*49:rival*49] += h
                if chosen in (1,2,3):
                    a[(chosen-1)*49:chosen*49] -= h
                rows.append(a); rhs.append(score(chosen)-score(rival))
                metas.append({"world":wi,"state":si,"target":chosen,"competitor":rival,"strict":strict})
                counters["editable_rows_assembled"] += 1
        world_audits.append({"world_id":spec["world_id"],"states":len(states),
                             "H_sha256":sha(H.tobytes()),"target_sha256":sha(target.tobytes())})
        ledger.emit("world_prepared", world=wi)
    if (counters["snapshot_arrays_decoded"] != 20 or counters["cached_argmax_checks"] != 1004
        or len(rows) != 1500 or counters["fixed_terminal_rows_checked"] != 1284
        or sum(m["strict"] for m in metas) != 723):
        raise Refusal("fixed preparation counts")
    if fixed_failures:
        raise Refusal("BLOCKED_FIXED_TERMINAL: "+str(len(fixed_failures)))
    packet, header = assemble(np.asarray(rows), rhs, metas, sum(theta[:3], []), protocol,
                              source_seal_sha256, protocol_sha256)
    audit = {"worlds":world_audits,"normalized_graph_digest_checks":4,"total_edges":total_edges,
             "fixed_terminal_failures":0,"source_H_is_current_snapshot":True,
             "original_Q26_H_equivalence_claimed":False,"legal_state_generation_replayed":False,
             "cached_parent_actions_checked":True,"full_parent_forward_replayed":False,
             "graph_values_recomputed":False,"parent_head_words_sha256":sha(pack_words(sum(theta,[]))),
             "parent_Q_words_sha256":sha(pack_words(sum(theta[:3],[])))}
    return packet, parent, header, audit
