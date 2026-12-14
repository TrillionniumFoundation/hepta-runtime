"""Load exact WSP30 observations without reconstructing the model baseline."""
import gzip
import io
import zipfile
import numpy as np
from common import bound, canonical, parse, sha

PUBLIC_MEMBERS = {
    "HOST_TRANSPORT_DECISION.json", "HOST_TRANSPORT_RECEIPT.json",
    "science.stdout.log", "science.stderr.log", "run/RUN_STARTED.json",
    "run/BEFORE_PREPARE_0.json", "run/BEFORE_PREPARE_1.json", "run/WORLD_0.json",
    "run/WORLD_1.json", "run/NUMERIC_PROFILE.json", "run/RESULTS.json",
    "run/MANIFEST.json", "run/COMPLETE.json",
}
PRIVATE_MEMBERS = {
    "WORLD_0.npz", "WORLD_1.npz", "GRAPH_0.json.gz", "GRAPH_1.json.gz",
    "RUNTIME_PROFILE.json", "SNAPSHOT_MANIFEST.json",
}
ARRAY_KEYS = {
    "H", "scores", "target", "baseline_actions", "checked_actions", "masks",
    "learned__posterior", "learned__terminal_rewards",
    "independent__posterior", "independent__terminal_rewards",
}

def archive(path, protocol):
    raw = bound(path, protocol["snapshot"]["archive_sha256"])
    if len(raw) != protocol["snapshot"]["archive_bytes"]:
        raise ValueError("snapshot archive extent differs")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names = z.namelist()
        expected = PUBLIC_MEMBERS | {"private/" + n for n in PRIVATE_MEMBERS}
        if len(names) != len(set(names)) or set(names) != expected:
            raise ValueError("snapshot archive member set differs")
        if any(x.file_size > 2_000_000 for x in z.infolist()):
            raise ValueError("snapshot member outside frozen extent domain")
        content = {name: z.read(name) for name in names}
    result = parse(content["run/RESULTS.json"])
    if (result["status"] != "observations_complete" or result["failure"] is not None
            or result["protocol_sha256"] != protocol["snapshot"]["protocol_sha256"]):
        raise ValueError("snapshot observation did not complete")
    if parse(content["run/COMPLETE.json"]) != dict(
            status="observations_complete", results_sha256=sha(content["run/RESULTS.json"])):
        raise ValueError("snapshot completion receipt differs")
    manifest = parse(content["run/MANIFEST.json"])
    expected_public = {n.removeprefix("run/") for n in PUBLIC_MEMBERS if n.startswith("run/")}
    if set(manifest["files"]) != expected_public - {"MANIFEST.json", "COMPLETE.json"}:
        raise ValueError("snapshot public manifest set differs")
    for name, identity in manifest["files"].items():
        body = content["run/" + name]
        if identity != dict(bytes=len(body), sha256=sha(body)):
            raise ValueError("snapshot public member identity differs")
    pm = parse(content["private/SNAPSHOT_MANIFEST.json"])
    if (not pm["successfully_completed"] or pm["frozen_scientific_inputs_replaced"]
            or pm["baseline_canonical_sha256"] != protocol["baseline_canonical_sha256"]
            or pm["world_ids"] != protocol["world_ids"]
            or pm["protocol_sha256"] != protocol["snapshot"]["protocol_sha256"]):
        raise ValueError("snapshot private binding differs")
    if set(pm["files"]) != PRIVATE_MEMBERS - {"SNAPSHOT_MANIFEST.json"}:
        raise ValueError("snapshot private manifest set differs")
    for name, identity in pm["files"].items():
        body = content["private/" + name]
        if identity != dict(bytes=len(body), sha256=sha(body)):
            raise ValueError("snapshot private member identity differs")
    if (result["private_snapshot_manifest_sha256"] != sha(content["private/SNAPSHOT_MANIFEST.json"])
            or result["numeric_profile_sha256"] != sha(content["run/NUMERIC_PROFILE.json"])):
        raise ValueError("snapshot result linkage differs")
    tr = parse(content["HOST_TRANSPORT_RECEIPT.json"])
    if (not tr["diagnostic_completed"] or tr["child_return_code"] != 0
            or tr["protocol_sha256"] != protocol["snapshot"]["protocol_sha256"]
            or set(tr["private_result_manifest"]) != PRIVATE_MEMBERS):
        raise ValueError("snapshot transport binding differs")
    for name, identity in tr["private_result_manifest"].items():
        body = content["private/" + name]
        if identity != dict(bytes=len(body), sha256=sha(body)):
            raise ValueError("snapshot transport private linkage differs")
    return content, result, tr

def observed_array(array, identity, shape, dtype):
    if (array.shape != shape or array.dtype.str != dtype or array.dtype.hasobject
            or not array.flags.c_contiguous or not np.isfinite(array).all()):
        raise ValueError("snapshot array domain differs")
    actual = dict(shape=list(array.shape), dtype=array.dtype.str, strides=list(array.strides),
                  c_contiguous=True, native_bytes_sha256=sha(array.tobytes()), finite=True,
                  maximum_absolute=float(np.max(abs(array))))
    if any(actual[k] != identity[k] for k in actual):
        raise ValueError("snapshot array observation identity differs")
    array.flags.writeable = False
    return array

def point_record(graph):
    return [[dict(reward_lower=str(a.reward_lower), reward_upper=str(a.reward_upper),
                  edges=[dict(child=e.child, lower=str(e.lower), upper=str(e.upper), fee=str(e.fee))
                         for e in a.edges]) for a in row] for row in graph]

def worlds(content, protocol, follow, ctx, schedules, previous):
    answer = []
    for index, expected in enumerate(protocol["world_identity"]):
        obs = parse(content["run/WORLD_" + str(index) + ".json"])
        if obs["world_id"] != expected["world_id"] or obs["states"] != expected["states"]:
            raise ValueError("snapshot world order/count differs")
        if obs["H"]["native_bytes_sha256"] != expected["snapshot_H_sha256"]:
            raise ValueError("snapshot H differs from new independent protocol")
        required = {k: True for k in obs["matches"] if k != "H"}
        if {k: obs["matches"][k] for k in required} != required:
            raise ValueError("snapshot non-H identity mismatch")
        with np.load(io.BytesIO(content["private/WORLD_" + str(index) + ".npz"]),
                     allow_pickle=False) as loaded:
            if set(loaded.files) != ARRAY_KEYS:
                raise ValueError("snapshot array name set differs")
            arrays = {k: loaded[k] for k in loaded.files}
        count = expected["states"]
        for name, identity_name, shape, dtype in (
                ("H", "H", (count, 49), "<f8"), ("scores", "scores", (count, 6), "<f8"),
                ("target", "target", (count,), "<i8"),
                ("baseline_actions", "baseline_actions", (count,), "<i8"),
                ("checked_actions", "checked_actions", (count,), "<i8"),
                ("masks", "masks", (count, 6), "|b1")):
            observed_array(arrays[name], obs[identity_name], shape, dtype)
        if not np.array_equal(arrays["H"][:, -1].view(np.uint64), np.ones(count).view(np.uint64)):
            raise ValueError("snapshot bias coordinate differs")
        record = parse(gzip.decompress(content["private/GRAPH_" + str(index) + ".json.gz"]))
        public, states, action_map = record["public"], record["states"], record["action_map"]
        if (record["schema"] != "wsp30-private-world-graph-observations-v1"
                or record["world_id"] != expected["world_id"]
                or canonical(public) != canonical(schedules[expected["world_id"]])):
            raise ValueError("snapshot graph public identity differs")
        if len(states) != count or len(action_map) != count:
            raise ValueError("snapshot graph state count differs")
        if sha(canonical([canonical(s) for s in states]).encode()) != obs["state_order_observed_sha256"]:
            raise ValueError("snapshot state order differs")
        if (canonical(states[0]) != canonical(ctx.initial(public))
                or sha(canonical(action_map).encode()) != obs["action_map_observed_sha256"]):
            raise ValueError("snapshot root/action map differs")
        if action_map != [np.flatnonzero(mask).tolist() for mask in arrays["masks"]]:
            raise ValueError("snapshot masks/action map differ")
        if not all(ctx.legal(public, state) == mask.tolist()
                   for state, mask in zip(states, arrays["masks"], strict=True)):
            raise ValueError("original state legality differs from snapshot")
        if (not np.array_equal(arrays["baseline_actions"], arrays["checked_actions"])
                or not np.array_equal(arrays["baseline_actions"],
                    np.argmax(np.where(arrays["masks"], arrays["scores"], -np.inf), axis=1))):
            raise ValueError("snapshot baseline action consistency differs")
        if not all(int(t) in ids for t, ids in zip(arrays["target"], action_map, strict=True)):
            raise ValueError("snapshot target is not legal")
        raw, points = {}, {}
        if set(record["graphs"]) != {"learned", "independent"}:
            raise ValueError("snapshot law set differs")
        for law in ("learned", "independent"):
            o = obs["graphs"][law]
            posterior = observed_array(arrays[law + "__posterior"], o["posterior"], (count,), "<f8")
            terminal = observed_array(arrays[law + "__terminal_rewards"], o["terminal_rewards"], (count, 6), "<f8")
            edges = [[[(float.fromhex(p), int(child), float.fromhex(fee))
                        for p, child, fee in action] for action in row]
                     for row in record["graphs"][law]["raw_edges"]]
            if len(edges) != count:
                raise ValueError("snapshot raw graph count differs")
            raw[law] = dict(posterior=posterior, terminal_rewards=terminal, edges=edges)
            point, recovered_actions, _ = follow.normalize_point_graph(raw[law], arrays["masks"])
            if (recovered_actions != action_map
                    or point_record(point) != record["graphs"][law]["normalized_point_graph"]
                    or follow.graph_digest(point) != expected["known_graph_sha256"][law]):
                raise ValueError("snapshot exact point graph differs")
            points[law] = point
        world = dict(public=public, states=states, action_map=action_map, H=arrays["H"],
                     base_scores=arrays["scores"], masks=arrays["masks"], target=arrays["target"],
                     baseline_actions=arrays["baseline_actions"], frozen_actions=arrays["checked_actions"],
                     raw=raw, points=points, old_results=previous[index])
        baseline = [ids.index(int(a)) for ids, a in zip(action_map, arrays["baseline_actions"], strict=True)]
        target = [ids.index(int(a)) for ids, a in zip(action_map, arrays["target"], strict=True)]
        world["oldguard_values"] = {}
        for law, point in points.items():
            value = follow.value_report(point, raw[law], target, baseline, action_map)
            if (value["exact_value_sha256"] != expected["exact_value_sha256"][law]
                    or value["all_state_negative_count"] != 0):
                raise ValueError("snapshot fixed target value/retention differs")
            world["oldguard_values"][law] = value
        answer.append(world)
    return answer
