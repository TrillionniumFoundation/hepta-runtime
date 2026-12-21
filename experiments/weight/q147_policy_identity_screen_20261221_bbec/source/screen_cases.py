"""Read the already-executed finite graph and same-call hidden cache."""
from screen_io import need, obj, pin, read_bound

FIXED = [0, 4, 5, *range(6, 50)]
LAWS = ("independent", "learned")


def byte_array(np, raw, shape):
    need(len(raw) == 8 * __import__("math").prod(shape), "array byte extent")
    array = np.frombuffer(raw, dtype="<f8").reshape(shape)
    need(array.flags.c_contiguous and np.isfinite(array).all(), "finite C-order F64 input")
    array.flags.writeable = False
    return array


def load_case(np, root, rec, parent_sha):
    n = rec["states"]
    get = lambda key: read_bound(root, rec[key])
    world = obj(get("world"))
    need(world["root"] == 0 and len(world["states"]) == len(world["masks"]) == n,
         "frozen complete state order and root")
    need(set(world["raw_laws"]) == set(LAWS), "unchanged two-law finite graph")
    for mask in world["masks"]:
        need(len(mask) == 6 and all(type(x) is bool for x in mask) and any(mask),
             "original legal boolean mask")
    binding = obj(get("CURRENT_H_BINDING.json"))
    need(binding["model_sha256"] == parent_sha and binding["same_call_tanh_observation"] is True,
         "original current parent Actor same-call observation")
    hidden_raw, parent_raw = get("PARENT_H48.f64le"), get("PARENT_FORWARD50.f64le")
    need(pin(hidden_raw) == {k: binding["H"][k] for k in ("bytes", "sha256")} and
         pin(parent_raw) == {k: binding["forward"][k] for k in ("bytes", "sha256")},
         "current hidden and forward binding")
    hidden = byte_array(np, hidden_raw, (n, 48))
    parent = byte_array(np, parent_raw, (n, 50))
    qraw, actions = get("e6_Q3.f64le"), get("e6_ACTIONS.u8")
    need(len(actions) == n and all(a < 6 and world["masks"][i][a]
                                  for i, a in enumerate(actions)), "saved E6 legal actions")
    summary = obj(get("CASE_SUMMARY.json"))
    need(summary["case_id"] == rec["case_id"] and summary["states"] == n and
         summary["role"] == rec["role"], "case summary identity")
    old = summary["arms"]["e6"]["forward"]
    need(old["shape"] == [n, 50] and
         pin(qraw) == {k: old["Q3"][k] for k in ("bytes", "sha256")}, "saved E6 Q3 binding")
    expected = parent.copy()
    expected[:, 1:4] = byte_array(np, qraw, (n, 3))
    need(pin(expected.tobytes())["sha256"] == old["full_forward50_sha256"],
         "losslessly reconstructed saved E6 full50")
    saved = obj(get("VALUES_PATHS_EXACT.json.gz"))
    need(bytes(saved["actions"]["e6"]) == actions, "saved value-policy action identity")
    for law in LAWS:
        need(len(saved["values"]["e6"][law]) == n, "complete saved E6 values")
        for field in ("calls", "continuations", "task_fees", "root_occupancy"):
            need(len(saved["paths"]["e6"][law][field]) == n, "complete saved E6 paths")
    return {"H": hidden, "parent": parent, "expected": expected,
            "actions": actions, "masks": world["masks"]}
