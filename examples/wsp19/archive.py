"""Recheck a fixed historical R14 package offline. No model or row output."""
from collections import Counter
import fcntl
from itertools import product
import json
import os
from pathlib import Path
import subprocess
import sys

import numpy as np
from test import EXE, panel, sha


PINS = {
    "R13/native/input/market.npz": "94cb77e571be63c74f69ed294b3042740650fc1d5943cb94850ed4e2d6cb14e5",
    "R13/native/input/physical.npz": "6c724395837d80e12cd60d8e695a43b7e1ee5a5594bed93bcb2fd0c3e89572ca",
    "R13/native/input/latest.safetensors": "94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0",
    "WSP12/edit/market.npz": "c999756d2951860bb37f0dc42997b88f38b4995f5a5d35500ad541a51bf7f57e",
    "WSP12/edit/sealed.json": "21cc42b83a839159d3fbc0be9b682c53b83516384b31b8bd2f836acd4018edfd",
}


def require(condition):
    if not condition:
        raise ValueError("archive invariant failed")


def replay_binary(images, data):
    # No on-disk adapter copy. Use a read-only view of sealed memory.
    fd = os.memfd_create("offline", flags=os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    try:
        size = sum(map(len, images))
        require(os.write(fd, b"".join(images)) == size)
        # Linux x86-64 uapi/linux/fcntl.h, also for Python builds omitting the constants.
        seals = (getattr(fcntl, "F_SEAL_WRITE", 8) | getattr(fcntl, "F_SEAL_SHRINK", 2) |
                 getattr(fcntl, "F_SEAL_GROW", 4) | getattr(fcntl, "F_SEAL_SEAL", 1))
        fcntl.fcntl(fd, getattr(fcntl, "F_ADD_SEALS", 1033), seals)
        p = subprocess.run(
            ["bash", "-c", 'exec "$1" --images "$2" "$3" 3<"/proc/self/fd/$4"', "_",
             EXE, sha(images[0]), sha(data), str(fd)],
            input=data, pass_fds=[fd], stdout=subprocess.PIPE, check=True)
    finally:
        os.close(fd)
    receipt = json.loads(p.stdout)
    require(receipt["panel_sha256"] == sha(data) and receipt["source_sha256"] == sha(images[0]))
    require(all(r["inverse_readback"] for r in receipt["reports"]))
    return receipt


def forward(m, images):
    # Exact A3-only support makes all archived post-GELU features invariant.
    x = np.stack([np.frombuffer(b, "<f4", offset=472).astype("f8") for b in images])
    require(np.all(x[:, :1610] == x[0, :1610]) and np.all(x[:, -1] == x[0, -1]))
    row = m["W"].astype("f8") + x[:, 1610:-1] * x[:, -1:]
    z = np.einsum("ijd,ad->aij", m["H"].astype("f8"), row, optimize=True) + m["b"]
    err = float(np.abs(z[0] - m["z"]).max())
    require(err < 1e-6)
    p = np.exp(z - z.max(axis=2, keepdims=True))
    return p / p.sum(axis=2, keepdims=True), err


def policy(m, law, prob):
    # Historical four-slot, two-right proxy. Actions precede outcome filtering.
    ids = m["ids"]
    wait = law["V"][ids % 4] * (15 / 16)
    q = np.zeros((len(prob), 360, 3, 3))
    q[..., 0][:, ids, 1:] = wait[:, 1:]
    for a, sign in [(1, 1), (2, -1)]:
        pay = sign * law["M"] - m["cost"][:, None, None] + wait[:, :2, None]
        q[..., a][:, ids, 1:] = np.einsum("irk,aik->air", np.clip(pay, -4, 4), prob)
    action = np.zeros((len(prob), 360), int)
    left = np.full((len(prob), 90), 2)
    for t in range(4):
        slots = np.arange(t, 360, 4)
        best = q[np.arange(len(prob))[:, None], slots, left].argmax(axis=-1)
        side = np.array([0, 1, -1])[best]
        action[:, slots] = side
        left -= np.abs(side)
    require(left.min() >= 0)
    return action


def evaluate(m, prob, actions, lag, fee):
    # Drop incomplete hours for the conditional diagnostic only. Full-schedule
    # review explicitly marks these slots uncovered, and cannot select an edit.
    ids = m["ids"]
    y = m["label"]
    observed = np.zeros(360, bool)
    observed[ids] = y >= 0
    pay = m["pay"][:, lag]
    complete = np.all((observed & np.isfinite(pay).all(axis=1)).reshape(90, 4), axis=1)
    use = np.repeat(complete, 4)
    ix = np.flatnonzero(use[ids])
    require(len(ix) == use.sum() and np.all(y[ix] >= 0))
    cash = actions[:, use] * pay[use, 0] - np.abs(actions[:, use]) * (pay[use, 1] + fee)
    hourly = cash.reshape(len(prob), -1, 4)
    v = np.zeros(hourly.shape[:2])
    for j in range(3, -1, -1):
        v = np.clip(np.clip(hourly[:, :, j], -4, 4) + 15 / 16 * v, -4, 4)
    prices = np.log(prob[:, ix, y[ix]])
    days = np.unique(m["day"])
    require(np.array_equal(days[ids // 40], m["day"]))
    out = []
    for day in range(3, 9):
        row = ids[ix] // 40 == day
        hour = np.flatnonzero(complete) // 10 == day
        require(4 * hour.sum() == row.sum() and row.sum() > 0)
        val = np.stack((prices[:, row].sum(axis=1), cash[:, row].sum(axis=1),
                        v[:, hour].sum(axis=1)), axis=1)
        gains = np.rint((val - val[0]) * 1e6).astype(np.int64)
        out.append((int(days[day]), int(row.sum()), gains))
    flips = (actions[:, use][:, ids[ix] >= 120] != actions[0, use][ids[ix] >= 120]).sum(axis=1)
    return out, flips


def main(root):
    import io
    entries = []
    for path, commitment in PINS.items():
        raw = (root / path).read_bytes()
        require(sha(raw) == commitment)
        if path.endswith(".npz"):
            with np.load(io.BytesIO(raw), allow_pickle=False) as data:
                entries.append({k: data[k] for k in data.files})
        elif path.endswith(".json"):
            entries.append(json.loads(raw))
        else:
            entries.append(raw)
    market, pool, original, law, metadata = entries
    names = ["original"] + sorted(set(metadata["arms"]) - {"original"})
    images = [pool[k].tobytes() for k in names]
    require(images[0] == original)
    require(all(sha(b) == metadata["arms"][k]["sh"] for k, b in zip(names, images, strict=True)))
    words = [int(np.count_nonzero(np.frombuffer(b, "<u4") != np.frombuffer(original, "<u4")))
             for b in images]
    require(len(set(map(sha, images))) == 32)
    require(np.all(np.diff(market["ids"]) > 0) and np.all(np.diff(market["t"]) > 0))
    require(np.array_equal(market["day"], market["t"] // 86_400_000))
    require(len(np.unique(market["day"])) == 9)
    raw, err = forward(market, images)
    in_budget = [i for i in range(1, len(names)) if metadata["arms"][names[i]]["passes"]]
    require(all(bool(a["passes"]) == (max(a["ratios"]) <= .005 and a["global_ratio"] <= .0025)
                for a in metadata["arms"].values()))
    result = dict(source_sha256=sha(original), edits=len(images)-1, archived_in_budget=len(in_budget),
                  max_raw_logit_error=err, cases=[], inverses=0, selected_count=0)
    for mode in ["raw", "fixed_affine_sensitivity"]:
        prob = raw if mode == "raw" else law["beta"] + law["alpha"] * raw
        actions = policy(market, law, prob)
        for lag, fee in product(range(3), (0.1, 0.5)):
            daily, flips = evaluate(market, prob, actions, lag, fee)
            for full in [True, False]:
                arms = [(sha(images[i]), words[i],
                         [(day, 40 if full else known, known, *v[i]) for day, known, v in daily])
                        for i in range(1, len(names))]
                receipt = replay_binary(images, panel(*arms))
                reviews = receipt["reports"]
                require([r["candidate"] for r in reviews] == list(map(sha, images[1:])))
                if full:
                    require(receipt["offline_pick"] is None and all(r["reject_mask"] & 8 for r in reviews))
                counts = Counter(r["reject_mask"] for r in reviews)
                passed = [not (r["reject_mask"] & 7) for r in reviews]
                result["inverses"] += len(reviews)
                result["selected_count"] += int(receipt["offline_pick"] is not None)
                result["cases"].append(dict(
                    mode=mode, lag_ms=[1, 250, 1000][lag], fee_bp=fee,
                    all_scheduled=full, total=receipt["total"], covered=receipt["known"],
                    mask_counts=dict(sorted(counts.items())),
                    price_survives=sum(not r["reject_mask"] & 1 for r in reviews),
                    cash_and_ndu_survive=sum(not r["reject_mask"] & 6 for r in reviews),
                    all_three_survive=sum(passed),
                    archived_in_budget_all_three=sum(passed[i-1] for i in in_budget),
                    changed_paths=int(np.count_nonzero(flips)),
                    changed_in_budget=int(np.count_nonzero(flips[in_budget])),
                    selected=receipt["offline_pick"] is not None))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
