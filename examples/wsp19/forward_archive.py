"""Compare exact C++ readout digests with independently evaluated archived A3 edits."""
from fractions import Fraction
from pathlib import Path
import io
import json
import sys

import numpy as np

from archive import PINS, require, sha
from forward_packet import native_forward


def load(root, k):
    raw = (root / k).read_bytes()
    require(sha(raw) == PINS[k])
    if k.endswith(".npz"):
        with np.load(io.BytesIO(raw), allow_pickle=False) as z:
            return {name: z[name] for name in z.files}
    return raw


def check(root):
    market = load(root, "R13/native/input/market.npz")
    pool = load(root, "R13/native/input/physical.npz")
    law = load(root, "WSP12/edit/market.npz")
    market.update(src=load(root, "R13/native/input/latest.safetensors"),
                  V=law["V"], M=law["M"])
    images = [pool[k].tobytes() for k in sorted(pool)
              if pool[k].shape == (9988,) and k != "original"]
    require(len(images) == 31)
    mixes = [Fraction(1) if i % 2 == 0 else Fraction(3, 5) for i in range(len(images))]
    run = native_forward(Path(__file__).resolve().parent / "target" / "wsp19-forward",
                         market, images, mixes)
    ids, y = market["ids"], market["label"]
    ix = np.flatnonzero((ids >= 240) & (y >= 0))
    hist = np.bincount(y[(ids < 120) & (y >= 0)], minlength=7) + .5
    prior = hist / hist.sum()
    h = market["H"].astype(float)

    def logits(image, ref):
        x = np.frombuffer(image, "<f4", offset=6912).astype(float)
        w = market["W"].astype(float) + x[-1] * x[:-1]
        # Match the explicitly ordered scalar loop, without a BLAS reduction.
        z = np.zeros(h.shape[:2], dtype="<f8")
        for j, v in enumerate(w):
            z += h[:, :, j] * v
        z += market["b"].item()
        require(sha(z.tobytes(order="C")) == ref)
        return z

    z = logits(market["src"], run["source_readout_sha256"])
    error = float(np.abs(z - market["z"]).max())
    require(error < 1e-6)
    errors = []
    for im, mix, r in zip(images, mixes, run["reports"], strict=True):
        z = logits(im, r["readout_sha256"])[ix]
        z -= z.max(axis=1, keepdims=True)
        logp = z[np.arange(len(ix)), y[ix]] - np.log(np.exp(z).sum(axis=1))
        mixed = logp if mix == 1 else np.logaddexp(
            np.log(float(1-mix)*prior[y[ix]]), np.log(float(mix)) + logp)
        errors.extend((abs(r["raw_nll"] + logp.mean()), abs(r["mixed_nll"] + mixed.mean())))
    require(max(errors) < 1e-10)
    # Full coverage is a mandatory bit independent of candidate outcomes.
    require(run["known"] == 109 and run["intersection_count"] == 0 and run["empty_patch"])
    require(all(r["all_condition_mask"] == 4095 for r in run["reports"]))
    print(json.dumps(dict(
        packet_sha256=run["packet_sha256"], source_sha256=run["source_sha256"],
        panel_sha256=run["panel_sha256"], readout_digests_equal=len(images)+1,
        logits_compared=(len(images)+1)*h.shape[0]*7,
        max_source_cache_error=error, max_nll_error=float(max(errors)),
        labels=len(ix), covered_slots=run["known"], scheduled_slots=run["total"],
        verified_inverses=sum(r["inverse_readback"] for r in run["reports"]),
        scenarios_per_edit=12, joint_reviews=len(images)*12,
        full_intersection_count=run["intersection_count"], empty_patch=run["empty_patch"],
        offline_pick=run["offline_pick"]), indent=2))


if __name__ == "__main__":
    check(Path(sys.argv[1]))
