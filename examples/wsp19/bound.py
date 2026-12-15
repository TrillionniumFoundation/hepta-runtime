"""Integer and rational outer bound on every final readout inside a fixed L2 ball."""
from fractions import Fraction as F
from itertools import combinations, product
from math import factorial, isqrt
from pathlib import Path
import io
import json
import sys

import numpy as np

from archive import PINS, forward, policy, require, sha

Q = 1 << 48
R = F(213, 100000)
PARENT = "52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73"


def f(x):
    return F(float(x))


def exact_q(a):
    # All archived values in these two arrays are dyadic multiples of 2^-48.
    x = a.astype("f8") * Q
    require(np.max(np.abs(x)) < 2**62 and np.all(np.rint(x) == x))
    return x.astype("i8").astype(object)


def ceil_ratio(a, b):
    return -((-a) // b)


def exp_bounds(x):
    # x/Q² is exact. Bound its exponential in Q units by a degree-60 series.
    # Beyond k=60 the absolute ratio is <=6/62, so twice the first omitted
    # absolute term bounds the tail, even for negative x.
    d = Q * Q
    require(abs(x) <= 6 * d and 2 * 6**61 * Q < factorial(61))
    s = p = 1
    for n in range(1, 61):
        p *= x
        s = n * d * s + p
    t = (Q * s) // (factorial(60) * d**60)
    return t - 1, t + 2


def upper(g, gram, exp):
    # Permit additive error up to 10^-8 on the pairwise expected score.
    a = []
    for w, (lo, hi) in zip(g, exp, strict=True):
        w += F(1, 10**8)
        a.append(ceil_ratio(w.numerator * (hi if w > 0 else lo), w.denominator))
    # Every term in the original exponential sum increases with a_i.
    h2 = sum(a[i]*a[j]*gram[i][j] for i in range(7) for j in range(7))
    require(h2 >= 0)
    linear = ceil_ratio(R.numerator * (isqrt(h2) + 1), R.denominator * Q)
    # For |t|<=1/10, exp(t)-1-t <= 13/25 t². Independent logit noise up
    # to 10^-5 adds at most 2*10^-5 to the exponential at this scale.
    rem = sum(max(v, 0) * gram[i][i] for i, v in enumerate(a))
    quadratic = ceil_ratio(13 * R.numerator**2 * rem, 25 * (R.denominator * Q)**2)
    errors = ceil_ratio(2 * sum(map(abs, a)), 100000)
    return sum(a) + linear + quadratic + errors


def support(m, law, parent):
    h = exact_q(m["H"])
    u = exact_q(parent)
    radius2 = sum(v*v for v in u) * F(1, 200)**2 / Q**2
    require(radius2 < R*R)
    beta = list(map(f, law["beta"]))
    alpha = f(law["alpha"])
    levels = list(map(f, law["M"]))
    # Index by sign using -1 as the final list entry.
    admissible = {mode: [[[True, False, False] for _ in range(3)] for _ in range(360)]
                  for mode in ("raw", "fixed_affine_sensitivity")}
    for i, t in enumerate(m["ids"]):
        if t < 120:
            continue
        D = h[i] - h[i, 3:4]
        gram = (D @ D.T).tolist()
        require(all(R**2 * gram[j][j] * 100 <= Q**2 for j in range(7)))
        exp = [exp_bounds(v) for v in h[i] @ u]
        for rights in (1, 2):
            wait = f(law["V"][t % 4, rights]) * F(15, 16)
            continuation = f(law["V"][t % 4, rights-1]) * F(15, 16)
            for mode, menu in admissible.items():
                values = [[wait] * 7]
                for side in (1, -1):
                    a = [clip(side*x - f(m["cost"][i]) + continuation) for x in levels]
                    if mode != "raw":
                        shift = sum(b*v for b, v in zip(beta, a, strict=True))
                        a = [shift + alpha*v for v in a]
                    values.append(a)
                menu[t][rights] = [
                    all(upper([a[k]-b[k] for k in range(7)], gram, exp) >= 0
                        for b in values if b is not a)
                    for a in values]
                require(any(menu[t][rights]))
    return admissible


def clip(x):
    return max(-4, min(x, 4))


def value(path, pay, fee):
    amounts = [s*f(gross) - abs(s)*(f(cost) + fee)
               for s, (gross, cost) in zip(path, pay, strict=True)]
    v = F(0)
    for a in reversed(amounts):
        v = clip(clip(a) + F(15, 16)*v)
    return sum(amounts), v


def solve(m, menu, original, lag, fee):
    pay = m["pay"][:, lag]
    valid = np.zeros(360, dtype=bool)
    valid[m["ids"]] = m["label"] >= 0
    valid &= np.isfinite(pay).all(axis=1)
    day = [[F(0), F(0)] for _ in range(6)]
    hours = ambiguous = 0
    for slot in range(120, 360, 4):
        if not valid[slot:slot+4].all():
            continue
        hours += 1
        paths = [()]
        for k in range(4):
            paths = [p+(s,) for p in paths for s in (0, 1, -1)
                     if menu[slot+k][2-sum(map(abs, p))][s]]
        reference = tuple(map(int, original[slot:slot+4]))
        require(reference in paths)
        if len(paths) == 1:
            continue
        ambiguous += 1
        y = pay[slot:slot+4]
        baseline = value(reference, y, fee)
        alternatives = [value(p, y, fee) for p in paths]
        for k in range(2):
            day[slot//40-3][k] += max(v[k] for v in alternatives) - baseline[k]
    # Existence of one common deletion suffices to rule out strict robustness.
    active = [i for i, pair in enumerate(day) if max(pair) > 0]
    worst = [min(sum(day[i][k] for i in range(6) if i not in omit)
                 for omit in combinations(range(6), 2)) for k in range(2)]
    require(len(active) <= 2 and worst == [0, 0])
    return dict(complete_hours=hours, relaxed_multi_path_hours=ambiguous,
                days_with_possible_gain=len(active), robust_upper_cash_ndu=list(map(int, worst)))


def main(root):
    def load(name):
        b = (root / name).read_bytes()
        require(sha(b) == PINS[name])
        if not name.endswith(".npz"):
            return b
        with np.load(io.BytesIO(b), allow_pickle=False) as z:
            return {k: z[k] for k in z.files}

    m = load("R13/native/input/market.npz")
    law = load("WSP12/edit/market.npz")
    src = load("R13/native/input/latest.safetensors")
    p = (root / "R13/native/input/parent.safetensors").read_bytes()
    require(sha(p) == PARENT)
    start = 8 + int.from_bytes(p[:8], "little")

    def factor(k):
        i, j = json.loads(p[8:start])["model.scorer.3." + k]["data_offsets"]
        return np.frombuffer(p[start+i:start+j], "<f4")

    parent = m["W"] + factor("A") * factor("B")
    require(parent.dtype == np.dtype("<f4"))
    actual, _ = forward(m, [src])
    x = list(map(f, np.frombuffer(src, "<f4", offset=472)))
    delta = sum((f(w)+x[1610+j]*x[-1]-f(r))**2
                for j, (w, r) in enumerate(zip(m["W"], parent, strict=True)))
    require(delta <= R*R)
    menus = support(m, law, parent)
    summary = dict(radius=str(R), parent_sha256=PARENT, source_sha256=sha(src), scenarios=[])
    for mode, menu in menus.items():
        p = actual if mode == "raw" else law["beta"] + law["alpha"] * actual
        base = policy(m, law, p)[0]
        for lag, fee in product(range(3), (F(1, 10), F(1, 2))):
            summary["scenarios"].append(dict(
                mode=mode, lag_ms=[1, 250, 1000][lag], fee_bp=float(fee),
                **solve(m, menu, base, lag, fee)))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
