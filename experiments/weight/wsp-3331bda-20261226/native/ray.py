"""Exact one-dimensional constrained edits and dual-law decision replay.

All prices are sensitivity parameters. They do not price live inference.
The same integer intersection accepts a shared edit ray or a cost ray.
"""
from fractions import Fraction as F
from hashlib import sha256
from math import floor, ceil
import json
from pathlib import Path

BASE = 1 << 24
CAP = 1 << 60
GRID = 10**6
SCALE = 10**12
SOURCE = "d4ddfd591955179b1bb8002f9d88464ae9cdd1aba1e970ebe2855e04d5b231b6"
HERE = Path(__file__).resolve().parent


def intersect(lo, hi, a, b):
    """HIA reference. Return packed bounds on integers satisfying a*t+b >= 0."""
    if not (0 <= lo <= hi < BASE and max(abs(a), abs(b)) <= CAP):
        return -2
    if a > 0:
        lo = max(lo, ceil(F(-b, a)))
    elif a < 0:
        hi = min(hi, floor(F(-b, a)))
    elif b < 0:
        return -1
    return lo * BASE + hi if lo <= hi else -1


def reject(g0, g1, r0, r1, flags):
    """Lower gains must be positive, upper tail deltas nonpositive, all evidence present."""
    return sum(1 << i for i, bad in enumerate((g0 <= 0, g1 <= 0, r0 > 0, r1 > 0,
                                             flags != 63)) if bad)


def solve(rows, limit, kernel=intersect):
    """Intersect integer half-spaces, preserving both active witnesses."""
    rows = tuple(rows)
    if type(limit) is not int or not 0 <= limit < BASE or not rows:
        raise ValueError("missing constraints or invalid upper bound")
    for label, a, b in rows:
        if type(a) is not int or type(b) is not int or max(abs(a), abs(b)) > CAP:
            raise ValueError(f"invalid coefficients at {label}")
    lo, hi, left, right = 0, limit, "origin", "limit"
    for label, a, b in rows:
        args = (lo, hi, a, b)
        code = kernel(*args)
        if code != intersect(*args) or code == -2:
            raise ArithmeticError("invalid or inconsistent native result")
        if code == -1:
            return dict(bounds=None, conflicting_row=label, left=left, right=right)
        x, y = divmod(code, BASE)
        if x > lo:
            left = label
        if y < hi:
            right = label
        lo, hi = x, y
    return dict(bounds=[lo, hi], left=left, right=right)


def linear_edit(weights, direction, support, limit, kernel=intersect):
    """Exact integer-domain edit. support rows contain x_target - x_competitor.

    strict=True requires a strictly larger score (the competitor wins a tie).
    Include retention rows with the old action as target. Zero direction entries
    are protected. The caller supplies the trust-region maximum step.
    """
    if not weights or len(weights) != len(direction):
        raise ValueError("shape")
    if any(type(v) is not int for v in (*weights, *direction)):
        raise TypeError("integer lattice required")
    rows = []
    support = tuple((tuple(x), strict) for x, strict in support)
    for i, (x, strict) in enumerate(support):
        if len(x) != len(weights) or any(type(v) is not int for v in x) or type(strict) is not bool:
            raise ValueError("invalid support")
        a = sum(u * v for u, v in zip(direction, x))
        b = sum(u * v for u, v in zip(weights, x)) - int(strict)
        rows.append((i, a, b))
    interval = solve(rows, limit, kernel)
    if interval["bounds"] is None:
        return interval, None
    t = interval["bounds"][0]
    candidate = tuple(w + t * d for w, d in zip(weights, direction))
    if any(sum(u*v for u, v in zip(candidate, x)) < int(strict) for x, strict in support):
        raise ArithmeticError("candidate failed exact replay")
    return interval, candidate


def extract(path):
    raw = Path(path).read_bytes()
    if sha256(raw).hexdigest() != SOURCE:
        raise ValueError("unknown fresh512 statistics")
    data = json.loads(raw)
    out = []
    for c in data["contrasts"]:
        p = c["pooled_distribution"]
        out.append([c["candidate"], c["baseline"], c["group"], c["law"],
                    p["mean_delta_interval"], p["cvar95_delta_interval"],
                    c["scalar"]["calls"]["mean_delta_directed_interval"]])
    if len(out) != 42 or len({tuple(r[:4]) for r in out}) != 42:
        raise ValueError("contrast set")
    return {"source_sha256": SOURCE, "columns": ["candidate", "baseline", "group",
            "law", "mean", "pooled_loss_CVaR95", "calls"], "rows": out}


def reduced(rows, conservative):
    # Recover the lower (or upper) bound of mean - k*risk - p*extra_calls
    # for every nonnegative (k,p). No independence of the endpoints is assumed.
    vals = []
    for c, base, group, law, dm, dr, dc in rows:
        key = "/".join((c, base, group, law))
        m, r, q = [(F(l), F(h)) for l, h in (dm, dr, dc)]
        vals.append((key, m[int(not conservative)], r[int(conservative)], q[int(conservative)]))
    return vals


def project(vals):
    """Eliminate p>=0 from all strict inequalities m-r*k-q*p>0."""
    constraints = [(k, -r, m) for k, m, r, q in vals if q >= 0]
    for u, mu, ru, qu in vals:
        if qu <= 0:
            continue
        for v, mv, rv, qv in vals:
            if qv < 0:
                # (mu-ru*k)/qu must strictly exceed (mv-rv*k)/qv.
                constraints.append((u + " vs " + v, qv*ru-qu*rv, qu*mv-qv*mu))
    return constraints or [("no_upper_bound_on_price", F(0), F(1))]


def real_interval(rows):
    """Return endpoints of the continuum. All finite bounds are strict except k>=0."""
    lo, hi, left, right = F(0), None, "origin", None
    for name, a, b in rows:
        if a == 0:
            if b <= 0:
                return None
        elif a < 0 and (hi is None or -b/a < hi):
            hi, right = -b/a, name
        elif a > 0 and -b/a >= lo:
            lo, left = -b/a, name
    if hi is not None and lo >= hi:
        return None
    return dict(lo=float(lo), hi=None if hi is None else float(hi),
                lo_included=left == "origin", hi_included=False, left=left, right=right)


def grid(rows, kernel, inner):
    # Rounding the slope down is conservative only for nonnegative t.
    quantize = floor if inner else ceil
    integer = [(name, quantize(a*SCALE), quantize(b*SCALE*GRID)-1)
               for name, a, b in rows]
    return solve(integer, 4*GRID, kernel)["bounds"]


def compute(fixture, kernel=intersect, gate=reject):
    if fixture["source_sha256"] != SOURCE or len(fixture["rows"]) != 42:
        raise ValueError("expected all historical contrasts")
    by_pair = {}
    for row in fixture["rows"]:
        by_pair.setdefault(row[0] + "-" + row[1], []).append(row)
    if len(by_pair) != 7:
        raise ValueError("unexpected pair count")
    result = {}
    for pair, rows in by_pair.items():
        v = reduced(rows, True)
        args = []
        for law in ("learned", "independent"):
            ys = [s for s in v if s[0].endswith("/"+law)]
            if len(ys) != 3:
                raise ValueError("missing law or group")
            args.append((floor(min(s[1] for s in ys)*SCALE), ceil(max(s[2] for s in ys)*SCALE)))
        # Already disclosed data, no complete NDU cost, no live rollback receipt.
        # Only the group/law coverage bit is asserted.
        inputs = [args[0][0], args[1][0], args[0][1], args[1][1], 4]
        code = gate(*inputs)
        if code != reject(*inputs):
            raise ArithmeticError("gate")
        result[pair] = {"gross_gate_inputs":inputs, "reject_mask":code,
                        "positive_mean_lower":sum(m > 0 for _,m,_,_ in v),
                        "nonpositive_risk_upper":sum(r <= 0 for _,_,r,_ in v)}
    primary = [r for r in fixture["rows"] if r[0] == "exact_active" and
               r[1] in {"parent","gradient_guard","gradient_original"}]
    if len(primary) != 18:
        raise ValueError("primary set")
    reports = {}
    for label, select in (("parent", lambda s:s[1] == "parent"),
                          ("gradients",lambda s:s[1].startswith("gradient_")),
                          ("joint",lambda s:True)):
        subset = [row for row in primary if select(row)]
        axes = {}
        for side in (True,False):
            v = reduced(subset, side)
            tasks = {"kappa_at_price_0":[(s,-r,m) for s,m,r,q in v],
                     "kappa_any_price":project(v)}
            for k in [F(0),F(1,4),F(1),F(4)]:
                tasks["price_at_kappa_"+str(k)] = [(s,-q,m-r*k) for s,m,r,q in v]
            for axis, rows in tasks.items():
                d = axes.setdefault(axis, {})
                d["sufficient" if side else "necessary"] = real_interval(rows)
                d["inner_grid" if side else "outer_grid"] = grid(rows, kernel, side)
        reports[label] = axes
    return {"rows":42,"historical_gate":result, "soft_utility":reports, "grid_per_unit":GRID,
            "production_eligible":False,"new_forward_calls":0, "statistical_confirmation":False}
