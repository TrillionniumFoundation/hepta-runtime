"""Unexecuted exact Q147 layout/row interface for the fixed future label problem.

No optimizer, prediction, model write, label selection or checkpoint IO is here.
The real-affine geometry is distinct from the original F64 matmul-plus-bias.
"""
from fractions import Fraction as F
import copy
import json
import math
import struct

WORK_R = F(134217727, 2147483648)
ACTUAL_R = F(268435455, 4294967296)
OLD_UNIFORM_EXACT_MARGIN = F(1, 65536)
OLD_UNIFORM_MACHINE_MARGIN = F(1, 131072)
EDITABLE_ACTIONS = (1, 2, 3)
FIXED_ACTIONS = (0, 4, 5)

def need(ok, message):
    if not ok:
        raise ValueError(message)

def finite_word(x):
    need(type(x) in (int, float) and math.isfinite(float(x)), "finite model/input word")
    value = float(x)
    if type(x) is int:
        need(int(value) == x, "exact integer-to-word conversion")
    return value

def word(x):
    return struct.pack("<d", finite_word(x))

def frac(x):
    return F.from_float(finite_word(x))

def head_rows(model):
    network = model["network"]
    w2, b2 = network["w2"], network["b2"]
    need(len(w2) == len(b2) == 4 and all(len(r) == 48 for r in w2), "4x48 plus four biases")
    return tuple(tuple(finite_word(x) for x in row) + (finite_word(bias),)
                 for row, bias in zip(w2, b2, strict=True))

def without_Q_bytes(model):
    other = copy.deepcopy(model)
    for r in range(3):
        other["network"]["w2"][r] = None
        other["network"]["b2"][r] = None
    return json.dumps(other, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def actual_q_delta(parent, serialized_candidate):
    """Call only on a separately frozen, once-encoded candidate read back from disk."""
    need(without_Q_bytes(parent) == without_Q_bytes(serialized_candidate),
         "all non-Q fields canonically unchanged")
    old, new = head_rows(parent), head_rows(serialized_candidate)
    need(b"".join(word(x) for x in old[3]) == b"".join(word(x) for x in new[3]),
         "all49 Belief words fixed")
    delta = tuple(frac(new[r][j]) - frac(old[r][j]) for r in range(3) for j in range(49))
    need(all(abs(x) <= ACTUAL_R for x in delta), "actual147 encoded delta box")
    need(sum((x*x for x in delta), F(0)) <= 1, "actual147 Frobenius cap")
    return delta

def row_geometry(h49, saved_scores6, mask6, target, parent_head):
    """Yield original exact constants; do not replace editable base scores by old q.

    m + c.delta >= 0 for a later-index competitor, >0 for an earlier one.
    Each row has <=98 nonzeros. Fixed/fixed comparisons have empty c.
    """
    need(len(h49) == 49 and frac(h49[48]) == 1 and
         all(abs(frac(v)) <= 1 for v in h49[:48]), "stored H49 domain")
    need(len(saved_scores6) == len(mask6) == 6 and type(target) is int
         and 0 <= target < 6 and bool(mask6[target]), "legal fixed target")
    need(len(parent_head) == 4 and all(len(r) == 49 for r in parent_head), "physical head map")
    h = tuple(frac(v) for v in h49)
    def score(action):
        if action in EDITABLE_ACTIONS:
            r = action - 1
            return sum((frac(parent_head[r][j]) * h[j] for j in range(49)), F(0))
        return frac(saved_scores6[action])
    base = score(target)
    for competitor in range(6):
        if competitor == target or not mask6[competitor]:
            continue
        c = {}
        if target in EDITABLE_ACTIONS:
            start = 49 * (target - 1)
            for j, value in enumerate(h):
                if value:
                    c[start+j] = value
        if competitor in EDITABLE_ACTIONS:
            start = 49 * (competitor - 1)
            for j, value in enumerate(h):
                if value:
                    c[start+j] = c.get(start+j, F(0)) - value
        c = {j:v for j,v in c.items() if v}
        margin = base - score(competitor)
        strict = competitor < target
        if not c:
            need(margin > 0 if strict else margin >= 0, "fixed-terminal first-index incompatibility")
        yield {"target": target, "competitor": competitor, "m": margin, "c": c,
               "strict_earlier": strict, "variable_row": bool(c)}

def lp_row(row):
    """First-index real-domain proposal: -c.delta + 1[earlier]*t <= m.

    Empty rows are prequalified, not normalized by a new t. The target includes
    WAIT vs STOP, so at least one variable earlier-competitor row exists.
    """
    need(row["variable_row"], "fixed rows are prequalified")
    return {"A": {j:-v for j,v in row["c"].items()},
            "t_coefficient": F(int(row["strict_earlier"])),
            "rhs_original_exact": row["m"]}

def exact_first_tie_gate(rows, delta):
    need(len(delta) == 147 and all(type(v) is F and abs(v) <= ACTUAL_R for v in delta),
         "actual encoded147 rational delta")
    failures = []
    for k, row in enumerate(rows):
        value = row["m"] + sum((v * delta[j] for j,v in row["c"].items()), F(0))
        if not (value > 0 if row["strict_earlier"] else value >= 0):
            failures.append({"row": k, "strict_earlier": row["strict_earlier"],
                             "margin_exact": str(value)})
    return {"passed": not failures, "failures": failures,
            "scope": "stored-H exact-real logits; not an original-machine label certificate"}

def weak_dual_bound(rows, multipliers, cap_multiplier, radius=ACTUAL_R):
    """Any nonnegative proposal gives a valid bound after exact normalization.

    First-index LP includes t<=1. Require sum(mu*strict)+v=1.
    B = sum(mu*m)+v + radius*L1(sum(mu*c)), rebuilt from zero.
    """
    need(len(rows) == len(multipliers) and type(cap_multiplier) is F
         and cap_multiplier >= 0 and type(radius) is F and radius >= 0,
         "exact dual domains")
    q = [F(0) for _ in range(147)]
    rhs, normalization = cap_multiplier, cap_multiplier
    for row, mu in zip(rows, multipliers, strict=True):
        need(row["variable_row"] and type(mu) is F and mu >= 0, "nonnegative exact row multiplier")
        rhs += mu * row["m"]
        normalization += mu * int(row["strict_earlier"])
        for j, value in row["c"].items():
            q[j] += mu * value
    need(normalization == 1, "original exact dual normalization")
    residual = sum(map(abs, q), F(0))
    upper = rhs + radius * residual
    return {"upper_exact": str(upper), "rhs_exact": str(rhs), "q": list(map(str,q)),
            "residual_L1_exact": str(residual), "radius_exact": str(radius),
            "excludes_all_exact_real_first_index_solutions_in_stated_radius": upper <= 0,
            "does_not_by_itself_exclude_machine_F64_solutions": True}
