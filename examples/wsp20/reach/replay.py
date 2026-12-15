"""Replay the observed spreads and v8 slot ids. The gate receives no logits or outcomes."""
from fractions import Fraction as F
from hashlib import sha256
import json
from pathlib import Path
import sys

import numpy as np

from gate import Q, FEE, dispatch, screen
from oracle import verify

SAMPLE = "d48d8d4ebb8eb3ef9a4af42a21b100d02a4b030c57580d836215d797ecea935a"
HOURS = "64b555ce3c7b26604fcf6518ee2aaf3e4d0cd2a010f67845d928f38dd297a625"
PINS = {
    "chronology/bi5_r13.py": "085282f586baa04e1ef458543904984af3e2726591f012102c81e144ee8cd115",
    "reopen/reach.json": "921fb521e387bc10ca57d27a901d8942eb15dd99820504864d05a8d8a4e913e0",
    "reopen/odds.json": "cfeef3012d92a33ad48b8173222f82f2ecf3caa38b55ac738b96dc852bcad079",
}
PRICE = "price_logits_only"


def states(ix, cost):
    return [(int(j) % 4, float(x)) for j, x in zip(ix, cost, strict=True)]


def observations(root, archive, daydir):
    for rel, expected in PINS.items():
        if sha256((root / rel).read_bytes()).hexdigest() != expected:
            raise ValueError(f"unrecognized input {rel}")
    if sha256(archive.read_bytes()).hexdigest() != SAMPLE:
        raise ValueError("archive mismatch")
    sys.path.insert(0, str(root / "chronology"))
    import bi5_r13
    panels, receipt = bi5_r13.build(daydir, "2026-12-14")
    digest = sha256(b"".join(bytes.fromhex(receipt["hours"][str(k)]["sha256"])
                             for k in range(5, 16))).hexdigest()
    assert digest == HOURS and not receipt["missing_hours"]
    with np.load(archive, allow_pickle=False) as source:
        calibration = {k: source[k] for k in ("alpha", "beta", "M", "V")}
        history = {c: states(source[c + "_ix"], source[c + "_cost"]) for c in "TAYWXZ"}
    current = {c: states(panels[c]["ix"], panels[c]["cost"]) for c in "YWXZA"}
    assert sum(map(len, current.values())) == 121 and sum(map(len, history.values())) == 1634
    return calibration, current, history


def check_sharp(ref, exact):
    call, put, tv, levels, _, _, _ = zip(*exact)
    assert all(a is not None for a in levels)
    assert ref["pairs"] == len(exact)
    for name, scores in (("call", call), ("put", put)):
        assert ref["positive_" + name] == sum(v > 0 for v in scores)
        assert ref["high_" + name] == float(max(scores))
    assert ref["min_tv"] == float(min(tv))
    assert ref["median_tv"] == float(sorted(tv)[len(tv) // 2])
    assert ref["shared"]["inf"] == float(max(tv))
    assert ref["alpha_inf_any"] == float(min(levels))
    assert ref["alpha_inf_all"] == float(max(levels))


def summarize(policy, rows, ref=None):
    report = screen(policy, rows, scope=PRICE, goal="call")
    exact, error = verify(policy, FEE, rows, report)
    if ref is not None:
        check_sharp(ref, exact[1:])
    data = report.bounds.reshape(-1, 7)
    tv = np.sort(data[:, 4])
    eligible = data[:, 5] >= 0
    both = {}
    for code, name in enumerate(("call", "put")):
        lo, hi = data[:, 2 * code], data[:, 2 * code + 1]
        count = sum(z[code] > 0 for z in exact[1:])
        assert int((lo > 0).sum()) <= count <= int((hi > 0).sum())
        both[name] = dict(max_upper=float(hi.max() / Q), upper_positive=int((hi > 0).sum()),
                          exact_positive=count, lower_positive=int((lo > 0).sum()))
    return dict(states=len(rows), pairs=len(data), directions=both,
                tv_min_floor=float(tv[0] / Q), tv_median_floor=float(tv[len(tv) // 2] / Q),
                tv_shared_floor=float(tv[-1] / Q), alpha_rows=int(eligible.sum()),
                alpha_min_floor=float(data[eligible, 5].min() / Q),
                alpha_max_floor=float(data[eligible, 5].max() / Q),
                max_abs_error=error, result_sha256=sha256(data.tobytes()).hexdigest())


def cohort(policy, groups, reference=None):
    clocks = {c: summarize(policy, x, None if reference is None else reference["clocks"][c])
              for c, x in groups.items()}
    rows = [p for group in groups.values() for p in group]
    total = summarize(policy, rows, None if reference is None else reference["total"])
    goals = {name: screen(policy, rows, scope=PRICE, goal=name).decision
             for name in ("call", "put", "both", "either", "other")}
    assert goals == dict(call="prune", put="review", both="prune",
                         either="review", other="out_of_scope")
    assert screen(policy, rows, scope="other", goal="call").decision == "out_of_scope"
    callbacks = []
    status = {}
    for name in ("call", "put", "both", "either", "nll"):
        status[name], _ = dispatch(lambda: callbacks.append(name), policy, rows,
                                   scope=PRICE, goal=name)
    status["other_scope"], _ = dispatch(lambda: callbacks.append("other_scope"),
                                        policy, rows, scope="other", goal="call")
    assert callbacks == ["put", "either", "nll", "other_scope"]
    assert status["call"] == status["both"] == "prune"
    return dict(clocks=clocks, total=total, logits_only=goals,
                dry_run_callbacks=callbacks)


def odds_checks(policy, rows, reference):
    out = {}
    for label, gold in reference["odds"].items():
        k = int(label)
        result = screen(policy, rows, scope=PRICE, goal="call", odds=k)
        assert result.decision == "out_of_scope"
        exact, error = verify(policy, FEE, rows, result, k)
        data = result.bounds.reshape(-1, 7)
        count = int((data[:, 6] > 0).sum())
        assert count == gold["possible_rows"] == sum(x[4] > 0 for x in exact[1:])
        shared = None
        if gold["shared"]:
            shared = float(data[:, 4].max() / Q)
            assert gold["shared"]["inf"] == float(max(x[2] for x in exact[1:]))
            assert shared <= gold["shared"]["inf"]
        out[label] = dict(nonexcluded_pairs=count, shared_tv_floor=shared, max_abs_error=error)
    return out


def replay(root, sample, daydir):
    policy, current, history = observations(root, sample, daydir)
    reference = json.loads((root / "reopen/reach.json").read_bytes())
    ratios = json.loads((root / "reopen/odds.json").read_bytes())
    rows = [item for group in current.values() for item in group]
    base = screen(policy, rows)
    exact, _ = verify(policy, FEE, rows, base)
    check_sharp(reference["zero_spread_zero_Q"], [exact[0]])
    total = sum(F(float(x)) for x in policy["beta"]) + F(float(policy["alpha"]))
    for j in range(2):
        assert F(int(base.monotone_upper[j]), Q) >= exact[0][j] + 4 * abs(total - 1)
    assert float(exact[0][0] + 4 * abs(total - 1)) == reference["zero_spread_call_upper"]
    assert np.all(np.diff(policy["V"], axis=1) >= 0)
    return dict(archive=SAMPLE, hour_commitment=HOURS, pins=PINS, scale=Q,
                universal_call_upper=float(base.monotone_upper[0] / Q),
                universal_put_upper=float(base.monotone_upper[1] / Q),
                zero_spread_tv_floor=float(base.zero_spread[4] / Q),
                dec14=cohort(policy, current, reference), history=cohort(policy, history),
                odds=odds_checks(policy, rows, ratios))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    print(json.dumps(replay(*(Path(x).resolve() for x in sys.argv[1:])),
                     indent=2, sort_keys=True, allow_nan=False))
