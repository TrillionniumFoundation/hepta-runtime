"""Reproduce the locked Dec 14 comparison and intervene once per observed decision."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import numpy as np

from branch import PROBES, TOL, fault_checks, score, walk, pay
from target.controller import BLANK, Preview

DATE = "2026-12-14"
PROGRAM = "d02c9372eed44da4ffcbe22eeebadd207658803e4c7813788643d058b089d0c9"
ARCHIVE = "d48d8d4ebb8eb3ef9a4af42a21b100d02a4b030c57580d836215d797ecea935a"
PINS = {
    "chronology/dec14.json": "64238ba1fb9af6183df4af18aded1b0a1569be520d143ffd1f97b2ccb9d924f2",
    "chronology/bi5_r13.py": "085282f586baa04e1ef458543904984af3e2726591f012102c81e144ee8cd115",
    "utility/law.py": "5283138630ff8c2b241b6cc87c6950e9bf909888a245ce2a806a699b626cf3c4",
    "utility/replay.py": "d902f16f6a5a344b9a5e0d8b23875ed06fc227045978f052ec9d55bc0b6f9240",
    "utility/bounds.cpp": "8331de5497f665929d763cd7ee1767c0f1e826966637be564aaf63d182fa7411",
}
ARMS = ("joint", "hour")
ORDER = ["cash_known", "day_NDU_lower", "day_NDU_upper", "hour_NDU_lower", "holes", "calls", "puts"]


def panel(raw):
    s = np.zeros(len(raw["t"]), int)
    s[raw["ix"]] = 1 + raw["code"] + 4 * (raw["post"][:, 0] > .5)
    return SimpleNamespace(t=raw["t"], s=s, y=raw["pay"], S=9)


def passed(values):
    return bool(values[0] > 0 and values[1] > 0 and values[4] == 0)


def match(traces, reference, p, replay, stats):
    closed = np.stack([a.score for a in traces])
    fixed = np.stack([score(p, traces[5].actions, lag, fee, replay.score, stats)
                      for lag, fee in replay.SC])
    np.testing.assert_allclose(closed, reference["closed"], rtol=0, atol=TOL)
    np.testing.assert_allclose(closed[5], reference["nominal"], rtol=0, atol=TOL)
    np.testing.assert_allclose(closed.min(0)[:4], reference["worst"], rtol=0, atol=TOL)
    out = dict(nominal=closed[5].tolist(), worst=closed.min(0)[:4].tolist(),
               max_gaps=int(closed[:, 4].max()), passed=sum(map(passed, closed)),
               frozen_passed=sum(map(passed, fixed)),
               changed_steps=sum(int((a.actions != traces[5].actions).sum()) for a in traces))
    for field in ("max_gaps", "passed", "frozen_passed", "changed_steps"):
        assert out[field] == reference[field]
    return out


def summarize(c, base, fork, j):
    c["tests"] += 1
    c["move_changed"] += int(base.moves[j] != fork.moves[j])
    c["trade_changed"] += int(base.actions[j] != fork.actions[j])
    c["suffix_changed"] += int(np.any(base.actions[j + 1:] != fork.actions[j + 1:]))
    c["cash_changed"] += int(abs(base.score[0] - fork.score[0]) > TOL)
    c["daily_changed"] += int(abs(base.score[1] - fork.score[1]) > TOL)
    c["hourly_changed"] += int(abs(base.score[3] - fork.score[3]) > TOL)
    c["gate_changed"] += int(passed(base.score) != passed(fork.score))


def effect(base, alt, variants, j, direct):
    erase = variants["erase_readout"]
    alternate = ("halted" if alt.before[j][4] else "new_stop" if alt.moves[j] == 2
                 else "spent" if not alt.before[j][1] else "wait")
    return dict(
        alternate=alternate, direct=(base.score - direct)[[0, 1, 3, 4]].tolist(),
        closed=(base.score - erase.score)[[0, 1, 3, 4]].tolist(),
        later_changes=int((base.actions[j + 1:] != erase.actions[j + 1:]).sum()),
        removed={key: bool(v.actions[j] != base.actions[j]) for key, v in variants.items()},
        pass_after_erase=passed(erase.score),
    )


def compact(extras):
    # Opaque labels distinguish decision sites without exposing a clock time, price,
    # table address or a chronological trade list.
    out = {}
    for mode in ARMS:
        for sign, direction in ((1, "Call"), (-1, "Put")):
            keys = [key for key in extras if key[0] == mode and key[2] == sign]
            for i, key in enumerate(sorted(keys, key=lambda k: sha256(repr(k).encode()).digest())):
                rows = extras[key]
                item = dict(cases=len(rows), nominal=rows.get(5),
                            alternate=Counter(z["alternate"] for z in rows.values()),
                            pass_after_erase=sum(z["pass_after_erase"] for z in rows.values()),
                            suffix_changed=sum(z["later_changes"] > 0 for z in rows.values()),
                            removed={probe: sum(z["removed"][probe] for z in rows.values())
                                     for probe in PROBES})
                for name in ("direct", "closed"):
                    values = np.array([z[name] for z in rows.values()])
                    item[name] = {"mean": values.mean(0).tolist(),
                                  "cash_positive": int(np.sum(values[:, 0] > TOL)),
                                  "cash_negative": int(np.sum(values[:, 0] < -TOL)),
                                  "day_changed": int(np.sum(abs(values[:, 1]) > TOL))}
                out[f"{mode}_{direction}_{i + 1}"] = item
    return out


def envelope(p, a, b, lag, fee):
    """Range under the common action prefix and all possible bounded suffix utilities."""
    cut = int(np.flatnonzero(a != b)[0])
    left, right, x, y, coupled = -4., 4., 0., 0., False

    def fold(r, v):
        assert r is not None
        return min(4., max(-4., r + 15 / 16 * v))

    for j in reversed(range(len(a))):
        u, v = [pay(p, j, int(z[j]), lag, fee) for z in (a, b)]
        x, y = fold(u, x), fold(v, y)
        if j < cut:
            assert u == v
            left, right = fold(u, left), fold(u, right)
            coupled |= x == y and abs(x) == 4
    assert left <= min(x, y) <= max(x, y) <= right
    return left, right, coupled


def explain(traced, p, replay, stats):
    rows, bounds = [], []
    for k, (lag, fee) in enumerate(replay.SC):
        a, b = [traced[m][k] for m in ARMS]
        common = np.where(a.actions == b.actions, a.actions, 0)
        only = score(p, common, lag, fee, replay.score, stats)
        effects = np.array([x.score[:4] - only[:4] for x in (a, b)])
        left, right, coupled = envelope(p, a.actions, b.actions, lag, fee)
        if coupled:
            assert abs(a.score[1] - b.score[1]) < TOL
        bounds.append((left, right, coupled))
        rows.append(dict(shared_only=only.tolist(), joint_extra=effects[0].tolist(),
                         hour_extra=effects[1].tolist(),
                         joint_minus_hour=(a.score[:4] - b.score[:4]).tolist(),
                         shared_prefix_NDU=[left, right], same_clip=coupled))
    return dict(nominal=rows[5], scenarios=len(rows),
                same_clip=sum(x[2] for x in bounds),
                negative_prefix_upper=sum(x[1] < 0 for x in bounds),
                largest_prefix_upper=max(x[1] for x in bounds),
                negative_joint_minus_hour_NDU=sum(z["joint_minus_hour"][1] < -TOL for z in rows))


def study(view, pr, panels, reference, law, replay):
    stats, extras = Counter(), defaultdict(dict)
    first_shared = {m: {} for m in ARMS}
    clocks = {}
    for name in "YWXZA":
        p = panel(panels[name])
        gold = reference["clocks"][name]
        assert len(p.t) == gold["slots"] and np.count_nonzero(p.s) == gold["observed"]
        traced = {m: [walk(view, pr, law, replay, p, m, l, f, stats) for l, f in replay.SC]
                  for m in ARMS}
        if name == "Y":
            comparison = explain(traced, p, replay, stats)
            faults = fault_checks(view, traced["joint"][5], p, PROGRAM)
        clocks[name] = {}
        for mode in ARMS:
            ref = gold["arms"][mode]
            result = match(traced[mode], ref, p, replay, stats)
            changes = {probe: Counter() for probe in PROBES}
            other = "joint" if mode == "hour" else "hour"
            for k, (lag, fee) in enumerate(replay.SC):
                base = traced[mode][k]
                alt = traced[other][k]
                for j in range(len(p.t)):
                    variants = {}
                    for op in PROBES:
                        v = walk(view, pr, law, replay, p, mode, lag, fee, stats, base, j, op)
                        variants[op] = v
                        summarize(changes[op], base, v, j)
                    if name != "Y" or base.actions[j] == 0:
                        continue
                    if base.actions[j] != alt.actions[j] or j == np.flatnonzero(base.actions)[0]:
                        assert variants["erase_readout"].actions[j] == 0
                        masked = base.actions.copy()
                        masked[j] = 0
                        direct = score(p, masked, lag, fee, replay.score, stats)
                        measured = effect(base, alt, variants, j, direct)
                        if base.actions[j] == alt.actions[j]:
                            assert j == np.flatnonzero(alt.actions)[0]
                            del measured["alternate"]
                            first_shared[mode][k] = measured
                        else:
                            assert alt.actions[j] == 0
                            key = (mode, j, int(base.actions[j]))
                            extras[key][k] = measured
                assert view.digest() == PROGRAM
                stats["base_slots"] += len(p.t)
                stats["paths"] += 1
            result["probes"] = changes
            clocks[name][mode] = result
    for mode, rows in first_shared.items():
        assert len(rows) == 12
        comparison[f"first_common_{mode}"] = dict(
            nominal=rows[5], pass_after_erase=sum(r["pass_after_erase"] for r in rows.values()),
            lower_improved_after_erase=sum(r["closed"][1] < -TOL for r in rows.values()),
            removed={k: sum(r["removed"][k] for r in rows.values()) for k in PROBES})
    assert stats["base_slots"] == 2976 and stats["paths"] == 120
    assert stats["writes"] == stats["inverses"] == stats["base_slots"] * (len(PROBES) + 1)
    stats["single_step_interventions"] = stats["base_slots"] * len(PROBES)
    gate = {m: all(c[m]["passed"] == 12 for c in clocks.values()) for m in ARMS}
    assert all(gate[m] == reference["gate"][m] for m in ARMS)
    return dict(date=DATE, program_sha256=PROGRAM, sample_sha256=ARCHIVE, sources=PINS,
                stats=stats, faults=faults, order=ORDER, clocks=clocks, gate=gate,
                delta_order=[ORDER[k] for k in (0, 1, 3, 4)], y_extras=compact(extras),
                y_comparison=comparison)


def run(root, sample, daydir):
    for rel, h in PINS.items():
        assert sha256((root / rel).read_bytes()).hexdigest() == h
    assert sha256(sample.read_bytes()).hexdigest() == ARCHIVE
    sys.path[:0] = [str(root / "utility"), str(root / "chronology")]
    import law
    import replay
    from bi5_r13 import build
    ref = json.loads((root / "chronology/dec14.json").read_bytes())
    panels, audit = build(daydir, DATE)
    assert not audit["missing_hours"] and audit["hours"] == ref["hours"]
    assert audit["panels"] == ref["data"] and ref["date"] == DATE and ref["order"] == ORDER
    assert replay.SC == [(lag, fee) for lag in range(3) for fee in (0., .1, .25, .5)]
    d = law.load(sample)
    pr = law.program(law.compile_solver(), law.empirical(d, "joint")[0], 32)
    image = pr.W.astype("<f4").tobytes() + pr.L.astype("<f8").tobytes()
    assert pr.sha == ref["program"] == PROGRAM and pr.blank == BLANK
    view = Preview()
    with view.apply(image, PROGRAM):
        report = study(view, pr, panels, ref, law, replay)
    assert view.digest() == BLANK and view.applied == view.restored == 8
    report["inverse"] = dict(sha256=view.digest(), restored_pages=view.restored)
    return report


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("enable assertions")
    report = run(*(Path(x).resolve(strict=True) for x in sys.argv[1:]))
    print(json.dumps(report, allow_nan=False, indent=2, sort_keys=True))
