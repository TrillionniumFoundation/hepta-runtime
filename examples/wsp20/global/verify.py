"""Compare the HIA preview against the R20 law and replay modules on the pinned R13 sample."""
from collections import Counter
from hashlib import sha256
import json
import math
from pathlib import Path
import sys

import numpy as np

from controller import BLANK, PAGE, Q, Day, Preview, ndu, quantize

SAMPLE = "d48d8d4ebb8eb3ef9a4af42a21b100d02a4b030c57580d836215d797ecea935a"
PROGRAM = "d02c9372eed44da4ffcbe22eeebadd207658803e4c7813788643d058b089d0c9"


def payment(move, p, i, lag, fee):
    if move not in (-1, 1):
        return 0.
    gross, cost = p.y[i, lag]
    y = move * gross - cost - fee
    return float(y) if math.isfinite(y) else None


def compare(law, replay, view, pr, p, ids, lag, fee, counts, maxima):
    expected = law.decide(p, ids, pr, "joint", lag, fee)
    day = Day(view, len(ids))
    b, l, h, halted = 2, 0, 32, False
    rewards, actual = [], []
    counts["paths"] += 1
    for j, i in enumerate(ids):
        t = 40 - len(ids) + j
        if j % 4 == 0:
            b = 2
        s = int(p.s[i])
        move = day.pick(s)
        reference = 2 if halted else int(pr.W[t, s, b, h * (h + 1) // 2 + l])
        action = 0 if move == 2 else move
        counts["slots"] += 1
        counts["policy_diff"] += int(move != reference)
        counts["action_diff"] += int(action != expected[j])
        counts["calls"] += int(action == 1)
        counts["puts"] += int(action == -1)
        counts["first_stops"] += int(move == 2 and not halted)
        actual.append(action)
        # No successor or payment is passed across the pick ABI.
        y = payment(move, p, i, lag, fee)
        rewards.append(y)
        ns = int(p.s[ids[j + 1]]) if j + 1 < len(ids) else 0
        day.feedback(ns, y)
        if y is not None:
            clip = min(8., max(-8., y))
            maxima["reward_Q_error"] = max(maxima["reward_Q_error"], abs(clip - quantize(y) / Q))

        ry = payment(reference, p, i, lag, fee)
        halted = reference == 2 or ry is None
        b -= int(reference in (-1, 1))
        if j % 4 == 3:
            b = 2
        if not halted and t < 39:
            l, h = law.memory(32, l, h, ry, pr.L[t + 1, ns, b])
            counts["memory_updates"] += 1
            if j % 4 == 3 and (l, h) != (0, 32):
                counts["noninitial_memory_across_hours"] += 1
        k, rights, u, v, stop, pending = day.state
        counts["control_diff"] += int((k, rights, stop, pending) != (t + 1, b, int(halted), 0))
        counts["memory_diff"] += int((u, v) != (l, h))
    lower, upper, missing = ndu(rewards)
    cash, low, high, _, holes, *_ = replay.score(expected, p.y[ids], lag, fee)
    counts["unpriced"] += missing
    counts["hole_count_diff"] += int(missing != holes)
    known = np.array([x if x is not None else 0. for x in rewards])
    for name, diff in (("daily_lower_error", lower - low), ("daily_upper_error", upper - high),
                       ("host_cash_error", float(np.sum(known) - cash))):
        maxima[name] = max(maxima[name], float(abs(diff)))
    return np.array(actual, "<i1").tobytes()


def fault_checks(image):
    view = Preview()
    results = {}
    for name, payload in (("truncated", image[:-1]), ("extended", image + b"\0"),
                          ("mutated", image[:-1] + bytes([image[-1] ^ 1]))):
        try:
            with view.apply(payload, PROGRAM):
                raise AssertionError("accepted corrupt payload")
        except ValueError:
            assert view.applied == 0 and view.digest() == BLANK
            results[name] = "rejected_before_write"

    class Partial(Preview):
        def _exchange(self, start, source, target):
            if start == 3 * PAGE:
                raise InterruptedError("injected after third page")
            super()._exchange(start, source, target)

    for cls, count in ((Partial, 3), (Preview, 8)):
        view = cls()
        try:
            with view.apply(image, PROGRAM):
                if count != 8:
                    raise AssertionError("partial preview exposed")
                raise InterruptedError("injected during replay")
        except InterruptedError:
            assert view.applied == view.restored == count and view.digest() == BLANK
            results[f"interrupt_after_{count}"] = "restored"
    return results


def run(law, replay, data, pr):
    image = pr.W.astype("<f4").tobytes() + pr.L.astype("<f8").tobytes()
    assert pr.sha == sha256(image).hexdigest() == PROGRAM and pr.blank == BLANK
    assert replay.SC == [(lag, fee) for lag in range(3) for fee in (0., .1, .25, .5)]
    report = {"sample_sha256": SAMPLE, "program_sha256": PROGRAM, "bytes": len(image),
              "faults": fault_checks(image), "grid": 32, "fee_bp": [0., .1, .25, .5],
              "lag_ms": [1, 250, 1000], "clocks": {}}
    counts = Counter()
    view = Preview()
    with view.apply(image, PROGRAM):
        report["value_Q_error"] = float(np.max(abs(view.values / Q - pr.L)))
        report["preview_sha256"] = view.digest()
        for clock in "YWXZ":
            p = law.panel(data, clock, "joint")
            days = p.t // law.DAY
            dates = np.unique(days)
            assert len(dates) == 9
            c, m, digest = Counter(), Counter(), sha256()
            for d in dates:
                ids = np.flatnonzero(days == d)
                for lag, fee in replay.SC:
                    digest.update(compare(law, replay, view, pr, p, ids, lag, fee, c, m))
            counts.update(c)
            report["clocks"][clock] = dict(c, **m, action_sha256=digest.hexdigest())
    assert view.digest() == BLANK
    report.update(totals=counts, pages_written=view.applied, pages_restored=view.restored,
                  rollback_sha256=view.digest())
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
    assert counts["slots"] == 9072 and counts["paths"] == 432
    assert not any(n for key, n in counts.items() if key.endswith("_diff"))
    assert all(v["daily_lower_error"] < 1e-12 and v["daily_upper_error"] < 1e-12
               and v["host_cash_error"] == 0 for v in report["clocks"].values())


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("enable assertions")
    sys.path.insert(0, str(Path(sys.argv[1]).resolve(strict=True)))
    import law
    import replay
    assert sha256(Path(sys.argv[2]).read_bytes()).hexdigest() == SAMPLE
    source = law.load(sys.argv[2])
    model = law.program(law.compile_solver(), law.empirical(source, "joint")[0], 32)
    run(law, replay, source, model)
