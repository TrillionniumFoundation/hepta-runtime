"""Single-slot interventions on the pinned, private HIA preview."""
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
import math

import numpy as np

from target.controller import H, Q, BAD, buf, check, ndu, quantize

RESET = ("reset", "reset_low", "reset_high", "skip_update")
PROBES = RESET + ("erase_readout", "other_layer", "reset_other_layer")
TOL = 1e-12


@contextmanager
def edit(span, replacement, counts):
    """Native compare-and-swap with an inverse even on an exception."""
    source = span.copy()
    if not span.flags.writeable or replacement.dtype != span.dtype or replacement.shape != span.shape:
        raise ValueError("edit shape")
    check(H.w20_swap(*buf(source), *buf(replacement), *buf(span)))
    counts["writes"] += 1
    counts["changed"] += int(source.tobytes() != replacement.tobytes())
    try:
        assert span.tobytes() == replacement.tobytes()
        yield
    finally:
        check(H.w20_swap(*buf(replacement), *buf(source), *buf(span)))
        assert span.tobytes() == source.tobytes()
        counts["inverses"] += 1


def tick(mode, n, j):
    return 40 - n + j if mode == "joint" else 36 + j % 4


def pay(p, j, move, lag, fee):
    if abs(move) != 1:
        return 0.
    gross, cost = p.y[j, lag]
    amount = move * gross - cost - fee
    return float(amount) if math.isfinite(amount) else None


def pair(before, previous, op):
    if op in ("reset", "reset_other_layer"):
        return (0, 32)
    if op == "reset_low":
        return (0, before[3])
    if op == "reset_high":
        return (before[2], 32)
    if op == "skip_update":
        return previous[2:4]
    return before[2:4]


def address(memory, s):
    t, b, l, h, _, _ = memory
    return t, s, b, h * (h + 1) // 2 + l


def cell(view, key):
    k = 4 * int(np.ravel_multi_index(key, view.w.shape))
    return view._scratch[k:k + 4].view("<f4")


def select(view, pr, mem, before, previous, s, other_t, op, counts):
    """Stage an intervention, check the scalar move and return the native move."""
    l, h = pair(before, previous, op)
    # Clone the altered state before undoing the write. Only the fork sees the intervention.
    if op in RESET or op == "reset_other_layer":
        with edit(mem[2:4], np.array([l, h], "<i8"), counts):
            fork = mem.copy()
        assert tuple(mem.tolist()) == before
        mem = fork
    state = (*before[:2], l, h, *before[4:])
    assert tuple(mem.tolist()) == state
    key = address(state, s)
    action = int(pr.W[key])
    if op in ("erase_readout", "other_layer", "reset_other_layer"):
        replacement = 0 if op == "erase_readout" else int(pr.W[other_t, *key[1:]])
        with edit(cell(view, key), np.array([replacement], "<f4"), counts):
            assert int(view.w[key]) == replacement
            native = H.w20_pick(*buf(view.w[key[0]]), *buf(mem), s)
        assert int(view.w[key]) == action
        action = replacement
    else:
        native = H.w20_pick(*buf(view.w[key[0]]), *buf(mem), s)
    move = 2 if state[4] else action
    expected = {0: 0, 1: 1, 2: 2, -1: 3}[move]
    counts["move_diff"] += int(native != expected)
    assert native == expected
    assert tuple(mem.tolist()) == (*state[:5], native + 1)
    return mem, state, (0, 1, 2, -1)[native]


def reference_step(law, pr, state, move, amount, ns):
    t, b, l, h, _, _ = state
    stop = move == 2 or amount is None
    b = 2 if (t + 1) % 4 == 0 else b - int(abs(move) == 1)
    if not stop and t < 39:
        l, h = law.memory(32, l, h, amount, pr.L[t + 1, ns, b])
    return t + 1, b, l, h, int(stop), 0


def score(p, acts, lag, fee, scalar, stats):
    amounts = [pay(p, j, int(a), lag, fee) for j, a in enumerate(acts)]
    lo, hi, missing = ndu(amounts)
    hourly = sum(ndu(amounts[i:i + 4])[0] for i in range(0, len(acts), 4))
    known = float(np.sum(np.array([0. if a is None else a for a in amounts])))
    result = np.array([known, lo, hi, hourly, missing, (acts == 1).sum(), (acts == -1).sum()])
    ref = np.array(scalar(acts, p.y, lag, fee))
    err = abs(result - ref)
    assert np.all(err[[0, 4, 5, 6]] == 0) and np.max(err[1:4]) < TOL
    stats["scores"] += 1
    stats["max_utility_error"] = max(stats["max_utility_error"], float(np.max(err[1:4])))
    return result


@dataclass
class Trace:
    before: list
    moves: list
    actions: np.ndarray
    score: np.ndarray
    gaps: list


def walk(view, pr, law, replay, p, mode, lag, fee, stats, base=None, at=0, op=None):
    assert view.active and mode in ("joint", "hour") and (base is None or op in PROBES)
    n = len(p.t)
    if base is None:
        assert at == 0 and op is None
        before, moves, gaps = [], [], []
        start = (tick(mode, n, 0), 2, 0, 32, 0, 0)
    else:
        before, moves, gaps = base.before[:at], base.moves[:at], base.gaps[:at]
        start = base.before[at]
    mem = np.array(start, "<i8")
    state = start
    other = "hour" if mode == "joint" else "joint"
    for j in range(at, n):
        boundary = j == 0 or (mode == "hour" and j % 4 == 0)
        if boundary:
            # A genuine missing fill halts the entire day in law.decide. A STOP
            # selected by the hourly policy expires after that hour.
            state = (tick(mode, n, j), 2, 0, 32, int(any(gaps)), 0)
            mem = np.array(state, "<i8")
        assert state == tuple(mem.tolist()) and state[0] == tick(mode, n, j)
        prior = state if boundary else before[-1]
        before.append(state)
        s = int(p.s[j])
        mem, chosen, move = select(view, pr, mem, state, prior, s, tick(other, n, j),
                                   op if j == at else None, stats)
        moves.append(move)
        # Neither mark nor successor is passed to the decision call.
        amount = pay(p, j, move, lag, fee)
        gaps.append(amount is None)
        ns = int(p.s[j + 1]) if j + 1 < n else 0
        encoded = 0 if amount is None else quantize(amount)
        check(H.w20_feedback(*buf(view.values[state[0] + 1]), *buf(mem),
                             ns, encoded, int(amount is not None)))
        expected = reference_step(law, pr, chosen, move, amount, ns)
        state = tuple(mem.tolist())
        stats["state_diff"] += int(expected != state)
        assert expected == state
        stats["steps"] += 1
    acts = np.array([0 if m == 2 else m for m in moves], dtype=int)
    if base is None:
        gold = law.decide(p, np.arange(n), pr, mode, lag, fee)
        stats["action_diff"] += int(np.count_nonzero(acts != gold))
        assert np.array_equal(acts, gold)
    metrics = score(p, acts, lag, fee, replay.score, stats)
    return Trace(before, moves, acts, metrics, gaps)


def fault_checks(view, baseline, panel, digest):
    """Exercise corruption paths against the live private readback and genuine addresses."""
    j = int(np.flatnonzero(baseline.actions != 0)[0])
    state = baseline.before[j]
    t, s = state[0], int(panel.s[j])
    mem = np.array(state, "<i8")
    before = mem.tobytes()
    key = address(state, s)
    slot = cell(view, key)
    wpage = view.w[t]
    ops = Counter()
    for code in (np.nan, np.inf, 42):
        with edit(slot, np.array([code], "<f4"), ops):
            assert H.w20_pick(*buf(wpage), *buf(mem), s) == BAD and mem.tobytes() == before
    stale = np.array([0], "<f4")
    replacement = np.array([2], "<f4")
    assert H.w20_swap(*buf(stale), *buf(replacement), *buf(slot)) == BAD
    assert view.digest() == digest
    for part, bad in [(mem[2:4], [32, 1]), (mem[1:2], [-1]), (mem[5:6], [4])]:
        with edit(part, np.array(bad, "<i8"), ops):
            damaged = mem.tobytes()
            assert H.w20_pick(*buf(wpage), *buf(mem), s) == BAD and mem.tobytes() == damaged
        assert mem.tobytes() == before
    # Inject an exception after the actual row write. It must leave the preview reusable.
    try:
        with edit(slot, np.array([0], "<f4"), ops):
            assert H.w20_pick(*buf(wpage), *buf(mem), s) == 0
            raise InterruptedError("injected after an address-specific erase")
    except InterruptedError:
        pass
    assert view.digest() == digest
    mem = np.array(state, "<i8")
    assert H.w20_pick(*buf(wpage), *buf(mem), s) in (1, 3)
    pending = mem.tobytes()
    a = pay(panel, j, int(baseline.actions[j]), 1, .1)
    ns = int(panel.s[j + 1])
    expected = baseline.before[j + 1]
    corner = address(expected, ns)[1:]
    page = view.values[t + 1].copy()
    spot = page.reshape(-1)
    index = np.ravel_multi_index(corner, page.shape)
    with edit(spot[index:index + 1], np.array([4 * Q + 1], "<i8"), ops):
        assert H.w20_feedback(*buf(page), *buf(mem), ns, quantize(a), 1) == BAD
        assert mem.tobytes() == pending
    check(H.w20_feedback(*buf(page), *buf(mem), ns, quantize(a), 1))
    assert tuple(mem.tolist()) == expected and view.digest() == digest
    return dict(ops, rejected_bad_f32=3, rejected_stale_before=1, rejected_state=3,
                rejected_value=1, recovered_exception=1, verified_followup=True)
