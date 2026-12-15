"""Verify whole slabs against an independent oracle and every root action against thin.cpp."""
import ctypes as ct
from hashlib import sha256
import json
from pathlib import Path
import sys

import numpy as np

from solver import DEN, UNIT, MASK, ROOT, solve, pack

PINS = {
    "law.py": "5283138630ff8c2b241b6cc87c6950e9bf909888a245ce2a806a699b626cf3c4",
    "adversary.py": "40d575a72bf8dc03866efa80bee49755f5b0ca2a1bbb9aa93507f9cf388ceb34",
    "thin.cpp": "1840ae9e5439a02f4a464e6c5196c0b67b2dc8d9e74a01e4b8b9b5502c5441d9",
    "reduced.json": "5af983057ce098c03df407cf791424d103ff9eababcb4b21af81f573d9459157",
}
SAMPLE = "d48d8d4ebb8eb3ef9a4af42a21b100d02a4b030c57580d836215d797ecea935a"


def oracle():
    fn = ct.CDLL(str(ROOT / "target/check.so")).check_slab
    fn.argtypes = [np.ctypeslib.ndpointer(dtype="<i8", flags="C_CONTIGUOUS")] * 7 + [ct.c_int] * 4
    fn.restype = ct.c_int64
    return fn


def full_interval(reference, events, n, eps):
    """Original solver and input convention. No packet data taken from the HIA result."""
    ptr = np.cumsum([0] + [len(s) for s, _ in events], dtype=np.int32)
    successor = np.concatenate([s for s, _ in events]).astype(np.int32)
    pay = np.concatenate([r for _, r in events])
    reward = np.ceil(np.clip(pay, -8, 8) * UNIT).astype("<i8")
    out = np.full((40, 9, 3, 3), MASK, dtype="<i8")
    reference(40, 9, n, eps, ptr, successor, reward, out)
    return out


def summary(full, n, eps):
    wait = full[..., 0]
    moves = full[:, 1:, 1:, 1:]
    return dict(n=n, eps=eps, max_wait=int(wait.max()), max_exercise=int(moves.max()),
                by_slot=[int(moves[j::4].max()) for j in range(4)],
                max_root=int(full[0, :, 2].max()), all_zero=bool(max(wait.max(), moves.max()) == 0))


def verify(packet, n, eps, *, slab=None):
    check = oracle()
    digest = sha256()
    bins = np.zeros(4, dtype=np.int64)
    tail = np.empty((9, 3, n + 1), "<i8")
    full = np.empty((40, 9, 3, 3), "<i8")
    calls = 0
    cursor = 40
    for start, end, block in solve(packet, n, eps, slab=slab):
        assert end == cursor
        calls += 1
        mismatch = check(packet, tail, *block, start, end, n, eps)
        if mismatch:
            raise RuntimeError(f"reference mismatch at slab {start}..{end}, code {mismatch}")
        assert np.array_equal(tail, block[3][0])
        for j, seq in enumerate(block[:3]):
            full[start:end, :, :, j] = seq[..., 0]
        for local in range(end - start - 1, -1, -1):
            for array in block:
                digest.update(array[local].tobytes())
        bins += np.bincount(block[-1].ravel(), minlength=4)
        cursor = start
    assert cursor == 0 and bins.sum() == 40 * 27 * (n + 1)
    return full, dict(upper=summary(full, n, eps), calls=calls, table_sha256=digest.hexdigest(),
                      valid_actions=40 * 59 * (n + 1), values=40 * 27 * (n + 1),
                      argmax_counts=bins.tolist(), checked_words=40 * 27 * 5 * (n + 1))


def archive(utility, sample, selected):
    for file, key in PINS.items():
        if sha256((utility / file).read_bytes()).hexdigest() != key:
            raise ValueError(f"unexpected reference file {file}")
    assert sha256(sample.read_bytes()).hexdigest() == SAMPLE
    sys.path.insert(0, str(utility))
    import law
    import adversary
    frozen = json.loads((utility / "reduced.json").read_bytes())
    events, _ = law.empirical(law.load(sample), "joint")
    packet = pack(events)
    assert frozen["unit"] == UNIT and frozen["denominator"] == DEN
    assert adversary.lower(events) == frozen["witness"]
    reference = adversary.build("thin")
    reports = []
    for expected in frozen["upper"]:
        n, eps = expected["n"], expected["eps"]
        if selected and n not in selected:
            continue
        full, record = verify(packet, n, eps)
        original = full_interval(reference, events, n, eps)
        assert np.array_equal(full, original)
        assert record["upper"] == expected
        record["full_interval_sha256"] = sha256(full.tobytes()).hexdigest()
        reports.append(record)
        print("verified", n, eps, record["upper"]["max_exercise"], file=sys.stderr, flush=True)
    if not reports or selected.difference(r["upper"]["n"] for r in reports):
        raise ValueError("unrecognized grid")
    return dict(unit=UNIT, denominator=DEN, pins=PINS, archive=SAMPLE, lower_witness_matches=True,
                law_sha256=sha256(packet.tobytes()).hexdigest(), records=sum(len(s) for s, _ in events),
                runs=reports)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    report = archive(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(),
                     set(map(int, sys.argv[3:])))
    print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
