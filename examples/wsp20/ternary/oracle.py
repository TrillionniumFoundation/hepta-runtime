"""Independent NumPy/Python oracles. Never executes the HIA authoring source."""
import math
import numpy as np

SCALE, MISSING = 10**9, -10**15
FEES = (0., .1, .25, .5)


def exact_round(x):
    """Round exact binary64 x * scale, including negative ties, without double rounding."""
    if not math.isfinite(x):
        raise ValueError('nonfinite payment')
    numerator, denominator = float(x).as_integer_ratio()
    sign = -1 if numerator < 0 else 1
    whole, rest = divmod(abs(numerator) * SCALE, denominator)
    return sign * (whole + (2 * rest > denominator or
                           (2 * rest == denominator and whole % 2 == 1)))


def quantize(marks):
    marks = np.asarray(marks)
    if (marks.dtype != np.dtype('<f8') or marks.ndim != 4 or marks.shape[-2:] != (3, 2)
            or np.isinf(marks).any() or
            not np.array_equal(np.isnan(marks[..., 0]), np.isnan(marks[..., 1])) or
            np.any(marks[..., 1][np.isfinite(marks[..., 1])] < 0)):
        raise ValueError('settlement marks')
    days, slots = marks.shape[:2]
    result = np.full((days, slots, 12, 2), MISSING, dtype='<i8')
    for d in range(days):
        for t in range(slots):
            for lag in range(3):
                gross, cost = map(float, marks[d, t, lag])
                if math.isnan(gross):
                    continue
                for f, fee in enumerate(FEES):
                    for side, action in enumerate((1, -1)):
                        value = exact_round(action * gross - cost - fee)
                        if abs(value) > 10**12:
                            raise ValueError('payment exceeds locked native domain')
                        result[d, t, 4 * lag + f, side] = value
    return result


def actions(states, policies):
    states = np.asarray(states)
    policies = np.asarray(policies)
    digits = policies[:, None] // (3 ** np.arange(8)) % 3
    table = np.array([0, 1, -1])[digits]
    proposed = table[:, np.maximum(states, 0)] * (states >= 0)
    hours = proposed.reshape(len(policies), states.shape[0], -1, 4)
    return (hours * ((hours != 0).cumsum(axis=-1) <= 2)).reshape(proposed.shape)


def integer_metrics(states, payments, policies):
    """Parallel actions plus vector folding, unlike the scalar native evaluator."""
    acts = actions(states, policies)
    n, days, slots = acts.shape
    result = np.zeros((n, days, 12, 7), dtype='<i8')
    lower = np.zeros((n, days, 12), dtype='<i8')
    upper = lower.copy()
    hour = lower.copy()
    for t in range(slots - 1, -1, -1):
        if t % 4 == 3:
            hour[:] = 0
        a = acts[:, :, t, None]
        reward = np.where(a == 1, payments[None, :, t, :, 0],
                          np.where(a == -1, payments[None, :, t, :, 1], 0))
        missing = reward == MISSING
        result[..., 0] += np.where(missing, 0, reward)
        result[..., 4] += missing
        result[..., 5] += a == 1
        result[..., 6] += a == -1
        for value, penalty in ((lower, -4 * SCALE), (upper, 4 * SCALE), (hour, -4 * SCALE)):
            discounted = np.sign(value) * ((15 * np.abs(value)) // 16)
            value[:] = np.where(missing, penalty,
                                np.clip(reward + discounted, -4 * SCALE, 4 * SCALE))
        if t % 4 == 0:
            result[..., 3] += hour
    result[..., 1] = lower
    result[..., 2] = upper
    return result


def float_metrics(acts, marks):
    """Raw F64 settlement, with the locked original order of each subtraction."""
    days, slots = acts.shape
    result = np.zeros((days, 12, 7), dtype='<f8')
    for d in range(days):
        for lag in range(3):
            for f, fee in enumerate(FEES):
                cash = np.where(acts[d] != 0,
                                acts[d] * marks[d, :, lag, 0] - marks[d, :, lag, 1] - fee, 0.)
                lower = upper = hour = total = 0.
                for t in range(slots - 1, -1, -1):
                    if t % 4 == 3:
                        hour = 0.
                    reward = float(cash[t])
                    if math.isfinite(reward):
                        lower = min(4., max(-4., reward + 15 / 16 * lower))
                        upper = min(4., max(-4., reward + 15 / 16 * upper))
                        hour = min(4., max(-4., reward + 15 / 16 * hour))
                    else:
                        lower, upper, hour = -4., 4., -4.
                    if t % 4 == 0:
                        total += hour
                result[d, 4 * lag + f] = (np.nansum(cash), lower, upper, total,
                                           np.isnan(cash).sum(), (acts[d] == 1).sum(),
                                           (acts[d] == -1).sum())
    return result


def eligibility(metrics, objective, deletion):
    index = 1 if objective == 'daily' else 3
    total = metrics.sum(axis=0)
    def good(a):
        return bool(np.all((a[..., 0] > 0) & (a[..., index] > 0) & (a[..., 4] == 0)))
    return good(total) and (not deletion or good(total[None] - metrics))


def select(metrics):
    """Independent Python ordering over complete metrics, including all tie breakers."""
    if metrics.shape[0] != 6561:
        raise ValueError('complete policy space required')
    ids = np.arange(6561)
    digits = ids[:, None] // (3 ** np.arange(8)) % 3
    calls = metrics[:, :, 0, 5].sum(axis=1)
    puts = metrics[:, :, 0, 6].sum(axis=1)
    restrictions = [np.ones(6561, dtype=bool)]
    restrictions.extend((digits == digits[:, np.arange(8) ^ bit]).all(axis=1)
                        for bit in (1, 2, 4))
    restrictions.extend(((digits == digits[:, :1]).all(axis=1), (digits != 2).all(axis=1),
                         (digits != 1).all(axis=1), (calls > 0) & (puts > 0)))
    totals = metrics.sum(axis=1)
    removed = totals[:, None] - metrics
    rows = []
    for restriction in restrictions:
        for index in (1, 3):
            aggregate = ((totals[..., 0] > 0) & (totals[..., index] > 0) &
                         (totals[..., 4] == 0)).all(axis=1)
            robust = ((removed[..., 0] > 0) & (removed[..., index] > 0) &
                      (removed[..., 4] == 0)).all(axis=(1, 2))
            for deletion in (False, True):
                good = np.flatnonzero(restriction & aggregate & (robust if deletion else True))
                if len(good):
                    key = lambda p: (int(totals[p, :, index].min()), int(totals[p, :, 0].min()),
                                     -int(calls[p] + puts[p]), -int(np.count_nonzero(digits[p])), -int(p))
                    winner = max(good, key=key)
                    best = key(winner)
                    rows.append([winner, best[0], best[1], -best[2], -best[3], len(good), 6561])
                else:
                    rows.append([-1, 0, 0, 0, 0, 0, 6561])
    return np.asarray(rows, dtype='<i8')
