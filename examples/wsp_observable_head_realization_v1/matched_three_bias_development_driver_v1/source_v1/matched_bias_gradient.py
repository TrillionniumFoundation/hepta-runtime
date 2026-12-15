"""Source-only projected-Adam baseline for three Q biases.

No module-level array read, RNG, model invocation, training or I/O.
The caller supplies the bound exact-reference score table and the bound normalized
DAG converted once to binary64. Float gradients propose words; exact hard-policy
and original-Actor validation remain independent acceptance stages.
"""
import math

TEMPERATURES = (1.0 / 16.0, 1.0 / 4.0)
CHECKPOINT_STEPS = (1, 2, 4, 8, 16, 32)
STEPS = 32
RADIUS = 1.0 / 16.0
LEARNING_RATE = 1.0 / 256.0
BETA1 = 0.9
BETA2 = 0.999
ADAM_EPS = 1.0e-8
CONTINUATION = (1, 2, 3)
TERMINAL = (0, 4, 5)


def need(ok, message):
    if not ok:
        raise ValueError(message)


def soft_policy(reference_scores, masks, delta, temperature):
    """One policy per observable state, reused without change under both laws."""
    import numpy as np
    need(temperature in TEMPERATURES, "fixed temperature")
    q = np.asarray(reference_scores, dtype=np.float64)
    m = np.asarray(masks)
    d = np.asarray(delta, dtype=np.float64)
    need(q.ndim == 2 and q.shape[1] == 6 and m.shape == q.shape
         and m.dtype == np.dtype(bool), "six scores and typed original legal masks")
    need(d.shape == (3,) and np.isfinite(d).all()
         and (np.abs(d) <= RADIUS).all(), "three finite biases in the fixed box")
    need(np.isfinite(q).all() and m.any(axis=1).all(), "finite scores; nonempty legal row")
    z = q.copy()
    z[:, 1:4] += d
    z /= temperature
    need(np.isfinite(z).all(), "finite scaled proposal scores")
    z[~m] = -np.inf
    maximum = np.max(z, axis=1, keepdims=True)
    e = np.exp(z - maximum)
    e[~m] = 0.0
    total = np.sum(e, axis=1, keepdims=True, dtype=np.float64)
    need(np.isfinite(total).all() and (total > 0).all(), "positive soft normalization")
    pi = e / total
    need(np.isfinite(pi).all() and (pi >= 0).all()
         and (pi[~m] == 0).all(), "finite legal proposal probabilities")
    return pi


def value_and_bias_gradient(law, pi, temperature):
    """One reverse-DAG analytic value/three-partial recurrence; no NN backward.

    law is a once-validated view: n, masks, rewards[n,6], edges[n][6].
    A continuation edge is (finite p, later child, finite nonnegative fee).
    All original exact normalized coefficients were checked before conversion.
    This routine is an ordinary binary64 proposal calculation, not a certificate
    of original IEEE Actor behavior or of the exact hard-argmax objective.
    """
    import numpy as np
    need(temperature in TEMPERATURES, "fixed temperature")
    n = law["n"]
    masks = law["masks"]
    rewards = law["rewards"]
    edges = law["edges"]
    need(type(n) is int and 0 < n <= 1024 and pi.shape == (n, 6)
         and len(masks) == len(rewards) == len(edges) == n, "bound complete DAG extent")
    values = np.zeros(n, dtype=np.float64)
    gradients = np.zeros((n, 3), dtype=np.float64)
    for i in range(n - 1, -1, -1):
        qa = np.asarray(rewards[i], dtype=np.float64).copy()
        dq = np.zeros((6, 3), dtype=np.float64)
        need(qa.shape == (6,) and np.isfinite(qa).all(), "finite six-action rewards")
        for a in CONTINUATION:
            if not masks[i][a]:
                need(not edges[i][a] and pi[i, a] == 0.0, "illegal action absent")
                continue
            row = edges[i][a]
            need(row is not None and 0 < len(row) <= 64, "complete legal transition row")
            qs = 0.0
            gs0 = gs1 = gs2 = 0.0
            for p, child, fee in row:
                need(type(child) is int and i < child < n and math.isfinite(p)
                     and p >= 0.0 and math.isfinite(fee) and fee >= 0.0,
                     "finite fixed forward-DAG edge")
                qs += p * (values[child] - fee)
                gs0 += p * gradients[child, 0]
                gs1 += p * gradients[child, 1]
                gs2 += p * gradients[child, 2]
            qa[a] = qs
            dq[a] = (gs0, gs1, gs2)
        v = float(np.dot(pi[i], qa))
        g = np.sum(pi[i, :, None] * dq, axis=0, dtype=np.float64)
        g += pi[i, 1:4] * (qa[1:4] - v) / temperature
        need(math.isfinite(v) and np.isfinite(g).all(), "finite value/gradient")
        values[i] = v
        gradients[i] = g
    return float(values[0]), gradients[0].copy()


def train_temperature(root_objective_and_gradient, temperature, before_update=None, on_update=None):
    """Exactly32 ascent updates, starting at A, with six fixed checkpoints.

    callback(delta,T) must evaluate the same64 frozen roots in canonical order
    and return their equal-weight mean and analytic three-dimensional gradient.
    The value in each trace row is evaluated BEFORE that row's update.
    No validation, risk metric or fresh world enters this callback.
    """
    import numpy as np
    need(temperature in TEMPERATURES, "fixed temperature")
    delta = np.zeros(3, dtype=np.float64)
    first = np.zeros(3, dtype=np.float64)
    second = np.zeros(3, dtype=np.float64)
    checkpoints = []
    trace = []
    for step in range(1, STEPS + 1):
        before = delta.copy()
        objective, gradient = root_objective_and_gradient(before.copy(), temperature)
        g = np.asarray(gradient, dtype=np.float64)
        need(math.isfinite(objective) and g.shape == (3,) and np.isfinite(g).all(),
             "complete finite64-root gradient")
        if before_update is not None:
            before_update(step)
        first = BETA1 * first + (1.0 - BETA1) * g
        second = BETA2 * second + (1.0 - BETA2) * g * g
        first_hat = first / (1.0 - BETA1 ** step)
        second_hat = second / (1.0 - BETA2 ** step)
        need(np.isfinite(first_hat).all() and np.isfinite(second_hat).all()
             and (second_hat >= 0.0).all(), "finite Adam moments")
        proposal = before + LEARNING_RATE * first_hat / (np.sqrt(second_hat) + ADAM_EPS)
        need(np.isfinite(proposal).all(), "finite Adam proposal")
        delta = np.clip(proposal, -RADIUS, RADIUS)
        trace.append(dict(step=step, temperature=float(temperature),
                          objective_before=float(objective),
                          delta_before_hex=[float(x).hex() for x in before],
                          gradient_hex=[float(x).hex() for x in g],
                          delta_after_hex=[float(x).hex() for x in delta]))
        if on_update is not None:
            on_update(dict(trace[-1]))
        if step in CHECKPOINT_STEPS:
            checkpoints.append(dict(step=step, temperature=float(temperature),
                                    proposed_delta_hex=[float(x).hex() for x in delta]))
    need(len(trace) == 32 and len(checkpoints) == 6, "fixed schedule completed")
    return checkpoints, trace


def mean64_objective(prepared_worlds, delta, temperature):
    """World order iid00..15,ood00..15; laws learned,independent; no law input."""
    import numpy as np
    expected = tuple(f"{split}_{i:02d}" for split in ("iid", "ood") for i in range(16))
    need(tuple(w["key"] for w in prepared_worlds) == expected, "fixed32 world order")
    values = []
    gradients = []
    for w in prepared_worlds:
        pi = soft_policy(w["reference_scores_f64"], w["masks"], delta, temperature)
        need(tuple(w["laws"]) == ("learned", "independent"), "fixed evaluator order")
        for law in ("learned", "independent"):
            v, g = value_and_bias_gradient(w["laws"][law], pi, temperature)
            values.append(v)
            gradients.append(g)
    need(len(values) == len(gradients) == 64, "same64 roots")
    return (math.fsum(values) / 64.0,
            np.array([math.fsum(float(g[j]) for g in gradients) / 64.0
                      for j in range(3)], dtype=np.float64))
