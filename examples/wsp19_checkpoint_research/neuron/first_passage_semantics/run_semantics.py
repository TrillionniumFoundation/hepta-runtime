"""Frozen endpoint/first-passage/reset semantics using actual stored fit53 rates."""
from __future__ import annotations

import argparse
import datetime
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import time
import traceback

import numpy as np
import scipy
from scipy.integrate import solve_ivp
from scipy.linalg import expm
from scipy.sparse import csr_matrix, eye as sparse_eye
from scipy.stats import poisson

HERE = Path(__file__).resolve().parent
LOWER_NEXT = (1, 1, 4, 3, 4)
UPPER_NEXT = (2, 3, 2, 3, 4)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def save(path, obj):
    with path.open("x") as stream:
        stream.write(json.dumps(obj, indent=2, sort_keys=True, allow_nan=False) + "\n")


def checked_bound(label, actual, bound):
    if not np.isfinite(actual) or actual > bound:
        raise ArithmeticError(f"{label}: {actual} exceeds frozen bound {bound}")


def generator_check(q, protocol):
    if q.ndim != 2 or q.shape[0] != q.shape[1] or not np.isfinite(q).all():
        raise ValueError("invalid generator shape or nonfinite value")
    off = q.copy()
    np.fill_diagonal(off, 0.)
    if np.any(off < 0) or np.any(np.diag(q) > 0):
        raise ValueError("generator is not a conservative nonnegative-rate construction")
    error = float(np.max(abs(q.sum(axis=1))))
    checked_bound("generator row sum", error, protocol["acceptance"]["generator_row_sum_max"])
    return dict(dimension=len(q), row_sum_max_abs=error, sha256=sha(q.astype("<f8").tobytes()))


def close_diagonal(raw, protocol):
    off = raw.copy()
    np.fill_diagonal(off, 0.)
    if not np.isfinite(raw).all() or np.any(off < 0):
        raise ValueError("source generator has invalid off-diagonal rates")
    row_error = float(np.max(abs(raw.sum(axis=1))))
    checked_bound("raw source row sum", row_error, protocol["acceptance"]["raw_generator_row_sum_max"])
    q = off.copy()
    np.fill_diagonal(q, -off.sum(axis=1))
    correction = float(np.max(abs(np.diag(q) - np.diag(raw))))
    checked_bound("diagonal closure", correction, protocol["acceptance"]["diagonal_closure_max"])
    stored_off = raw.copy()
    np.fill_diagonal(stored_off, 0.)
    kept_off = q.copy()
    np.fill_diagonal(kept_off, 0.)
    if not np.array_equal(stored_off.view(np.uint64), kept_off.view(np.uint64)):
        raise AssertionError("off-diagonal learned rates changed")
    return q, dict(raw_row_sum_max_abs=row_error, diagonal_correction_max_abs=correction,
        off_diagonal_rates_bitwise_unchanged=True, raw_sha256=sha(raw.astype("<f8").tobytes()),
        **generator_check(q, protocol))


def original_history_generator(q, lower, upper):
    n = len(q)
    lower, upper = set(lower), set(upper)
    result = np.zeros((5 * n, 5 * n))
    for mode in range(5):
        for x in range(n):
            row = mode * n + x
            for y in range(n):
                if y == x or q[x, y] == 0:
                    continue
                following = LOWER_NEXT[mode] if y in lower else UPPER_NEXT[mode] if y in upper else mode
                result[row, following * n + y] += q[x, y]
    np.fill_diagonal(result, -result.sum(axis=1))
    return result


def reset_history_generator(q, interior, lower_rates, upper_rates, center):
    n = len(interior)
    result = np.zeros((5 * n, 5 * n))
    for mode in range(5):
        for i, x in enumerate(interior):
            row = mode * n + i
            for j, y in enumerate(interior):
                if i != j:
                    result[row, mode * n + j] += q[x, y]
            for following, rate in ((LOWER_NEXT[mode], lower_rates[i]),
                                    (UPPER_NEXT[mode], upper_rates[i])):
                destination = following * n + center
                # A same-state event does not create a CTMC state jump. Its
                # history is already recorded; this model does not count hits.
                if destination != row:
                    result[row, destination] += rate
    np.fill_diagonal(result, -result.sum(axis=1))
    return result


def uniformization(q, start, horizon, protocol):
    config = protocol["independent_checks"]
    rate = 1.01 * float(np.max(-np.diag(q)))
    initial = np.zeros(len(q))
    initial[start] = 1.
    if rate == 0:
        return initial, dict(terms=1, omitted_poisson_tail=0., coefficient_sum=1.)
    mean = rate * horizon
    cutoff = int(poisson.isf(config["poisson_tail"], mean)) + 2
    if cutoff + 1 > config["maximum_poisson_terms"]:
        raise ArithmeticError("frozen uniformization work bound exceeded")
    omitted = float(poisson.sf(cutoff, mean))
    checked_bound("uniformization Poisson tail", omitted, config["poisson_tail"])
    weights = poisson.pmf(np.arange(cutoff + 1), mean)
    transition = sparse_eye(len(q), format="csr") + csr_matrix(q) / rate
    if np.min(transition.data) < 0:
        raise ArithmeticError("uniformization transition has a negative entry")
    current = initial
    result = weights[0] * current
    for coefficient in weights[1:]:
        current = np.asarray(current @ transition).reshape(-1)
        result += coefficient * current
    return result, dict(terms=cutoff + 1, omitted_poisson_tail=omitted,
                        coefficient_sum=float(weights.sum()))


def distribution(q, start, horizon, protocol):
    exact_numeric = expm(q * horizon)[start]
    alternative, receipt = uniformization(q, start, horizon, protocol)
    limits = protocol["acceptance"]
    for name, values in (("expm", exact_numeric), ("uniformization", alternative)):
        if not np.isfinite(values).all():
            raise ArithmeticError(name + " distribution nonfinite")
        checked_bound(name + " conservation", abs(float(values.sum()) - 1), limits["distribution_conservation_abs"])
        checked_bound(name + " negative probability", max(0., -float(values.min())), limits["distribution_probability_abs"])
        checked_bound(name + " probability above one", max(0., float(values.max()) - 1), limits["distribution_probability_abs"])
    error = float(np.max(abs(exact_numeric - alternative)))
    checked_bound("expm versus uniformization", error, limits["method_max_abs_difference"])
    receipt.update(max_abs_difference=error, expm_conservation_abs=abs(float(exact_numeric.sum()) - 1),
        uniformization_conservation_abs=abs(float(alternative.sum()) - 1),
        expm_min_probability=float(exact_numeric.min()))
    return exact_numeric, receipt


def backward_ode(operator, forcing, initial, horizon, protocol):
    shape = initial.shape
    config = protocol["independent_checks"]
    def derivative(_time, flat):
        value = flat.reshape(shape)
        return (operator @ value + forcing).reshape(-1)
    solution = solve_ivp(derivative, (0., horizon), initial.reshape(-1), method="DOP853",
        rtol=config["ode_rtol"], atol=config["ode_atol"], max_step=config["ode_max_step"])
    if not solution.success or not np.isfinite(solution.y[:, -1]).all():
        raise ArithmeticError("independent backward ODE did not finish")
    return solution.y[:, -1].reshape(shape), int(solution.nfev)


def ever_ode(q, target, initial, horizon, protocol):
    rest = [i for i in range(len(q)) if i not in set(target)]
    operator = q[np.ix_(rest, rest)]
    forcing = q[np.ix_(rest, target)].sum(axis=1)
    values, evaluations = backward_ode(operator, forcing, np.zeros(len(rest)), horizon, protocol)
    return float(values[rest.index(initial)]), evaluations


def history_metrics(values, physical_count, center, mode_names):
    joint = values.reshape(5, physical_count)
    modes = joint.sum(axis=1)
    return dict(ever_lower=float(modes[1] + modes[3] + modes[4]),
        ever_upper=float(modes[2] + modes[3] + modes[4]),
        ever_both=float(modes[3] + modes[4]), ever_union=float(modes[1:].sum()),
        first_lower=float(modes[1] + modes[3]), first_upper=float(modes[2] + modes[4]),
        survival=float(modes[0]), ever_lower_plus_upper=float(modes[1] + modes[2] + 2 * modes[3] + 2 * modes[4]),
        current_initial_index_history_mass={name: float(joint[k, center]) for k, name in enumerate(mode_names)})


def compare_semantics(errors, protocol):
    for name, value in errors.items():
        checked_bound(name, value, protocol["acceptance"]["semantic_identity_max_abs"])


def run_case(drive, horizon, raw, q, structures, protocol, stored_tables):
    lower = protocol["state_semantics"]["lower_set"]
    upper = protocol["state_semantics"]["upper_set"]
    interior = protocol["state_semantics"]["interior_set"]
    initial = protocol["state_semantics"]["initial_index"]
    center, n = interior.index(initial), len(interior)
    g_history, g_first, g_reset, g_physical, transient, lower_rates, upper_rates = structures
    propagated, uniform = {}, {}
    for name, generator, start in (("original", q, initial), ("history", g_history, initial),
            ("first_absorption", g_first, center), ("reset_history", g_reset, center),
            ("reset_physical", g_physical, center)):
        propagated[name], uniform[name] = distribution(generator, start, horizon, protocol)
    p = propagated["original"]
    joint = propagated["history"].reshape(5, 33)
    reset_joint = propagated["reset_history"].reshape(5, n)
    original = history_metrics(propagated["history"], 33, initial, protocol["history_modes"])
    original.update(endpoint_lower=float(p[lower].sum()), endpoint_upper=float(p[upper].sum()),
        endpoint_interior=float(p[interior].sum()),
        upper_hit_then_finish_outside_upper=float(joint[[2, 3, 4]][:, [i for i in range(33) if i not in upper]].sum()),
        lower_hit_then_finish_outside_lower=float(joint[[1, 3, 4]][:, [i for i in range(33) if i not in lower]].sum()),
        any_hit_then_finish_interior=float(joint[1:, interior].sum()))
    reset = history_metrics(propagated["reset_history"], n, center, protocol["history_modes"])
    reset.update(endpoint_lower=0., endpoint_upper=0., endpoint_interior=float(reset_joint.sum()),
        physical_marginal_sha256=sha(reset_joint.sum(axis=0).astype("<f8").tobytes()),
        note="Instant threshold reset is an added diagnostic event graph. Zero target endpoint occupancy does not mean zero historical hits.")
    first = propagated["first_absorption"]
    semantic = dict(
        original_history_physical_marginal=float(np.max(abs(joint.sum(axis=0) - p))),
        reset_history_physical_marginal=float(np.max(abs(reset_joint.sum(axis=0) - propagated["reset_physical"]))),
        first_lower_vs_absorption=abs(original["first_lower"] - float(first[n])),
        first_upper_vs_absorption=abs(original["first_upper"] - float(first[n + 1])),
        survival_vs_absorption=abs(original["survival"] - float(first[:n].sum())),
        first_side_partition=abs(original["first_lower"] + original["first_upper"] + original["survival"] - 1),
        original_inclusion_exclusion=abs(original["ever_lower_plus_upper"] - (1 - original["survival"] + original["ever_both"])),
        reset_inclusion_exclusion=abs(reset["ever_lower_plus_upper"] - (1 - reset["survival"] + reset["ever_both"])),
        reset_first_lower_invariance=abs(reset["first_lower"] - original["first_lower"]),
        reset_first_upper_invariance=abs(reset["first_upper"] - original["first_upper"]),
        reset_survival_invariance=abs(reset["survival"] - original["survival"]),
        upper_return_identity=abs(original["upper_hit_then_finish_outside_upper"] - (original["ever_upper"] - original["endpoint_upper"])),
        lower_return_identity=abs(original["lower_hit_then_finish_outside_lower"] - (original["ever_lower"] - original["endpoint_lower"])),
        endpoint_partition=abs(original["endpoint_lower"] + original["endpoint_upper"] + original["endpoint_interior"] - 1),
        impossible_history_mass=float(joint[0, lower + upper].sum() + joint[1, upper].sum() + joint[2, lower].sum()))
    compare_semantics(semantic, protocol)
    old_numeric = expm(raw * horizon)[initial]
    raw_difference = float(np.max(abs(old_numeric - p)))
    checked_bound("stored-raw versus closed generator", raw_difference, protocol["acceptance"]["raw_vs_closed_max_abs"])
    table_difference = None
    if (drive, horizon) in stored_tables:
        table_difference = float(np.max(abs(stored_tables[(drive, horizon)][initial] - p)))
        checked_bound("stored table versus derived propagation", table_difference, protocol["acceptance"]["stored_table_max_abs"])
    ode_values, ode_work = {}, {}
    for name, target in (("ever_lower", lower), ("ever_upper", upper)):
        ode_values[name], ode_work[name] = ever_ode(q, target, initial, horizon, protocol)
    initial_conditions = np.zeros((n, 3))
    initial_conditions[:, 2] = 1.
    forcing = np.column_stack((lower_rates, upper_rates, np.zeros(n)))
    first_ode, ode_work["first_and_survival"] = backward_ode(transient, forcing, initial_conditions, horizon, protocol)
    for column, name in enumerate(("first_lower", "first_upper", "survival")):
        ode_values[name] = float(first_ode[center, column])
    e_center = np.zeros(n)
    e_center[center] = 1.
    for name, target_rate, opposite_rate in (("ever_lower", lower_rates, upper_rates),
                                           ("ever_upper", upper_rates, lower_rates)):
        operator = transient + np.outer(opposite_rate, e_center)
        values, ode_work["reset_" + name] = backward_ode(operator, target_rate, np.zeros(n), horizon, protocol)
        ode_values["reset_" + name] = float(values[center])
    ode_errors = {name: abs(value - (reset[name[6:]] if name.startswith("reset_") else original[name]))
                  for name, value in ode_values.items()}
    for name, error in ode_errors.items():
        checked_bound("backward ODE " + name, error, protocol["acceptance"]["method_max_abs_difference"])
    record = dict(drive=drive, horizon=horizon, original=original, instant_reset_diagnostic=reset,
        checks=dict(semantic_identities=semantic, uniformization=uniform, backward_ode_abs_difference=ode_errors,
            backward_ode_function_evaluations=ode_work, raw_vs_closed_max_abs=raw_difference,
            stored_table_start_row_max_abs=table_difference), status="pass")
    return record, propagated


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkpoint", type=Path,
        default=HERE.parent / "fit53_historical/value_edit/inputs/fit_53_A.json.gz")
    args = parser.parse_args()
    protocol_bytes = (HERE / "PROTOCOL_FROZEN.json").read_bytes()
    protocol = json.loads(protocol_bytes)
    for name, expected in protocol["source_sha256"].items():
        if sha((HERE / name).read_bytes()) != expected:
            raise ValueError("frozen source changed: " + name)
    for name in ("RUN_STARTED.json", "RESULTS.json", "FAILED.json", "private"):
        if (HERE / name).exists():
            raise ValueError("create-only output already exists: " + name)
    compressed = args.checkpoint.read_bytes()
    decompressed = gzip.decompress(compressed)
    identity = protocol["input"]
    if sha(compressed) != identity["checkpoint_gzip_sha256"] or sha(decompressed) != identity["checkpoint_decompressed_sha256"]:
        raise ValueError("checkpoint changed after protocol freeze")
    model = json.loads(decompressed)
    if sha(canonical(model["coordinates"])) != identity["coordinates_sha256"] or sha(canonical(model["core"])) != identity["core_sha256"]:
        raise ValueError("coordinate or CTMC binding changed")
    started_wall, started_cpu = time.perf_counter(), time.process_time()
    save(HERE / "RUN_STARTED.json", dict(protocol_sha256=sha(protocol_bytes),
        started_at_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        source_sha256=protocol["source_sha256"], checkpoint_gzip_sha256=sha(compressed),
        environment=dict(python=platform.python_version(), numpy=np.__version__, scipy=scipy.__version__,
            machine=platform.machine(), threads={k:os.environ.get(k) for k in
                ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS")})))
    (HERE / "private").mkdir()
    rows, source_generators, private_arrays = [], {}, {}
    try:
        sem = protocol["state_semantics"]
        lower, upper, interior = sem["lower_set"], sem["upper_set"], sem["interior_set"]
        center, n = interior.index(sem["initial_index"]), len(interior)
        tables = {(int(row["drive"]), float(row["dt"])):np.asarray(row["matrix"], dtype=np.float64)
                  for row in model["core"]["tables"]}
        for drive in protocol["cases"]["drives"]:
            raw = np.asarray(model["core"]["generators"][str(drive)], dtype=np.float64)
            if sha(raw.astype("<f8").tobytes()) != identity["raw_generator_sha256"][str(drive)]:
                raise ValueError("stored generator word identity changed")
            q, source_metadata = close_diagonal(raw, protocol)
            transient = q[np.ix_(interior, interior)]
            lower_rates, upper_rates = q[np.ix_(interior, lower)].sum(axis=1), q[np.ix_(interior, upper)].sum(axis=1)
            g_history = original_history_generator(q, lower, upper)
            g_first = np.zeros((n + 2, n + 2))
            g_first[:n, :n] = transient
            g_first[:n, n], g_first[:n, n + 1] = lower_rates, upper_rates
            g_reset = reset_history_generator(q, interior, lower_rates, upper_rates, center)
            e_center = np.zeros(n)
            e_center[center] = 1.
            g_physical = transient + np.outer(lower_rates + upper_rates, e_center)
            derived = dict(original_history=g_history, first_absorption=g_first,
                           reset_history=g_reset, reset_physical=g_physical)
            source_metadata["derived"] = {name:generator_check(value, protocol) for name, value in derived.items()}
            source_generators[str(drive)] = source_metadata
            private_arrays[f"drive_{drive}_stored_generator"] = raw
            private_arrays[f"drive_{drive}_closed_generator"] = q
            for name, value in derived.items():
                private_arrays[f"drive_{drive}_{name}_generator"] = value
            structures = (g_history, g_first, g_reset, g_physical, transient, lower_rates, upper_rates)
            for horizon in protocol["cases"]["horizons"]:
                record, propagated = run_case(drive, horizon, raw, q, structures, protocol, tables)
                rows.append(record)
                for name, values in propagated.items():
                    private_arrays[f"drive_{drive}_t_{horizon}_{name}"] = values
        if args.checkpoint.read_bytes() != compressed:
            raise AssertionError("original checkpoint file changed")
        if len(rows) != protocol["cases"]["case_count"]:
            raise AssertionError("not all frozen cases were retained")
        np.savez_compressed(HERE / "private/derived_matrices_and_probabilities.npz", **private_arrays)
        report = dict(schema="fit53-first-passage-reset-semantics-result-v1", status="pass",
            scope=protocol["scope"], protocol_sha256=sha(protocol_bytes), source_sha256=protocol["source_sha256"],
            input=identity, state_semantics=sem, generator_bindings=source_generators, cases=rows,
            summary=dict(case_count=len(rows), expm_uniformization_comparisons=len(rows) * 5,
                backward_ode_scalar_comparisons=len(rows) * 7,
                max_uniformization_abs_error=max(v["max_abs_difference"] for row in rows for v in row["checks"]["uniformization"].values()),
                max_backward_ode_abs_error=max(v for row in rows for v in row["checks"]["backward_ode_abs_difference"].values()),
                max_semantic_identity_abs_error=max(v for row in rows for v in row["checks"]["semantic_identities"].values()),
                source_checkpoint_unchanged=True, no_weights_edited=True),
            private_archive_sha256=sha((HERE / "private/derived_matrices_and_probabilities.npz").read_bytes()),
            exclusions=protocol["exclusions"], total_cpu_seconds=time.process_time() - started_cpu,
            total_wall_seconds=time.perf_counter() - started_wall)
        save(HERE / "RESULTS.json", report)
        print(json.dumps(dict(status=report["status"], **report["summary"]), sort_keys=True))
    except Exception as error:
        save(HERE / "FAILED.json", dict(status="failed", protocol_sha256=sha(protocol_bytes),
            error_type=type(error).__name__, error=str(error), traceback=traceback.format_exc(),
            completed_cases=rows, generator_bindings=source_generators,
            cpu_seconds=time.process_time() - started_cpu, wall_seconds=time.perf_counter() - started_wall))
        raise


if __name__ == "__main__":
    main()
