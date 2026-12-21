"""Exact read-only bounds for fixed HCSN models and saved outputs.

No model implementation, labels, optimizer, parameter construction, or search.
"""
from fractions import Fraction as F
from pathlib import Path
import hashlib
import json
import math
import os
import resource
import signal
import struct
import subprocess
import sys
import time
import traceback

U = F(1, 2**53)
TINY = F(1, 2**1074)
B = F(2)
FIXED = {
    "ols.hcsnq": "4b548151ceb53e34e714081c670aefb8b95cdbad501ee04b615aca50b95564c0",
    "q23.hcsnq": "59fb8f47623b208761fd682e5c6a3b0f70b796c89527ad612e23f5d5823f8245",
    "hcsn_qvi.rs": "dd67a32894130ac8ea3eac4e6252ba662015fcd0bce209b972b763ed056fed28",
}
EXPECTED_ARMS = [
    "raw_raw", "raw_anchored", "anchored_anchored", "stitch_ols",
    "stitch_diagonal", "stitch_permuted", "stitch_gd_10", "stitch_gd_100",
    "stitch_gd_1000", "label_ridge", "label_ce_gd_10", "label_ce_gd_100",
    "label_ce_gd_1000", "stitch_ols_q23_hia",
]


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(path):
    data = path.read_bytes()
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def put(path, obj):
    with path.open("x") as stream:
        json.dump(obj, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def exact(x):
    need(math.isfinite(x), "finite stored binary64 word required")
    return F.from_float(x)


def bounded(q):
    need(max(abs(q.numerator).bit_length(), q.denominator.bit_length()) <= 8192,
         "fixed rational bit bound")
    return q


def qjson(q):
    bounded(q)
    return {"exact": [hex(q.numerator), hex(q.denominator)], "display": float(q)}


def rounding_interval(lo, hi):
    need(lo <= hi, "ordered exact interval")
    radius = U * max(abs(lo), abs(hi)) + TINY
    return bounded(lo - radius), bounded(hi + radius)


def feature_domain():
    low, high, span, tol = map(exact, [-0.45, -0.05, 0.4, 2e-14])
    bits = struct.unpack("<Q", struct.pack("<d", 0.4))[0]
    below = exact(struct.unpack("<d", struct.pack("<Q", bits - 1))[0])
    above = exact(struct.unpack("<d", struct.pack("<Q", bits + 1))[0])
    need((below + span) / 2 < high - low < (span + above) / 2,
         "source SPAN is the uniquely nearest binary64 word")
    guard_lo = rounding_interval(low - tol, low - tol)[0]
    guard_hi = rounding_interval(high + tol, high + tol)[1]
    lo, hi = rounding_interval(guard_lo - low, guard_hi - low)
    lo, hi = rounding_interval(2 * lo, 2 * hi)
    lo, hi = rounding_interval(lo / span, hi / span)
    lo, hi = rounding_interval(lo - 1, hi - 1)
    per_step = max(abs(lo), abs(hi))
    average = bounded((1 + U) * (per_step + TINY) / (1 - 16384 * U) + TINY)
    need(per_step < F(101, 100) and average < B, "successful-runtime B=2 feature bound")
    return {"per_step_abs_bound": qjson(per_step), "average_abs_bound": qjson(average),
            "maximum_sequence_steps": 16384, "selected_B": 2,
            "scope": "successful pinned runtime; binary64 nearest rounding and gradual underflow"}


def head_parameters(data):
    need(len(data) == 1526 and data[:8] == b"HCSNQ001", "fixed model extent/magic")
    values = [exact(x) for x in struct.unpack_from("<166d", data, 198)]
    return [[values[76 + 10 * i + c] for i in range(8)] + [values[156 + c]] for c in range(10)]


def head_rounding_error(column):
    total, error = abs(column[8]), F(0)
    for weight in column[:8]:
        magnitude = B * abs(weight)
        product_error = U * magnitude + TINY
        total += magnitude
        error = bounded((1 + U) * (error + product_error) + U * total + TINY)
        need(total + error < 2**900, "head arithmetic cannot overflow")
    return error


def error_bounds(ols, quantized):
    result = []
    for c in range(10):
        a, b = ols[c], quantized[c]
        parameter = bounded(B * sum(abs(b[i] - a[i]) for i in range(8)) + abs(b[8] - a[8]))
        ea, eb = head_rounding_error(a), head_rounding_error(b)
        result.append((parameter, ea, eb, bounded(parameter + ea + eb)))
    return result


def first_argmax(values):
    return max(range(10), key=lambda k: values[k])


def saved_analysis(data, rows, bounds, counts, detail_path):
    need(len(data) == 24 + rows + rows * 14 * 18 * 8, "complete saved-record extent")
    need(data[:8] == b"HCSNC01\0" and struct.unpack_from(">4I", data, 8) == (rows, 14, 8, 10),
         "fixed saved-record header")
    # Label bytes are included in the file hash but never interpreted.
    offset = 24 + rows
    summary = {"rows": rows, "covered_rows": 0, "prediction_changes": 0,
               "covered_prediction_changes": 0, "feature_word_mismatches": 0,
               "feature_domain_violations": 0, "logit_bound_violations": 0,
               "uncovered_indices": []}
    largest_difference, largest_ratio, smallest_slack = F(0), F(0), None
    with detail_path.open("x") as stream:
        for row in range(rows):
            a, b = offset + (row * 14 + 3) * 144, offset + (row * 14 + 13) * 144
            vals_a, vals_b = struct.unpack_from("<18d", data, a), struct.unpack_from("<18d", data, b)
            for j in range(8):
                counts["feature_word_comparisons"] += 1
                summary["feature_word_mismatches"] += data[a+8*j:a+8*j+8] != data[b+8*j:b+8*j+8]
                summary["feature_domain_violations"] += not (abs(exact(vals_a[j])) <= B and abs(exact(vals_b[j])) <= B)
            qa, qb = [exact(x) for x in vals_a[8:]], [exact(x) for x in vals_b[8:]]
            old, new = first_argmax(qa), first_argmax(qb)
            counts["saved_logit_argmax_recomputations"] += 2
            for c in range(10):
                delta, bound = abs(qb[c] - qa[c]), bounds[c][3]
                counts["logit_difference_checks"] += 1
                summary["logit_bound_violations"] += delta > bound
                largest_difference = max(largest_difference, delta)
                largest_ratio = max(largest_ratio, delta / bound)
            slacks = []
            for j in range(10):
                if j != old:
                    slacks.append(qa[old] - qa[j] - bounds[old][3] - bounds[j][3])
                    counts["margin_checks"] += 1
            minimum = min(slacks)
            covered, changed = minimum > 0, old != new
            smallest_slack = minimum if smallest_slack is None else min(smallest_slack, minimum)
            summary["covered_rows"] += covered
            summary["prediction_changes"] += changed
            summary["covered_prediction_changes"] += covered and changed
            if not covered:
                summary["uncovered_indices"].append(row)
            stream.write(json.dumps({"row": row, "reference_prediction": old, "q23_prediction": new,
                "strict_margin_covered": covered, "minimum_margin_minus_bound_display": float(minimum)},
                allow_nan=False) + "\n")
            counts["rows_completed"] += 1
        stream.flush()
        os.fsync(stream.fileno())
    summary.update(maximum_observed_logit_difference=qjson(largest_difference),
                   maximum_bound_ratio=qjson(largest_ratio), minimum_margin_minus_bound=qjson(smallest_slack))
    summary["passed"] = not any(summary[k] for k in ("covered_prediction_changes", "feature_word_mismatches",
        "feature_domain_violations", "logit_bound_violations"))
    return summary


def read_pinned(root, protocol, name):
    matches = [p for p in protocol["pins"] if p["path"] == name]
    need(len(matches) == 1, "unique input pin: " + name)
    p = matches[0]
    data = (root / name).read_bytes()
    need(len(data) == p["bytes"] and hashlib.sha256(data).hexdigest() == p["sha256"],
         "used byte identity: " + name)
    return data


def verify_pins(root, protocol):
    checks = []
    for pin in protocol["pins"]:
        path = Path(pin["path"])
        if not path.is_absolute():
            path = root / path
        expected = {k: pin[k] for k in ("bytes", "sha256")}
        need(identity(path) == expected, "input/source/runtime identity: " + str(path))
        checks.append({"path": pin["path"], "passed": True})
    return checks


def load_protocol(protocol_path, expected_sha):
    raw = protocol_path.read_bytes()
    need(hashlib.sha256(raw).hexdigest() == expected_sha, "protocol SHA")
    p = json.loads(raw)
    need(p["authorized"] is True and p["event_key"] == "wsp4e1f-hcsn-q23-stability-20261221-r1",
         "one fixed released event")
    root = Path(p["root"])
    need(Path(sys.executable).resolve() == Path(p["python_path"]).resolve(), "fixed Python executable")
    need(sum(x["bytes"] for x in p["pins"] if x["path"].startswith("inputs/")) <= 24*1024*1024,
         "complete input byte budget")
    return root, p


def worker(protocol_path, expected_sha):
    start, cpu = time.monotonic(), time.process_time()
    root, protocol = load_protocol(protocol_path, expected_sha)
    out = root / "run"
    out.mkdir()
    counts = dict.fromkeys(["feature_word_comparisons", "logit_difference_checks", "margin_checks",
                           "saved_logit_argmax_recomputations", "rows_completed"], 0)
    report = {"status": "RUNNING", "event_key": protocol["event_key"], "counts": counts,
              "labels_semantically_parsed": 0, "model_forwards": 0, "native_or_VM_calls": 0,
              "new_parameter_candidates": 0, "optimizer_steps": 0, "RNG_calls": 0,
              "quality_or_production_admission": False,
              "assumptions": "pinned-source binary64 nearest rounding with gradual underflow; original MXCSR mode was not independently recorded"}
    code = 1
    try:
        report["initial_identity_checks"] = verify_pins(root, protocol)
        original = json.loads(read_pinned(root, protocol, "inputs/OWNER_RESULT.json"))
        result_bytes = read_pinned(root, protocol, "inputs/REPLAY_RESULT.json")
        original_result = json.loads(result_bytes)
        old_protocol = json.loads(read_pinned(root, protocol, "inputs/REPLAY_PROTOCOL.json"))
        result_pin = {"bytes": len(result_bytes), "sha256": hashlib.sha256(result_bytes).hexdigest()}
        need(original["status"] == "COMPLETE" and original["test_granted"] is True
             and original["scientific_result"] == result_pin, "complete original replay owner")
        need(original_result["status"] == "COMPLETE" and original_result["passed"] is True,
             "complete original scientific replay")
        need(old_protocol["arms"] == EXPECTED_ARMS, "original fixed fourteen-arm order")
        models = {}
        for name, digest in FIXED.items():
            raw = read_pinned(root, protocol, "inputs/" + name)
            need(hashlib.sha256(raw).hexdigest() == digest, "fixed original source/model identity")
            models[name] = raw
        need(models["ols.hcsnq"][:806] == models["q23.hcsnq"][:806], "identical dynamics prefix")
        report["feature_domain"] = feature_domain()
        bounds = error_bounds(head_parameters(models["ols.hcsnq"]), head_parameters(models["q23.hcsnq"]))
        report["per_class_bounds"] = [dict(zip(
            ["stored_parameter_difference", "reference_rounding", "q23_rounding", "total"],
            [qjson(x) for x in row])) for row in bounds]
        report["datasets"] = {}
        for name, n in [("DEV", 1495), ("TEST", 3498)]:
            data = read_pinned(root, protocol, "inputs/" + name + "_FEATURES_LOGITS.private.bin")
            report["datasets"][name] = saved_analysis(data, n, bounds, counts, out / (name + "_ROWS.private.jsonl"))
        expected = {"feature_word_comparisons": 39944, "logit_difference_checks": 49930,
                    "margin_checks": 44937, "saved_logit_argmax_recomputations": 9986, "rows_completed": 4993}
        need(counts == expected, "fixed full observation accounting")
        report["passed"] = all(x["passed"] for x in report["datasets"].values())
        need(report["passed"], "bound or feature qualification failed; complete diagnostics retained")
        report["status"] = "COMPLETE"
        code = 0
    except BaseException as error:
        report.update(status="FAILED", error=repr(error), traceback=traceback.format_exc())
    finally:
        try:
            report["final_identity_checks"] = verify_pins(root, protocol)
        except BaseException as error:
            report.update(status="FAILED", final_identity_error=repr(error))
            code = 1
        report.update(CPU_seconds=time.process_time()-cpu, wall_seconds=time.monotonic()-start,
                      peak_RSS_bytes=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024)
        report["cost_scope"] = "worker entry through final hashes; excludes final JSON serialization"
        if report["CPU_seconds"] > 60 or report["wall_seconds"] > 90:
            report["status"] = "FAILED_RESOURCE_LIMIT"
            code = 1
        put(out / "RESULT.json", report)
    return code


def owner(protocol_path, expected_sha):
    start, cpu = time.monotonic(), time.process_time()
    root, protocol = load_protocol(protocol_path, expected_sha)
    out = root / "owner"
    out.mkdir()
    verify_pins(root, protocol)
    available = sorted(os.sched_getaffinity(0))
    need(bool(available), "inherited CPU affinity is nonempty")

    def lower(which, soft, hard):
        before = resource.getrlimit(which)
        need(all(v == resource.RLIM_INFINITY or v >= n for v, n in zip(before, (soft, hard))),
             "inherited resource limit cannot be raised")
        resource.setrlimit(which, (soft, hard))

    def limits():
        os.setsid()
        os.sched_setaffinity(0, {available[0]})
        lower(resource.RLIMIT_CPU, 60, 61)
        lower(resource.RLIMIT_AS, 512*1024*1024, 512*1024*1024)
        lower(resource.RLIMIT_FSIZE, 1024*1024, 1024*1024)
        lower(resource.RLIMIT_CORE, 0, 0)

    args = [protocol["python_path"], "-I", "-B", str(root / "source/stability_once.py"),
            "--worker", str(protocol_path), expected_sha]
    record = {"event_key": protocol["event_key"], "argv": args, "attempts": 1,
              "protocol_sha256": expected_sha, "automatic_retry": False}
    put(out / "STARTED.json", record)
    process = None
    child_started = None
    try:
        with (out / "stdout.log").open("xb") as stdout, (out / "stderr.log").open("xb") as stderr:
            child_started = time.monotonic()
            process = subprocess.Popen(args, stdout=stdout, stderr=stderr, preexec_fn=limits,
                env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"})
            lower(resource.RLIMIT_CPU, 10, 11)
            lower(resource.RLIMIT_AS, 256*1024*1024, 256*1024*1024)
            remaining = 90 - (time.monotonic() - child_started)
            need(remaining > 0, "child deadline already exhausted before wait")
            code = process.wait(timeout=remaining)
            record["child_wall_seconds_spawn_through_reap"] = time.monotonic() - child_started
            need(record["child_wall_seconds_spawn_through_reap"] <= 90, "actual child wall gate")
        record["returncode"] = code
        result_path = root / "run/RESULT.json"
        if result_path.is_file():
            result = json.loads(result_path.read_bytes())
            record["scientific_result"] = identity(result_path)
            record["worker_status"] = result["status"]
        record["status"] = "COMPLETE" if code == 0 and record.get("worker_status") == "COMPLETE" else "FAILED"
    except BaseException as error:
        record.update(status="FAILED", error=repr(error))
        if process is not None and process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)
            record["owned_process_group_killed_and_reaped"] = True
            record["child_wall_seconds_spawn_through_reap"] = time.monotonic() - child_started
    finally:
        try:
            record["final_identity_checks"] = verify_pins(root, protocol)
        except BaseException as error:
            record.update(status="FAILED", final_identity_error=repr(error))
        sizes = {str(p.relative_to(root)): p.stat().st_size for d in [root/"owner",root/"run"]
                 if d.exists() for p in d.rglob("*") if p.is_file()}
        record["owner_CPU_seconds"] = time.process_time()-cpu
        r = resource.getrusage(resource.RUSAGE_CHILDREN)
        record["children_CPU_seconds"] = r.ru_utime+r.ru_stime
        record["wall_seconds"] = time.monotonic()-start
        record["cost_scope"] = "owner entry through final hashes and size enumeration; children nested, no wall-time sum"
        record["missing_worker_counts_policy"] = "missing/terminated worker prefix is unknown, never zero"
        record["final_resource_acceptance"] = (record["owner_CPU_seconds"] <= 10
            and record["children_CPU_seconds"] <= 60 and record["wall_seconds"] <= 110
            and record.get("child_wall_seconds_spawn_through_reap", float("inf")) <= 90
            and sum(sizes.values()) <= 8*1024*1024
            and all(n <= 1024*1024 for n in sizes.values()))
        if not record["final_resource_acceptance"]:
            record["status"] = "FAILED_RESOURCE_LIMIT"
        put(out / "OWNER_RESULT.json", record)
        print(json.dumps({"status":record["status"],"wall_seconds":record["wall_seconds"]}))
    return 0 if record["status"] == "COMPLETE" else 1


if __name__ == "__main__":
    need(len(sys.argv) == 4 and sys.argv[1] in ("--owner", "--worker"), "mode/protocol/SHA required")
    raise SystemExit((owner if sys.argv[1] == "--owner" else worker)(Path(sys.argv[2]), sys.argv[3]))
