"""Read-only independent audit of retained NDU qualification; no native import/call."""
from collections import Counter
from datetime import datetime, timezone
from fractions import Fraction
import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import struct
import time

EXPECTED_RESULT = "f6c07e981047c32cf0013e32dbabc638877c42d51ebde2f8997744800e12a2be"
EXPECTED_EVENTS = "c3db32921984d254427fc85c32994170b7c84080b7fd336857a11964ac958b83"
EXPECTED_PROTOCOL = "8d505f7a78987360bcc8f4fe616c4d20f6c9c4c4355aa00c5d22bd21791ca2db"
BETA = Fraction(3602879701896397, 36028797018963968)
LOW, HIGH = Fraction(-9, 4), Fraction(-1, 4)
Q = 1 << 128


def digest(data):
    return hashlib.sha256(data).hexdigest()


def identity(path):
    data = path.read_bytes()
    return {"bytes": len(data), "sha256": digest(data)}


def require(condition, label):
    if not condition:
        raise ValueError(label)


def pack(values):
    return struct.pack("<" + "d" * len(values), *values)


def public_inputs(name):
    """Reconstruct public cases independently, without importing either runner."""
    base = [-1.0] * 128
    if name in {"all_equal", "all_equal_readonly_alias", "all_equal_partial_alias"}:
        return pack(base), pack(base)
    if name == "endpoints_equal_unaligned":
        data = pack([-2.25, -0.25] * 64)
        return data, data
    if name == "all_lower_to_all_upper":
        return pack([-2.25] * 128), pack([-0.25] * 128)
    if name == "all_upper_to_all_lower":
        return pack([-0.25] * 128), pack([-2.25] * 128)
    if name == "readonly_adjacent":
        return pack(base), pack([-0.5] * 128)
    match = re.fullmatch(r"one_ulp_(improvement|regression)_(\d{3})", name)
    if match:
        index = int(match[2])
        require(0 <= index < 128, "one ULP index")
        candidate = list(base)
        candidate[index] = math.nextafter(-1.0, math.inf if match[1] == "improvement" else -math.inf)
        return pack(base), pack(candidate)
    if name == "mixed_but_true_F_improves":
        return pack(base), pack([-0.5] * 127 + [-1.5])
    if name == "mixed_and_true_F_degrades":
        return pack(base), pack([-1.5] * 127 + [-0.5])
    if name == "mixed_and_true_F_equal":
        return pack([-0.5, -1.5] + base[2:]), pack([-1.5, -0.5] + base[2:])
    match = re.fullmatch(r"(old|new)_domain_([0-9a-f]{16})_(0|63|127)", name)
    if match:
        changed = bytearray(pack(base))
        position = int(match[3]) * 8
        changed[position:position + 8] = int(match[2], 16).to_bytes(8, "little")
        return (bytes(changed), pack(base)) if match[1] == "old" else (pack(base), bytes(changed))
    if name == "early_regression_late_invalid":
        changed = list(base)
        changed[0] = math.nextafter(-1.0, -math.inf)
        data = bytearray(pack(changed))
        data[-8:] = (0x7ff8000000000000).to_bytes(8, "little")
        return pack(base), bytes(data)
    match = re.fullmatch(r"(old|new)_length_(0|8|1023)", name)
    if match:
        short = bytes(int(match[2]))
        return (short, pack(base)) if match[1] == "old" else (pack(base), short)
    if name == "both_empty":
        return b"", b""
    if name == "old_ABI_over_extent":
        return bytes(1025), pack(base)
    if name == "new_ABI_over_extent":
        return pack(base), bytes(1025)
    raise ValueError("unrecognized public case: " + name)


def decode(raw):
    values = struct.unpack("<128d", raw)
    if not all(math.isfinite(x) for x in values):
        return None
    result = tuple(Fraction(x) for x in values)
    return result if all(LOW <= x <= HIGH for x in result) else None


def classify(old, new):
    if max(len(old), len(new)) > 1024:
        return (1, 0), None
    if len(old) != 1024 or len(new) != 1024:
        return (0, 3), None
    a, b = decode(old), decode(new)
    if a is None or b is None:
        return (0, 4), None
    signs = [0 if x == y else 1 if y > x else -1 for x, y in zip(a, b)]
    relation = 2 if -1 in signs else 1 if 1 in signs else 0
    return (0, relation), (a, b)


def moments_and_interval(values):
    # Independent E[Y^2] - E[Y]^2 formula and rational square search.
    # Does not call the runner's centered-square/isqrt implementation.
    mean = sum(values, Fraction()) / 128
    variance = sum((x * x for x in values), Fraction()) / 128 - mean * mean
    require(0 <= variance <= 1, "independent support variance")
    radicand = 1 + variance
    low, high = Q, 2 * Q + 1
    while high - low > 1:
        middle = (low + high) // 2
        if middle * middle * radicand.denominator <= radicand.numerator * Q * Q:
            low = middle
        else:
            high = middle
    root_low = Fraction(low, Q)
    root_high = root_low if root_low * root_low == radicand else Fraction(low + 1, Q)
    require(root_low * root_low <= radicand <= root_high * root_high, "independent Q128 enclosure")
    return mean, variance, (mean - BETA * (root_high - 1), mean - BETA * (root_low - 1))


def owner_layout(case, old, new):
    """Validate the frozen allocation recipe, not unretained postcall snapshots."""
    a, b = case["offsets"]
    if case["layout"] == "same_owner":
        require(old == new and a == b, "exact alias recipe")
        owners = [b"\xa5" * a + old + b"\x5a" * 32]
        views = [(0, a, len(old)), (0, a, len(new))]
    elif case["layout"] == "partial_alias":
        require(old == new == pack([-1.] * 128), "partial alias recipe")
        owners = [b"\xa5" * a + old + old[-8:] + b"\x5a" * 32]
        views = [(0, a, len(old)), (0, a + 8, len(new))]
    elif case["layout"] == "adjacent":
        owners = [b"\xa5" * a + old + new + b"\x5a" * 32]
        views = [(0, a, len(old)), (0, a + len(old), len(new))]
    else:
        require(case["layout"] == "separate", "known allocation layout")
        owners = [b"\xa5" * a + old + b"\x5a" * 32, b"\xb6" * b + new + b"\x6b" * 32]
        views = [(0, a, len(old)), (1, b, len(new))]
    require([owners[o][p:p + n] for o, p, n in views] == [old, new], "owner slice identity")
    require(all(0 <= p <= p + n <= len(owners[o]) for o, p, n in views), "all declared views within owners")
    return len(owners), sum(len(x) for x in owners)


def audit(root, compiler):
    started = time.monotonic()
    result_path, events_path = root / "qualification_v2/RESULT.json", root / "qualification_v2/observations.ndjson"
    protocol_path = root / "PROTOCOL.v2.declared.public.json"
    raw_result, raw_events, raw_protocol = result_path.read_bytes(), events_path.read_bytes(), protocol_path.read_bytes()
    require(len(raw_result) == 296198 and digest(raw_result) == EXPECTED_RESULT, "result identity")
    require(len(raw_events) == 534091 and digest(raw_events) == EXPECTED_EVENTS, "event log identity")
    require(digest(raw_protocol) == EXPECTED_PROTOCOL, "protocol identity")
    result, protocol = json.loads(raw_result), json.loads(raw_protocol)
    events = [json.loads(line) for line in raw_events.splitlines()]
    request = json.loads((root / "EXECUTION_REQUEST.declared.public.json").read_bytes())
    receipt = json.loads((root / "EXECUTION_RECEIPT.public.json").read_bytes())
    require(receipt["execution_status"] == "completed" and receipt["exit_code"] == 0, "completed execution receipt")
    require(receipt["native_calls"] == 348 and receipt["additional_native_calls"] == 0, "execution counts")
    for name, ident in receipt["files"].items():
        require(identity(root / name) == ident, "execution receipt file: " + name)
    require(request["protocol_sha256"] == EXPECTED_PROTOCOL == result["protocol_sha256"], "invocation protocol binding")
    require(request["native_calls"] == 348 and request["remote_compute"] is False, "bounded local invocation")
    require(result["status"] == "PASSED_FROZEN_PUBLIC_MATRIX", "result terminal status")
    require(result["observations_sha256"] == EXPECTED_EVENTS, "result event log binding")
    require(result["source_identities"] == protocol["source_identities"], "result/protocol source inventory")
    for name, ident in protocol["source_identities"].items():
        prefix, relative = name.split("/", 1)
        require(prefix in {"local", "compiler"}, "known identity root")
        actual = identity((root if prefix == "local" else compiler) / relative)
        require(actual == ident, "current source identity: " + name)
    require(protocol["law"] == {"Y_max": "-1/4", "Y_min": "-9/4", "beta_binary64_bits": "3fb999999999999a", "epsilon": "1", "rows": 128, "uniform": True}, "fixed objective law")
    require(Fraction(struct.unpack(">d", bytes.fromhex("3fb999999999999a"))[0]) == BETA, "exact beta value")
    build = json.loads((root / "build_v1/build_receipt.json").read_bytes())
    require(build["artifact_sha256"] == result["artifact_sha256"] == protocol["artifact_identity"], "actual ELF identity")
    require(build["core_sha256"] == result["core_sha256"], "Core identity binding")
    require(build["exports"] == ["ndu_y128_order"] and build["foreign_buffer_exports"] == [["ndu_y128_order", 1024]], "export and extent binding")
    amendment = json.loads((root / "PRE_EXECUTION_AMENDMENT.json").read_bytes())
    require(amendment["v1_native_dispatches"] == amendment["v1_native_returns"] == 0 and amendment["qualification_v1_executed"] is False, "v1 not executed")
    for name, ident in amendment["files"].items():
        require(identity(root / name) == ident, "preserved preexecution amendment: " + name)
    previous_protocol = json.loads((root / "PROTOCOL.declared.public.json").read_bytes())
    require(previous_protocol["matrix"] == protocol["matrix"], "v1/v2 frozen case equality")
    matrix, observations = protocol["matrix"], result["observations"]
    require(len(matrix) == len(observations) == 348 and len(events) == 1044, "exact event/case counts")
    require(len({row["name"] for row in matrix}) == 348, "unique cases")
    status_counts, category_counts, signs = Counter(), Counter(), Counter()
    input_bytes, owner_count, owner_bytes, strict_bounds = 0, 0, 0, []
    per_case, mixed = [], []
    for index, (case, observation) in enumerate(zip(matrix, observations)):
        name = case["name"]
        dispatch, returned, verified = events[index * 3:index * 3 + 3]
        require([x["event"] for x in (dispatch, returned, verified)] == ["dispatch", "native_return", "verified"], "event triple: " + name)
        require({k: v for k, v in dispatch.items() if k != "event"} == case, "dispatch frozen identity: " + name)
        require({k: v for k, v in verified.items() if k != "event"} == observation, "verified/result row equality: " + name)
        require(all(verified.get(k) == v for k, v in returned.items() if k != "event"), "returned/verified continuity: " + name)
        require(all(returned.get(k) == v for k, v in case.items()), "returned/frozen identity: " + name)
        require(returned["full_owned_bytes_unchanged"] is True and observation["full_owned_bytes_unchanged"] is True, "runtime whole-owner checks: " + name)
        old, new = public_inputs(name)
        require({"bytes": len(old), "sha256": digest(old)} == case["old"], "independent previous input reconstruction: " + name)
        require({"bytes": len(new), "sha256": digest(new)} == case["new"], "independent candidate input reconstruction: " + name)
        input_bytes += len(old) + len(new)
        owners, owned_bytes = owner_layout(case, old, new)
        owner_count += owners
        owner_bytes += owned_bytes
        expected, pair = classify(old, new)
        require(expected == (case["expected_abi"], case["expected_core"]) == (returned["actual_abi"], returned["actual_core"]), "independent actual return oracle: " + name)
        status_counts[str(expected)] += 1
        category_counts[case["category"]] += 1
        record = {"name": name, "actual_abi": expected[0], "actual_core": expected[1], "input_hashes_reconstructed": True, "event_triple_consistent": True, "recorded_whole_owner_comparison_passed": True}
        if pair is not None:
            a, b = pair
            mean_a, var_a, bounds_a = moments_and_interval(a)
            mean_b, var_b, bounds_b = moments_and_interval(b)
            difference = (bounds_b[0] - bounds_a[1], bounds_b[1] - bounds_a[0])
            require(tuple(Fraction(x) for x in observation["F_difference_interval"]) == difference, "independent Q128 interval: " + name)
            sign = "equal_exact_moments" if (mean_a, var_a) == (mean_b, var_b) else "positive" if difference[0] > 0 else "negative" if difference[1] < 0 else "unresolved"
            signs[sign] += 1
            record["independent_F_sign"] = sign
            if expected == (0, 1):
                lower_bound = (1 - 2 * BETA) * (mean_b - mean_a)
                require(lower_bound > 0 and difference[0] > 0 and difference[1] >= lower_bound, "strict improvement: " + name)
                require(Fraction(observation["analytic_positive_gain_lower_bound"]) == lower_bound, "independent analytic bound: " + name)
                strict_bounds.append(lower_bound)
            if case["category"].startswith("mixed_"):
                required_sign = {"mixed_positive": "positive", "mixed_negative": "negative", "mixed_equal": "equal_exact_moments"}[case["category"]]
                require(expected == (0, 2) and sign == required_sign, "state two direction boundary: " + name)
                mixed.append({"name": name, "actual_core": 2, "independent_F_sign": sign, "F_difference_interval": [str(x) for x in difference]})
        else:
            require("F_difference_interval" not in observation, "no quality conclusion on invalid input: " + name)
        per_case.append(record)
    require(dict(category_counts) == protocol["case_counts"] == result["case_counts"], "complete category counts")
    require(all(result[k] == 348 for k in ("native_calls", "native_dispatches", "full_owned_bytes_unchanged")), "complete actual checks")
    require(all(result[k] == 0 for k in ("model_calls", "checkpoint_reads", "gradient_calls", "production_adoptions")), "zero model/adoption scope")
    require(result["source_unchanged"] is True and result["all_input_lowering_proof"] is False, "scope flags")
    require(math.isclose(math.fsum(row["native_seconds"] for row in observations), result["native_seconds"], rel_tol=1e-12, abs_tol=1e-15), "summed actual native timing")
    require(result["CPU_seconds"] <= 60 and result["wall_seconds"] <= 120 and result["peak_rss_bytes"] < 512 << 20, "reported resource bounds")
    require(identity(result_path) == {"bytes": len(raw_result), "sha256": EXPECTED_RESULT} and identity(events_path) == {"bytes": len(raw_events), "sha256": EXPECTED_EVENTS}, "original results remain unchanged")
    require(identity(protocol_path)["sha256"] == EXPECTED_PROTOCOL, "frozen protocol remains unchanged")
    return {"schema": "hepta.ndu-y128-order.independent-result-review.v1", "status": "PASSED_RETAINED_RESULT_REVIEW", "reviewed_at_utc": datetime.now(timezone.utc).isoformat(),
        "auditor": {"file": Path(__file__).name, **identity(Path(__file__))},
        "original_result": {"file": "qualification_v2/RESULT.json", "bytes": len(raw_result), "sha256": EXPECTED_RESULT},
        "original_events": {"file": "qualification_v2/observations.ndjson", "bytes": len(raw_events), "sha256": EXPECTED_EVENTS},
        "protocol_sha256": EXPECTED_PROTOCOL, "source_inventory_verified": len(protocol["source_identities"]),
        "actual_native_calls_from_retained_run": 348, "independent_review_native_calls": 0, "independent_review_model_calls": 0,
        "independent_review_remote_jobs": 0, "events_checked": 1044, "complete_ordered_event_triples": 348,
        "case_counts": dict(category_counts), "actual_status_counts": dict(status_counts), "independent_F_sign_counts": dict(signs),
        "valid_pairs_Q128_recomputed": sum(signs.values()), "strict_dominance_bounds_recomputed": len(strict_bounds),
        "minimum_strict_analytic_gain_lower_bound": str(min(strict_bounds)), "mixed_status_two_controls": mixed,
        "independently_reconstructed_input_bytes": input_bytes, "allocation_recipes_checked": 348,
        "total_owned_allocations_in_recipe": owner_count, "total_owned_bytes_in_recipe": owner_bytes,
        "runtime_reported_whole_owner_comparisons_passed": 348,
        "owner_evidence_scope": "Frozen runner compares all ctypes owner bytes including canaries; every retained native_return and verified event reports equality. Postcall raw owner snapshots were not retained, so this read-only audit validates recorded checks and allocation recipes, not a second byte comparison of unretained snapshots.",
        "independent_oracle": "Public inputs reconstructed without importing runners; ULP values from math.nextafter; binary64 decoded to Fraction; E[Y^2]-E[Y]^2 moments; Q128 root bounded by exact integer binary search, not runner isqrt.",
        "v1_not_executed_and_matrix_unchanged": True, "original_result_and_protocol_unchanged": True,
        "all_input_native_lowering_proof": False, "model_quality_improvement_proved": False, "production_authority_granted": False,
        "actual_run_cost": {k: result[k] for k in ("wall_seconds", "CPU_seconds", "peak_rss_bytes", "native_seconds", "native_CPU_seconds")},
        "review_wall_seconds": time.monotonic() - started, "checks": per_case}


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    report = audit(args.root.resolve(), args.compiler.resolve())
    output = args.root / "RESULT_REVIEW.json"
    raw = (json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
    with output.open("xb") as stream:
        stream.write(raw)
    print(json.dumps({"status": report["status"], "review_native_calls": 0, "cases": 348, "events": 1044, "result": {"bytes": len(raw), "sha256": digest(raw)}, "independent_F_sign_counts": report["independent_F_sign_counts"]}, sort_keys=True))


if __name__ == "__main__":
    main()
