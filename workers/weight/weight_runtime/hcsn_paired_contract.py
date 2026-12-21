"""Strict producer-side boundary for the existing HCSN paired receipt.

No authority, native execution or acceptance decision is created here.
"""
from dataclasses import dataclass
import hashlib
import json

from .errors import WeightError, need, checksum

PROVIDER = "hcsn_native_paired_v1"
POLICY = "hepta.weight.hcsn-evaluation-policy.v1"
CALL = "hepta.weight.hcsn-paired-evaluation-request.v1"
RECEIPT = "hepta.weight.hcsn-paired-evaluation.v1"
REPORT_KEYS = {"schema", "artifact_id", "policy_sha256", "original_request_sha256",
               "baseline", "candidate"}


def exact(value, keys, name):
    need(type(value) is dict and set(value) == set(keys), "HCSN_SCHEMA",
         "Exact typed object required", field=name)
    return value


def uint(value, name, maximum=(1 << 64) - 1):
    need(type(value) is int and 0 < value <= maximum, "HCSN_BUDGET",
         "Positive bounded integer required", field=name)
    return value


def json_bytes(value):
    # Matches the Rust sorted-key integer/string protocol subset; definition bodies stay raw bytes.
    def walk(item):
        if type(item) is dict:
            need(all(type(k) is str and all(not 0xd800 <= ord(c) <= 0xdfff for c in k) for k in item), "HCSN_JSON",
                 "Unicode scalar object keys required")
            for child in item.values():
                walk(child)
        elif type(item) is list:
            for child in item:
                walk(child)
        elif type(item) is str:
            need(all(not 0xd800 <= ord(c) <= 0xdfff for c in item),
                 "HCSN_JSON", "Unicode scalar protocol strings required")
        elif type(item) is int:
            need(-(1 << 63) <= item < (1 << 64), "HCSN_JSON", "JSON integer range")
        else:
            need(item is None or type(item) is bool, "HCSN_JSON",
                 "Protocol metadata has no JSON floats")
    walk(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha_value(value):
    return hashlib.sha256(json_bytes(value)).hexdigest()


def clone(value):
    return json.loads(json_bytes(value))


def finite_word(value, nonnegative=False):
    need(type(value) is str and len(value) == 16
         and all(c in "0123456789abcdef" for c in value),
         "HCSN_WORD", "Complete lowercase binary64 u64 word required")
    bits = int(value, 16)
    need((bits >> 52) & 2047 != 2047, "HCSN_WORD", "Finite binary64 word required")
    if nonnegative:
        need(not (bits >> 63) or not (bits & ((1 << 63) - 1)), "HCSN_WORD",
             "Nonnegative tolerance required")
    return value


def policy_identity(policy, now_ms):
    exact(policy, {"schema", "baseline_sha256", "evaluator", "domain",
                   "ndu_definition_sha256", "ndu_units_sha256",
                   "minimum_ndu_improvement_f64_bits", "no_harm",
                   "frozen_unix_ms", "expires_unix_ms", "maximum_receipt_age_ms"},
          "policy")
    need(policy["schema"] == POLICY, "HCSN_SCHEMA", "Policy schema differs")
    for key in ("baseline_sha256", "ndu_definition_sha256", "ndu_units_sha256"):
        checksum(policy[key], key)
    evaluator = exact(policy["evaluator"],
                      {"provider", "profile_sha256", "worker_sha256",
                       "worker_package_sha256", "native_client_sha256"}, "evaluator")
    need(evaluator["provider"] == PROVIDER, "HCSN_PROVIDER", "Explicit paired provider required")
    for key in ("profile_sha256", "worker_sha256", "worker_package_sha256", "native_client_sha256"):
        checksum(evaluator[key], key)
    domain = exact(policy["domain"], {"holdout_sha256", "split_sha256",
                                     "ordered_rows_sha256", "feature_snapshot_sha256",
                                     "observations", "budget"}, "domain")
    for key in ("holdout_sha256", "split_sha256", "ordered_rows_sha256", "feature_snapshot_sha256"):
        checksum(domain[key], key)
    uint(domain["observations"], "observations")
    budget = exact(domain["budget"],
                   {"maximum_queries_per_model", "maximum_cpu_nanoseconds_per_model",
                    "maximum_wall_milliseconds_per_model", "maximum_memory_bytes",
                    "cpu_threads", "accounting_definition_sha256"}, "budget")
    for key in ("maximum_queries_per_model", "maximum_cpu_nanoseconds_per_model",
                "maximum_wall_milliseconds_per_model", "maximum_memory_bytes"):
        uint(budget[key], key)
    uint(budget["cpu_threads"], "cpu_threads", 8)
    checksum(budget["accounting_definition_sha256"], "accounting definition")
    uint(policy["frozen_unix_ms"], "frozen time")
    uint(policy["expires_unix_ms"], "expiry")
    uint(policy["maximum_receipt_age_ms"], "maximum receipt age")
    need(policy["frozen_unix_ms"] <= now_ms <= policy["expires_unix_ms"],
         "HCSN_STALE", "Frozen policy is not current")
    finite_word(policy["minimum_ndu_improvement_f64_bits"], True)
    metrics = policy["no_harm"]
    need(type(metrics) is list and 1 <= len(metrics) <= 16, "HCSN_CONTROLS",
         "Complete one-to-sixteen control inventory required")
    ids = set()
    for row in metrics:
        exact(row, {"metric_sha256", "units_sha256", "direction",
                    "maximum_degradation_f64_bits"}, "control")
        checksum(row["metric_sha256"]); checksum(row["units_sha256"])
        need(row["metric_sha256"] not in ids, "HCSN_CONTROLS", "Duplicate control")
        ids.add(row["metric_sha256"])
        need(row["direction"] in ("higher", "lower"), "HCSN_CONTROLS", "Direction differs")
        finite_word(row["maximum_degradation_f64_bits"], True)
    raw = json_bytes(policy)
    need(len(raw) <= 16 * 1024, "HCSN_SCHEMA", "Policy exceeds original bounded schema")
    return hashlib.sha256(raw).hexdigest()


def definition_identity(definitions, policy):
    exact(definitions, {"objective", "objective_units", "controls", "accounting",
                        "workload_semantics"}, "definitions")
    def original(raw, expected, field):
        need(type(raw) is bytes and bool(raw), "HCSN_DEFINITION",
             "Complete original definition bytes required", field=field)
        actual = hashlib.sha256(raw).hexdigest()
        need(expected is None or actual == expected, "HCSN_DEFINITION",
             "Original definition byte identity differs", field=field)
        return {"bytes": len(raw), "sha256": actual}
    pins = {
        "objective": original(definitions["objective"], policy["ndu_definition_sha256"], "objective"),
        "objective_units": original(definitions["objective_units"], policy["ndu_units_sha256"], "units"),
        "accounting": original(definitions["accounting"],
                               policy["domain"]["budget"]["accounting_definition_sha256"], "accounting"),
        "workload_semantics": original(definitions["workload_semantics"], None, "workload semantics"),
    }
    controls = definitions["controls"]
    need(type(controls) is list and len(controls) == len(policy["no_harm"]),
         "HCSN_DEFINITION", "Full ordered control definitions required")
    pins["controls"] = []
    for actual, expected in zip(controls, policy["no_harm"]):
        exact(actual, {"metric", "units"}, "control definition")
        pins["controls"].append({
            "metric": original(actual["metric"], expected["metric_sha256"], "control"),
            "units": original(actual["units"], expected["units_sha256"], "control units"),
        })
    return sha_value(pins)


def request_identity(request, policy, artifact_id, candidate_sha256, now_ms):
    exact(request, {"id", "op", "session_id", "params"}, "original request")
    need(request["op"] == "analyze", "HCSN_REQUEST", "Original analyze request required")
    params = exact(request["params"], {"operation", "timeout_ms", "evaluation"}, "analyze params")
    need(params["operation"] == "hcsn_paired_evaluation", "HCSN_REQUEST", "Paired operation required")
    uint(params["timeout_ms"], "timeout")
    pair_wall = 2 * policy["domain"]["budget"]["maximum_wall_milliseconds_per_model"]
    need(pair_wall < 1 << 64 and params["timeout_ms"] <= pair_wall,
         "HCSN_BUDGET", "Pair timeout exceeds original bounded budget")
    checksum(candidate_sha256)
    need(type(artifact_id) is str and artifact_id.startswith("wc1_") and len(artifact_id) == 68,
         "HCSN_REQUEST", "Original cohort artifact identity required")
    checksum(artifact_id[4:])
    need(candidate_sha256 != policy["baseline_sha256"], "HCSN_REQUEST", "Distinct candidate required")
    policy_sha = policy_identity(policy, now_ms)
    expected = {"schema": CALL, "artifact_id": artifact_id,
                "baseline_sha256": policy["baseline_sha256"],
                "candidate_sha256": candidate_sha256, "policy_sha256": policy_sha}
    need(params["evaluation"] == expected, "HCSN_REQUEST",
         "Original request differs from frozen pair")
    return sha_value(request), policy_sha


def measurement(value, policy, model_sha256):
    exact(value, {"model_sha256", "domain", "ndu_definition_sha256", "ndu_units_sha256",
                  "ndu_utility_f64_bits", "no_harm", "usage"}, "measurement")
    need(value["model_sha256"] == model_sha256
         and json_bytes(value["domain"]) == json_bytes(policy["domain"])
         and value["ndu_definition_sha256"] == policy["ndu_definition_sha256"]
         and value["ndu_units_sha256"] == policy["ndu_units_sha256"],
         "HCSN_BINDING", "Measurement model/domain/objective differs")
    finite_word(value["ndu_utility_f64_bits"])
    need(type(value["no_harm"]) is list and len(value["no_harm"]) == len(policy["no_harm"]),
         "HCSN_CONTROLS", "Incomplete ordered controls")
    for actual, expected in zip(value["no_harm"], policy["no_harm"]):
        exact(actual, {"metric_sha256", "units_sha256", "value_f64_bits"}, "metric value")
        need(actual["metric_sha256"] == expected["metric_sha256"]
             and actual["units_sha256"] == expected["units_sha256"],
             "HCSN_CONTROLS", "Metric identity/order differs")
        finite_word(actual["value_f64_bits"])
    usage = exact(value["usage"], {"queries", "cpu_nanoseconds", "wall_milliseconds",
                                  "peak_memory_bytes", "terminal_accounting_complete"}, "usage")
    need(usage["terminal_accounting_complete"] is True, "HCSN_ACCOUNTING", "Incomplete terminal accounting")
    budget = policy["domain"]["budget"]
    for field, limit in (("queries", "maximum_queries_per_model"),
                         ("cpu_nanoseconds", "maximum_cpu_nanoseconds_per_model"),
                         ("wall_milliseconds", "maximum_wall_milliseconds_per_model"),
                         ("peak_memory_bytes", "maximum_memory_bytes")):
        uint(usage[field], field, budget[limit])
    return clone(value)


@dataclass(frozen=True)
class PairedEvaluationResult:
    # Constructed only by configured producer code, never by matching a JSON tag.
    payload: dict
    evidence: dict


def paired_result(request, policy, artifact_id, candidate_sha256, baseline, candidate,
                  evidence, now_ms):
    request_sha, policy_sha = request_identity(request, policy, artifact_id, candidate_sha256, now_ms)
    left = measurement(baseline, policy, policy["baseline_sha256"])
    right = measurement(candidate, policy, candidate_sha256)
    need(left["usage"]["queries"] == right["usage"]["queries"],
         "HCSN_BINDING", "Paired query counts differ")
    payload = {"schema": RECEIPT, "artifact_id": artifact_id,
               "policy_sha256": policy_sha, "original_request_sha256": request_sha,
               "baseline": left, "candidate": right}
    frame = {"id": request["id"], "ok": True, "result": payload}
    need(len(json_bytes(frame)) + 1 <= 16 * 1024, "HCSN_RECEIPT_LIMIT",
         "Complete original stdout frame exceeds 16 KiB")
    return PairedEvaluationResult(clone(payload), clone(evidence))
