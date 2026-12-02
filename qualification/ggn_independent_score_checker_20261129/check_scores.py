#!/usr/bin/env python3
"""Independently compare retained fixed-head scores; never evaluate a model.
Only original score arrays and new retained score arrays are numerically decoded.
Original F32 metric gold comes from sealed upstream Torch records, not a Python
copy of the native cross-entropy/reduction algorithm. External context pins are
supplied by the source-bound driver from original prepare/intent/custody records.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import resource
import stat
import struct
import sys
import time

CONFIG = json.loads("{\"schema\":\"hepta.avtext-head.independent-score-checker.v1\",\"packet_sha256\":\"e3dc9f1e48135e560c1774fcd05c01a81b68cc3b20705867c2605a75fbc47b72\",\"packet_bytes\":2604032,\"header_magic\":\"AVHEADP1\",\"header_u32le\":[1,96,256,72,1147,1311,4,5,7,32],\"header_context\":[\"255031c5ddab84733967a3dc595c6075dbfce0e4b1f912e50e03b311c466b94b\",\"cdf99ad47ae80967a97b861f8d539a073fdeadfb1a9768951e45f5b70f9ef8d4\",\"af7f96eaf1e3de6cb997678fea34be8d05e77ac2d0f4fc6074d9daeb6c93cfd2\",\"8925db7ec42bab0d38a13795201f95371146bf6c584fd805b13dd4bef4dee5f9\",\"c7f9e3443c9403cc0603c9bae32434323d59fcc89c4166fd7f62c547192580e1\",\"0b70d71f124ff31e37aaf3a41d5600ef0b2fb9efc57896479ec130cb3437b665\",\"847ae7bf8cbfd00822b10912ea3307a96dee5e72fa1fab98fd3ae3ac86502b22\",\"ddb63e3c6929487c5392263f454cafbc6df3e7a08e9c69b380004c97b96e345c\",\"0c671dba0a0170d94a1946b1eb6823fdc39ad867971490f64f100ee6ed52000b\",\"9eb8c43b8c50f39d5c0739c420f4c574a556ab0b1bdbf712441d427270e6e973\",\"2328459a7249f32d1aab00b5bdb33c0644607a716c0b57fcfe5f4ac3e7691212\",\"8041da6fae3b391bdac5e9391e7eafadfceb6608f2de77396f94495019a84032\"],\"sections\":[{\"name\":\"selected_head_256x96\",\"bytes\":98304,\"sha256\":\"0a79c170795c7e7a0ef21a599420e4be157a3e402245d49e12b1982fc94acefd\",\"offset\":432},{\"name\":\"original_W0_96x256\",\"bytes\":98304,\"sha256\":\"ce4f5c1d22af0c249530d38bba2fd6505e0a7f6b45bd415d7a7da8f7df350dc6\",\"offset\":98736},{\"name\":\"text_72x96\",\"bytes\":27648,\"sha256\":\"72d63872a00e4d0eaa16dd2d25660932078972f57f449595c99e4c69d1e4ec7b\",\"offset\":197040},{\"name\":\"dev_1147x96\",\"bytes\":440448,\"sha256\":\"94d10b3d53f853494c3d5af15361d2b823609005fcf6f6b48325745a8823a568\",\"offset\":224688},{\"name\":\"dev_labels_i64le\",\"bytes\":9176,\"sha256\":\"3b92c0f686c7f7b0ad2f6cce8ef830f6e01286c44c9ff064cddb84efedac68e0\",\"offset\":665136},{\"name\":\"held_1311x96\",\"bytes\":503424,\"sha256\":\"9d75ddb24fb956659d4933b32fd842aefeca73fc41fccff4609f504dc0e0ea97\",\"offset\":674312},{\"name\":\"held_labels_i64le\",\"bytes\":10488,\"sha256\":\"f43912cfc48ea1d98d7c90719f4c5eb2ba780024578e4f90fe1db3b924e1bdcd\",\"offset\":1177736},{\"name\":\"dev_parent_logits_f32le\",\"bytes\":330336,\"sha256\":\"a7b3c5700b227013c6f8a1b690a06c109abbdcd4e1b6cb97e3cfab37d2743e81\",\"offset\":1188224},{\"name\":\"dev_selected_logits_f32le\",\"bytes\":330336,\"sha256\":\"7fc23db5794c6cb22a1bc48529f95664e6102543455bf42e46ae84af75c7316e\",\"offset\":1518560},{\"name\":\"held_parent_logits_f32le\",\"bytes\":377568,\"sha256\":\"bdf063a0145994d06bab602c03c467a8587169170ec202c1b12a1758f920f518\",\"offset\":1848896},{\"name\":\"held_selected_logits_f32le\",\"bytes\":377568,\"sha256\":\"c93831c54711a6e791d6e71a4698029eea3571b6daa27cb948a90a6ab6dc3383\",\"offset\":2226464}],\"evaluator_source_sha256\":\"08d4502f0c9f54506948418922158eb56f5223d7350ad96fdb8d82c0b049b4e0\",\"parent_artifact_sha256\":\"255031c5ddab84733967a3dc595c6075dbfce0e4b1f912e50e03b311c466b94b\",\"parent_head_sha256\":\"924d85cd40b5bc7896d15c1ecdc4c8a9274e7bd0c33ede264e88e5bdcb5950c9\",\"selected_head_sha256\":\"0a79c170795c7e7a0ef21a599420e4be157a3e402245d49e12b1982fc94acefd\",\"score_bytes\":707904,\"score_words\":176976,\"score_tolerance\":0.00002,\"metric_tolerance\":0.000002,\"metric_gold\":{\"dev_parent\":{\"rows\":1147,\"excluded_future_rows\":84,\"score_sha256\":\"a7b3c5700b227013c6f8a1b690a06c109abbdcd4e1b6cb97e3cfab37d2743e81\",\"predicted_class_sha256_i64le\":\"95b1ee0c0e95125ebfc61c1abeedc139fb91456ffabb94d90785d4d92b10e272\",\"groups\":{\"current\":{\"n\":83,\"correct\":6,\"nll_bits\":1083843992,\"top1_bits\":1033112662},\"past\":{\"n\":476,\"correct\":25,\"nll_bits\":1083166453,\"top1_bits\":1029120069},\"protected\":{\"n\":504,\"correct\":127,\"nll_bits\":1077213797,\"top1_bits\":1048642576}}},\"dev_selected\":{\"rows\":1147,\"excluded_future_rows\":84,\"score_sha256\":\"7fc23db5794c6cb22a1bc48529f95664e6102543455bf42e46ae84af75c7316e\",\"predicted_class_sha256_i64le\":\"1e190432a1aae56d706d34e1ed323ebfd5513c69725e871bc7fe21cc71e96d15\",\"groups\":{\"current\":{\"n\":83,\"correct\":9,\"nll_bits\":1082902337,\"top1_bits\":1037963906},\"past\":{\"n\":476,\"correct\":29,\"nll_bits\":1082130740,\"top1_bits\":1031375829},\"protected\":{\"n\":504,\"correct\":118,\"nll_bits\":1077458547,\"top1_bits\":1047510780}}},\"held_parent\":{\"rows\":1311,\"excluded_future_rows\":96,\"score_sha256\":\"bdf063a0145994d06bab602c03c467a8587169170ec202c1b12a1758f920f518\",\"predicted_class_sha256_i64le\":\"81201621b40c5c2d36fa509fad164d3f67d9b7726ff1eda664791944e0314f6a\",\"groups\":{\"current\":{\"n\":96,\"correct\":10,\"nll_bits\":1085633432,\"top1_bits\":1037391189},\"past\":{\"n\":544,\"correct\":37,\"nll_bits\":1083458558,\"top1_bits\":1032538955},\"protected\":{\"n\":575,\"correct\":105,\"nll_bits\":1079517300,\"top1_bits\":1044053446}}},\"held_selected\":{\"rows\":1311,\"excluded_future_rows\":96,\"score_sha256\":\"c93831c54711a6e791d6e71a4698029eea3571b6daa27cb948a90a6ab6dc3383\",\"predicted_class_sha256_i64le\":\"4128699d0381af7da9323f3352328a9a70923f8a74ad60f580093c96c2e358be\",\"groups\":{\"current\":{\"n\":96,\"correct\":9,\"nll_bits\":1084688464,\"top1_bits\":1035993088},\"past\":{\"n\":544,\"correct\":40,\"nll_bits\":1082384704,\"top1_bits\":1033279127},\"protected\":{\"n\":575,\"correct\":102,\"nll_bits\":1079656200,\"top1_bits\":1043703313}}}},\"historical_source_pins\":{\"beta\":{\"blob\":\"dff86022ba37824cc73ceffb6a1647aa195a368e\",\"bytes\":12474,\"sha256\":\"c7f9e3443c9403cc0603c9bae32434323d59fcc89c4166fd7f62c547192580e1\"},\"selection\":{\"blob\":\"fc25f6d54a4e60adca284b284192f6e95fdc35ad\",\"bytes\":42684,\"sha256\":\"0c671dba0a0170d94a1946b1eb6823fdc39ad867971490f64f100ee6ed52000b\"},\"result\":{\"blob\":\"c7d720cb9f41385d560d7af82d929d3020ae04aa\",\"bytes\":12955,\"sha256\":\"9eb8c43b8c50f39d5c0739c420f4c574a556ab0b1bdbf712441d427270e6e973\"},\"format\":{\"blob\":\"2bd0f36e7992cbdcfc271873c3d210426af60022\",\"bytes\":4247,\"sha256\":\"dce85c954ec234db36063f110c48d763fdfa6ce86811aaa09b61180d428ccb2c\"}},\"limits\":{\"context_bytes\":65536,\"source_bytes\":65536,\"intents\":4,\"phases\":9,\"intent_bytes\":524288,\"seal_bytes\":4096,\"phase_result_bytes\":16384,\"output_bytes\":262144,\"wall_seconds\":15,\"cpu_seconds\":10,\"address_space_bytes\":134217728}}")
LIMITS = CONFIG["limits"]
GROUPS = ("current", "past", "protected")
PHASES = ("parent", "candidate", "restored")
SOURCE_KEYS = (
    "runtime_source_commit", "frozen_driver_plan_sha256",
    "transaction_implementation_sha256", "evaluator_source_sha256",
    "running_executable_sha256", "candidate_artifact_sha256",
)
CLOCK_NOTE = "std_instant_may_exclude_suspend; admission also checks CLOCK_BOOTTIME and original wall"
PRECISION_NOTE = "F32 dot and unit reductions; F32 exp/ln and pairwise means; no F64 statistic substitution"
SCOPE_NOTE = "Fixed previously observed stage4 selected7/32 cached prefix; not a new encoder or blind holdout."
FORWARD_COUNTS = {
    "forward_attempts": 1, "forward_completed": 1, "query_rows": 2458,
    "text_rows": 72, "projection_calls": 3, "similarity_calls": 2,
    "linear_scalar_products": 107483136, "unit_square_products": 647680,
    "score_scales": 176976, "decoded_labels": 2458, "quality_loss_rows": 2278,
    "gradient_steps": 0, "model_fits": 0, "encoder_forwards": 0,
    "new_torch_projections": 0,
}

class Reject(ValueError):
    pass

def require(condition, reason):
    if not condition:
        raise Reject(reason)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def integer(value, low, high, label):
    require(type(value) is int and low <= value <= high, label)
    return value

def number(value, label):
    require(type(value) in (int, float) and math.isfinite(value), label)
    return float(value)

def sha256(value, label):
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None, label)
    return value

def keys(value, names, label):
    require(type(value) is dict and set(value) == set(names), label)
    return value

def typed_equal(left, right):
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return set(left) == set(right) and all(typed_equal(left[k], right[k]) for k in left)
    if type(left) is list:
        return len(left) == len(right) and all(typed_equal(a, b) for a, b in zip(left, right))
    return left == right

def unique_pairs(pairs):
    answer = {}
    for key, value in pairs:
        require(key not in answer, "duplicate JSON member")
        answer[key] = value
    return answer

def reject_constant(value):
    raise Reject("nonfinite JSON constant: " + value)

def parse_json(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_pairs, parse_constant=reject_constant)

def f32(value):
    try:
        return struct.unpack("<f", struct.pack("<f", value))[0]
    except (OverflowError, struct.error) as error:
        raise Reject("F32 scalar overflow") from error

def from_bits(bits):
    return struct.unpack("<f", struct.pack("<I", bits))[0]

def canonical_path(value):
    require(type(value) is str and 1 <= len(value) <= 4096, "bounded absolute path")
    path = Path(value)
    require(path.is_absolute() and str(path) == value and str(path.resolve(strict=True)) == value,
            "canonical absolute nonsymlink input path")
    return path

def identity(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

class Audit:
    def __init__(self):
        self.started = time.monotonic()
        self.census = []
        self.inodes = set()
        self.paths = set()
        self.counts = {
            "packet_section_sha_checks": 0, "gold_score_f32_decoded": 0,
            "phase_score_f32_decoded": 0, "all_value_comparisons": 0,
            "argmax_pairs_compared": 0, "metric_scalars_compared": 0,
            "metric_integer_fields_compared": 0, "unique_phases_compared": 0,
            "complete_intents_quality_checked": 0, "same_intent_restore_byte_checks": 0,
            "feature_f32_decoded": 0, "weight_f32_decoded": 0,
            "label_integers_decoded": 0, "new_model_forwards": 0,
            "new_torch_calls": 0, "new_projections": 0, "new_gradient_steps": 0,
        }

    def checkpoint(self):
        require(time.monotonic() - self.started <= LIMITS["wall_seconds"], "checker cooperative wall budget")

    def read(self, descriptor, cap, exact=None):
        self.checkpoint()
        keys(descriptor, ("path", "bytes", "sha256"), "file pin fields")
        size = integer(descriptor["bytes"], 1, cap, "pinned file extent")
        if exact is not None:
            require(size == exact, "fixed file extent")
        expected = sha256(descriptor["sha256"], "pinned complete file SHA")
        path = canonical_path(descriptor["path"])
        require(str(path) not in self.paths, "input path reused")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            before = os.fstat(fd)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                    and before.st_uid == os.geteuid() and before.st_size == size,
                    "owned single-link regular input")
            inode = (before.st_dev, before.st_ino)
            require(inode not in self.inodes, "input inode reused")
            parts = []
            remaining = size
            while remaining:
                block = os.read(fd, min(remaining, 1048576))
                require(bool(block), "input ended early")
                parts.append(block)
                remaining -= len(block)
            require(os.read(fd, 1) == b"", "input grew beyond exact extent")
            after = os.fstat(fd)
            require(identity(before) == identity(after)
                    and identity(after) == identity(os.stat(path, follow_symlinks=False)),
                    "input changed during same-descriptor read")
            raw = b"".join(parts)
        finally:
            os.close(fd)
        require(digest(raw) == expected, "complete external file SHA differs")
        self.paths.add(str(path))
        self.inodes.add(inode)
        self.census.append({"path": str(path), "bytes": len(raw), "sha256": expected,
                            "stable_same_descriptor": True})
        self.checkpoint()
        return raw

def expected_function(role, source):
    selected = role == "candidate"
    return {
        "schema": "hepta.avtext-head.frozen-prefix-function.v1",
        "artifact_sha256": source["candidate_artifact_sha256"] if selected else CONFIG["parent_artifact_sha256"],
        "canonical_parent_sha256": CONFIG["parent_artifact_sha256"],
        "head_payload_sha256": CONFIG["selected_head_sha256"] if selected else CONFIG["parent_head_sha256"],
        "role": "selected" if selected else "parent",
        "tensor_name": "out.1.weight", "tensor_shape": [256, 96],
        "frozen_prefix_packet_sha256": CONFIG["packet_sha256"],
        "evaluator_source_sha256": CONFIG["evaluator_source_sha256"],
        "projection_contract": "f32_split_query_and_text_projection_unit_eps1e-12_similarity_times12_v1",
        "target_contract": "original_beta_s4_rotate_labels_for_tasks_le4_current4_past_lt4_protected_ge6_v1",
        "route": "fixed_seed137_cached_dev1147_held1311_text72_projection_head_v1",
    }

def validate_context(context):
    keys(context, ("schema", "key", "checker_source_sha256", "external_context_origin",
                   "source_identity", "packet", "expected_unique_phase_count",
                   "required_complete_intents", "intents"), "context fields")
    require(context["schema"] == "hepta.avtext-head.independent-score-context.v1", "context schema")
    require(type(context["key"]) is str and re.fullmatch(r"[a-zA-Z0-9_.:-]{1,160}", context["key"]),
            "context fixed key")
    sha256(context["checker_source_sha256"], "external checker source SHA")
    require(context["external_context_origin"] ==
            "original_prepare_rpc_and_intent_seal_plus_complete_file_census_v1",
            "expected pins must originate outside phase observations")
    source = keys(context["source_identity"], SOURCE_KEYS, "external source identity fields")
    require(type(source["runtime_source_commit"]) is str
            and re.fullmatch(r"[0-9a-f]{40}", source["runtime_source_commit"]), "runtime source commit")
    for name in SOURCE_KEYS[1:]:
        sha256(source[name], "external source pin " + name)
    require(source["evaluator_source_sha256"] == CONFIG["evaluator_source_sha256"],
            "fixed compiled evaluator source")
    require(source["candidate_artifact_sha256"] != CONFIG["parent_artifact_sha256"],
            "candidate must be a distinct whole artifact")
    keys(context["packet"], ("path", "bytes", "sha256"), "packet descriptor")
    require(typed_equal(context["packet"]["bytes"], CONFIG["packet_bytes"])
            and context["packet"]["sha256"] == CONFIG["packet_sha256"], "fixed whole packet pin")
    integer(context["expected_unique_phase_count"], 1, LIMITS["phases"], "expected phase count")
    require(type(context["intents"]) is list and 1 <= len(context["intents"]) <= LIMITS["intents"],
            "bounded distinct intents")
    required = context["required_complete_intents"]
    require(type(required) is list and 1 <= len(required) <= LIMITS["intents"]
            and all(type(x) is str for x in required) and len(set(required)) == len(required),
            "explicit distinct required complete intents")
    names, journals = set(), set()
    phase_count = 0
    for intent in context["intents"]:
        keys(intent, ("name", "journal_id", "plan_sha256", "attempt_sha256", "intent_file",
                      "intent_seal_file", "phases"), "intent context fields")
        name = intent["name"]
        require(type(name) is str and re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", name), "intent name")
        require(name not in names, "intent name repeated")
        names.add(name)
        for field in ("journal_id", "plan_sha256", "attempt_sha256"):
            sha256(intent[field], "external original " + field)
        require(intent["journal_id"] not in journals, "original journal reused across intent")
        journals.add(intent["journal_id"])
        phases = intent["phases"]
        require(type(phases) is list and 1 <= len(phases) <= 3, "bounded phases per intent")
        order = []
        for phase in phases:
            keys(phase, ("phase", "result_file", "score_file"), "phase context fields")
            require(phase["phase"] in PHASES, "fixed phase role")
            order.append(PHASES.index(phase["phase"]))
        require(order == sorted(set(order)), "unique ordered phase roles")
        phase_count += len(phases)
    require(set(required) <= names, "required complete intent absent")
    require(phase_count == context["expected_unique_phase_count"]
            and phase_count <= LIMITS["phases"], "complete declared phase census")
    return source

def validate_intent(context, saved, seal, source):
    keys(saved, ("schema", "journal_id", "plan_sha256", "plan", "created_unix_ms",
                 "expires_unix_ms", "native_boot_clock", "preparation_wall_seconds"), "saved intent fields")
    require(saved["schema"] == "hepta.avtext-head.original-attempt.v1", "saved intent schema")
    require(saved["journal_id"] == context["journal_id"]
            and saved["plan_sha256"] == context["plan_sha256"], "original intent external binding")
    keys(seal, ("schema", "journal_id", "plan_sha256", "attempt_sha256"), "original seal fields")
    require(seal == {"schema": "hepta.avtext-head.original-attempt-seal.v1",
                     "journal_id": context["journal_id"], "plan_sha256": context["plan_sha256"],
                     "attempt_sha256": context["attempt_sha256"]}, "original seal external binding")
    created = integer(saved["created_unix_ms"], 1, 2**64 - 60001, "original created time")
    require(type(saved["expires_unix_ms"]) is int and saved["expires_unix_ms"] == created + 60000,
            "original sixty-second attempt window")
    require(type(saved["native_boot_clock"]) is dict, "original boot clock record")
    require(number(saved["preparation_wall_seconds"], "preparation duration") >= 0, "preparation duration")
    plan = keys(saved["plan"], ("schema", "input", "authority", "roots", "state",
                "implementation_sha256", "evaluator_source_sha256", "running_executable_sha256",
                "budget", "source_size_bytes", "parent", "candidate", "members", "exact_norm_budget",
                "admissible"), "saved plan fields")
    require(plan["schema"] == "hepta.avtext-head.plan.v1"
            and plan["implementation_sha256"] == source["transaction_implementation_sha256"]
            and plan["evaluator_source_sha256"] == source["evaluator_source_sha256"]
            and plan["running_executable_sha256"] == source["running_executable_sha256"],
            "original plan transaction/evaluator/executable external binding")
    require(typed_equal(plan["source_size_bytes"], 3262764) and plan["admissible"] is True,
            "original admissible complete model extent")
    require(type(plan["input"]) is dict and plan["input"].get("packet_sha256") == CONFIG["packet_sha256"],
            "original input packet identity")
    require(typed_equal(plan["parent"], expected_function("parent", source))
            and typed_equal(plan["candidate"], expected_function("candidate", source)),
            "complete original function capsule binding")
    budget = plan["budget"]
    require(type(budget) is dict, "original budget object")
    expected = {"attempt_seconds": 60, "phase_seconds": 20, "maximum_head_forward_calls": 3,
                "maximum_changed_words": 24576, "tensor_members": 1,
                "packet_bytes": CONFIG["packet_bytes"], "score_bytes_per_phase": CONFIG["score_bytes"],
                "phase_result_bytes": LIMITS["phase_result_bytes"], "dev_rows": 1147,
                "held_rows": 1311, "text_rows": 72, "selected_index": 5, "selected_gain": [7, 32],
                "fitting_steps": 0, "new_torch_projections": 0, "encoder_forwards": 0}
    require(all(k in budget and typed_equal(budget[k], v) for k, v in expected.items()),
            "saved original finite scientific budget")
    members = plan["members"]
    require(type(members) is list and len(members) == 1, "fixed one-member head scope")
    member = keys(members[0], ("tensor_name", "shape", "file_offset", "byte_length", "before_after_hex"),
                  "fixed compact member fields")
    require(member["tensor_name"] == "out.1.weight" and typed_equal(member["shape"], [256, 96])
            and typed_equal(member["file_offset"], 3111084) and typed_equal(member["byte_length"], 98304),
            "fixed head member layout")
    require(type(member["before_after_hex"]) is str and len(member["before_after_hex"]) == 393216
            and re.fullmatch(r"[0-9a-f]+", member["before_after_hex"]), "fixed compact member encoding")
    # The driver has already verified publication, exact radius and artifact bytes.
    # Do not decode the weight pairs or claim to reauthenticate executable contents.

def packet_sections(raw, audit):
    require(len(raw) == CONFIG["packet_bytes"] and digest(raw) == CONFIG["packet_sha256"],
            "fixed whole packet")
    header = CONFIG["header_magic"].encode("ascii") + struct.pack("<10I", *CONFIG["header_u32le"])
    header += b"".join(bytes.fromhex(x) for x in CONFIG["header_context"])
    require(len(header) == 432 and raw[:432] == header, "fixed packet header and source order")
    offset, result = 432, {}
    for section in CONFIG["sections"]:
        require(section["offset"] == offset, "fixed contiguous section order")
        end = offset + section["bytes"]
        view = memoryview(raw)[offset:end]
        require(len(view) == section["bytes"] and digest(view) == section["sha256"],
                "fixed complete section SHA: " + section["name"])
        result[section["name"]] = view
        offset = end
        audit.counts["packet_section_sha_checks"] += 1
    require(offset == len(raw) and len(result) == 11, "packet complete section extent")
    return result

def first_argmax(row):
    require(len(row) > 0 and all(math.isfinite(x) for x in row), "finite nonempty score row")
    best = 0
    for index in range(1, len(row)):
        if row[index] > row[best]:
            best = index
    return best

def decode_gold(sections, audit):
    answer = {}
    for key, gold in CONFIG["metric_gold"].items():
        name = key + "_logits_f32le"
        raw = sections[name]
        require(len(raw) == gold["rows"] * 72 * 4 and digest(raw) == gold["score_sha256"],
                "original score member extent and source")
        rows = list(struct.iter_unpack("<72f", raw))
        audit.counts["gold_score_f32_decoded"] += len(rows) * 72
        predictions = []
        for index, row in enumerate(rows):
            if index % 128 == 0:
                audit.checkpoint()
            predictions.append(first_argmax(row))
        prediction_sha = digest(b"".join(struct.pack("<q", x) for x in predictions))
        require(prediction_sha == gold["predicted_class_sha256_i64le"],
                "first-index argmax differs from original predicted-class record")
        answer[key] = {"rows": rows, "predictions": predictions, "prediction_sha256": prediction_sha}
    return answer

def compare_scores(raw, reference, row_count, audit):
    require(len(raw) == row_count * 72 * 4 and len(reference["rows"]) == row_count
            and len(reference["predictions"]) == row_count, "complete split score extent")
    maximum, worst, bad, first_bad, mismatches = 0.0, 0, 0, None, 0
    predicted = []
    for row_index, row in enumerate(struct.iter_unpack("<72f", raw)):
        audit.counts["phase_score_f32_decoded"] += 72
        if row_index % 128 == 0:
            audit.checkpoint()
        best = first_argmax(row)
        predicted.append(best)
        mismatches += int(best != reference["predictions"][row_index])
        target = reference["rows"][row_index]
        require(len(target) == 72 and all(math.isfinite(x) for x in target), "finite complete gold row")
        for column, (value, gold) in enumerate(zip(row, target)):
            error = abs(value - gold)
            at = row_index * 72 + column
            if error > maximum:
                maximum, worst = error, at
            if error > CONFIG["score_tolerance"]:
                bad += 1
                if first_bad is None:
                    first_bad = at
        audit.counts["all_value_comparisons"] += 72
        audit.counts["argmax_pairs_compared"] += 1
    return {"values_compared": row_count * 72, "argmax_pairs_compared": row_count,
            "maximum_absolute_error": maximum, "worst_flat_index": worst,
            "values_above_tolerance": bad, "first_above_tolerance_flat_index": first_bad,
            "argmax_mismatches": mismatches,
            "predicted_class_sha256_i64le": digest(b"".join(struct.pack("<q", x) for x in predicted)),
            "tolerance": CONFIG["score_tolerance"],
            "passed": bad == 0 and mismatches == 0}

def check_metrics(value, gold, score_check, audit):
    keys(value, ("rows", "excluded_future_rows", "groups", "max_logit_error", "argmax_mismatches",
                 "max_metric_error", "expected_count_match", "maximum_logit_error",
                 "maximum_metric_error", "passed"), "split evaluation fields")
    require(typed_equal(value["rows"], gold["rows"])
            and typed_equal(value["excluded_future_rows"], gold["excluded_future_rows"]),
            "original split and excluded-row scope")
    require(number(value["maximum_logit_error"], "logit gate") == CONFIG["score_tolerance"]
            and number(value["maximum_metric_error"], "metric gate") == CONFIG["metric_tolerance"],
            "original numeric gates unchanged")
    require(number(value["max_logit_error"], "reported all-score error")
            == score_check["maximum_absolute_error"], "reported score maximum differs from all values")
    require(type(value["argmax_mismatches"]) is int
            and value["argmax_mismatches"] == score_check["argmax_mismatches"],
            "reported argmax mismatch count differs from all rows")
    groups = keys(value["groups"], GROUPS, "three fixed quality groups")
    max_error, counts_match, scalar_reports = 0.0, True, []
    for name in GROUPS:
        group = keys(groups[name], ("n", "correct", "nll", "top1"), "quality group fields")
        expected = gold["groups"][name]
        n = integer(group["n"], 1, gold["rows"], "quality group count")
        correct = integer(group["correct"], 0, n, "quality integer correct count")
        require(n == expected["n"], "original fixed task mask extent")
        counts_match = counts_match and correct == expected["correct"]
        audit.counts["metric_integer_fields_compared"] += 2
        nll = number(group["nll"], "finite original-F32 NLL scalar")
        top1 = number(group["top1"], "finite original-F32 top1 scalar")
        require(nll >= 0 and f32(nll) == nll and 0 <= top1 <= 1
                and f32(top1) == top1 and top1 == f32(correct / n),
                "reported metric must preserve F32 and exact integer fraction")
        for field, actual in (("nll", nll), ("top1", top1)):
            reference = from_bits(expected[field + "_bits"])
            error = abs(actual - reference)
            max_error = max(max_error, error)
            scalar_reports.append({"group": name, "field": field, "actual": actual,
                                   "original": reference, "original_f32_bits": expected[field + "_bits"],
                                   "absolute_error": error, "passed": error <= CONFIG["metric_tolerance"]})
            audit.counts["metric_scalars_compared"] += 1
    require(number(value["max_metric_error"], "reported scalar maximum") == max_error,
            "reported metric maximum differs from all original scalars")
    require(type(value["expected_count_match"]) is bool and value["expected_count_match"] == counts_match,
            "reported original integer-count agreement")
    passed = score_check["passed"] and max_error <= CONFIG["metric_tolerance"] and counts_match
    require(type(value["passed"]) is bool and value["passed"] == passed,
            "reported split decision differs from independent complete comparison")
    return {"scalars_compared": 6, "integer_fields_compared": 6, "maximum_absolute_error": max_error,
            "tolerance": CONFIG["metric_tolerance"], "original_counts_match": counts_match,
            "scalar_checks": scalar_reports, "passed": passed}

def validate_phase_record(value, external, phase, source):
    keys(value, ("schema", "journal_id", "plan_sha256", "attempt_sha256", "phase",
                 "completed", "within_original_deadline", "observation", "error", "wall_seconds",
                 "reported_duration_clock", "optimizer_steps", "phase_replay_allowed"), "phase result fields")
    require(value["schema"] == "hepta.avtext-head.phase-result.v1" and value["phase"] == phase,
            "fixed phase schema and role")
    require(all(value[name] == external[name] for name in ("journal_id", "plan_sha256", "attempt_sha256")),
            "phase differs from external original intent")
    require(value["completed"] is True and type(value["within_original_deadline"]) is bool,
            "retained complete phase required")
    require(typed_equal(value["optimizer_steps"], 0) and value["phase_replay_allowed"] is False,
            "phase optimization/replay scope")
    require(number(value["wall_seconds"], "phase duration") >= 0
            and value["reported_duration_clock"] == CLOCK_NOTE, "phase duration scope")
    require(value["error"] is None or
            (type(value["error"]) is str and len(value["error"].encode("utf-8")) <= 4096),
            "bounded original phase error")
    require(not value["within_original_deadline"] or value["error"] is None,
            "in-window completed phase carries an error")
    obs = keys(value["observation"], ("schema", "function", "score_sha256", "score_bytes",
               "score_words", "layout", "dev", "held", "parity_passed", "wall_seconds",
               "counts", "precision", "scope"), "complete observation fields")
    require(obs["schema"] == "hepta.avtext-head.fixed-score-observation.v1"
            and typed_equal(obs["function"], expected_function(phase, source)),
            "phase complete function differs from externally pinned expected function")
    require(typed_equal(obs["score_bytes"], CONFIG["score_bytes"])
            and typed_equal(obs["score_words"], CONFIG["score_words"])
            and obs["layout"] == "dev1147x72_then_held1311x72_f32le_v1", "complete score layout")
    sha256(obs["score_sha256"], "reported score digest")
    require(number(obs["wall_seconds"], "kernel duration") >= 0, "kernel duration")
    require(typed_equal(obs["counts"], FORWARD_COUNTS), "original finite forward counts")
    require(obs["precision"] == PRECISION_NOTE and obs["scope"] == SCOPE_NOTE,
            "original numeric and historical scope")
    require(type(obs["parity_passed"]) is bool, "reported phase parity type")
    return obs

def quality_split(parent, candidate):
    p, c = parent["groups"], candidate["groups"]
    current = p["current"]["nll"] - c["current"]["nll"]
    past = p["past"]["nll"] - c["past"]["nll"]
    # Exact original beta.slack expression order on Python floats from F32 metrics.
    slacks = {
        "current_nll_gain_minus_0p10": current - .10,
        "protected_0p10_minus_nll_increase": .10 + p["protected"]["nll"] - c["protected"]["nll"],
        "protected_0p02_minus_top1_loss": .02 + c["protected"]["top1"] - p["protected"]["top1"],
        "past_nll_gain_minus_0p05": past - .05,
    }
    require(all(math.isfinite(x) for x in slacks.values()), "finite independently computed policy")
    return {"current_nll_gain": current, "past_nll_gain": past,
            "protected_nll_increase": c["protected"]["nll"] - p["protected"]["nll"],
            "protected_top1_loss": p["protected"]["top1"] - c["protected"]["top1"],
            "slacks_in_original_expression_order": slacks, "minimum_slack": min(slacks.values()),
            "passed": all(x >= 0.0 for x in slacks.values())}

def qualify_intent(name, records, results, raw_scores, required, audit):
    restoration = None
    if "parent" in raw_scores and "restored" in raw_scores:
        same = raw_scores["parent"] == raw_scores["restored"]
        restoration = {"required_complete_extent_bytes": CONFIG["score_bytes"], "bit_identical": same,
                       "function_bit_scope": "same original externally pinned parent function"}
        audit.counts["same_intent_restore_byte_checks"] += 1
    complete = set(records) == set(PHASES)
    quality = None
    if complete:
        parent, candidate = records["parent"]["observation"], records["candidate"]["observation"]
        dev = quality_split(parent["dev"], candidate["dev"])
        held = quality_split(parent["held"], candidate["held"])
        loss = parent["dev"]["groups"]["protected"]["correct"] - candidate["dev"]["groups"]["protected"]["correct"]
        quality = {"dev": dev, "held": held, "dev_protected_correct_loss": loss,
                   "dev_protected_denominator": 504, "maximum_dev_protected_correct_loss": 10,
                   "original_selected_index": 5, "original_gain": [7, 32],
                   "candidate_reselected": False, "historical_held_already_seen": True,
                   "new_blind_test": False,
                   "passed": dev["passed"] and held["passed"] and loss <= 10}
        audit.counts["complete_intents_quality_checked"] += 1
    passed = all(x["passed"] for x in results)
    passed = passed and (restoration is None or restoration["bit_identical"])
    passed = passed and (quality is None or quality["passed"])
    passed = passed and (name not in required or complete)
    return {"name": name, "phases": list(records), "complete_same_intent_triple": complete,
            "required_complete": name in required, "restoration": restoration,
            "fixed_historical_quality": quality, "passed": passed}

def run(context, audit):
    source = validate_context(context)
    # All externally pinned raw files are read before any score payload is decoded.
    packet = audit.read(context["packet"], CONFIG["packet_bytes"], CONFIG["packet_bytes"])
    retained = []
    for intent in context["intents"]:
        directory = canonical_path(intent["intent_file"]["path"]).parent
        require(directory.name == intent["journal_id"]
                and Path(intent["intent_file"]["path"]).name == "avhead-intent.json"
                and Path(intent["intent_seal_file"]["path"]) == directory / "avhead-intent-seal.json",
                "original journal path and seal")
        saved = parse_json(audit.read(intent["intent_file"], LIMITS["intent_bytes"]))
        seal = parse_json(audit.read(intent["intent_seal_file"], LIMITS["seal_bytes"]))
        validate_intent(intent, saved, seal, source)
        phase_entries = []
        for entry in intent["phases"]:
            phase = entry["phase"]
            require(Path(entry["result_file"]["path"]) == directory / ("avhead-" + phase + "-result.json")
                    and Path(entry["score_file"]["path"]) == directory / ("avhead-" + phase + "-scores.bin"),
                    "phase files must belong to their original intent directory")
            record = parse_json(audit.read(entry["result_file"], LIMITS["phase_result_bytes"]))
            obs = validate_phase_record(record, intent, phase, source)
            raw = audit.read(entry["score_file"], CONFIG["score_bytes"], CONFIG["score_bytes"])
            require(obs["score_sha256"] == entry["score_file"]["sha256"], "phase score external SHA binding")
            phase_entries.append((phase, record, raw, entry))
        retained.append((intent, phase_entries))
    sections = packet_sections(packet, audit)
    references = decode_gold(sections, audit)
    phase_reports, intent_reports = [], []
    for intent, entries in retained:
        records, raw_scores, reports = {}, {}, []
        for phase, record, raw, entry in entries:
            obs = record["observation"]
            role = "selected" if phase == "candidate" else "parent"
            split_reports = {}
            offset = 0
            for split, rows in (("dev", 1147), ("held", 1311)):
                size = rows * 72 * 4
                key = split + "_" + role
                score_check = compare_scores(memoryview(raw)[offset:offset + size], references[key], rows, audit)
                scalar_check = check_metrics(obs[split], CONFIG["metric_gold"][key], score_check, audit)
                split_reports[split] = {"scores": score_check, "metrics": scalar_check,
                                        "passed": score_check["passed"] and scalar_check["passed"]}
                offset += size
            require(offset == len(raw), "complete two-split output consumed")
            numeric_pass = all(x["passed"] for x in split_reports.values())
            require(obs["parity_passed"] == numeric_pass, "phase parity decision differs from independent comparison")
            within = record["within_original_deadline"] and record["error"] is None
            report = {"intent_name": intent["name"], "journal_id": intent["journal_id"],
                      "plan_sha256": intent["plan_sha256"], "attempt_sha256": intent["attempt_sha256"],
                      "phase": phase, "result_file": entry["result_file"], "score_file": entry["score_file"],
                      "function": obs["function"], "splits": split_reports,
                      "original_window_eligible": within, "original_error": record["error"],
                      "numeric_passed": numeric_pass, "passed": numeric_pass and within}
            phase_reports.append(report)
            reports.append(report)
            records[phase] = record
            raw_scores[phase] = raw
            audit.counts["unique_phases_compared"] += 1
        intent_reports.append(qualify_intent(intent["name"], records, reports, raw_scores,
                                            context["required_complete_intents"], audit))
    require(audit.counts["unique_phases_compared"] == context["expected_unique_phase_count"],
            "all declared unique phases were compared")
    audit.checkpoint()
    return {"passed": all(x["passed"] for x in intent_reports),
            "source_identity_from_external_context": source,
            "phase_reports": phase_reports, "intent_reports": intent_reports,
            "external_context_origin": context["external_context_origin"]}

def write_new(path, value):
    require(path.is_absolute() and str(path) == str(path.absolute()), "absolute result path")
    parent = path.parent.resolve(strict=True)
    require(parent == path.parent and not path.exists() and not path.is_symlink(), "new canonical result path")
    raw = (json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    require(len(raw) <= LIMITS["output_bytes"], "bounded full result")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(raw)
        while view:
            written = os.write(fd, view)
            require(written > 0, "complete result write")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    with path.open("rb") as file:
        require(file.read() == raw, "complete result readback")
    return {"path": str(path), "bytes": len(raw), "sha256": digest(raw)}

def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--context", required=True)
    parser.add_argument("--context-sha256", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_AS, (LIMITS["address_space_bytes"], LIMITS["address_space_bytes"]))
    resource.setrlimit(resource.RLIMIT_CPU, (LIMITS["cpu_seconds"], LIMITS["cpu_seconds"]))
    audit = Audit()
    result = {"schema": CONFIG["schema"], "status": "FAIL_INPUT_OR_SOURCE", "passed": False,
              "historical_source_pins": CONFIG["historical_source_pins"],
              "scope": "Retained original fixed task, cached prefix and selected gain7/32 only.",
              "new_blind_test": False, "new_model_quality_discovery": False,
              "runtime_crash_and_authority_verified_by_this_checker": False,
              "independent_cross_entropy_recomputed": False,
              "label_truth_independently_rederived": False}
    try:
        path = canonical_path(args.context)
        size = path.stat().st_size
        descriptor = {"path": str(path), "bytes": size,
                      "sha256": sha256(args.context_sha256, "external complete context SHA")}
        context = parse_json(audit.read(descriptor, LIMITS["context_bytes"]))
        validate_context(context)
        source_path = Path(__file__).resolve(strict=True)
        source_pin = {"path": str(source_path), "bytes": source_path.stat().st_size,
                      "sha256": context["checker_source_sha256"]}
        audit.read(source_pin, LIMITS["source_bytes"])
        result["key"] = context["key"]
        result["context"] = descriptor
        result["checker_source"] = source_pin
        result.update(run(context, audit))
        result["status"] = "PASS_FULL_DECLARED_CONTEXT" if result["passed"] else "FAIL_RETAINED_NUMERIC_OR_ORIGINAL_WINDOW"
    except (Reject, OSError, ValueError, TypeError, KeyError, struct.error) as error:
        result["error"] = type(error).__name__ + ": " + str(error)[:2048]
    result["counts"] = audit.counts
    result["full_raw_file_census"] = audit.census
    result["wall_seconds_before_result_publication"] = time.monotonic() - audit.started
    use = resource.getrusage(resource.RUSAGE_SELF)
    result["self_cpu_seconds_before_result_publication"] = use.ru_utime + use.ru_stime
    result["self_peak_rss_kib"] = use.ru_maxrss
    result["limits"] = LIMITS
    if result["wall_seconds_before_result_publication"] > LIMITS["wall_seconds"]:
        result["passed"], result["status"] = False, "FAIL_CHECKER_WALL_BUDGET"
    pin = write_new(Path(args.output), result)
    print(json.dumps({"schema": CONFIG["schema"], "status": result["status"],
                      "passed": result["passed"], "result": pin}, allow_nan=False), flush=True)
    return 0 if result["passed"] else 2

if __name__ == "__main__":
    raise SystemExit(main())
