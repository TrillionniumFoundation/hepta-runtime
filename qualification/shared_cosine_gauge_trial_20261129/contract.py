"""Scalar-only selection replay and durable local research receipts."""
import hashlib
import json
import math
import os
from pathlib import Path

SEEDS = (137, 311, 557)
ARMS = ("original", "horizontal", "scale_free")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, cap=8 << 20):
    with Path(path).open("rb") as stream:
        raw = stream.read(cap + 1)
    if len(raw) > cap:
        raise ValueError("bounded research artifact exceeded")
    return raw


def strict_json(raw):
    def invalid(value):
        raise ValueError("nonfinite JSON number: " + value)
    def unique(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, parse_constant=invalid, object_pairs_hook=unique)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sync_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def save(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=1, allow_nan=False) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    sync_directory(Path(path).parent)
    return sha(raw)


def finite_number(value):
    return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)


def metrics(value):
    if set(value) != {"new", "old", "all"}:
        raise ValueError("fixed task metric partitions")
    for row in value.values():
        if (set(row) != {"n", "nll", "top1"} or type(row["n"]) is not int or row["n"] <= 0
                or not finite_number(row["nll"]) or row["nll"] < 0
                or not finite_number(row["top1"]) or not 0 <= row["top1"] <= 1):
            raise ValueError("finite nonempty task metrics")
    if value["new"]["n"] + value["old"]["n"] != value["all"]["n"]:
        raise ValueError("metric partition counts")
    return value


def gates(candidate, parent):
    retained = (candidate["old"]["nll"] <= parent["old"]["nll"] + .10 + 1e-12
                and candidate["old"]["top1"] >= parent["old"]["top1"] - .02 - 1e-12)
    return retained, retained and candidate["new"]["nll"] <= parent["new"]["nll"] - .10 + 1e-12


def replay(arm, selected_sha, parent_sha):
    """Replay choice logic over native records; this does not authenticate all four logits."""
    abstained = arm["status"] == "abstained"
    if arm["status"] not in ("compiled", "abstained") or arm["selected_sha256"] != selected_sha:
        raise ValueError("fixed arm status and selected digest")
    choice = arm["selection"]
    records = choice["candidates"]
    if len(records) != (1 if abstained else 4):
        raise ValueError("four compiled choices or one explicit fallback")
    parent = metrics(choice["parent"])
    if (choice["dev_score_contexts"] != (0 if abstained else 4)
            or (abstained and choice.get("fallback_uses_original_parent_dev") is not True)
            or choice.get("held_used_for_selection", False) is not False):
        raise ValueError("native selection cost/held contract")
    for index, row in enumerate(records):
        observed = metrics(row["metrics"])
        if (row["index"] != index or type(row["index"]) is not int
                or not finite_number(row["norm"]) or row["norm"] < 0
                or row["exact_radius_pass"] is not True
                or any(observed[g]["n"] != parent[g]["n"] for g in parent)
                or (row["retention_pass"], row["quality_pass"]) != gates(observed, parent)):
            raise ValueError("native candidate record contract")
        if (not abstained and (row["requested_scale"] != (0, .25, .5, 1)[index]
                or not finite_number(row["represented_scale"])
                or not 0 <= row["represented_scale"] <= row["requested_scale"]
                or type(row["inward_corrections"]) is not int or not 0 <= row["inward_corrections"] <= 8)):
            raise ValueError("fixed represented scale contract")
    if records[0]["candidate_sha256"] != parent_sha or records[0]["norm"] != 0 or records[0]["metrics"] != parent:
        raise ValueError("KEEP record is not the original parent")
    winner = min((i for i, row in enumerate(records) if row["retention_pass"]),
                 key=lambda i: (records[i]["metrics"]["new"]["nll"], records[i]["norm"], i))
    if (type(choice["index"]) is not int or winner != choice["index"]
            or records[winner]["candidate_sha256"] != selected_sha
            or (abstained and selected_sha != parent_sha)):
        raise ValueError("actual selected identity differs from record winner")
    return dict(index=winner, parent_metrics=parent, selected_metrics=records[winner]["metrics"],
        selected_norm=records[winner]["norm"], retention_pass=records[winner]["retention_pass"],
        quality_pass=records[winner]["quality_pass"], abstained=abstained,
        scope="Selection-logic replay over native records; only selected/KEEP DEV scores are independently recomputed.",
        all_candidate_logits_independently_recomputed=False)
