"""Exact prospective allocation-preflight receipt shared by generated patches.

The builder embeds these definitions into both existing modules. There is no
unmanifested runtime import and no claim about receipts created before this
protocol. A digest binds an identity; the private original owner supplies trust.
"""
import hashlib
import json
import re

PREFLIGHT_SCHEMA = "hepta-colab-allocation-preflight-v1"
PREFLIGHT_IDENTITY_SCHEMA = "hepta-colab-allocation-preflight-owner-v1"
PREFLIGHT_PHASES = frozenset({"preflight_pending", "preflight_ready", "preflight_failed"})
PREFLIGHT_HASH = re.compile(r"[0-9a-f]{64}\Z")
PREFLIGHT_CLASS = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{0,159}\Z")
PREFLIGHT_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?\+00:00\Z")
PREFLIGHT_FAILURE_STAGES = frozenset({"PREFLIGHT_INVENTORY", "PREFLIGHT_SELECTION"})


def preflight_digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(raw).hexdigest()


def public_preflight_identity(value):
    fields = {"schema", "owner_id", "root_sha256", "directory_device", "directory_inode",
              "effective_uid", "account_identity_sha256", "program_sha256"}
    if (type(value) is not dict or set(value) != fields
            or value.get("schema") != PREFLIGHT_IDENTITY_SCHEMA
            or type(value.get("owner_id")) is not str
            or re.fullmatch(r"[0-9a-f]{32}", value["owner_id"]) is None):
        return None
    for name in ("root_sha256", "account_identity_sha256", "program_sha256"):
        if type(value[name]) is not str or PREFLIGHT_HASH.fullmatch(value[name]) is None:
            return None
    for name in ("directory_device", "directory_inode", "effective_uid"):
        if type(value[name]) is not int or not 0 <= value[name] <= 2**64 - 1:
            return None
    return dict(value)


def public_allocation_preflight(value):
    fields = {"schema", "identity", "key_sha256", "intent_sha256",
              "resource_contract_sha256", "started_at", "status",
              "failure_stage", "failure_exception_class"}
    if (type(value) is not dict or set(value) != fields
            or value.get("schema") != PREFLIGHT_SCHEMA
            or public_preflight_identity(value.get("identity")) is None
            or value.get("status") not in {"pending", "selected", "dispatch_intent", "failed_not_dispatched"}
            or type(value.get("started_at")) is not str
            or PREFLIGHT_TIME.fullmatch(value["started_at"]) is None):
        return None
    for name in ("key_sha256", "intent_sha256", "resource_contract_sha256"):
        if type(value[name]) is not str or PREFLIGHT_HASH.fullmatch(value[name]) is None:
            return None
    if value["status"] == "failed_not_dispatched":
        if (value["failure_stage"] not in PREFLIGHT_FAILURE_STAGES
                or type(value["failure_exception_class"]) is not str
                or PREFLIGHT_CLASS.fullmatch(value["failure_exception_class"]) is None):
            return None
    elif value["failure_stage"] is not None or value["failure_exception_class"] is not None:
        return None
    return json.loads(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False))


def preflight_exception_class(error):
    cls = type(error)
    value = cls.__module__ + "." + cls.__qualname__
    return value if PREFLIGHT_CLASS.fullmatch(value) else "UnclassifiedException"


def preflight_not_dispatched_certificate(receipt, identity, key, intent, resource_contract):
    """Only a returned, durable, original-owner terminal preflight is eligible.

    The caller must already hold its original request/account custody locks.
    Missing records, elapsed time, an idle account, or a zero counter alone are
    never evidence for this predicate.
    """
    expected = public_preflight_identity(identity)
    proof = public_allocation_preflight(receipt.get("allocation_preflight"))
    if (expected is None or proof is None or proof["identity"] != expected
            or proof["status"] != "failed_not_dispatched"
            or receipt.get("phase") != "preflight_failed" or receipt.get("key") != key
            or proof["key_sha256"] != hashlib.sha256(key.encode()).hexdigest()
            or proof["intent_sha256"] != preflight_digest(intent)
            or proof["resource_contract_sha256"] != resource_contract.get("sha256")
            or receipt.get("resource_contract") != resource_contract
            or receipt.get("created_at") != proof["started_at"]
            or receipt.get("account_identity_sha256") != expected["account_identity_sha256"]
            or receipt.get("owned_runtime") is not False or receipt.get("owned_kernel") is not False
            or type(receipt.get("runtime_submit_attempts")) is not int
            or receipt["runtime_submit_attempts"] != 0
            or type(receipt.get("kernel_submit_attempts")) is not int
            or receipt["kernel_submit_attempts"] != 0
            or (receipt.get("release_submit_attempts") is not None
                and (type(receipt["release_submit_attempts"]) is not int
                     or receipt["release_submit_attempts"] != 0))
            or any(receipt.get(name) is not None for name in
                   ("endpoint", "kernel_id", "server_session_id", "profile_path",
                    "profile_hash", "bound_resource_contract_sha256"))
            or type(receipt.get("error_code")) is not str
            or re.fullmatch(r"[A-Z0-9_]{1,96}", receipt["error_code"]) is None):
        return False
    evidence = receipt.get("allocation_evidence")
    if (type(evidence) is not dict
            or set(evidence) != {"schema", "program_sha256", "sdk_client_sha256",
                                  "persistence_failed", "events", "first_failure"}
            or type(evidence.get("schema")) is not int or evidence["schema"] != 1
            or evidence["program_sha256"] != expected["program_sha256"]
            or evidence["sdk_client_sha256"] is not None
            or evidence["persistence_failed"] is not False
            or type(evidence["events"]) is not list):
        return False
    stages = [("PREFLIGHT_INVENTORY", "begin")]
    if proof["failure_stage"] == "PREFLIGHT_SELECTION":
        stages += [("PREFLIGHT_INVENTORY", "complete"), ("PREFLIGHT_SELECTION", "begin")]
    stages.append((proof["failure_stage"], "exception"))
    if len(evidence["events"]) != len(stages):
        return False
    for index, (event, (stage, phase)) in enumerate(zip(evidence["events"], stages), 1):
        fields = {"seq", "stage", "phase", "at"}
        if phase == "exception":
            fields.add("exception_class")
        if (type(event) is not dict or set(event) != fields
                or type(event.get("seq")) is not int or event["seq"] != index
                or event.get("stage") != stage or event.get("phase") != phase
                or type(event.get("at")) is not str or PREFLIGHT_TIME.fullmatch(event["at"]) is None
                or (phase == "exception"
                    and event.get("exception_class") != proof["failure_exception_class"])):
            return False
    return (evidence["events"][0]["at"] == proof["started_at"]
            and evidence["first_failure"] == evidence["events"][-1])
