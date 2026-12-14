"""Offline finite-evidence transaction ABI. No native execution at import."""
from enum import IntEnum

VERSION = 1
STATE_MAGIC = int.from_bytes(b"WSPTXV1\0", "little")
EVENT_MAGIC = int.from_bytes(b"WSPTEV1\0", "little")
HEADER_BYTES = 64
DIGEST_BYTES = 32
BINDINGS = (
    "transaction", "protocol", "goal_recipe", "data_manifest", "model_schema",
    "allowed_support", "parent_artifact", "parent_canonical", "parent_payload",
    "candidate_artifact", "candidate_canonical", "candidate_payload",
    "plan", "forward_patch", "inverse_patch", "verifier_manifest", "owner_context",
)
BINDING_COUNT = len(BINDINGS)
STATE_BYTES = 800
EVENT_BYTES = 768
FOREIGN_MAX_EXTENT = STATE_BYTES
LAST_RECEIPT = 608
ARTIFACT_RECEIPT = 640
FORWARD_RECEIPT = 672
OBJECTIVE_RECEIPT = 704
ROLLBACK_RECEIPT = 736
EDIT_RECEIPT = 768
EVENT_PREVIOUS = 608
EVENT_RECEIPT = 640
EVENT_OBSERVED = 672
MAX_SEQUENCE = (1 << 64) - 1
SCOPE_OFFLINE_FROZEN_FINITE = 1
ALL_GATES = 7

class Phase(IntEnum):
    EMPTY = 0
    INSPECTED = 1
    PLANNED = 2
    EDIT_PENDING = 3
    STAGED = 4
    VERIFYING = 5
    VERIFIED = 6
    ACCEPTED_LOCAL = 7
    ROLLBACK_REQUIRED = 8
    ROLLING_BACK = 9
    ROLLED_BACK = 10
    QUARANTINED = 11
    CANCELLED = 12

class Op(IntEnum):
    INSPECT = 1
    PLAN = 2
    BEGIN_EDIT = 3
    EDIT_RESULT = 4
    BEGIN_VERIFY = 5
    VERIFY_GATE = 6
    ACCEPT_LOCAL = 7
    BEGIN_ROLLBACK = 8
    ROLLBACK_RESULT = 9
    ABORT = 10
    QUARANTINE = 11
    CANCEL = 12

class Outcome(IntEnum):
    NONE = 0
    PASS = 1
    FAIL = 2
    ERROR = 3

class Gate(IntEnum):
    ARTIFACT_READBACK = 1
    COMPLETE_FORWARD = 2
    FROZEN_OBJECTIVE = 4

INVALID_EXTENT = 0xffffffff
INVALID_STATE = 0xfffffffe
INVALID_EVENT = 0xfffffffd
INVALID_BINDING = 0xfffffffc
INVALID_SEQUENCE = 0xfffffffb
INVALID_TRANSITION = 0xfffffffa
INVALID_RECEIPT = 0xfffffff9
INVALID_OBSERVATION = 0xfffffff8
ABI_EXTENT = 1 << 32
ABI_ALIAS = 4 << 32
COMPILER_COMMIT = "4eb5d1242f49745f5bceb2134e2db5f189952478"
SUPPORT_PINS = {
    "wsp18_native_ldlt/author_support.py":
        "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "wsp18_native_ldlt/upstream/finite_binary64.hepta":
        "9c79fd920948720c56b1f4713c17c9eb6a23ab17338ffd6394a3795ef717313b",
    "wsp18_native_ldlt/upstream/provenance.json":
        "9afb573894049f4916f3df450bb7da36446dc2639cb88ec68a45014ba0535603",
}
HIA_CONSTANTS = {
    "VERSION": VERSION, "STATE_MAGIC": STATE_MAGIC, "EVENT_MAGIC": EVENT_MAGIC,
    "STATE_BYTES": STATE_BYTES, "EVENT_BYTES": EVENT_BYTES,
    "BINDING_COUNT": BINDING_COUNT, "LAST_RECEIPT": LAST_RECEIPT,
    "ARTIFACT_RECEIPT": ARTIFACT_RECEIPT, "FORWARD_RECEIPT": FORWARD_RECEIPT,
    "OBJECTIVE_RECEIPT": OBJECTIVE_RECEIPT, "ROLLBACK_RECEIPT": ROLLBACK_RECEIPT,
    "EDIT_RECEIPT": EDIT_RECEIPT, "EVENT_PREVIOUS": EVENT_PREVIOUS,
    "EVENT_RECEIPT": EVENT_RECEIPT, "EVENT_OBSERVED": EVENT_OBSERVED,
    "MAX_SEQUENCE": MAX_SEQUENCE, "SCOPE": SCOPE_OFFLINE_FROZEN_FINITE,
    "ALL_GATES": ALL_GATES,
    "INVALID_EXTENT": INVALID_EXTENT, "INVALID_STATE": INVALID_STATE,
    "INVALID_EVENT": INVALID_EVENT, "INVALID_BINDING": INVALID_BINDING,
    "INVALID_SEQUENCE": INVALID_SEQUENCE, "INVALID_TRANSITION": INVALID_TRANSITION,
    "INVALID_RECEIPT": INVALID_RECEIPT, "INVALID_OBSERVATION": INVALID_OBSERVATION,
}
HIA_CONSTANTS.update({"P_"+x.name: int(x) for x in Phase})
HIA_CONSTANTS.update({"OP_"+x.name: int(x) for x in Op})
HIA_CONSTANTS.update({"OUT_"+x.name: int(x) for x in Outcome})
HIA_CONSTANTS.update({"G_"+x.name: int(x) for x in Gate})
