# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Closed WSP-domain gate; constants only, no native execution at import."""
VERSION = 1
STATE_BYTES = 1024
EVENT_BYTES = 2048
FOREIGN_MAX_EXTENT = EVENT_BYTES
STATE_MAGIC = int.from_bytes(b"WSPDOM1\0", "little")
EVENT_MAGIC = int.from_bytes(b"WSPDEV1\0", "little")
RISK_MAGIC = int.from_bytes(b"WSPRSK1\0", "little")
SCOPE = 2  # fixed finite fit53 research model namespace, never a production slot
MAX_U64 = (1 << 64) - 1
SIGN = 1 << 63
MAX_SIGNED_MAGNITUDE = 1 << 55
MIN_SIGNED_WORD = (1 << 64) - MAX_SIGNED_MAGNITUDE
BINDING_START = 128
BINDINGS = (
    "transaction", "protocol", "goal_recipe", "data_manifest", "model_schema",
    "allowed_support", "parent_artifact", "parent_canonical", "parent_payload",
    "candidate_artifact", "candidate_canonical", "candidate_payload", "plan",
    "forward_patch", "inverse_patch", "verifier_manifest", "owner_context",
    "feature_pipeline", "numerical_profile", "fixed_law_actual_actions",
    "ndu_objective_schema", "native192_certificate", "native192_authority",
    "qualified_kernel_bundle",
)
BINDING_COUNT = len(BINDINGS)
CONTROLLER_AT = 896
RISK_AT = 1696
RISK_VALUES = 1760
EVENT_RECEIPT = 1952
EVENT_PREVIOUS = 1984
EVENT_RESERVED = 2016
LAST_CONTROLLER = 896
LAST_CERTIFICATE = 928
LAST_RECEIPT = 960
ACTIVE_ARTIFACT = 992
INSPECT, PLAN, EDIT, VERIFY, ACCEPT, ROLLBACK, REVOKE = range(1, 8)
EMPTY, INSPECTED, PLANNED, EDITED, VERIFIED, ACCEPTED, ROLLBACK_REQUIRED, RESTORED, REVOKED = range(9)
UNVERIFIED, PASS, FAIL, UNRESOLVED = range(4)
INVALID_EXTENT = 0xffffffff
INVALID_STATE = 0xfffffffe
INVALID_EVENT = 0xfffffffd
INVALID_BINDING = 0xfffffffc
STALE_HANDLE = 0xfffffffb
INVALID_TRANSITION = 0xfffffffa
INVALID_RECEIPT = 0xfffffff9
INVALID_CONTROLLER = 0xfffffff8
INVALID_RISK = 0xfffffff7
COUNTER_EXHAUSTED = 0xfffffff6
C_STATE_MAGIC = int.from_bytes(b"WSPTXV1\0", "little")
C_VERSION, C_SCOPE = 1, 1
C_BINDING_COUNT, C_ALL_GATES = 17, 7
C_LAST_RECEIPT, C_ARTIFACT_RECEIPT = 608, 640
C_EDIT_RECEIPT, C_ROLLBACK_RECEIPT = 768, 736
C_P_INSPECTED, C_P_PLANNED, C_P_EDIT_PENDING, C_P_STAGED = 1, 2, 3, 4
C_P_VERIFYING, C_P_VERIFIED, C_P_ACCEPTED_LOCAL = 5, 6, 7
C_P_ROLLBACK_REQUIRED, C_P_ROLLING_BACK, C_P_ROLLED_BACK = 8, 9, 10
C_P_QUARANTINED, C_P_CANCELLED = 11, 12
C_OUT_FAIL, C_OUT_ERROR = 2, 3
COMPILER_REPOSITORY = "TrillionniumFoundation/Hepta"
COMPILER_COMMIT = "4eb5d1242f49745f5bceb2134e2db5f189952478"
SUPPORT_PINS = {
    "author_support.py": "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "upstream/finite_binary64.hepta": "9c79fd920948720c56b1f4713c17c9eb6a23ab17338ffd6394a3795ef717313b",
    "upstream/provenance.json": "9afb573894049f4916f3df450bb7da36446dc2639cb88ec68a45014ba0535603",
}
QUALIFIED_EXISTING_IMAGES = {
    "controller": {"bytes": 105536, "sha256": "5f0530d42120251ff3a884b707240dbe0464204275a920abf911e5bf35877e2c", "entry": "wsptxv1_f4"},
    "patch": {"bytes": 27632, "sha256": "a84a6279b54d13f8f1248710d105f5a113e282278f6f90e8904b86b0bb295225", "entry": "wsp18_patch_f0"},
    "ndu": {"bytes": 48544, "sha256": "318e4f1e5415d3292ab17a2fd483e225150ab3e7a3e6bf58321cc2afa19b30d5", "entry": "wspndu_q32dag_f10"},
}
HIA_CONSTANTS = {name: value for name, value in globals().copy().items()
                 if name.isupper() and type(value) is int}
