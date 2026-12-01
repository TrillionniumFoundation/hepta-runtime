# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Controller admission for the one not-yet-submitted source, not a global ledger."""
import hashlib
import json
import os
from pathlib import Path

METHOD = "renewal-gen0-fixed-b147-fused-tanh-exp235-certified-candidate-v2"
PARENT = "fd4e8104066879320811d8276eb96ff524fcb224f80aab4dd20dacb4a9d628e9"
GRAPH = "bd762cfa909cdc42157185435caee15acb998b5421ac062305907e193e34ae09"
PROTOCOL = "adca7eed0c7dc63a5d884fc44f8e8431d7dae56eb44d0566d522eb8dae405d10"
DECODED = "a561706ebbad90353f8f7558041a5836fed9ec43fadbb2f09c5258a33ef0fe02"
PUBLIC = "71ae9b8de486525d7f1a0137615a4486f92905f3a799912a6ce48b5036e0be7a"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def admit_prepared(prepared, audit, execution_id, claim_path, audit_pin):
    """Call after actual authenticated prepare, before ARM/roundtrip.

    The caller must have pinned the entire audited authorized-call inventory and
    sealed this exact create-only claim_path in its one private request. Changing
    state, credential, ELF or output is never permission to use this helper again.
    This is a controller guard; it does not assert cross-system claim discovery.
    """
    if (audit.get("status") != "COMPLETE_FOR_THIS_RESEARCH_AUTHORIZED_CALL_INVENTORY"
            or audit.get("selected_first_registered_fit") != 11
            or audit.get("unresolved_calls_could_contain_selected_v2") is not False
            or audit.get("fit53_v2_status") != "SPENT_COMPLETED_31_OF_31"
            or audit.get("global_filesystem_absence_proved") is not False):
        raise ValueError("complete scoped semantic-budget audit required")
    semantic = prepared.get("semantic_binding")
    expected = dict(method=METHOD, original_protocol_sha256=PROTOCOL,
        original_gzip_sha256=PARENT, original_checkpoint_json_sha256=DECODED,
        original_graph_gzip_sha256=GRAPH, public_json_sha256=PUBLIC,
        gen_list_index=0, cohort_worlds=1, relative_q147_radius="1/2", fixed_b49_preserved=True,
        numeric_contract="fused-tanh-exp235-trace19-six-score-consumer-v2", automatic_retry=False)
    if not isinstance(semantic, dict) or any(semantic.get(k) != v for k, v in expected.items()):
        raise ValueError("fixed first fit11 source/method semantic identity differs")
    if (prepared.get("status") != "SOURCE_PREPARED_NO_COMPUTE"
            or prepared.get("attempt_claimed") is not False
            or any(prepared.get(k) != 0 for k in ("graph_calls", "numerical_proposals", "artifact_publications"))):
        raise ValueError("actual source-only prepare response required")
    digest = hashlib.sha256(canonical(semantic)).hexdigest()
    if prepared.get("attempt_id") != digest:
        raise ValueError("whole native semantic attempt hash differs")
    path = Path(claim_path)
    if not path.is_absolute() or path.name != digest + ".json" or path.is_symlink():
        raise ValueError("sealed semantic claim path, not owner/ELF/nonce identity")
    record = dict(schema="hepta.research.interruption.controller-semantic-claim.v1",
        execution_id=execution_id, attempt_id=digest, semantic_binding=semantic,
        authorized_call_inventory=audit_pin, charged_before_roundtrip_submission=True,
        source_method_budget_refreshed=False, native_claim_still_required=True,
        global_cross_controller_ledger=False, automatic_retry=False)
    raw = canonical(record) + b"\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return dict(attempt_id=digest, claim=dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()))
