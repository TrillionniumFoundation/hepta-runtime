# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise the one-object lifetime, range checks and input limits."""
import json
from stage import ASSEMBLE, PAGE, READ, require


def exercise(session, root, sample, base, binding):
    from tools.hia_agent_native_transport import QualificationFailure
    errors, rejected = {}, {}
    client = session.c
    zero = "0" * 64
    examples = {row["mode"]: row for row in session.desc["examples"]}
    elf = dict(examples["elf"], length=277)
    expected = json.loads((base / "observed.json").read_bytes())["matches_direct_cli"]["elf"]

    def refuse(label, name, args, reason="no_matching_artifact"):
        actual = session.call(name, args, reject=True)
        require(actual == {"status": "rejected", "reason": reason}, "partial refusal " + label)
        rejected[label] = reason

    def invalid(label, name, args, code=-32602):
        try:
            client.rpc("tools/call", {"name": name, "arguments": args})
        except QualificationFailure:
            response = client.protocol_records[-1]["response"]
            client.protocol_records.clear()
            require(response["error"]["code"] == code and "result" not in response, "RPC refusal " + label)
            errors[label] = code
        else:
            raise ValueError("admission " + label)

    refuse("cold", READ, {"generation": 1, "offset": 0, "sha256": zero, "source_sha256": zero})
    meta, first = session.fetch(elf, expected["bytes"], expected["sha256"])
    query = binding(first, 0)
    require(session.call(READ, dict(query, length=277)) == first, "repeat read changed")
    refuse("wrong_sha", READ, dict(query, sha256=zero))
    refuse("wrong_source", READ, dict(query, source_sha256=zero))
    refuse("at_end", READ, dict(query, offset=meta["bytes"]), "offset_out_of_range")
    invalid("negative", READ, dict(query, offset=-1))
    invalid("oversize_read", READ, dict(query, length=PAGE+1))
    invalid("invalid_generation", READ, dict(query, generation=0))
    invalid("no_source_digest", READ, {k: v for k, v in query.items() if k != "source_sha256"})
    invalid("read_path", READ, dict(query, path="unused"))
    _, second = session.fetch(elf, expected["bytes"], expected["sha256"])
    refuse("stale_identical_object", READ, query)
    refuse("invalid_hia", ASSEMBLE, dict(elf, source="hia-asm.v2 incomplete\n"), "source_or_mode_rejected")
    refuse("previous_after_native_refusal", READ, binding(second, 0))
    require(sample["command"] == ["flat"], "boundary fixture")
    raw = session.helper.read(root / sample["path"], sample["v1_sha256"])
    at_limit = raw.ljust(1048576, b" ").decode()
    padded, last = session.fetch({"mode": "flat", "source": at_limit}, sample["bytes"], sample["sha256"])
    invalid("path", ASSEMBLE, dict(elf, path="unused"))
    refuse("previous_after_invalid_arguments", READ, binding(last, 0))
    for label, bad in {
        "over_limit": dict(elf, source=at_limit+" "),
        "multibyte_over_limit": dict(elf, source="é"*524289),
        "HBR1_over_limit": dict(examples["bounded-flat"], source=at_limit),
        "HBE1_over_limit": dict(examples["exports"], source=at_limit),
        "core_over_limit": dict(examples["core-elf"], source=" " * 262145),
        "offset_requires_read": dict(elf, offset=0),
        "oversize_first_page": dict(elf, length=PAGE+1),
        "invalid_mode": dict(elf, mode="auto"),
        "unexpected_command": dict(elf, command="unused"),
    }.items():
        invalid(label, ASSEMBLE, bad)
    for name in ("hia_run", "hia_deploy", "hia_slot_status"):
        invalid(name, name, {}, -32601)
    return {"rpc_errors": errors, "typed_refusals": rejected, "padded_v1_at_limit": padded}


