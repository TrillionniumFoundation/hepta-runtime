# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Retain the complete process factory while embedding the current full catalog.

The sole catalog difference is the already accepted transport ownership wording.
The complete route schema, tool declarations and process image interfaces stay
identical. Both the previous data bytes and the previous native code are retained
by an explicit inverse; a current native call gate remains required.
"""
import copy
import hashlib
import json

ORIGINAL = {"bytes": 233965, "sha256": "bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26"}
CURRENT = {"bytes": 233995, "sha256": "faa057a2318d88a0b4cd296f3eaf315c3a1dbbfd98909dc63c8bfa78a8398e74"}
OLD_PROTOCOL = "MCP, negotiated by the native HIA JSON-RPC session owner"
NEW_PROTOCOL = "MCP; native HIA owns standalone sessions, and hepta-runtime rmcp owns runtime sessions"


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def derive(original_author, namespace, append, worker, pump, canonical, parts, old_catalog, catalog):
    require(pin(old_catalog) == ORIGINAL and pin(catalog) == CURRENT,
            "complete current or retained controller catalog differs")
    before, after = json.loads(old_catalog), json.loads(catalog)
    require(before["transport"]["protocol"] == OLD_PROTOCOL
            and after["transport"]["protocol"] == NEW_PROTOCOL,
            "retained transport ownership wording differs")
    inverse = copy.deepcopy(after)
    inverse["transport"]["protocol"] = OLD_PROTOCOL
    require(inverse == before, "a catalog field besides transport ownership changed")
    linked, original_proof = original_author.derive(namespace, append, worker, pump, canonical, parts, old_catalog)
    require(linked[-1][0] == "observation_process_link.S" and len(linked) == 25,
            "complete original process factory part order differs")
    original = linked[-1][1].decode()
    current, edits = original, []

    def replace(old, new):
        nonlocal current
        require(current.count(old) == 1, "catalog link source anchor differs")
        current = current.replace(old, new, 1)
        edits.append([old, new])

    def data(raw):
        return "".join("    .byte " + ",".join(str(value) for value in raw[at:at + 32]) + "\n"
                       for at in range(0, len(raw), 32))

    replace("    mov qword ptr [rdi],233965\n", "    mov qword ptr [rdi],233995\n")
    replace("observation_link_controller_catalog:\n" + data(old_catalog),
            "observation_link_controller_catalog:\n" + data(catalog))
    inverse = current
    for old, new in reversed(edits):
        require(inverse.count(new) == 1, "catalog link inverse is ambiguous")
        inverse = inverse.replace(new, old, 1)
    require(inverse == original, "whole original process factory link inverse differs")
    linked[-1] = (linked[-1][0], current.encode())
    report = {"schema": "hepta.runtime.observation-host.process-link.v1",
              "original": original_proof, "controller_catalog": CURRENT,
              "retained_controller_catalog": ORIGINAL,
              "catalog_change": {"path": "transport.protocol", "before": OLD_PROTOCOL, "after": NEW_PROTOCOL},
              "all_other_catalog_fields_identical": True,
              "retained_link_source": pin(original.encode()), "source": pin(current.encode()),
              "output_parts": {name: pin(raw) for name, raw in linked},
              "catalog_data_regenerated_from_complete_admitted_bytes": True,
              "whole_original_process_link_inverse_exact": True,
              "original_image_table_code_and_57_entries_unchanged": True,
              "image_count": 57, "public_route_qualified": False, "native_executed": False}
    return linked, report
