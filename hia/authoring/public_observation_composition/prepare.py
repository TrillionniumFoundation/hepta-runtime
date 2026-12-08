#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Prepare the complete observation factory over the retained host public graph.

This constructs source and explicit layout relations. Original audit ownership,
57 image-interface entries and all prior host bytes remain accounted for. No
machine code, installed call or historical receipt is qualified by this step.
"""
from pathlib import Path
from types import ModuleType
import argparse
import hashlib
import json
import re
import stat
import sys

P = "authoring/public_process_v1/"
C = "authoring/public_observation_composition/"
PUMP = {"bytes": 32175, "sha256": "76af8e3cfa0a74b60ce2ffbb83f3a768086ba951e657df79c2b5ec255a395ef4"}
COMBINED = {"bytes": 52250, "sha256": "3e7a1a770a0a5f375869c572ff288bdde73932e657ed360324179899cd298d27"}


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def prepare(runtime, base, intent_pump):
    root = Path(runtime).resolve(strict=True)
    captures = {}

    def capture(name, expected=None):
        path = root / name
        before = path.lstat()
        require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
                and stat.S_IMODE(before.st_mode) == 0o644, "ordinary source custody differs: " + name)
        raw = path.read_bytes()
        after = path.lstat()
        fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(all(getattr(before, k) == getattr(after, k) for k in fields), "source changed: " + name)
        require(expected is None or pin(raw) == expected, "complete source bytes differ: " + name)
        if name in captures:
            require(captures[name] == raw, "source changed on second read: " + name)
        captures[name] = raw
        return raw

    def load(name):
        raw = capture(name)
        module = ModuleType("observation_composition_" + Path(name).stem)
        module.__file__ = str(root / name)
        exec(compile(raw, module.__file__, "exec", dont_inherit=True), module.__dict__)
        return module

    retained = json.loads(capture(C + "RETAINED_SOURCE.json"))
    require(retained["source_commit"] == "b39e8324216b1890c6295625cb597a526291e800"
            and retained["source_tree"] == "a582a737f46eec4b92c0c330b41a0dbcb25fdbd8"
            and len(retained["files"]) == 179, "retained original source domain differs")
    for row in retained["files"]:
        raw = capture(row["path"], {key: row[key] for key in ("bytes", "sha256")})
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        require(blob == row["git_blob_sha1"], "retained original Git blob differs")
    require(pin(intent_pump) == PUMP, "complete original intent pump differs")
    before = (b"    cmp rax, 3\n    je ja_acquire_busy\n    cmp rax, 4\n"
              b"    ja ja_acquire_busy\n    cmp [r15 + JA_TID], rbp\n    je ja_acquire_busy\n")
    after = before.replace(b"    cmp rax, 4\n", b"    cmp rax, 5\n")
    require(intent_pump.count(before) == 1, "original retained lease wait differs")
    waiting_pump = intent_pump.replace(before, after, 1)
    require(waiting_pump.count(after) == 1 and waiting_pump.replace(after, before, 1) == intent_pump,
            "complete retained wait inverse differs")
    metadata = load(P + "observation_audit_metadata_projection.py")
    metadata_pump, metadata_proof = metadata.derive(waiting_pump)
    canonical = capture("asm/jobs_audit_canonical.S")
    metadata_bridge = capture(P + "observation_audit_metadata_bridge.S")
    combined = metadata_pump + b"\n" + canonical + b"\n" + metadata_bridge
    require(pin(combined) == COMBINED, "complete original observation audit assembly differs")
    metadata_native = load(P + "observation_audit_metadata_native_projection.py")
    append, append_proof = metadata_native.derive_combined(combined, metadata_bridge)
    namespace = load(P + "observation_append_native_namespace.py")
    link = load(P + "author_observation_process_link.py")
    composed_link = load(C + "author_link.py")
    parts, link_proof = composed_link.derive(link, namespace, append,
        capture(P + "observation_audit_worker_native_bridge.S"),
        capture("asm/jobs_audit_pump.S"), canonical,
        {name: capture(P + name) for name in link.PARTS},
        capture(C + "retained_controller_catalog.json"), capture("src/mcp/hia_tool_catalog.json"))
    carrier_author = load(P + "observation_public_native_projection.py")
    carrier, carrier_proof = carrier_author.derive(capture(P + "public_registry_carrier.S"))
    static_carrier = capture(P + "observation_public_native_bridge.S")
    old_poll = b"    cmp rax,rdx\n    jne pob_poll_invalid\n    mov [r12+224],rbx\n"
    new_poll = (b"    cmp rax,rdx\n    jne pob_poll_invalid\n"
                b"    cmp qword ptr [rbx+8],3\n    jne pob_poll_publish\n"
                b"    cmp qword ptr [rbx+24],0\n    jne pob_poll_invalid\n"
                b"pob_poll_publish:\n    mov [r12+224],rbx\n")
    require(static_carrier.count(old_poll) == 1
            and static_carrier.replace(old_poll, new_poll, 1) == carrier,
            "actual retained carrier author versus static-file relation differs")
    carrier_proof["retained_static_file"] = pin(static_carrier)
    carrier_proof["actual_original_builder_used_author_output"] = True
    carrier_proof["original_type3_payload_refusal_preserved"] = True
    carrier_proof["static_to_actual_author"] = {"before": old_poll.decode(), "after": new_poll.decode()}
    integration = load(C + "author_integration.py")
    assembly, integration_proof = integration.derive(base,
        capture("scripts/runtime_mcp_task_health.S"), carrier, parts)

    # Independent layout readback checks the complete composed assembly. Existing
    # declarations retain their values; each new field has a disjoint extent.
    expression = r"^\.equ(?:iv)? (RG_SLOTS|RG_[A-Z_]*CELL|PM_[A-Z_]*HUB|PN_[A-Z_]+),\s*([0-9]+)\s*$"
    old_fields = dict(re.findall(expression, base.decode(), re.M))
    fields = dict(re.findall(expression, assembly.decode(), re.M))
    require(old_fields["RG_SLOTS"] == "142" and fields["RG_SLOTS"] == "144",
            "fixed descriptor domain differs")
    require(all(fields.get(name) == value for name, value in old_fields.items() if name != "RG_SLOTS"),
            "an existing host, audit or process field moved")
    added = {name: int(value) for name, value in fields.items() if name not in old_fields}
    expected = {"RG_OBSERVATION_CELL": 28720, "PM_OBSERVATION_HUB": 1264,
                "PN_OBS_ACTIVE": 4416, "PN_OBS_DESCRIPTORS": 4448, "PN_OBS_CONTINUATIONS": 4576,
                "PN_OBS_CONTEXT": 4704, "PN_OBS_WORKMAP": 4712, "PN_OBS_OUTMAP": 4720}
    require(added == expected, "observation layout declaration domain differs")
    require(integration_proof["pending_kind"] == 9 and integration_proof["node_wait_kind"] == 13
            and integration_proof["global_slots"] == [142, 143]
            and integration_proof["gateway_children"] == [143]
            and integration_proof["ownership_bits"] == [14, 15], "owned pair protocol differs")
    require(assembly.count(b".byte 142, 142, 126 /* process_read42, process_status43, host_processes44 */") == 1,
            "read, status or host selector destination differs")

    pack_author = load(P + "observation_public_pack_projection.py")
    original_pack = capture("scripts/text_editor_create_private_pack.py")
    old_pack, pack_proof = pack_author.derive(original_pack)
    current = load("scripts/public_current_pack.py")
    current_base, current_proof = current.derive(root)
    pack = old_pack.decode()
    for old, new in current.CHANGES:
        require(pack.count(old) == 1 and new not in pack, "current compiler pack anchor differs")
        pack = pack.replace(old, new, 1)
    inverse = pack
    for old, new in reversed(current.CHANGES):
        require(inverse.count(new) == 1, "current compiler pack inverse is ambiguous")
        inverse = inverse.replace(new, old, 1)
    require(inverse.encode() == old_pack, "complete observation pack inverse differs")
    for old, new in reversed(pack_proof["changes"]):
        require(pack.count(new) == 1, "observation pack inverse is ambiguous")
        pack = pack.replace(new, old, 1)
    require(pack == current_base, "complete current host pack inverse differs")
    pack = old_pack.decode()
    for old, new in current.CHANGES:
        pack = pack.replace(old, new, 1)

    for name, raw in tuple(captures.items()):
        require(capture(name) == raw, "source changed before terminal readback")
    report = {"schema": "hepta.runtime.public-observation-host.preparation.v1",
              "status": "SOURCE_CONSTRUCTION_PASS", "source_inputs": {n: pin(b) for n, b in captures.items()},
              "intent_pump": PUMP, "retained_wait": {"before": before.decode(), "after": after.decode(),
                  "source": pin(waiting_pump), "whole_original_inverse_exact": True},
              "retained_audit_combined": COMBINED, "metadata": metadata_proof,
              "native_metadata": append_proof, "process_link": link_proof,
              "carrier": carrier_proof, "integration": integration_proof,
              "original_pack": pack_proof, "current_pack": current_proof,
              "complete_current_pack_inverse_exact": True, "derived_pack": pin(pack.encode()),
              "retained_layout": {n: int(v) for n, v in old_fields.items()}, "added_layout": added,
              "all_existing_host_audit_process_offsets_preserved": True,
              "fixed_process_image_entries": 57, "source_only": True,
              "native_executed": False, "public_route_qualified": False, "whole_runtime_qualified": False}
    return {"combined.S": assembly, "observation_public_current_pack.py": pack.encode(),
            "PREPARATION.json": (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()}


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "base-prefix", "intent-pump", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    generated = prepare(args.runtime, args.base_prefix.read_bytes(), args.intent_pump.read_bytes())
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in generated.items():
        (args.output / name).write_bytes(raw)
    print(json.dumps({name: pin(raw) for name, raw in generated.items()}, sort_keys=True))
