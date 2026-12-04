#!/usr/bin/env python3
"""Author the explicit administrator controller CLI profile as pure HIA."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
sys.dont_write_bytecode = True
PIN = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
ENCODE = lambda value: (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
OPTIONS = ("--config", "--hia-controller", "--hia-controller-sha256")


def outputs(runtime, hepta):
    path = runtime / "authoring/public_hia_owner/author_relay.py"
    spec = importlib.util.spec_from_file_location("public_hia_admin_relay_support", path)
    relay = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(relay)
    for name, expected in relay.PINS.items():
        raw = (hepta / name).read_bytes()
        if (len(raw), PIN(raw)["sha256"]) != expected:
            raise ValueError("Complete retained author differs: " + name)
    sys.path.insert(0, str(hepta))
    from tools.generate_hia_mcp_service import document
    from tools.generate_hia_mcp_service_owner_common import authored
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    pseudo_path = runtime / "authoring/public_hia_owner/admin.pseudo"
    pseudo = pseudo_path.read_text()
    select = ["def option(s:readbuf, at:u64, size:u64) -> u64:"]
    for index, option in enumerate(OPTIONS, 1):
        raw = option.encode()
        select.append("    if size == " + str(len(raw)) + ":")
        parts = ["(small_uint(s, at + " + str(at) + ", " + str(len(raw[at:at + 8]))
                 + ") ^ " + str(int.from_bytes(raw[at:at + 8], "little")) + ")"
                 for at in range(0, len(raw), 8)]
        select += ["        if (" + " | ".join(parts) + ") == 0:", "            return " + str(index)]
    select += ["    return 0", ""]
    source = authored(pseudo + "\n" + "\n".join(select), extra={
        "INVALID": 0xFFFFFFFF, "ADMIN_REQUEST": int.from_bytes(b"HRAADM01", "little"),
        "ADMIN_RESULT": int.from_bytes(b"HRADMR01", "little")})
    doc, lowering = relay.byte_document(document, source, "runtime_public_hia_owner_admin")
    raw = render_assembly(doc).encode()
    if assemble_program(raw).as_dict() != doc:
        raise ValueError("Administrator profile HIA source does not roundtrip.")
    stats = {"functions": len(doc["functions"]), "blocks": sum(len(f["blocks"]) for f in doc["functions"]),
             "operations": sum(len(b["ops"]) for f in doc["functions"] for b in f["blocks"])}
    if stats["functions"] > 128 or stats["blocks"] > 1536 or stats["operations"] > 8192:
        raise ValueError("Original compiler module budgets differ.")
    report = {"schema": "hepta.runtime.public-hia-owner.admin-author.v1",
              "source": PIN(raw), "inputs": {str(pseudo_path.relative_to(runtime)): PIN(pseudo.encode()),
                                              str(path.relative_to(runtime)): PIN(path.read_bytes())},
              "author": PIN(Path(__file__).read_bytes()), "word_memory_byte_lowering": lowering,
              "stats": stats, "options": list(OPTIONS),
              "original_argc_1_and_3_are_unchanged": True,
              "new_profile": ["program", "--config", "configuration", "--hia-controller", "absolute_manifest",
                              "--hia-controller-sha256", "complete_lowercase_sha256"],
              "administrator_only": True, "public_packet_authority": False}
    return {"native/public_hia_owner_admin.hepta": raw,
            "native/public_hia_owner_admin_composition.json": ENCODE(report)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    rows = outputs(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in rows.items():
        path = args.output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    print(json.dumps(json.loads(rows["native/public_hia_owner_admin_composition.json"])["stats"]))


if __name__ == "__main__":
    main()
