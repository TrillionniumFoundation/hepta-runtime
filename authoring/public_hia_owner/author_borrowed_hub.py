#!/usr/bin/env python3
"""Derive a streaming captured-configuration hub with the original policy intact."""
from __future__ import annotations
import argparse
import copy
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
sys.dont_write_bytecode = True
PIN = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
ENCODE = lambda value: (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
PRIOR_SOURCE = {"bytes": 234318, "sha256": "d411f75ef228cbfbf62086088fa5438d11f14226c2553eb5e25c23c87cbbee85"}
PRIOR_PSEUDO = {"bytes": 32131, "sha256": "a18f88d41b3ce9094c668770c4fb50b0da5f1f2f5e10a91f6b54ac16908df2a3"}
EDITS = json.loads("[[\"if profile != 1 and profile != 2:\",\"if profile != 1 and profile != 2 and profile != 3:\"],[\"    if request < 48 or request > REQUEST_CAP or raw == 0 or raw > CONFIG_CAP:\\n        return 0\",\"    if request < 48 or request > REQUEST_CAP or raw == 0:\\n        return 0\\n    if profile != 3 and raw > CONFIG_CAP:\\n        return 0\"],[\"    if uint(s, 56) != 1 or uint(s, 64) != 0 or uint(s, 72) != 0 or uint(s, 80) != 0 or uint(s, 88) != 0:\\n        return 0\\n    if request > length(s) - 96 or raw > length(s) - 96 - request or path != length(s) - 96 - request - raw:\\n        return 0\",\"    if uint(s, 56) != 1 or uint(s, 72) != 0 or uint(s, 80) != 0 or uint(s, 88) != 0:\\n        return 0\\n    if profile == 3:\\n        if get(w, H_BORROW_SNAPSHOT_MAGIC) != SNAPSHOT_MAGIC or raw != get(w, H_BORROW_RAW_BYTES) or uint(s, 64) != get(w, H_BORROW_RAW_OFFSET):\\n            return 0\\n    elif uint(s, 64) != 0:\\n        return 0\\n    copied = choose(profile == 3, 0, raw)\\n    if request > length(s) - 96 or copied > length(s) - 96 - request or path != length(s) - 96 - request - copied:\\n        return 0\"],[\"    if byte(s, 96 + request + raw) != 47:\\n        return 0\\n    index = 0\\n    while index < path:\\n        if byte(s, 96 + request + raw + index) == 0:\\n            return 0\",\"    if byte(s, 96 + request + copied) != 47:\\n        return 0\\n    index = 0\\n    while index < path:\\n        if byte(s, 96 + request + copied + index) == 0:\\n            return 0\"],[\"        copy_input(s, w, 96 + request, CONFIG_RAW, raw)\\n        copy_input(s, w, 96 + request + raw, STATE_PATH, path)\",\"        if profile == 3:\\n            put(w, H_CAPTURE_PROFILE, 3)\\n        else:\\n            copy_input(s, w, 96 + request, CONFIG_RAW, raw)\\n        copy_input(s, w, 96 + request + copied, STATE_PATH, path)\"],[\"        if equal_input(s, w, 96 + request, CONFIG_RAW, raw) == False or equal_input(s, w, 96 + request + raw, STATE_PATH, path) == False:\\n            return 0\",\"        if (profile == 3) != (get(w, H_CAPTURE_PROFILE) == 3):\\n            return 0\\n        if profile != 3 and equal_input(s, w, 96 + request, CONFIG_RAW, raw) == False:\\n            return 0\\n        if equal_input(s, w, 96 + request + copied, STATE_PATH, path) == False:\\n            return 0\"],[\"def configure_lease(o:mutbuf, w:mutbuf, phase:u64, result:u64) -> u32:\\n    if phase == 13:\",\"def configure_lease(o:mutbuf, w:mutbuf, phase:u64, result:u64) -> u32:\\n    if phase == 24:\\n        if result != 0:\\n            return hub_fail(o, w)\\n        return call(o, w, 14, 1, get(w, 568), CONFIG_RAW, get(w, H_STREAM_CHUNK), 0, 0, 0, 12)\\n    if phase == 25:\\n        if result != 0:\\n            return hub_fail(o, w)\\n        copy_state(w, CONFIG_RAW, SHA_INPUT + 1, get(w, H_SHA_CHUNK))\\n        return sha(o, w, 22, 1, get(w, H_SHA_CHUNK) + 1)\\n    if phase == 13:\"],[\"def config_write(o:mutbuf, w:mutbuf) -> u32:\\n    size = get(w, H_RAW_BYTES) - get(w, 136)\\n    if size > 65536:\\n        size = 65536\\n    return call(o, w, 14, 1, get(w, 568), CONFIG_RAW + get(w, 136), size, 0, 0, 0, 12)\",\"def config_write(o:mutbuf, w:mutbuf) -> u32:\\n    size = get(w, H_RAW_BYTES) - get(w, 136)\\n    if size > 65536:\\n        size = 65536\\n    if get(w, H_CAPTURE_PROFILE) == 3:\\n        put(w, H_STREAM_CHUNK, size)\\n        return borrow_chunk(o, w, 24, get(w, 136), size)\\n    return call(o, w, 14, 1, get(w, 568), CONFIG_RAW + get(w, 136), size, 0, 0, 0, 12)\"],[\"    copy_state(w, CONFIG_RAW + get(w, H_SHA_AT), SHA_INPUT + 1, size)\\n    put(w, H_SHA_CHUNK, size)\\n    return sha(o, w, 22, 1, size + 1)\",\"    if get(w, H_CAPTURE_PROFILE) == 3:\\n        put(w, H_SHA_CHUNK, size)\\n        return borrow_chunk(o, w, 25, get(w, H_SHA_AT), size)\\n    copy_state(w, CONFIG_RAW + get(w, H_SHA_AT), SHA_INPUT + 1, size)\\n    put(w, H_SHA_CHUNK, size)\\n    return sha(o, w, 22, 1, size + 1)\"]]")
ADDED = "\n# This action copies at most one fixed chunk from the original held capture.\n# Pointer selection and bounds belong to the original control's mechanical\n# registry adapter; this HIA policy owns ordering and complete-stream hashing.\ndef borrow_chunk(o:mutbuf, w:mutbuf, phase:u64, source:u64, size:u64) -> u32:\n    index = 0\n    while index < 16:\n        put(o, index * 8, 0)\n        index = index + 1\n    put(o, 0, source)\n    put(o, 8, size)\n    put(w, 0, phase)\n    return 9\n"
EXTRA = {"H_BORROW_SNAPSHOT_MAGIC": 32976, "H_BORROW_RAW_BYTES": 32984,
         "H_BORROW_RAW_OFFSET": 32992, "H_CAPTURE_PROFILE": 33000,
         "H_STREAM_CHUNK": 33008, "SNAPSHOT_MAGIC": int.from_bytes(b"HRCFBS01", "little")}


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def require(value, message):
    if not value:
        raise ValueError(message)


def outputs(runtime, hepta, compiler):
    prior_author_path = runtime / "authoring/public_hia_owner/author_hub.py"
    prior = load(prior_author_path, "complete_prior_captured_hub")
    original = prior.outputs(runtime, hepta, compiler)
    for name, raw in original.items():
        require((runtime / name).read_bytes() == raw, "Complete original hub derivation differs: " + name)
    require(PIN(original["native/public_hia_owner_hub.hepta"]) == PRIOR_SOURCE,
            "Complete qualified original hub differs.")
    old_pseudo_path = runtime / "authoring/public_hia_owner/hub.pseudo"
    old_pseudo = old_pseudo_path.read_bytes()
    require(PIN(old_pseudo) == PRIOR_PSEUDO, "The complete original hub pseudo source differs.")
    text = old_pseudo.decode()
    for before, after in EDITS:
        require(text.count(before) == 1, "A borrowed hub source anchor differs.")
        text = text.replace(before, after, 1)
    inverse = text
    for before, after in reversed(EDITS):
        require(inverse.count(after) == 1, "A borrowed hub inverse anchor differs.")
        inverse = inverse.replace(after, before, 1)
    require(inverse.encode() == old_pseudo, "The complete prior hub pseudo source is not recovered.")
    pseudo_path = runtime / "authoring/public_hia_owner/borrowed_hub.pseudo"
    pseudo = pseudo_path.read_text()
    require(pseudo == text + ADDED, "The complete new streaming hub source differs.")
    relay = load(runtime / "authoring/public_hia_owner/author_relay.py", "borrowed_hub_relay_support")
    from tools.generate_hia_mcp_service import document
    from tools.generate_hia_mcp_service_owner_common import authored
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    policy = pseudo + "\n" + relay.comparison("tool_id", relay.TOOLS)
    policy += "\n" + relay.comparison("relay_key",
        ("id", "jsonrpc", "result", "error", "isError", "content", "code", "message"))
    constants = dict(prior.CONSTANTS, **EXTRA)
    require(constants["STATE_BYTES"] == 192 << 20 and constants["CONFIG_CAP"] == 32 << 20,
            "The original state or copy-profile budget changed.")
    source = authored(policy, text=prior.TEXT, extra=constants)
    doc, lowering = relay.byte_document(document, source, "runtime_public_hia_borrowed_hub")
    raw = render_assembly(doc).encode()
    require(assemble_program(raw).as_dict() == doc, "The complete borrowed hub roundtrip differs.")
    stats = {"functions": len(doc["functions"]),
             "blocks": sum(len(function["blocks"]) for function in doc["functions"]),
             "operations": sum(len(block["ops"]) for function in doc["functions"] for block in function["blocks"])}
    require(stats["functions"] <= 128 and stats["blocks"] <= 1536 and stats["operations"] <= 8192,
            "The original compiler program budget was exceeded.")
    require(all(len(function["blocks"]) <= 256 and
                max(len(block["params"]) for block in function["blocks"]) <= 16
                for function in doc["functions"]), "The original per-function budget was exceeded.")
    require(prior.outputs(runtime, hepta, compiler) == original,
            "The original hub source changed during derivation.")
    proof = copy.deepcopy(json.loads(original["native/public_hia_owner_hub_composition.json"]))
    proof.update(schema="hepta.runtime.public-hia-owner.borrowed-hub-author.v1",
        source=PIN(raw), author=PIN(Path(__file__).read_bytes()), baseline=PRIOR_SOURCE,
        stats=stats, constants=constants, word_memory_byte_lowering=lowering,
        prior_author=PIN(prior_author_path.read_bytes()),
        source_edits=EDITS, added_function=PIN(ADDED.encode()),
        whole_original_hub_source_reproduced=True, whole_original_pseudo_inverse_exact=True,
        original_direct_fd_and_copy_token_domains_retained=True,
        original_state_bytes_unchanged=True, new_capture_chunk_bytes=65536,
        new_capture_source="same installed control and immutable capture, verified for every chunk",
        new_capture_writes_and_sha_cover_complete_original_bytes=True,
        service_large_configuration_domain_qualified=False,
        actual_worker_business_qualified=False)
    proof["inputs"].update({
        "native/public_hia_owner_hub.hepta": PRIOR_SOURCE,
        "native/public_hia_owner_hub_composition.json": PIN(original["native/public_hia_owner_hub_composition.json"]),
        str(old_pseudo_path.relative_to(runtime)): PIN(old_pseudo),
        str(pseudo_path.relative_to(runtime)): PIN(pseudo.encode()),
        str(prior_author_path.relative_to(runtime)): PIN(prior_author_path.read_bytes())})
    proof["actions"]["9"] = "bounded original captured span copy into the fixed CONFIG_RAW chunk window"
    proof["request"]["version3"] = "opaque tokens and an installed capture descriptor; payload contains HRLY request and canonical state path"
    return {"native/public_hia_borrowed_hub.hepta": raw,
            "native/public_hia_borrowed_hub_composition.json": ENCODE(proof)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "compiler", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    result = outputs(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True),
                     args.compiler.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in result.items():
        destination = args.output / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(raw)
    proof = json.loads(result["native/public_hia_borrowed_hub_composition.json"])
    print(json.dumps({"source": proof["source"], "stats": proof["stats"]}, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
