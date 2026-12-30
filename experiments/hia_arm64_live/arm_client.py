# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Example MCP client. Receipts or exact checked pages go to stdout."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

EVENT = "hia_arm64_object"
CHECK = "hia_arm64_verify_calls"


def digest(data):
    return sha256(data).hexdigest()


def need(ok):
    if not ok:
        raise ValueError("receipt verification")


def get(c, tool, args):
    meta = c.call(tool, args)
    dec = meta["decision"]
    identity = c.description["arm64"]["image"]
    emitted = meta["sha256"]
    need(meta["target"] == "aarch64-unknown-linux-gnu" == args["target"]
         and meta["source_sha256"] == digest(args["source"].encode()) and meta["artifact_execution"] is False
         and meta["page_bytes"] == 4096 and meta["format"] == "elf64-rel")
    if tool == CHECK:
        need(dec["objective"] == args["objective"] and dec["minimum_saving"] == args["minimum_saving"]
             and dec["proposal_sha256"] == digest(args["proposal"].encode())
             and dec["baseline_text"]-dec["candidate_text"] == dec["saving_bytes"]
             and dec["original_image"] == identity and dec["candidate_image"] == c.description["assembler_sha256"])
        if dec["action"] == "Replace":
            need(dec["objective"] == "text_bytes" and dec["saving_bytes"] >= dec["minimum_saving"] > 0
                 and dec["proof"] == "pure_u32_return" and dec["verification"]["status"] == "proved"
                 and dec["verification"]["request_id"] == dec["request_id"]
                 and meta["mode"] == "reg" and emitted == dec["candidate_sha256"])
            identity = dec["candidate_image"]
        else:
            need(dec["action"] == "KeepBaseline" and emitted == dec["baseline_sha256"] and meta["mode"] == "typed")
    else:
        need(tool == EVENT and dec["action"] == "Assemble" and meta["mode"] == "typed")
    need(identity == meta["assembler_sha256"] and emitted == meta["areas"]["artifact"]["sha256"])
    artifact = c.read(meta, "artifact")
    code = c.read(meta, "text")
    offset = meta["areas"]["text"]["offset"]
    need(code == artifact[offset:offset+len(code)])
    return meta, artifact, code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kit", type=Path)
    parser.add_argument("command", choices=("object","verify"))
    parser.add_argument("--area", choices=("receipt","artifact","text"), default="receipt")
    opts = parser.parse_args()
    kit = opts.kit.resolve(strict=True)
    sys.path.insert(0, str(kit))
    from client import Client
    with Client(kit, kit) as c:
        if opts.command == "object":
            raw = sys.stdin.buffer.read(1048577)
            need(0 < len(raw) <= 1048576)
            tool, args = EVENT, dict(source=raw.decode(), target="aarch64-unknown-linux-gnu")
        else:
            raw = sys.stdin.buffer.read(524289)
            need(0 < len(raw) <= 524288)
            tool, args = CHECK, json.loads(raw)
        m, obj, text = get(c, tool, args)
        if opts.area == "receipt":
            print(json.dumps(m, sort_keys=True, indent=2))
        else:
            sys.stdout.buffer.write(obj if opts.area == "artifact" else text)
