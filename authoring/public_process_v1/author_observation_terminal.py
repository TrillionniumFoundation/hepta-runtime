#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Generate the HIA terminal status projection over trusted canonical Value JSON."""

import argparse
import json
from pathlib import Path
from types import ModuleType


HERE = Path(__file__).resolve().parent
PINS = {
    "authoring/public_publication_v1/source_support.py":
        "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "authoring/public_process_v1/staged/public_process_observation_completion_v1.hepta":
        "1a99f414092fff90a938a4f8b8a436ae7be5367ddd1bb0c96603b011392f57a8",
    "authoring/public_process_v1/staged/public_process_observation_completion_v1_composition.json":
        "8a49eb13211f8aa3df449bb046270a17581c58a0c03d02fd1d015d9c76e45a2d",
}

KEYS = (
    ("automatic", "automatic_retry"), ("job_id", "job_id"), ("state", "state"),
    ("published", "terminal_publication_confirmed"), ("terminal", "_hia_terminal"),
    ("receipt", "receipt"), ("confirmed", "confirmed"), ("witness", "witness"),
    ("protocol_marker", "terminal_publication_protocol"), ("protocol", "protocol"),
    ("raw", "raw"), ("launch_nonce", "launch_nonce"), ("job", "job"),
    ("request_nonce", "request_nonce"), ("nonce", "nonce"), ("digest", "digest"),
    ("facts", "facts"),
)
LITERALS = {
    "pending_head": b'{"automatic_retry":false,"job_id":"',
    "pending_middle": b'","outcome":"unknown","reason":"',
    "pending_tail": b'","state":"finalizing","status_authoritative":false,"terminal_publication_confirmed":false}',
    "automatic": b'"automatic_retry":false',
    "jobkey": b'"job_id":"',
    "statekey": b'"state":',
    "published": b'"terminal_publication_confirmed":true',
}
REASONS = (
    b"terminal publication protocol is missing or unsupported",
    b"terminal receipt identity does not match the original request",
    b"terminal publication witness does not match the original receipt",
    b"terminal publication witness or receipt is unavailable or invalid",
)
STATES = tuple(json.dumps(state).encode() for state in
               ("effect_unknown", "timed_out", "cancelled", "failed", "succeeded"))


def literals(constants):
    output = []
    for name, raw in LITERALS.items():
        constants[name.upper() + "_BYTES"] = len(raw)
    constants["PENDING_FIXED"] = sum(len(raw) for name, raw in LITERALS.items() if name.startswith("pending_"))

    def write(name, raw):
        return "\n".join((f"def {name}(o:mutbuf,at:u64) -> u64:",
                          *(f"    store(o,at+{i},{value})" for i, value in enumerate(raw)),
                          f"    return at+{len(raw)}"))

    output.extend(write(name, raw) for name, raw in LITERALS.items())
    for name, group in (("reason", REASONS), ("state_value", STATES)):
        chooser = [f"def {name}(o:mutbuf,at:u64,kind:u64) -> u64:"]
        sizer = [f"def {name.split('_')[0]}_size(kind:u64) -> u64:"]
        for i, raw in enumerate(group, 1):
            label = f"{name}_{i}"
            chooser.extend((f"    if kind=={i}:", f"        return {label}(o,at)"))
            sizer.extend((f"    if kind=={i}:", f"        return {len(raw)}"))
            output.append(write(label, raw))
        output.extend(("\n".join((*chooser, "    return at")), "\n".join((*sizer, "    return 0"))))
    return output


def key_helpers(constants, word):
    fixed = [b"18446744073709551615"]
    test = ["def key_is(s:readbuf,at:u64,size:u64,key:u64) -> bool:"]
    size = ["def field_size(key:u64) -> u64:"]
    byte = ["def field_byte(key:u64,i:u64) -> u64:"]
    for i, (name, label) in enumerate(KEYS, 1):
        constants["KEY_" + name.upper()] = i
        raw = label.encode()
        condition = " and ".join(
            f"key_word(s,at+{start},{len(raw[start:start+8])})=={word(raw[start:start+8].decode())}"
            for start in range(0, len(raw), 8))
        test.extend((f"    if key=={i}:", f"        return size=={len(raw)} and {condition}"))
        if i <= 4:
            fixed.append(raw)
    for i, raw in enumerate(fixed):
        size.extend((f"    if key=={i}:", f"        return {len(raw)}"))
        byte.append(f"    if key=={i}:")
        for start in range(0, len(raw), 8):
            byte.extend((f"        if i<{start+8}:",
                         f"            return ({word(raw[start:start+8].decode())} >> ((i&7)*8))&255"))
        byte.append("        return 0")
    return ["\n".join((*test, "    return False")), "\n".join((*size, "    return 0")),
            "\n".join((*byte, "    return 0")), "def max_digit(i:u64) -> u64:\n    return field_byte(0,i)"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    original = {path: (args.runtime / path).read_bytes() for path in PINS}
    path = "authoring/public_publication_v1/source_support.py"
    support = ModuleType("observation_terminal_support")
    exec(compile(original[path], str(args.runtime / path), "exec"), support.__dict__)
    for path, raw in original.items():
        support.require(support.SHA(raw) == PINS[path], "original HIA source differs: " + path)
    source = next(raw for path, raw in original.items() if path.endswith(".hepta"))
    reference = json.loads(next(raw for path, raw in original.items() if path.endswith(".json")))
    support.require(reference["source"] == support.identity(source), "exact HIA import differs")
    roots = {name: reference["aliases"][name] for name in (
        "load", "put", "utf8", "escape_size", "escaped", "quoted_end", "comma")}
    roots["get"] = roots["load"]
    constants = dict(INVALID=0xffffffff, SHORT=0xfffffffe, BAD=(1 << 64)-1,
                     VALUE=0, DECODE_RAW=1, WITNESS=2, FACTS=3, RAW_STATE=4, TERMINAL_ERROR=5)
    constants.update({key: support.WORD(magic) for key, magic in {
        "REQUEST": "PJTOQ001", "RESPONSE": "PJTOR001", "WITNESS_REQUEST": "HIAJWC01",
        "WITNESS_REPLY": "HIAJWR01", "FACTS_REQUEST": "HIAJTS01", "STATE_REPLY": "HIAJTV01",
    }.items()})
    pseudo = (HERE / "observation_terminal.pseudo").read_bytes()
    helper = key_helpers(constants, support.WORD)
    generated = literals(constants)
    raw, names, proof = support.compile_new(
        support.tools(args.hepta), source, roots,
        "\n\n".join((pseudo.decode(), *helper, *generated)), constants,
        "runtime_public_process_terminal_v1")
    support.require(all((args.runtime / path).read_bytes() == raw for path, raw in original.items()),
                    "original inputs changed")
    proof.update(schema="hepta.runtime.public-process.observation-terminal-author.v1",
                 aliases=names, author=support.identity(Path(__file__).read_bytes()),
                 pseudo=support.identity(pseudo), original_references={
                    path: support.identity(value) for path, value in original.items()},
                 public_route_qualified=False)
    args.output.mkdir(parents=True, exist_ok=False)
    prefix = args.output / "public_process_observation_terminal_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name + "_composition.json").write_bytes(support.ENCODE(proof))


if __name__ == "__main__":
    main()
