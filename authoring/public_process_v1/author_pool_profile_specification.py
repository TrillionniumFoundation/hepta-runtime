#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the original Specification derive with retained native HIA Serde helpers."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "authoring/public_publication_v1"))
from source_support import ENCODE, SHA, WORD, compile_new, tools

STEM = "public_process_pool_profile_specification_v1"
BASE = "authoring/public_process_v1/staged/public_process_controller_manifest_error_v1"
LIMIT = 262144
MESSAGE = 131072
# A raw JSON DEL byte expands to six Rust Debug bytes. The complete largest
# diagnostic is 6 * LIMIT + 66 bytes; keep it wholly before the copied input.
MAX_DIAGNOSTIC_BYTES = 6 * LIMIT + 66
DATA = 2097152
assert MESSAGE + MAX_DIAGNOSTIC_BYTES <= DATA
PINS = {
    BASE + ".hepta": "e8a68cb970db7957d65d468ea4ccda4c94ce63ee5d6d0e6a2ada1138bc691f7b",
    BASE + "_composition.json": "d097b08164818bf2c0c2ec3a83fa63d1611b020a531fec50f878418870956a98",
    "authoring/public_publication_v1/source_support.py": "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "src/mcp/runtime/ssh_observation_profile.rs": "5ed536fbbc748b4f76095fb17614a053d25070bdd6f32ea728e03cad851f7b82",
    "tests/hia_native/public_process_observation/pool_profile_original_Cargo.toml": "94cd0752004272542f0a8a62830e39159c1a73178f89a5434067ce8cc0becb8c",
    "tests/hia_native/public_process_observation/pool_profile_original_Cargo.lock": "bbf7dc51037bda5a7ddf5aec23d15ec39f956881ca407317a534d46af15f7bd4",
    "native/serde_error.hepta": "14eea1ebc4bd12cb10e961d61bea58dded9befb15a3c67191fe6301577bc00e9",
    "native/serde_error_composition.json": "74f8aa00ba0a23eb8ee59f17471e08225044a2c4fe9a627455d6f8a40e310185",
    "authoring/public_process_v1/controller_manifest_debug_ranges.txt": "aee47ba482c7048c1a57389cd72e3c8803992f2553918d5d3936a7ee8c41ad16",
    "authoring/public_process_v1/author_controller_manifest_error.py": "e927d639099f18da64954b352b05d1c67212af5a5e30670fdde4710a7dec65a2",
    "authoring/public_process_v1/controller_manifest_error.pseudo": "13e9682cdc2b929438bbec6642b15dd93fe00cbab5927fa879e2edbd7fa2dde9",
}
FIELDS = (
    "schema", "allow_bounded_cached_authentication", "ssh_config", "ssh_config_sha256",
    "known_hosts", "known_hosts_sha256", "ssh_sha256", "false_sha256", "shell_sha256",
    "agent_socket", "socket_parent",
)
LITERALS = {
    300: b"invalid type: null", 301: b"invalid type: boolean `true`",
    302: b"invalid type: boolean `false`", 303: b"invalid type: sequence",
    304: b"invalid type: map", 305: b"invalid type: integer `",
    306: b"invalid type: floating point `", 307: b"invalid type: string ",
    310: b"unknown field `",
    501: b", expected a string", 502: b", expected path string",
    503: b", expected a boolean", 504: b", expected struct Specification",
    510: b" at line ", 511: b" column ",
    512: ("`, expected one of " + ", ".join("`" + name + "`" for name in FIELDS)).encode(),
}
LITERALS.update({400 + i: ("duplicate field `" + name + "`").encode() for i, name in enumerate(FIELDS)})
LITERALS.update({420 + i: ("missing field `" + name + "`").encode() for i, name in enumerate(FIELDS)})
LITERALS.update({440 + i: ("invalid length " + str(i) +
    ", expected struct Specification with 11 elements").encode() for i in range(11)})


def literals():
    # Keep each generated HIA function inside the admitted compiler's original
    # per-function Core node budget. Literal bytes and dispatch remain exact.
    items = sorted(LITERALS.items())
    chunks = [items[index:index + 8] for index in range(0, len(items), 8)]
    rows = ["", "def literal(o:mutbuf, at:u64, code:u64) -> u64:"]
    for index, chunk in enumerate(chunks):
        rows += [f"    if code <= {chunk[-1][0]}:",
                 f"        return literal_group_{index}(o, at, code)"]
    rows += ["    return at"]
    for group, chunk in enumerate(chunks):
        rows += ["", f"def literal_group_{group}(o:mutbuf, at:u64, code:u64) -> u64:"]
        for code, raw in chunk:
            rows.append(f"    if code == {code}:")
            full = len(raw) // 8 * 8
            for index in range(0, full, 8):
                rows.append(f"        put(o, at + {index}, {int.from_bytes(raw[index:index+8], 'little')})")
            for index in range(full, len(raw)):
                rows.append(f"        store(o, at + {index}, {raw[index]})")
            rows.append(f"        return at + {len(raw)}")
        rows += ["    return at"]
    return "\n".join(rows + [""])


def fields():
    rows = ["", "def specification_field(w:mutbuf) -> u64:",
            "    at = pget(w, 88)", "    n = pget(w, 96)"]
    for index, name in enumerate(FIELDS):
        raw = name.encode()
        conditions = []
        for offset in range(0, len(raw), 8):
            part = raw[offset:offset + 8]
            mask = (1 << (8 * len(part))) - 1
            conditions.append(f"(get(w, at + {offset}) & {mask}) == {int.from_bytes(part, 'little')}")
        rows += [f"    if n == {len(raw)}:", "        if " + " and ".join(conditions) + ":",
                 f"            return {index}"]
    return "\n".join(rows + ["    return 11", ""])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    inputs = {name: (runtime / name).read_bytes() for name in PINS}
    assert all(SHA(raw) == PINS[name] for name, raw in inputs.items())
    composition = json.loads(inputs[BASE + "_composition.json"])
    names = ("clear", "pput", "pget", "space", "next_byte", "peek_position", "fail", "string",
             "ident", "number_text", "decimal", "publish_syntax", "load", "get", "put",
             "colon", "derived_field_error", "unexpected_typed", "debug_string")
    imports = {name: composition["aliases"][name] for name in names}
    constants = dict(REQUEST=WORD("HPOSJQ01"), RESPONSE=WORD("HPOSJP01"),
        INVALID=0xffffffff, SHORT=0xfffffffe, P=16384, NUMBER_TEXT=24576,
        FIELDS=98304, DATA=DATA, MESSAGE=MESSAGE)
    pseudo = (HERE / "pool_profile_specification.pseudo").read_text() + fields() + literals()
    raw, aliases, proof = compile_new(tools(args.hepta), inputs[BASE + ".hepta"], imports,
                                      pseudo, constants, STEM)
    assert all((runtime / name).read_bytes() == value for name, value in inputs.items())
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / (STEM + ".hepta")).write_bytes(raw)
    result = dict(schema="hepta.runtime.pool-profile-specification-composition.v1",
        runtime_references=PINS, source=proof, aliases=aliases,
        authoring_inputs={name: SHA((HERE / name).read_bytes()) for name in
            ("author_pool_profile_specification.py", "pool_profile_specification.pseudo")},
        original="complete Specification in ssh_observation_profile.rs; serde_json 1.0.151 float_roundtrip/raw_value",
        field_order=list(FIELDS), original_profile_limit=LIMIT,
        private_workspace=dict(message_offset=MESSAGE, data_offset=DATA,
            maximum_diagnostic_bytes=MAX_DIAGNOSTIC_BYTES,
            minimum_capacity_at_input_limit=DATA + 2 * LIMIT + 8),
        maximum_response_bytes=64 + MAX_DIAGNOSTIC_BYTES,
        typed_primitive_kinds={"String": 1, "bool": 2, "PathBuf": 6},
        borrowed_buffers_u64_status=True, output_atomic_on_short_or_invalid=True,
        specification_qualified=False, full_profile_qualified=False, public_route_qualified=False)
    (args.output / (STEM + "_composition.json")).write_bytes(ENCODE(result))
    print(json.dumps({key: proof[key] for key in ("functions", "blocks", "operations", "source")}, sort_keys=True))


if __name__ == "__main__":
    main()
