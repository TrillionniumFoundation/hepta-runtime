#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the canonical HostProcessesParams map projection as HIA source."""

import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


HERE = Path(__file__).resolve().parent
BASELINE_SHA = "244a0ff281d5c3a35464d8ad2a0b043bb3525958f82629fcc078dc7f580ae883"
COMPOSITION_SHA = "c2b7bf88a0b94427e6d4c78e74485ea36468a861c6eb5a81e9d97cef27d11228"
SUPPORT_SHA = "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
FIELDS = (("host", 1), ("after_pid", 2), ("limit", 3))
CONSTANTS = dict(INVALID=0xffffffff, CAPACITY=0xfffffffe, MAXIMUM=(1 << 64) - 1,
    META=65536, REQUEST=int.from_bytes(b"HPPRQ001", "little"),
    RESPONSE=int.from_bytes(b"HPPRR001", "little"))


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def generated_literals():
    expected = "expected one of " + ", ".join("`" + name + "`" for name, _ in FIELDS)
    literals = {
        1: b"missing field `host`", 2: b"missing field `host`",
        3: b"invalid type: ", 4: b", expected ", 5: b"a string",
        6: b"a boolean", 7: b"string or map",
        8: b"invalid value: map, expected map with a single key", 9: b"unit",
        10: b"unknown variant `", 11: b"`, expected one of ",
        14: b"unknown field `", 15: ("`, " + expected).encode(),
        16: b"invalid value: ", 17: b"u32", 18: b"u16", 101: b"missing field `host`",
    }
    lines = ["def literal(w:mutbuf,o:mutbuf,code:u64) -> u64:"]
    for code, value in sorted(literals.items()):
        lines.append(f"    if code=={code}:")
        lines.extend(f"        emit(w,o,{byte})" for byte in value)
        lines.append("        return 0")
    lines.extend(("    return 0", "", "def field_key(s:readbuf,start:u64,end:u64) -> u64:"))
    for name, field in FIELDS:
        value = json.dumps(name, separators=(",", ":")).encode()
        lines.extend((f"    if end-start=={len(value)}:", "        same=1"))
        for index, byte in enumerate(value):
            lines.extend((f"        if byte(s,start+{index})!={byte}:", "            same=0"))
        lines.extend(("        if same!=0:", f"            return {field}"))
    lines.append("    return 0")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    support_path = root / "authoring/public_publication_v1/source_support.py"
    support_bytes = support_path.read_bytes()
    baseline_path = root / "native/file_info_params.hepta"
    baseline = baseline_path.read_bytes()
    composition_path = root / "native/file_info_params_composition.json"
    composition_bytes = composition_path.read_bytes()
    operator_path = root / "src/mcp/runtime/operator.rs"
    operator = operator_path.read_bytes()
    if sha(support_bytes) != SUPPORT_SHA or sha(baseline) != BASELINE_SHA or sha(composition_bytes) != COMPOSITION_SHA:
        raise ValueError("original typed parser or authoring support differs")
    target_path = HERE / "original.json"
    target_bytes = target_path.read_bytes()
    target = json.loads(target_bytes)
    if target["operator_sha256"] != sha(operator):
        raise ValueError("original HostProcessesParams owner differs")
    spec = importlib.util.spec_from_file_location("process_params_support", support_path)
    support = importlib.util.module_from_spec(spec)
    exec(compile(support_bytes, str(support_path), "exec"), support.__dict__)
    api = support.tools(args.hepta.resolve(strict=True))
    _, _, _, assemble, render = api
    aliases = json.loads(composition_bytes)["aliases"]
    pseudo_path = HERE / "params.pseudo"
    pseudo = pseudo_path.read_bytes()
    author_bytes = Path(__file__).read_bytes()
    raw, names, proof = support.compile_delta(api, baseline, aliases,
        pseudo.decode() + "\n" + generated_literals(), CONSTANTS, "runtime_host_processes_params")
    before, after = assemble(baseline).as_dict(), assemble(raw).as_dict()
    old = {function["name"]: function for function in before["functions"]}
    changed = set(proof["generated_functions"])
    for function in after["functions"]:
        if function["name"] in old and function["name"] not in changed:
            if function != old[function["name"]]:
                raise ValueError("retained typed parser function changed")
    inverse = copy.deepcopy(after)
    inverse["module"] = before["module"]
    inverse["functions"] = [old[function["name"]] if function["name"] in changed else function
        for function in after["functions"] if function["name"] in old]
    if render(inverse).encode() != baseline:
        raise ValueError("whole original typed parser inverse differs")
    for path, expected in ((support_path, support_bytes), (operator_path, operator),
                           (baseline_path, baseline), (composition_path, composition_bytes),
                           (target_path, target_bytes),
                           (pseudo_path, pseudo), (Path(__file__), author_bytes)):
        if path.read_bytes() != expected:
            raise ValueError("source changed during parameter authoring: " + str(path))
    proof.update(schema="hepta.runtime.host-processes-params.author.v1", aliases=names,
        constants=CONSTANTS, original_operator=support.identity(operator),
        baseline=support.identity(baseline), baseline_composition=support.identity(composition_bytes),
        author=support.identity(author_bytes), pseudo=support.identity(pseudo),
        source_support=support.identity(support_bytes), original=support.identity(target_bytes),
        whole_original_parser_inverse_exact=True,
        canonical_map_input=True, after_pid_bits=32, limit_bits=16,
        default_after_pid=0, default_limit=64, effective_limit_min=1, effective_limit_max=128,
        configuration_authority=False, public_registered=False, native_executed=False,
        runtime_python_required=False, runtime_rust_required=False)
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    (output / "host_processes_params.hepta").write_bytes(raw)
    (output / "host_processes_params_composition.json").write_bytes(support.ENCODE(proof))
    print(json.dumps({key: proof[key] for key in ("source", "functions", "blocks", "operations")}, sort_keys=True))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
