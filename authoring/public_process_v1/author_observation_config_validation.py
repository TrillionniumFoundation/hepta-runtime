#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive current operator cwd admission from the complete retained HIA owner.

Only the obsolete allowed_cwd_prefixes rejection is removed. All four actual
sandbox policy rejections, the following absolute-prefix checks, and every
other configuration function remain the original HIA program. This author is
not an evaluator, a replacement compiler, or a configuration runtime.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

P = "authoring/public_process_v1/"
BASE = "native/config_validation_span_native_jobs_current_catalog.hepta"
RUST = "src/mcp/runtime/config.rs"
SUPPORT = "authoring/public_publication_v1/source_support.py"
PINS = {
    BASE: "08045c488f788dfbed7bd9daeac4635e17921066d6f346d051f96eb46c500631",
    RUST: "229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc",
    SUPPORT: "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
}
OLD = '''block b25(v189:readbuf,v190:mutbuf,v191:u64,v194:bool)
  branch v194 b27(v189,v190,v191,v194) b26(v189,v190,v191)
block b26(v200:readbuf,v201:mutbuf,v202:u64)
  v212:u64 = const() {"value":12}
  v213:u64 = call(v200,v202,v212) {"function":"f8"}
  v214:u64 = call(v200,v213) {"function":"f12"}
  v215:u64 = const() {"value":0}
  v216:bool = compare.ne(v214,v215)
  jump b27(v200,v201,v202,v216)
block b27(v206:readbuf,v207:mutbuf,v208:u64,v211:bool)
  branch v211 b29(v206,v207,v208,v211) b28(v206,v207,v208)
'''
NEW = '''block b25(v189:readbuf,v190:mutbuf,v191:u64,v194:bool)
  branch v194 b29(v189,v190,v191,v194) b28(v189,v190,v191)
'''
RUST_CONDITION = '''\t\t\t\tif !host.protected_path_prefixes.is_empty()
\t\t\t\t\t|| !host.protected_argument_substrings.is_empty()
\t\t\t\t\t|| !host.denied_executables.is_empty()
\t\t\t\t\t|| !host.allowed_dangerous_executables.is_empty()
'''
STEM = "public_process_config_validation_operator_cwd_v1"


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def produce(runtime, hepta):
    captured = {name: (runtime / name).read_bytes() for name in PINS}
    for name, expected in PINS.items():
        if pin(captured[name])["sha256"] != expected:
            raise ValueError("Complete author input differs: " + name)
    original = captured[BASE]
    rust = captured[RUST].decode()
    if rust.count(RUST_CONDITION) != 1:
        raise ValueError("Current original operator predicate differs")
    source = original.decode()
    if source.count(OLD) != 1:
        raise ValueError("Complete original operator HIA block differs")
    proposed = source.replace(OLD, NEW, 1).encode()
    if proposed.decode().count(NEW) != 1 or proposed.decode().replace(NEW, OLD, 1).encode() != original:
        raise ValueError("Complete original HIA byte inverse differs")
    spec = importlib.util.spec_from_file_location("observation_config_source_support", runtime / SUPPORT)
    support = importlib.util.module_from_spec(spec)
    exec(compile(captured[SUPPORT], str(runtime / SUPPORT), "exec"), support.__dict__)
    api = support.tools(hepta)
    assemble, render = api[3:]
    before, after = assemble(original).as_dict(), assemble(proposed).as_dict()
    if render(before).encode() != original or render(after).encode() != proposed:
        raise ValueError("Normal author assembly round trip differs")
    old_functions = {f["name"]: f for f in before["functions"]}
    new_functions = {f["name"]: f for f in after["functions"]}
    if old_functions.keys() != new_functions.keys() or before["module"] != after["module"]:
        raise ValueError("Retained owner identity or function set differs")
    changed = [name for name in old_functions if old_functions[name] != new_functions[name]]
    if changed != ["f98"]:
        raise ValueError("Unexpected HIA function change: " + repr(changed))
    old_header, new_header = old_functions["f98"], new_functions["f98"]
    old_blocks = {b["id"]: b for b in old_header["blocks"]}
    new_blocks = {b["id"]: b for b in new_header["blocks"]}
    if old_blocks.keys() - new_blocks.keys() != {"b26", "b27"} or new_blocks.keys() - old_blocks.keys():
        raise ValueError("Unexpected HIA block removal")
    if [name for name in new_blocks if new_blocks[name] != old_blocks[name]] != ["b25"]:
        raise ValueError("Another retained HIA block changed")
    for key in old_header:
        if key != "blocks" and old_header[key] != new_header[key]:
            raise ValueError("Retained function ABI differs")
    checked, stats = support.checked_program(api, after)
    if checked != proposed:
        raise ValueError("Normal checked source differs")
    proof = dict(schema="hepta.runtime.config-operator-cwd-composition.v1",
        input_pins={name: pin(raw) for name, raw in captured.items()},
        author=pin(Path(__file__).read_bytes()), source=pin(proposed), statistics=stats,
        whole_original_program_inverse_exact=True, complete_original_bytes=pin(original),
        inverse=dict(old=OLD, new=NEW), replaced_function="f98", removed_blocks=["b26", "b27"],
        retained_exact_functions={name: hashlib.sha256(support.CANON(f)).hexdigest()
            for name, f in old_functions.items() if name != "f98"},
        retained_header_blocks={name: hashlib.sha256(support.CANON(b)).hexdigest()
            for name, b in new_blocks.items() if name != "b25"},
        original_rust_operator_condition=pin(RUST_CONDITION.encode()),
        actual_sandbox_fields=["protected_path_prefixes", "protected_argument_substrings",
            "denied_executables", "allowed_dangerous_executables"],
        allowed_cwd_absolute_validation_retained=True, original_public_source_modified=False,
        semantic_qualification="NOT_RUN", public_route_qualified=False, whole_runtime_qualified=False)
    if any((runtime / name).read_bytes() != raw for name, raw in captured.items()):
        raise ValueError("Author inputs changed")
    return {STEM + ".hepta": proposed,
        STEM + "_composition.json": (json.dumps(proof, sort_keys=True, indent=2) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    values = produce(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    if not args.check:
        args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in values.items():
        if args.check:
            if (args.output / name).read_bytes() != raw:
                raise ValueError("Generated source differs: " + name)
        else:
            with (args.output / name).open("xb") as stream:
                stream.write(raw)
    print(json.dumps(dict(status="SOURCE_AUTHORED", files={n: pin(v) for n, v in values.items()})))


if __name__ == "__main__":
    main()
