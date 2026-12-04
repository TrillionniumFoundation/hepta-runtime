#!/usr/bin/env python3
"""Derive one extensible public relay from the original HIA continuation owner."""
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
ENCODE = lambda value: (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
SOURCE = "native/extract_gateway.hepta"
SOURCE_PIN = {"bytes": 147439, "sha256": "0ef9fb3fb78e03f695ddad302adff0cdcf24d2cef3c2ad3df3a5ae294265eb49"}
CATALOG = "tests/hia_native/catalog_policy_ci/source/catalog-input.json"
CATALOG_PIN = {"bytes": 776697, "sha256": "d150e2a180b9faaccb8f10414cbc83c9b3278efa39802c2e65123d0056c125fd"}
UNKNOWN = b'{"code":-32602,"message":"Unknown tool"}'
WIRE_REFUSAL = b'{"code":-32602,"message":"HIA native wire admission refused"}'


def require(value, message):
    if not value:
        raise ValueError(message)


def classifiers(names, owners):
    output = []
    banks = (len(names) + 15) // 16
    output += ["def registry_name(s:readbuf, at:u64, size:u64) -> u64:"]
    for bank in range(banks):
        output += [f"    value = registry_bank_{bank}(s, at, size)",
                   "    if value != 18446744073709551615:", "        return value"]
    output += ["    return 18446744073709551615", ""]
    for bank in range(banks):
        output += [f"def registry_bank_{bank}(s:readbuf, at:u64, size:u64) -> u64:"]
        grouped = {}
        for ordinal, name in enumerate(names[bank * 16:bank * 16 + 16], bank * 16):
            grouped.setdefault(len(name.encode()), []).append((ordinal, name.encode()))
        for size, rows in sorted(grouped.items()):
            output.append(f"    if size == {size}:")
            for ordinal, raw in rows:
                pieces = [
                    "(registry_uint(s, at + " + str(at) + ", " + str(len(raw[at:at + 8]))
                    + ") ^ " + str(int.from_bytes(raw[at:at + 8], "little")) + ")"
                    for at in range(0, len(raw), 8)]
                output += ["        if (" + " | ".join(pieces) + ") == 0:",
                           f"            return {ordinal}"]
        output += ["    return 18446744073709551615", ""]
    output += ["def registry_owner(ordinal:u64) -> u64:"]
    for slot in owners["slots"]:
        condition = " or ".join("ordinal == " + str(names.index(name)) for name in slot["names"])
        output += ["    if " + condition + ":", "        return " + str(slot["local"])]
    output += ["    return 18446744073709551615", "",
               "def registry_uint(s:readbuf, at:u64, size:u64) -> u64:",
               "    value = 0", "    index = 0", "    while index < size:",
               "        value = value | (byte(s, at + index) << (index * 8))",
               "        index = index + 1", "    return value", "",
               "def registry_error(w:mutbuf, at:u64, refused:bool) -> u64:",
               "    if refused:", "        return registry_wire_refusal(w, at)",
               "    return registry_unknown(w, at)", ""]
    for name, raw in (("registry_unknown", UNKNOWN), ("registry_wire_refusal", WIRE_REFUSAL)):
        output.append("def " + name + "(w:mutbuf, at:u64) -> u64:")
        for index, value in enumerate(raw):
            output.append(f"    store(w, at + {index}, {value})")
        output += [f"    return {len(raw)}", ""]
    return "\n".join(output)


def outputs(runtime, hepta):
    support_path = runtime / "authoring/public_publication_v1/source_support.py"
    spec = importlib.util.spec_from_file_location("public_hia_registry_support", support_path)
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(hepta)
    _, _, _, assemble, render = api
    original = (runtime / SOURCE).read_bytes()
    require(PIN(original) == SOURCE_PIN, "Complete original continuation source differs.")
    composition_raw = (runtime / "native/extract_gateway_composition.json").read_bytes()
    composition = json.loads(composition_raw)
    require(composition["source"] == SOURCE_PIN, "Original continuation composition differs.")
    catalog_raw = (runtime / CATALOG).read_bytes()
    require(PIN(catalog_raw) == CATALOG_PIN, "Complete actual native catalog differs.")
    catalog = json.loads(catalog_raw)
    require(isinstance(catalog, list), "Complete declared catalog structure differs.")
    names = [tool["name"] for tool in catalog]
    require(len(names) == len(set(names)) == 136 and
            all(isinstance(name, str) and name.isascii() and 0 < len(name) <= 128 for name in names),
            "Full declared 136-name domain differs.")
    owners_raw = (runtime / "authoring/public_hia_owner/registry_owners.json").read_bytes()
    owners = json.loads(owners_raw)
    require(set(owners) == {"schema", "slots"} and
            owners["schema"] == "hepta.runtime.public-native-owner-registry.v1",
            "Registry source shape differs.")
    locals_seen, globals_seen, registered = set(), set(), {}
    for slot in owners["slots"]:
        require(set(slot) == {"local", "global", "owner", "names"} and
                type(slot["local"]) is int and type(slot["global"]) is int and
                0 <= slot["local"] < 64 and 0 <= slot["global"] < 128 and
                slot["local"] not in locals_seen and slot["global"] not in globals_seen and
                isinstance(slot["owner"], str) and slot["owner"] and
                isinstance(slot["names"], list) and slot["names"], "Registry slot differs.")
        locals_seen.add(slot["local"]); globals_seen.add(slot["global"])
        for name in slot["names"]:
            require(name in names and name not in registered, "Registry tool is foreign or duplicated.")
            registered[name] = slot["local"]
    require(sorted(locals_seen) == list(range(len(locals_seen))), "Registry local slots are not dense.")
    hia_names = {"hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_inspect",
                 "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt", "hia_rollback"}
    require({name for name, local in registered.items() if local == 0} == hia_names,
            "The original HIA wire admission domain differs.")

    renamed, magic_changes = support.renamed(api, original,
        {"HEXWGQ02": "HRLYRQ01", "HEXWGQ03": "HRLYRQ01",
         "HEXWGS01": "HRLYST01", "HEXWGA01": "HRLYAC01"}, "runtime_public_hia_owner_registry")
    pseudo_path = runtime / "authoring/public_hia_owner/registry.pseudo"
    pseudo = pseudo_path.read_text() + "\n" + classifiers(names, owners)
    constants = {"INVALID": 0xFFFFFFFF, "CANCELLED": 0xFFFFFFF7, "MAXIMUM": (1 << 64) - 1,
                 "STATE_MAGIC": support.WORD("HRLYST01"), "RESULT_MAGIC": support.WORD("HRTCRS01")}
    generated, aliases, proof = support.compile_delta(api, renamed, composition["aliases"], pseudo,
                                                      constants, "runtime_public_hia_owner_registry")
    doc = assemble(generated).as_dict()
    by_name = {function["name"]: function for function in doc["functions"]}
    entry = by_name[aliases["entry"]]
    blocks = {block["id"]: block for block in entry["blocks"]}
    before_blocks = {name: copy.deepcopy(blocks[name]) for name in ("b9", "b12", "b17")}
    # These three changes admit the successor request header. Every remaining
    # original action receipt, borrow, delivery and growth check stays exact.
    require([p["name"] for p in blocks["b9"]["params"]] == ["v58", "v59", "v60"],
            "Retained header block parameters differ.")
    require(blocks["b9"]["ops"][-1]["out"] == [{"name": "v69", "type": "bool"}] and
            blocks["b9"]["ops"][-1]["op"] == "compare.ne", "Retained header condition differs.")
    blocks["b9"]["ops"] = [{"op": "call", "args": ["v58", "v60"],
        "attrs": {"function": aliases["relay_header_invalid"]}, "out": [{"name": "v69", "type": "bool"}]}]
    version_constant = next(op for op in blocks["b12"]["ops"] if op["out"] == [{"name": "v86", "type": "u64"}])
    version_compare = next(op for op in blocks["b12"]["ops"] if op["out"] == [{"name": "v87", "type": "bool"}])
    require(version_constant["attrs"] == {"value": 1} and version_compare["op"] == "compare.ne"
            and version_compare["args"] == ["v79", "v86"], "Retained version check differs.")
    version_constant["attrs"]["value"] = 5
    version_compare["op"] = "compare.gt"
    args_compare = next(op for op in blocks["b17"]["ops"] if op["out"] == [{"name": "v148", "type": "bool"}])
    require(args_compare["op"] == "compare.ne" and args_compare["args"] == ["v133", "v147"],
            "Retained arguments extent check differs.")
    args_compare.update(op="call", args=["v127"], attrs={"function": aliases["relay_args_invalid"]})
    raw, stats = support.checked_program(api, doc)
    baseline_doc = assemble(original).as_dict()
    renamed_doc = assemble(renamed).as_dict()
    generated_names = set(proof["generated_functions"])
    for function in renamed_doc["functions"]:
        if function["name"] not in generated_names and function["name"] != aliases["entry"]:
            require(by_name[function["name"]] == function, "Original retained function changed.")
    entry_inverse = copy.deepcopy(entry)
    for index, block in enumerate(entry_inverse["blocks"]):
        if block["id"] in before_blocks:
            entry_inverse["blocks"][index] = before_blocks[block["id"]]
    require(entry_inverse == renamed_doc["functions"][0], "Full continuation entry inverse differs.")
    inverse = copy.deepcopy(doc)
    inverse["module"] = baseline_doc["module"]
    inverse["functions"] = inverse["functions"][:len(baseline_doc["functions"])]
    for index, old in enumerate(baseline_doc["functions"]):
        if old["name"] in generated_names or old["name"] == aliases["entry"]:
            inverse["functions"][index] = copy.deepcopy(old)
    for function, block, output, old, new in magic_changes:
        if function in generated_names or function == aliases["entry"]:
            continue
        op = next(op for f in inverse["functions"] if f["name"] == function
                  for b in f["blocks"] if b["id"] == block for op in b["ops"] if op["out"] == output)
        require(op["op"] == "const" and op["attrs"]["value"] == new, "Private magic inverse differs.")
        op["attrs"]["value"] = old
    require(inverse == baseline_doc and render(inverse).encode() == original,
            "Complete original continuation source inverse differs.")
    report = {"schema": "hepta.runtime.public-hia-owner.registry-author.v2",
              **stats, "source": PIN(raw), "aliases": aliases, "baseline": SOURCE_PIN,
              "inputs": {SOURCE: SOURCE_PIN, CATALOG: CATALOG_PIN,
                         "native/extract_gateway_composition.json": PIN(composition_raw),
                         str(support_path.relative_to(runtime)): PIN(support_path.read_bytes()),
                         str(pseudo_path.relative_to(runtime)): PIN(pseudo_path.read_bytes()),
                         "authoring/public_hia_owner/registry_owners.json": PIN(owners_raw)},
              "author": PIN(Path(__file__).read_bytes()), "pseudo": PIN(pseudo.encode()),
              "declared_names": names, "registry": owners, "registered_owner_names": sorted(registered),
              "original_complete_source_inverse": True, "original_entry_inverse": True,
              "original_entry_block_changes": {name: {"before": before_blocks[name], "after": blocks[name]}
                                               for name in before_blocks},
              "original_private_magic_changes": magic_changes,
              "retained_control_functions": {name: proof["retained_exact_functions"][aliases[name]]
                  for name in ("child", "reserve", "request_grow", "pending_grow", "admit_growth", "delivery_again")},
              "raw_result_object_preserved": True, "raw_jsonrpc_error_preserved": True,
              "unknown_tool_error_preserved": UNKNOWN.decode(),
              "original_hia_wire_error": WIRE_REFUSAL.decode(),
              "original_hia_wire_max_bytes": 8388608,
              "request_versions": [2, 3, 4, 5], "forwarded_leaf_versions": [2, 3],
              "raw_line_metadata_suffix_bytes": 8, "leaf_header_bytes": 48,
              "public_native_execution_qualified": False, "actual_worker_execution_qualified": False,
              "full_declared_domain_business_qualified": False}
    return {"native/public_hia_owner_registry.hepta": raw,
            "native/public_hia_owner_registry_composition.json": ENCODE(report)}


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
    report = json.loads(rows["native/public_hia_owner_registry_composition.json"])
    print(json.dumps({key: report[key] for key in ("source", "functions", "blocks", "operations")},
                     sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
