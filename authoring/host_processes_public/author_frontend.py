#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add the exact host_processes route to the captured current public frontend."""
from __future__ import annotations

import argparse
import ast
import base64
import gzip
import hashlib
import json
from pathlib import Path
import sys
import types

SHA = lambda raw: hashlib.sha256(raw).hexdigest()
PACKET_SHA = "763881a6bd94a3343a664cb77f5341bc7528796835e78a47269a349ede2a5094"
FRONT_SHA = "4fb9752d38753e86d9b7b400ee6d9bf5d33767dd78f32c6fc4c3b5fb03f33086"
SELECTOR = 41
GATEWAY = 128


def require(ok, message):
    if not ok:
        raise ValueError(message)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("capture", "hepta", "output"):
        ap.add_argument("--" + name, required=True, type=Path)
    args = ap.parse_args()
    author_path = Path(__file__).resolve()
    author = author_path.read_bytes()
    packet_raw = args.capture.read_bytes()
    require(SHA(packet_raw) == PACKET_SHA, "complete captured source packet differs")
    packet = json.loads(gzip.decompress(packet_raw))
    files = {}
    for name, entry in packet["files"].items():
        raw = base64.b64decode(entry["base64"], validate=True)
        require(len(raw) == entry["bytes"] and SHA(raw) == entry["sha256"],
                "captured member differs: " + name)
        files[name] = raw
    support_name = "authoring/public_publication_v1/source_support.py"
    support = types.ModuleType("captured_public_frontend_support")
    support.__file__ = packet["files"][support_name]["path"]
    exec(compile(files[support_name], support.__file__, "exec"), support.__dict__)
    api = support.tools(args.hepta.resolve(strict=True))
    original = files["native/public_service_frontend.hepta"]
    current_proof = json.loads(files["native/public_service_frontend_composition.json"])
    require(SHA(original) == FRONT_SHA and support.identity(original) == current_proof["source"],
            "complete current frontend source differs")
    require(current_proof["prior_hia_selectors"] == list(range(23, 34))
            and current_proof["service_selector"] == 40,
            "current protected selectors differ")
    folder = "authoring/public_service_status_v1/retained_frontend/"
    previous_pseudo = files[folder + "public_hia_worker_frontend_v1.pseudo"].decode()
    for before, after in current_proof["pseudo_edits"]:
        require(previous_pseudo.count(before) == 1, "current frontend derivation anchor differs")
        previous_pseudo = previous_pseudo.replace(before, after, 1)
    require(support.identity(previous_pseudo.encode()) == current_proof["pseudo"],
            "complete current pseudo-source differs")
    constants = json.loads(files[folder + "constants.json"])
    aliases = current_proof["aliases"]
    before_doc = api[3](original).as_dict()
    rebuilt, _, _ = support.compile_delta(api, original, aliases, previous_pseudo,
                                          constants, before_doc["module"])
    require(rebuilt == original, "complete current frontend reproduction differs")
    current, edits = previous_pseudo, []

    def replace(before, after):
        nonlocal current
        require(current.count(before) == 1, "new route source anchor differs: " + before[:80])
        require(after not in current, "new route anchor already present")
        current = current.replace(before, after, 1)
        edits.append(dict(before=before, after=after))

    # Both exact names have fourteen bytes. Sharing that existing length
    # branch does not add a control-flow block or change any earlier name.
    name = b"host_processes"
    require(len(name) == 14, "process name length changed")
    match = "*".join([f"choose(get(w,at)=={int.from_bytes(name[:8],'little')},{SELECTOR},0)"]
                    + [f"choose(byte(w,at+{i})=={name[i]},1,0)" for i in range(8, len(name))])
    replace("    if kind!=0:\n",
            f"        processes={match}\n        kind=choose(processes!=0,processes,kind)\n"
            "    if kind!=0:\n")
    # For an unsigned u64, clearing bit0 and comparing to40 admits exactly
    #40 and41. This retains the existing CFG and its1536-block budget.
    replace("or get(w,112)==40):",
            "or (get(w,112)&18446744073709551614)==40):")
    replace("or get(w,48)==40):",
            "or (get(w,48)&18446744073709551614)==40):")
    node = next(n for n in ast.parse(current).body if n.name == "binary_request_magic").body[0]
    expression = ast.get_source_segment(current, node.value)
    replace(ast.get_source_segment(current, node),
            f"return choose(get(w,112)=={SELECTOR},{int.from_bytes(b'HPCGQ002','little')},{expression})")
    generated, names, proof = support.compile_delta(api, original, aliases, current, constants,
                                                    "runtime_public_host_processes_frontend")
    restored_pseudo = current
    for edit in reversed(edits):
        require(restored_pseudo.count(edit["after"]) == 1, "route pseudo inverse anchor differs")
        restored_pseudo = restored_pseudo.replace(edit["after"], edit["before"], 1)
    require(restored_pseudo == previous_pseudo, "whole current pseudo inverse differs")
    # Rebuild the replaced functions from the inverse pseudo and the generated
    # program itself. Do not substitute whole baseline functions into a proof.
    inverse, _, _ = support.compile_delta(api, generated, names, restored_pseudo, constants,
                                          before_doc["module"])
    require(inverse == original, "whole current frontend regenerated inverse differs")
    after_doc = api[3](generated).as_dict()
    allowed = {aliases[n] for n in ("tool_kind", "prepare", "binary_request_magic", "after_tool")}
    before_functions = {f["name"]: f for f in before_doc["functions"]}
    require(len(before_functions) == len(after_doc["functions"]), "frontend function inventory changed")
    for function in after_doc["functions"]:
        if function["name"] not in allowed:
            require(function == before_functions[function["name"]], "retained function changed")
    loaded = {}
    hepta = args.hepta.resolve(strict=True)
    for module in tuple(sys.modules.values()):
        path = getattr(module, "__file__", None)
        if path:
            path = Path(path).resolve()
            if path.suffix == ".py" and path.is_relative_to(hepta):
                raw = path.read_bytes()
                loaded[str(path)] = dict(bytes=len(raw), sha256=SHA(raw))
    # The packet carries originals from a frozen ROG source capture. Recheck
    # their actual physical sources before publishing an authored result.
    for name, entry in packet["files"].items():
        require(Path(entry["path"]).read_bytes() == files[name], "captured source changed: " + name)
    require(author_path.read_bytes() == author and args.capture.read_bytes() == packet_raw,
            "author input changed")
    proof.update(schema="hepta.runtime.host-processes-public-frontend.author.v1",
        aliases=names, baseline=support.identity(original),
        baseline_composition=support.identity(files["native/public_service_frontend_composition.json"]),
        capture=support.identity(packet_raw), author=support.identity(author),
        pseudo=support.identity(current.encode()), pseudo_edits=edits,
        replaced_functions=sorted(allowed), source_authoring_dependencies=loaded,
        whole_current_source_reproduced=True, whole_current_source_regenerated_inverse_exact=True,
        whole_current_pseudo_inverse_exact=True, prior_hia_selectors=list(range(23,34)),
        prior_service_selector=40, new_selector=SELECTOR, new_gateway_global=GATEWAY,
        unsigned_mask_admits_only=[40,41], no_added_control_flow_blocks=True,
        original_compiler_budgets_unchanged=True, public_route_qualified=False,
        runtime_python_required=False, runtime_rust_required=False)
    previous_blocks = sum(len(f["blocks"]) for f in before_doc["functions"])
    require(proof["blocks"] == previous_blocks, "new route added control-flow blocks")
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    (output/"public_host_processes_frontend.hepta").write_bytes(generated)
    (output/"public_host_processes_frontend_composition.json").write_bytes(support.ENCODE(proof))
    (output/"public_host_processes_frontend.pseudo").write_text(current)
    print(json.dumps({key:proof[key] for key in ("source","functions","blocks","operations",
                    "whole_current_source_regenerated_inverse_exact")},sort_keys=True))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
