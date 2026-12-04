#!/usr/bin/env python3
"""Derive an explicit HIA service profile that shares the installed owner's OFDs.

Only the private administrator lease argument selects this profile. The complete
original path and sealed-configuration sources remain reproducible by inversion.
No public tool arguments select descriptors or replace controller state.
"""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import importlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

sys.dont_write_bytecode = True
F3_COMMIT = "0a352be3d9c64eccb9ab7c27c99052bf7899556f"
F3_TREE = "19ee4a9f7e9766a0c6c44bf3350a14a4abdd40c3"
PREFIX = int.from_bytes(b"lease:", "little")
NONE = (1 << 64) - 1
PATHS = {
    "bootstrap": "native/public_hia_service_bootstrap_lease.hepta",
    "state": "native/public_hia_service_state_lease.hepta",
}
COMPOSITION = "native/public_hia_service_lease_composition.json"
INPUTS = (
    "tools/generate_hia_mcp_service_sealed_config.py",
    "tools/generate_hia_mcp_service_bootstrap.py",
    "tools/generate_hia_mcp_service_state.py",
    "tools/generate_hia_mcp_service_owner_common.py",
    "tools/generate_hia_mcp_service.py",
    "tools/hia_mcp_service_syscalls.S",
    "tools/generate_hia_native_filter.py",
    "tools/generate_hia_elf_linker.py",
    "examples/hia_bootstrap/mcp_service_bootstrap.hepta",
    "examples/hia_bootstrap/mcp_service_sealed_config_bootstrap_v1.hepta",
    "examples/hia_bootstrap/mcp_service_state.hepta",
    "docs/HIA_MCP_SEALED_CONFIG_BOOTSTRAP_V1.json",
    "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
)
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
PIN = lambda raw: {"bytes": len(raw), "sha256": SHA(raw)}
ENCODE = lambda value: (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def require(value, message):
    if not value:
        raise ValueError(message)


def inputs(root):
    def git(*args):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *args])
    require(git("rev-parse", "HEAD").strip().decode() == F3_COMMIT, "F3 source commit differs.")
    require(git("rev-parse", "HEAD^{tree}").strip().decode() == F3_TREE, "F3 source tree differs.")
    records = git("ls-tree", "-rz", "HEAD", "--", *INPUTS)
    values = {}
    for record in records.split(b"\0"):
        if not record:
            continue
        meta, name = record.split(b"\t", 1)
        mode, kind, oid = meta.split()
        relative = name.decode()
        path = root / relative
        info = path.lstat()
        require(kind == b"blob" and mode in (b"100644", b"100755")
                and stat.S_ISREG(info.st_mode) and path.resolve() == path
                and info.st_nlink == 1, "F3 input is not an ordinary source file: " + relative)
        raw = path.read_bytes()
        after = path.lstat()
        identity = lambda v: (v.st_dev, v.st_ino, v.st_mode, v.st_size, v.st_mtime_ns, v.st_ctime_ns)
        actual = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        require(identity(info) == identity(after) and actual == oid.decode()
                and bool(info.st_mode & 0o111) == (mode == b"100755"),
                "F3 source bytes or mode differ: " + relative)
        values[relative] = raw
    require(set(values) == set(INPUTS), "F3 complete input inventory differs.")
    return values


BOOTSTRAP_HELPERS = r'''
def lease_fd(w:mutbuf, index:u64) -> u64:
    if index == 0:
        return get(w, 1184)
    return get(w, 1224 + index * 8)

def lease_arguments(w:mutbuf, slot:u64) -> bool:
    at = get(w, slot)
    size = get(w, slot + 8)
    if size < 13 or size > 49:
        return False
    cursor = 6
    index = 0
    while index < 4:
        if cursor >= size or byte(w, at + cursor) < 49 or byte(w, at + cursor) > 57:
            return False
        value = 0
        while cursor < size and byte(w, at + cursor) != 58:
            ch = byte(w, at + cursor)
            if ch < 48 or ch > 57:
                return False
            value = value * 10 + ch - 48
            if value > 2147483647:
                return False
            cursor = cursor + 1
        if value < 3:
            return False
        if index == 0:
            put(w, 1184, value)
        else:
            put(w, 1224 + index * 8, value)
        if index < 3:
            if cursor == size:
                return False
            cursor = cursor + 1
        elif cursor != size:
            return False
        index = index + 1
    index = 0
    while index < 4:
        previous = 0
        while previous < index:
            if lease_fd(w, index) == lease_fd(w, previous):
                return False
            previous = previous + 1
        index = index + 1
    put(w, 1224, 1)
    return True

def lease_startup(o:mutbuf, w:mutbuf, phase:u64, result:u64) -> u32:
    if phase == 80:
        if result > 1:
            return 0
        index = get(w, 1280) + 1
        put(w, 1280, index)
        if index < 4:
            return call(o, w, 80, 72, lease_fd(w, index), 1, 0, 0, 0, 0, 0)
        put(w, 1280, 0)
        return call(o, w, 81, 72, get(w, 1232), 1030, 3, 0, 0, 0, 0)
    if phase == 81:
        if failed(result) or result < 3 or result > 2147483647:
            return 0
        index = get(w, 1280)
        put(w, 1256 + index * 8, result)
        index = index + 1
        put(w, 1280, index)
        if index < 3:
            return call(o, w, 81, 72, get(w, 1232 + index * 8), 1030, 3, 0, 0, 0, 0)
        put(w, 1280, 0)
        return call(o, w, 82, 3, get(w, 1232), 0, 0, 0, 0, 0, 0)
    if phase == 82:
        if result != 0:
            return 0
        index = get(w, 1280)
        put(w, 1232 + index * 8, 18446744073709551615)
        index = index + 1
        put(w, 1280, index)
        if index < 3:
            return call(o, w, 82, 3, get(w, 1232 + index * 8), 0, 0, 0, 0, 0, 0)
        return call(o, w, 70, 72, get(w, 1184), 1034, 0, 0, 0, 0, 0)
    return 0
'''

STATE_HELPERS = r'''
def lease_regular(w:mutbuf, at:u64) -> bool:
    return safe_regular(w, at, 1) and getn(w, at + 24, 4) & 4095 == 384

def lease_named_lock(o:mutbuf, w:mutbuf, phase:u64) -> u32:
    return call(o, w, phase, 262, get(w, 384), 12288, 9728, 256, 0, 0, 60)

def lease_state(o:mutbuf, w:mutbuf, phase:u64, result:u64) -> u32:
    if get(w, 1224) != 1:
        return 0
    if phase == 80:
        if failed(result) or private_directory(w, 9472) == False or equal(w, 9216, 9472, 16) == False:
            return 0
        return call(o, w, 81, 3, get(w, 384), 0, 0, 0, 0, 0, 0)
    if phase == 81:
        if result != 0:
            return 0
        put(w, 384, get(w, 1256))
        put(w, 1256, 18446744073709551615)
        return next_lock(o, w)
    if phase == 82:
        if failed(result) or lease_regular(w, 9472) == False:
            return 0
        return lease_named_lock(o, w, 83)
    if phase == 83:
        if failed(result) or lease_regular(w, 9728) == False or equal(w, 9472, 9728, 16) == False:
            return 0
        return call(o, w, 84, 72, get(w, 1456), 3, 0, 0, 0, 0, 0)
    if phase == 84:
        if failed(result) or result & 3 != 2 or result & 2097152 != 0:
            return 0
        return call(o, w, 85, 73, get(w, 1456), 6, 0, 0, 0, 0, 0)
    if phase == 85:
        if result != 0:
            return 0
        return lease_named_lock(o, w, 86)
    if phase == 86:
        if failed(result) or lease_regular(w, 9728) == False or equal(w, 9472, 9728, 16) == False:
            return 0
        index = get(w, 1440)
        put(w, 392 + index * 8, get(w, 1456))
        put(w, 1264 + index * 8, 18446744073709551615)
        put(w, 1440, index + 1)
        return next_lock(o, w)
    return 0
'''


def edit_exact(prior, edits, helpers):
    current = prior
    for old, new in edits:
        require(current.count(old) == 1, "Lease source anchor is not unique: " + old[:100])
        current = current.replace(old, new, 1)
    inverse = current
    for old, new in reversed(edits):
        require(inverse.count(new) == 1, "Lease inverse source anchor is not unique.")
        inverse = inverse.replace(new, old, 1)
    require(inverse == prior, "Complete prior source does not invert exactly.")
    return current + helpers


def bootstrap_source(prior):
    edits = [
        ("    result = get(w, 8)\n",
         "    result = get(w, 8)\n    if phase >= 80 and phase <= 82:\n        return lease_startup(o, w, phase, result)\n"),
        ("        if get(w, 1184) != 18446744073709551615:\n",
         "        if get(w, 1224) == 1:\n            put(w, 1280, 0)\n            return call(o, w, 80, 72, get(w, 1184), 1, 0, 0, 0, 0, 0)\n        if get(w, 1184) != 18446744073709551615:\n"),
        ("    fd = snapshot_fd(w, 32768)\n    put(w, 1184, fd)\n",
         "    put(w, 1224, 0)\n"
         f"    if get(w, 32776) >= 6 and getn(w, get(w, 32768), 6) == {PREFIX}:\n"
         "        if lease_arguments(w, 32768) == False:\n            return False\n"
         "        fd = get(w, 1184)\n"
         "    else:\n        fd = snapshot_fd(w, 32768)\n        put(w, 1184, fd)\n"),
    ]
    return edit_exact(prior, edits, BOOTSTRAP_HELPERS), edits, {"advance", "arguments"}


def state_source(prior):
    edits = [
        ("    result = get(w, 8)\n",
         "    result = get(w, 8)\n    if get(w, 1224) > 1:\n        return 0\n"
         "    if phase >= 80 and phase <= 86:\n        return lease_state(o, w, phase, result)\n"),
        ("        if result == 18446744073709551614:\n",
         "        if result == 18446744073709551614:\n"
         "            if get(w, 1224) == 1:\n                return 0\n"),
        ("        put(w, 1440, 0)\n        return next_lock(o, w)\n",
         "        put(w, 1440, 0)\n"
         "        if get(w, 1224) == 1:\n"
         "            return call(o, w, 80, 5, get(w, 1256), 9472, 0, 0, 0, 0, 12)\n"
         "        return next_lock(o, w)\n"),
        ("    return call(o, w, 20, 257, get(w, 384), 12288, 657474, 384, 0, 0, 12)\n",
         "    if get(w, 1224) == 1:\n"
         "        descriptor = get(w, 1264 + index * 8)\n"
         "        if descriptor < 3 or descriptor > 2147483647:\n            return 0\n"
         "        put(w, 1456, descriptor)\n"
         "        return call(o, w, 82, 5, descriptor, 9472, 0, 0, 0, 0, 12)\n"
         "    return call(o, w, 20, 257, get(w, 384), 12288, 657474, 384, 0, 0, 12)\n"),
    ]
    return edit_exact(prior, edits, STATE_HELPERS), edits, {"advance", "next_lock"}


def outputs(runtime, hepta):
    before = inputs(hepta)
    sys.path.insert(0, str(hepta))
    from tools import generate_hia_mcp_service_sealed_config as sealed
    original_profile = sealed.outputs(hepta)
    for path, raw in original_profile.items():
        require((hepta / path).read_bytes() == raw, "Complete original sealed profile differs: " + path)
    service = importlib.import_module("tools.generate_hia_mcp_service")
    base = importlib.import_module("tools.generate_hia_mcp_service_bootstrap")
    state = importlib.import_module("tools.generate_hia_mcp_service_state")
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    baseline = {
        "bootstrap": ("mcp_service_sealed_config_bootstrap_v1",
                      sealed.SOURCE, sealed.source(base.source())[0], bootstrap_source),
        "state": ("mcp_service_state", "examples/hia_bootstrap/mcp_service_state.hepta",
                  state.source(), state_source),
    }
    generated, records = {}, {}
    for role, (old_module, old_path, prior, author) in baseline.items():
        old_bytes = before[old_path]
        old_doc = service.document(prior, old_module)
        require(render_assembly(old_doc).encode() == old_bytes, "Complete original role source differs: " + role)
        pseudo, edits, changed_names = author(prior)
        new_doc = service.document(pseudo, "runtime_public_hia_service_" + role + "_lease")
        old_names = {node.name: "f" + str(index) for index, node in enumerate(ast.parse(prior).body)}
        changed = {old_names[name] for name in changed_names}
        new_functions = {function["name"]: function for function in new_doc["functions"]}
        for function in old_doc["functions"]:
            require(function["name"] in changed or new_functions[function["name"]] == function,
                    "Unrelated original HIA function changed: " + role + "/" + function["name"])
        inverse = copy.deepcopy(new_doc)
        inverse["module"] = old_doc["module"]
        inverse["functions"] = [copy.deepcopy(function) if function["name"] in changed
                                else new_functions[function["name"]] for function in old_doc["functions"]]
        require(render_assembly(inverse).encode() == old_bytes, "Complete original HIA inverse differs: " + role)
        raw = render_assembly(new_doc).encode()
        require(assemble_program(raw).as_dict() == new_doc, "Complete generated HIA roundtrip differs: " + role)
        functions = new_doc["functions"]
        budget = {"functions": len(functions), "blocks": sum(len(f["blocks"]) for f in functions),
                  "operations": sum(len(b["ops"]) for f in functions for b in f["blocks"]),
                  "maximum_function_blocks": max(len(f["blocks"]) for f in functions),
                  "maximum_block_parameters": max(len(b["params"]) for f in functions for b in f["blocks"])}
        require(budget["functions"] <= 128 and budget["blocks"] <= 1536
                and budget["operations"] <= 8192 and budget["maximum_function_blocks"] <= 256
                and budget["maximum_block_parameters"] <= 16, "Original service compiler budget differs: " + role)
        generated[PATHS[role]] = raw
        records[role] = {"source": {"path": PATHS[role], **PIN(raw)},
                         "original": {"path": old_path, **PIN(old_bytes)},
                         "pseudo": PIN(pseudo.encode()), "changed_functions": sorted(changed),
                         "new_function_count": len(functions) - len(old_doc["functions"]),
                         "source_edits": edits, "compiler_budgets": budget,
                         "whole_original_source_reproduced": True,
                         "whole_original_source_inverse_exact": True,
                         "unchanged_original_functions_exact": True,
                         "whole_generated_source_roundtrip": True}
    require(inputs(hepta) == before, "F3 original inputs changed during lease derivation.")
    proof = {"schema": "hepta.runtime.public-hia-owner.service-ofd-lease.v1",
             "hepta_source_commit": F3_COMMIT, "hepta_source_tree": F3_TREE,
             "author": PIN(Path(__file__).read_bytes()),
             "inputs": {name: PIN(raw) for name, raw in before.items()}, "roles": records,
             "argument_count": 4,
             "private_argument": "lease:CONFIG_FD:STATE_DIR_FD:OWNER_LOCK_FD:LEGACY_LOCK_FD",
             "descriptors": {"minimum": 3, "maximum": 2147483647, "distinct": True,
                             "decimal_without_leading_zero": True, "preflight_before_duplication": True,
                             "own_duplicates_cloexec": True, "consumes_four_incoming_fds_on_success": True},
             "state_fields": {"lease_mode": 1224, "incoming_directory": 1232,
                              "incoming_owner_lock": 1240, "incoming_legacy_lock": 1248,
                              "owned_directory": 1256, "owned_owner_lock": 1264,
                              "owned_legacy_lock": 1272, "cursor": 1280},
             "bootstrap_phases": [80, 81, 82], "state_phases": [80, 81, 82, 83, 84, 85, 86],
             "canonical_state_dir_unchanged": True, "directory_mode": 448,
             "lock_names": ["controller.owner.lock", "controller.lock"], "lock_mode": 384,
             "lock_regular_nlink_one_current_uid": True, "named_inodes_checked_before_and_after_lock": True,
             "original_exclusive_nonblocking_flock_on_shared_ofd": True,
             "unlock_operation_added": False, "original_path_and_fd_profiles_retained": True,
             "service_asm_and_packet_unchanged": True, "public_tool_lease_authority": False,
             "native_service_constructed": False, "actual_installed_worker_qualified": False}
    generated[COMPOSITION] = ENCODE(proof)
    return generated


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    values = outputs(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in values.items():
        path = args.output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(raw)
    print(json.dumps({name: PIN(raw) for name, raw in values.items()}, sort_keys=True))


if __name__ == "__main__":
    main()
