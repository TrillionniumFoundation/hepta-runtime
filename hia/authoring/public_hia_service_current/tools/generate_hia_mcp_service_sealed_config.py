"""Author an explicit sealed-configuration startup profile for the HIA service.

The original four-path startup and all original controller roles stay intact.
An already admitted frontend may instead hand over its exact configuration
bytes in an anonymous sealed descriptor. HIA checks descriptor custody, size,
stable metadata and the caller's original SHA, then uses the original SHA and
sealed-copy continuation before entering the unchanged controller admission.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
from pathlib import Path
import sys
import types

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "examples/hia_bootstrap/mcp_service_sealed_config_bootstrap_v1.hepta"
COMPOSITION = "docs/HIA_MCP_SEALED_CONFIG_BOOTSTRAP_V1.json"
PROFILE = 'hepta.hia.mcp.sealed-config-bootstrap.current-source.v1'
BASE_SOURCE = 'b8fa324d4d10c3b9baa4daba6db27daba1842e60'
PINS = {'docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json': (349477,
                                             '96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771'),
 'examples/hia_bootstrap/mcp_service_bootstrap.hepta': (102699,
                                                        '9c26d34e25ac5c1adef638939302bd3bab2c3ca512f0055ef713c70df27df33c'),
 'tools/generate_hia_mcp_service.py': (7727,
                                       '511071190dfbe549f3b260499120169ff3e83b2b5f03ec0fc73b60f9a2156403'),
 'tools/generate_hia_mcp_service_bootstrap.py': (11237,
                                                 'f6d002e28312779a98523f266d37bce0689e0b361e30fe5511ec072535c5d86d'),
 'tools/generate_hia_mcp_service_owner_common.py': (19174,
                                                    '1b9a1aeabad4db914fac1630539e4bfe36402af2fc6361b90a644f38db6cae4c'),
 'tools/hia_mcp_service_syscalls.S': (9246,
                                      '794187f787dd28b6231f1cc7a16340b6eb6c992aa8b0371238d9ef9494c767a2')}


# Slots 1184..1215 are private to startup. The original service source does not
# use them; its role, syscall, SHA, metadata and argument tables are unchanged.
# The new phases never overlap an original bootstrap phase.
HELPERS = r'''
def snapshot_fd(w:mutbuf, slot:u64) -> u64:
    at = get(w, slot)
    size = get(w, slot + 8)
    if size < 4 or size > 13:
        return 18446744073709551615
    if getn(w, at, 3) != 3826790:
        return 18446744073709551615
    if byte(w, at + 3) < 49 or byte(w, at + 3) > 57:
        return 18446744073709551615
    index = 3
    fd = 0
    while index < size:
        value = byte(w, at + index)
        if value < 48 or value > 57:
            return 18446744073709551615
        fd = fd * 10 + value - 48
        if fd > 2147483647:
            return 18446744073709551615
        index = index + 1
    return choose(fd >= 3, fd, 18446744073709551615)

def sealed_read(o:mutbuf, w:mutbuf) -> u32:
    size = get(w, 1200) - get(w, 1208)
    if size > 65536:
        size = 65536
    return call(o, w, 73, 17, get(w, 1192), 268435456 + get(w, 1208), size, get(w, 1208), 0, 0, 12)

def sealed_configuration(o:mutbuf, w:mutbuf, phase:u64, result:u64) -> u32:
    if phase == 70:
        if result != 15:
            return 0
        return call(o, w, 71, 72, get(w, 1184), 1030, 3, 0, 0, 0, 0)
    if phase == 71:
        if failed(result) or result < 3:
            return 0
        put(w, 1192, result)
        return call(o, w, 72, 5, result, 9472, 0, 0, 0, 0, 12)
    if phase == 72:
        if failed(result) or getn(w, 9496, 4) & 61440 != 32768 or get(w, 9488) != 0:
            return 0
        if getn(w, 9500, 4) != get(w, 24) or getn(w, 9496, 4) & 511 != 384:
            return 0
        size = get(w, 9520)
        if size == 0 or size > 8388608:
            return 0
        put(w, 1200, size)
        put(w, 1208, 0)
        return sealed_read(o, w)
    if phase == 73:
        if result == 18446744073709551612:
            return sealed_read(o, w)
        remaining = get(w, 1200) - get(w, 1208)
        if failed(result) or result == 0 or result > remaining or result > 65536:
            return 0
        put(w, 1208, get(w, 1208) + result)
        if get(w, 1208) != get(w, 1200):
            return sealed_read(o, w)
        return call(o, w, 74, 5, get(w, 1192), 9728, 0, 0, 0, 0, 12)
    if phase == 74:
        if failed(result) or equal(w, 9472, 9728, 72) == False or equal(w, 9560, 9816, 32) == False:
            return 0
        return call(o, w, 75, 72, get(w, 1192), 1034, 0, 0, 0, 0, 0)
    if phase == 75:
        if result != 15:
            return 0
        put(w, 1000, 0)
        put(w, 1008, 76)
        put(w, 1016, 2)
        put(w, 1080, 8388608)
        put(w, 1088, 268435456)
        put(w, 1112, get(w, 1200))
        put(w, 1136, 35584)
        return enter(w, 7, 0)
    if phase == 76:
        if get(w, 1112) != get(w, 1200) or get(w, 1128) < 3 or get(w, 1128) == 18446744073709551615:
            return 0
        put(w, 320, get(w, 1112))
        put(w, 336, get(w, 1128))
        return call(o, w, 77, 3, get(w, 1192), 0, 0, 0, 0, 0, 0)
    if phase == 77:
        if failed(result):
            return 0
        return call(o, w, 78, 3, get(w, 1184), 0, 0, 0, 0, 0, 0)
    if phase == 78:
        if failed(result):
            return 0
        return walk(w, 0, 20, get(w, 32832), get(w, 32840), 0)
    return 0
'''


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def inputs(root=ROOT):
    result = {}
    for name, (size, digest) in PINS.items():
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("sealed service input is not an ordinary file: " + name)
        raw = path.read_bytes()
        if len(raw) != size or hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError("complete prior service source differs: " + name)
        result[name] = raw
    return result


def load(name, root, raw, relative):
    module = types.ModuleType(name)
    module.__file__ = str(root / relative)
    module.__package__ = name.rpartition(".")[0]
    sys.modules[name] = module
    exec(compile(raw, module.__file__, "exec", dont_inherit=True), module.__dict__)
    return module


def source(prior):
    edits = [
        ("    result = get(w, 8)\n", "    result = get(w, 8)\n    if phase >= 70 and phase <= 78:\n        return sealed_configuration(o, w, phase, result)\n"),
        ("        return walk(w, 0, 10, get(w, 33152), get(w, 33152 + 8), 0)\n",
         "        if get(w, 1184) != 18446744073709551615:\n            return call(o, w, 70, 72, get(w, 1184), 1034, 0, 0, 0, 0, 0)\n        return walk(w, 0, 10, get(w, 33152), get(w, 33152 + 8), 0)\n"),
        ("    if split_path(w, 32768, 33152, 33168) == False or split_path(w, 32800, 32832, 33184) == False:\n        return False\n",
         "    fd = snapshot_fd(w, 32768)\n    put(w, 1184, fd)\n    if fd == 18446744073709551615:\n        if split_path(w, 32768, 33152, 33168) == False:\n            return False\n    if split_path(w, 32800, 32832, 33184) == False:\n        return False\n"),
    ]
    current = prior
    for old, new in edits:
        if current.count(old) != 1:
            raise ValueError("sealed service source anchor differs")
        current = current.replace(old, new, 1)
    inverse = current
    for old, new in reversed(edits):
        if inverse.count(new) != 1:
            raise ValueError("sealed service inverse source anchor differs")
        inverse = inverse.replace(new, old, 1)
    if inverse != prior:
        raise ValueError("complete previous service author cannot be recovered")
    return current + HELPERS, edits


def outputs(root=ROOT):
    root = root.resolve(strict=True)
    before = inputs(root)
    # These three control authors execute from the just-admitted source
    # buffers. Their development compiler dependencies are separate inputs.
    for relative in ("tools/generate_hia_mcp_service_owner_common.py",
                     "tools/generate_hia_mcp_service_bootstrap.py",
                     "tools/generate_hia_mcp_service.py"):
        module = load(relative[:-3].replace("/", "."), root, before[relative], relative)
    service = module
    base = sys.modules["tools.generate_hia_mcp_service_bootstrap"]
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    prior = base.source()
    old_source = before["examples/hia_bootstrap/mcp_service_bootstrap.hepta"]
    rebuilt = render_assembly(service.document(prior, "mcp_service_bootstrap")).encode()
    if rebuilt != old_source:
        raise ValueError("complete original bootstrap author no longer reproduces its source")
    authored, edits = source(prior)
    document = service.document(authored, "mcp_service_sealed_config_bootstrap_v1")
    generated = render_assembly(document).encode()
    old = assemble_program(old_source).as_dict()
    names = {node.name: "f" + str(index) for index, node in enumerate(ast.parse(prior).body)}
    changed = {names["advance"], names["arguments"]}
    after = assemble_program(generated).as_dict()
    functions = {function["name"]: function for function in after["functions"]}
    for function in old["functions"]:
        if function["name"] not in changed and functions[function["name"]] != function:
            raise ValueError("an unrelated original bootstrap function changed: " + function["name"])
    inverse = copy.deepcopy(after)
    inverse["module"] = old["module"]
    inverse["functions"] = [copy.deepcopy(function) if function["name"] in changed
                            else functions[function["name"]] for function in old["functions"]]
    if render_assembly(inverse).encode() != old_source:
        raise ValueError("complete previous bootstrap source inverse differs")
    if inputs(root) != before:
        raise ValueError("bootstrap inputs changed during derivation")
    proof = {"schema": PROFILE, "source": pin(generated), "base_source": BASE_SOURCE,
             "baseline": pin(old_source), "inputs": {name: pin(raw) for name, raw in before.items()},
             "author": pin(Path(__file__).read_bytes()), "pseudo": pin(authored.encode()),
             "changed_functions": sorted(changed), "source_edits": edits,
             "new_functions": {node.name: "f" + str(len(old["functions"]) + index)
                               for index, node in enumerate(ast.parse(HELPERS).body)},
             "whole_original_source_reproduced": True,
             "whole_original_source_inverse_exact": True,
             "original_path_profile_retained": True,
             "configuration_byte_limit": 8388608, "required_seals": 15,
             "required_mode": 384, "anonymous_link_count": 0,
             "configuration_source_fd_consumed_on_success": True,
             "original_sha_and_sealed_copy_continuation": True,
             "original_controller_admission_unchanged": True,
             "public_worker_dispatch_qualified": False, "whole_cold_qualified": False}
    return {SOURCE: generated, COMPOSITION: (json.dumps(proof, indent=2, sort_keys=True) + "\n").encode()}


def main():
    for name, raw in outputs().items():
        path = ROOT / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        print(name, len(raw), hashlib.sha256(raw).hexdigest())


if __name__ == "__main__":
    main()
