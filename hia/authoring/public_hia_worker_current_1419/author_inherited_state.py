#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive the explicit inherited-controller-OFD HIA service state profile.

The complete standalone state source remains an admitted unchanged input.
Only the lock acquisition continuation differs in this separately named
profile. Both capabilities must name the canonical controller lock inodes,
be private regular files, and share an already held exclusive open-file
description. There is no fallback to opening and acquiring another lock.
"""
from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
import sys
import types

NAME = 'mcp_service_inherited_controller_state_current_1419_v1'
PROFILE = 'hepta.hia.mcp.inherited-controller-ofd-state.current-source.v1'
PINS = {'examples/hia_bootstrap/mcp_service_state.hepta': (73111,
                                                    'c360aa6212cc4feaa5c5dd4f58e6108aaba741e0f615c44534448b1939c141a3'),
 'tools/generate_hia_mcp_service.py': (8009,
                                       '6420935c0605898cfaafc52de13371bc3d2caafbc259c9aa0432b38907052d10'),
 'tools/generate_hia_mcp_service_owner_common.py': (19174,
                                                    '1b9a1aeabad4db914fac1630539e4bfe36402af2fc6361b90a644f38db6cae4c'),
 'tools/generate_hia_mcp_service_state.py': (8284,
                                             '27ef4570924c7400a7be9b886ed9ee656fec46ac0e06f7c099177afb7b0617ed'),
 'tools/hia_mcp_service_syscalls.S': (9246,
                                      '794187f787dd28b6231f1cc7a16340b6eb6c992aa8b0371238d9ef9494c767a2')}

# 196/197 are private ABI capabilities, not ambient fd searches. Each original
# incoming descriptor is consumed after validation. 1456 remains the original
# owned lock descriptor and 1464 holds only an independent conflict probe.
# All policy, including these physical identity and custody decisions, is HIA.
HELPERS = r'''
def inherited_regular(w:mutbuf, at:u64) -> bool:
    return safe_regular(w, at, 1) and getn(w, at + 24, 4) & 4095 == 384

def inherited_locks(o:mutbuf, w:mutbuf, phase:u64, result:u64) -> u32:
    if phase == 80:
        if failed(result) or result < 3 or result == 196 or result == 197:
            return 0
        put(w, 1456, result)
        return call(o, w, 81, 5, result, 9472, 0, 0, 0, 0, 12)
    if phase == 81:
        if failed(result) or inherited_regular(w, 9472) == False:
            return 0
        return call(o, w, 82, 262, get(w, 384), 12288, 9728, 256, 0, 0, 60)
    if phase == 82:
        if failed(result) or inherited_regular(w, 9728) == False or equal(w, 9472, 9728, 16) == False:
            return 0
        return call(o, w, 83, 257, get(w, 384), 12288, 657410, 0, 0, 0, 12)
    if phase == 83:
        if failed(result) or result < 3:
            return 0
        put(w, 1464, result)
        return call(o, w, 84, 5, result, 9728, 0, 0, 0, 0, 12)
    if phase == 84:
        if failed(result) or inherited_regular(w, 9728) == False or equal(w, 9472, 9728, 16) == False:
            return 0
        return call(o, w, 85, 73, get(w, 1464), 6, 0, 0, 0, 0, 0)
    if phase == 85:
        if result != 18446744073709551605:
            return 0
        return call(o, w, 86, 3, get(w, 1464), 0, 0, 0, 0, 0, 0)
    if phase == 86:
        if result != 0:
            return 0
        return call(o, w, 87, 3, 196 + get(w, 1440), 0, 0, 0, 0, 0, 0)
    if phase == 87:
        if result != 0:
            return 0
        return call(o, w, 23, 73, get(w, 1456), 6, 0, 0, 0, 0, 0)
    return 0
'''


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def admitted(root):
    result = {}
    for name, expected in PINS.items():
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise ValueError('inherited controller source is not an ordinary file: ' + name)
        raw = path.read_bytes()
        if (len(raw), hashlib.sha256(raw).hexdigest()) != expected:
            raise ValueError('entire fixed service source differs: ' + name)
        result[name] = raw
    return result


def outputs(root):
    root = root.resolve(strict=True)
    before = admitted(root)
    sys.path.insert(0, str(root))
    # Execute the exact read and admitted original author buffers; the
    # development language assembler remains a separate explicit dependency.
    for path in ('tools/generate_hia_mcp_service_owner_common.py',
                 'tools/generate_hia_mcp_service_state.py',
                 'tools/generate_hia_mcp_service.py'):
        name = path[:-3].replace('/', '.')
        module = types.ModuleType(name)
        module.__file__ = str(root / path)
        module.__package__ = name.rpartition('.')[0]
        sys.modules[name] = module
        exec(compile(before[path], module.__file__, 'exec', dont_inherit=True), module.__dict__)
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    service = sys.modules['tools.generate_hia_mcp_service']
    prior = sys.modules['tools.generate_hia_mcp_service_state'].source()
    old_raw = before['examples/hia_bootstrap/mcp_service_state.hepta']
    if render_assembly(service.document(prior, 'mcp_service_state')).encode() != old_raw:
        raise ValueError('complete original state author does not reproduce its fixed source')
    edits = [
        ('    result = get(w, 8)\n',
         '    result = get(w, 8)\n    if phase >= 80 and phase <= 87:\n'
         '        return inherited_locks(o, w, phase, result)\n'),
        ('    return call(o, w, 20, 257, get(w, 384), 12288, 657474, 384, 0, 0, 12)\n',
         '    return call(o, w, 80, 72, 196 + index, 1030, 3, 0, 0, 0, 0)\n'),
    ]
    changed = prior
    for old, new in edits:
        if changed.count(old) != 1:
            raise ValueError('exact original state profile anchor differs')
        changed = changed.replace(old, new, 1)
    inverse = changed
    for old, new in reversed(edits):
        if inverse.count(new) != 1:
            raise ValueError('exact inherited state inverse anchor differs')
        inverse = inverse.replace(new, old, 1)
    if inverse != prior:
        raise ValueError('complete original state pseudo source cannot be recovered')
    pseudo = changed + HELPERS
    raw = render_assembly(service.document(pseudo, NAME)).encode()
    old = assemble_program(old_raw).as_dict()
    after = assemble_program(raw).as_dict()
    names = {node.name: 'f' + str(index) for index, node in enumerate(ast.parse(prior).body)}
    changed_names = {names['advance'], names['next_lock']}
    functions = {node['name']: node for node in after['functions']}
    for node in old['functions']:
        if node['name'] not in changed_names and functions[node['name']] != node:
            raise ValueError('unrelated original state function changed: ' + node['name'])
    projected = copy.deepcopy(after)
    projected['module'] = old['module']
    projected['functions'] = [copy.deepcopy(node) if node['name'] in changed_names
                              else functions[node['name']] for node in old['functions']]
    if render_assembly(projected).encode() != old_raw:
        raise ValueError('complete original HIA state source inverse differs')
    if admitted(root) != before:
        raise ValueError('fixed service source changed during derivation')
    proof = {'schema': PROFILE, 'source': pin(raw), 'pseudo': pin(pseudo.encode()),
             'author': pin(Path(__file__).read_bytes()),
             'inputs': {path: pin(data) for path, data in before.items()},
             'source_edits': edits, 'changed_functions': sorted(changed_names),
             'whole_original_source_reproduced': True,
             'whole_original_source_inverse_exact': True,
             'unchanged_standalone_profile_retained_as_input': True,
             'required_capabilities': {'controller.owner.lock': 196, 'controller.lock': 197},
             'canonical_inode_uid_mode_validation': True,
             'independent_open_description_must_conflict': True,
             'same_open_description_exclusive_lock_must_succeed': True,
             'parent_lock_never_unlocked': True,
             'input_capabilities_consumed_on_success': True,
             'native_execution_qualified': False, 'public_worker_dispatch_qualified': False}
    return {NAME + '.hepta': raw, NAME + '.pseudo': pseudo.encode(),
            NAME + '.composition.json': (json.dumps(proof, indent=2, sort_keys=True) + '\n').encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    values = outputs(args.source)
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in values.items():
        (args.output / name).write_bytes(raw)
    print(json.dumps({name: pin(raw) for name, raw in values.items()}, sort_keys=True))


if __name__ == '__main__':
    main()
