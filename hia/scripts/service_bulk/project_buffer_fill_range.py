#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Explicit complete-range fill lowering for the borrowed x86-64 workspace.

This is a reversible source projection, applied after explicit word64 lowering.
It does not change the original Core frontend or grant native qualification.
Every original function, effect declaration, loan type and recursive SCC is
retained. One typed helper checks the entire range before its first byte store.
The extra helper call and loop have different fuel, call-depth and time costs.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import sys

SCHEMA = 'hepta.runtime.core-fill-range-semantic-projection.v1'
PROFILE = 'explicit-generic-fill-range-workspace-x86-64-v1'
EFFECTS = ['read', 'write', 'trap']
ARGUMENT_TYPES = ['mutbuf', 'usize', 'usize', 'u8']


def require(value, message):
    if not value:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False, allow_nan=False).encode()


def pin(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def param(name, typ):
    return {'name': name, 'type': typ}


def instruction(op, args=(), out=(), **attrs):
    return {'op': op, 'args': list(args),
            'out': [param(*item) for item in out], 'attrs': attrs}


def constant(name, typ, value):
    return instruction('const', out=[(name, typ)], value=value)


def jump(target, arguments):
    return {'op': 'jump', 'target': target, 'args': list(arguments)}


def branch(condition, yes, yes_arguments, no, no_arguments):
    return {'op': 'branch', 'cond': condition,
            'then': {'target': yes, 'args': list(yes_arguments)},
            'else': {'target': no, 'args': list(no_arguments)}}


def block(name, parameters, operations, terminator):
    return {'id': name, 'params': deepcopy(parameters),
            'ops': operations, 'term': terminator}


def typed_parameters(prefix, types):
    return [param(prefix + str(index), typ) for index, typ in enumerate(types)]


def helper(name):
    """Keep offsets and loop arithmetic usize; compare their exact u64 values."""
    args = typed_parameters('v', ARGUMENT_TYPES)
    names = [item['name'] for item in args]
    entry = block('b0', args, [
        instruction('buffer.len', ['v0'], [('extent', 'usize')]),
        instruction('int.cast', ['v1'], [('offset_u64', 'u64')], mode='wrap'),
        instruction('int.cast', ['extent'], [('extent_u64', 'u64')], mode='wrap'),
        instruction('compare.le', ['offset_u64', 'extent_u64'], [('offset_ok', 'bool')]),
    ], branch('offset_ok', 'b1', [*names, 'extent'], 'b5', [*names, 'extent']))

    check_args = typed_parameters('g', [*ARGUMENT_TYPES, 'usize'])
    check_names = [item['name'] for item in check_args]
    check = block('b1', check_args, [
        # Subtraction is reached only after offset <= extent. The subsequent
        # count <= remaining test avoids evaluating an overflowing offset+count.
        instruction('int.sub.wrap', ['g4', 'g1'], [('remaining', 'usize')]),
        instruction('int.cast', ['g2'], [('count_u64', 'u64')], mode='wrap'),
        instruction('int.cast', ['remaining'], [('remaining_u64', 'u64')], mode='wrap'),
        instruction('compare.le', ['count_u64', 'remaining_u64'], [('whole_range', 'bool')]),
    ], branch('whole_range', 'b2', check_names[:4], 'b5', check_names))

    loop_args = typed_parameters('l', ARGUMENT_TYPES)
    loop_names = [item['name'] for item in loop_args]
    loop = block('b2', loop_args, [
        instruction('int.cast', ['l2'], [('left_u64', 'u64')], mode='wrap'),
        constant('zero_u64', 'u64', 0),
        instruction('compare.ne', ['left_u64', 'zero_u64'], [('nonempty', 'bool')]),
    ], branch('nonempty', 'b3', loop_names, 'b4', loop_names))

    write_args = typed_parameters('w', ARGUMENT_TYPES)
    write = block('b3', write_args, [
        instruction('buffer.store', ['w0', 'w1', 'w3']),
        constant('one', 'usize', 1),
        instruction('int.add.wrap', ['w1', 'one'], [('next_at', 'usize')]),
        instruction('int.sub.wrap', ['w2', 'one'], [('next_left', 'usize')]),
    ], jump('b2', ['w0', 'next_at', 'next_left', 'w3']))

    done = block('b4', typed_parameters('d', ARGUMENT_TYPES), [
        constant('success', 'u64', 0),
    ], {'op': 'ret', 'values': ['success']})

    fail = block('b5', typed_parameters('z', [*ARGUMENT_TYPES, 'usize']), [
        # The existing checked store at exactly extent always raises bounds,
        # including empty buffers, before writing any target byte. It preserves
        # the original trap category without introducing an unchecked address.
        constant('unreachable_byte', 'u8', 0),
        instruction('buffer.store', ['z0', 'z4', 'unreachable_byte']),
        constant('unreachable_zero', 'u64', 0),
    ], {'op': 'ret', 'values': ['unreachable_zero']})
    return {'name': name, 'params': args, 'returns': ['u64'],
            'effects': list(EFFECTS), 'entry': 'b0',
            'blocks': [entry, check, loop, write, done, fail]}


def types_by_name(function):
    result = {}
    rows = [*function['params'],
            *[row for b in function['blocks'] for row in b['params']],
            *[row for b in function['blocks'] for op in b['ops'] for row in op['out']]]
    for row in rows:
        require(row['name'] not in result or result[row['name']] == row['type'],
                'inconsistent verified SSA type')
        result[row['name']] = row['type']
    return result


def recursive_sccs(document):
    graph = {f['name']: {op['attrs']['function'] for b in f['blocks']
                        for op in b['ops'] if op['op'] == 'call'}
             for f in document['functions']}
    index, low, stack, active, found = {}, {}, [], set(), []

    def visit(name):
        index[name] = low[name] = len(index)
        stack.append(name)
        active.add(name)
        for target in sorted(graph[name]):
            require(target in graph, 'call target absent from verified complete program')
            if target not in index:
                visit(target)
                low[name] = min(low[name], low[target])
            elif target in active:
                low[name] = min(low[name], index[target])
        if low[name] == index[name]:
            component = []
            while True:
                target = stack.pop()
                active.remove(target)
                component.append(target)
                if target == name:
                    break
            if len(component) > 1 or name in graph[name]:
                found.append(sorted(component))

    for name in graph:
        if name not in index:
            visit(name)
    return sorted(found)


def shape(document):
    return {'functions': len(document['functions']),
            'blocks': sum(len(f['blocks']) for f in document['functions']),
            'operations': sum(len(b['ops']) for f in document['functions'] for b in f['blocks'])}


def restore(projected, proof):
    """Reconstruct all original v8 bytes represented by the canonical document."""
    from hepta.hia_program import verify_program
    document = verify_program(projected).as_dict()
    require(proof.get('schema') == SCHEMA and proof.get('profile') == PROFILE,
            'fill projection proof profile differs')
    require(pin(canonical(document)) == proof.get('projected_canonical_document'),
            'complete projected document differs')
    original = deepcopy(document)
    helper_rows = proof.get('helper_functions')
    require(type(helper_rows) is dict and len(helper_rows) <= 1,
            'fill helper inventory differs')
    for name, row in helper_rows.items():
        functions = [f for f in original['functions'] if f['name'] == name]
        require(functions == [helper(name)] and row == {
            'operation': 'buffer.fill_range', 'argument_types': ARGUMENT_TYPES,
            'returns': ['u64'], 'effects': EFFECTS,
            'canonical_document': pin(canonical(helper(name)))},
            'complete typed fill helper differs')
    original['functions'] = [f for f in original['functions'] if f['name'] not in helper_rows]
    functions = {f['name']: f for f in original['functions']}
    seen = set()
    for row in proof.get('operation_mapping', []):
        require(type(row) is dict and set(row) == {
            'function', 'block', 'op_index', 'original', 'projected'}, 'fill mapping fields differ')
        key = (row['function'], row['block'], row['op_index'])
        require(key not in seen and type(row['op_index']) is int
                and row['op_index'] >= 0, 'duplicate or invalid fill mapping')
        seen.add(key)
        blocks = [b for b in functions.get(row['function'], {}).get('blocks', [])
                  if b['id'] == row['block']]
        require(len(blocks) == 1 and row['op_index'] < len(blocks[0]['ops']),
                'fill mapping location differs')
        operation = blocks[0]['ops'][row['op_index']]
        require(operation == row['projected'] and operation['op'] == 'call'
                and operation['attrs']['function'] in helper_rows
                and row['original']['op'] == 'buffer.fill_range'
                and row['original']['args'] == operation['args']
                and row['original']['out'] == [] and row['original']['attrs'] == {},
                'original fill operation mapping differs')
        blocks[0]['ops'][row['op_index']] = deepcopy(row['original'])
    restored = verify_program(original)
    require(pin(canonical(restored.as_dict())) == proof.get('original_canonical_document'),
            'complete original document inverse differs')
    return restored


def project(checked):
    from hepta.hia_program import verify_program
    original = verify_program(checked).as_dict()
    require(original['schema'] == 'hepta.hia.program.v8',
            'fill lowering requires explicit Core v8 after word64 projection')
    candidate = deepcopy(original)
    names = {f['name'] for f in original['functions']}
    number = max([int(n[1:]) for n in names if re.fullmatch(r'f[0-9]+', n)] + [-1]) + 1
    helper_name = 'f' + str(number)
    require(helper_name not in names, 'fresh fill helper name collides')
    mapping = []
    for function in candidate['functions']:
        types = types_by_name(function)
        used, next_temp = set(types), 0
        for b in function['blocks']:
            for ordinal, operation in enumerate(b['ops']):
                if operation['op'] != 'buffer.fill_range':
                    continue
                require(operation['attrs'] == {} and operation['out'] == []
                        and [types[arg] for arg in operation['args']] == ARGUMENT_TYPES,
                        'verified fill range shape or loan type differs')
                # The existing workspace frontend admits conservative R/W/trap
                # helpers. Do not silently add read to an original declaration.
                require(set(EFFECTS) <= set(function['effects']),
                        'fill workspace profile requires existing read/write/trap effects')
                while 'fill_range_unused_' + str(next_temp) in used:
                    next_temp += 1
                temporary = 'fill_range_unused_' + str(next_temp)
                next_temp += 1
                used.add(temporary)
                replacement = instruction('call', operation['args'], [(temporary, 'u64')],
                                          function=helper_name)
                mapping.append({'function': function['name'], 'block': b['id'],
                                'op_index': ordinal, 'original': deepcopy(operation),
                                'projected': deepcopy(replacement)})
                b['ops'][ordinal] = replacement
    helper_rows = {}
    if mapping:
        added = helper(helper_name)
        candidate['functions'].append(added)
        helper_rows[helper_name] = {'operation': 'buffer.fill_range',
            'argument_types': list(ARGUMENT_TYPES), 'returns': ['u64'],
            'effects': list(EFFECTS), 'canonical_document': pin(canonical(added))}
    result = verify_program(candidate)
    before, after = recursive_sccs(original), recursive_sccs(result.as_dict())
    require(before == after, 'original recursive SCCs differ')
    proof = {
        'schema': SCHEMA, 'profile': PROFILE, 'status': 'VERIFIED_SOURCE_PROJECTION',
        'original_schema': original['schema'], 'projected_schema': candidate['schema'],
        'original_shape': shape(original), 'projected_shape': shape(result.as_dict()),
        'original_function_count': len(original['functions']),
        'projected_function_count': len(candidate['functions']),
        'original_canonical_document': pin(canonical(original)),
        'projected_canonical_document': pin(canonical(result.as_dict())),
        'operation_mapping': mapping, 'helper_functions': helper_rows,
        'recursive_sccs': before, 'all_original_functions_preserved': True,
        'all_original_function_effects_unchanged': True,
        'complete_document_inverse_exact': True,
        'target_scalar_profile': {'target': 'x86_64', 'usize_bits': 64, 'comparison_bits': 64},
        'semantic_contract': {
            'complete_range_check_before_first_write': True,
            'offset_before_subtraction_then_count_check': True,
            'zero_count_requires_offset_within_extent': True,
            'overflow_safe_relative_extent_check': True,
            'original_loan_arguments_and_loan_types_preserved': True,
            'no_additional_owner_or_borrow_operations': True,
            'original_caller_visible_trap_prefix_preserved': True,
            'execution_fuel_cost_preserved': False,
            'call_depth_cost_preserved': False,
            'wall_cpu_and_memory_cost_preserved': False,
        },
        'actual_lowered_module_budgets_must_be_checked_by_consumer': True,
        'original_native_profile_limits_unchanged': True,
        'previous_native_observations_transferred': False,
        'native_semantic_projection_qualified': False,
        'original_bulk_workspace_frontend_qualified': False,
        'cold_qualified': False, 'public_route_qualified': False,
    }
    require(restore(result, proof).as_dict() == original,
            'complete fill projection inverse differs')
    return result, proof


def verify_projection(original, projected, proof):
    """Recompute the whole transform; proof booleans alone are not admission."""
    expected, expected_proof = project(original)
    from hepta.hia_program import verify_program
    require(verify_program(projected).as_dict() == expected.as_dict()
            and proof == expected_proof, 'complete deterministic fill projection differs')
    return restore(projected, proof)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('hepta', 'source', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    require(not sys.flags.optimize, 'projection requires a nonoptimized process')
    sys.path.insert(0, str(args.hepta.resolve(strict=True)))
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    source_path = args.source.resolve(strict=True)
    original = source_path.read_bytes()
    author = Path(__file__).resolve().read_bytes()
    candidate, proof = project(assemble_program(original))
    output = args.output.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    rendered = render_assembly(candidate).encode()
    require(source_path.read_bytes() == original
            and Path(__file__).resolve().read_bytes() == author,
            'projection source or author changed')
    (output / 'original.hepta').write_bytes(original)
    (output / 'projected.hepta').write_bytes(rendered)
    proof.update(original_source=pin(original), projected_source=pin(rendered),
                 source_author=pin(author), original_source_path=str(source_path))
    (output / 'PROJECTION.json').write_text(json.dumps(proof, sort_keys=True, indent=2) + '\n')
    print(json.dumps({key: proof[key] for key in (
        'status', 'original_shape', 'projected_shape', 'original_source', 'projected_source')},
        sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
