"""Use existing v9 bounded word I/O for the retained launcher's byte helpers.

The complete authentication policy, digest algorithm, constants and comparison
are unchanged. Only a complete, non-wrapping eight-byte range selects a word
operation. Every other range executes the original byte loop, including its
partially written prefix before a bounds trap. This is a source transformation
and a finite functional test profile, not a cryptographic or backend proof.
"""
from __future__ import annotations
import hia_native_read_package_context as _package_context
import re
from experiments.hia_native_worker_release_recovery_v1 import source_admission as admission
SOURCE_PIN = {'bytes': 38981, 'sha256': '0cbb0c5bd411cf4dc31795924fa24421e731f961b5d666cd6d7a76b50c8d0d8e'}
SOURCE_HEADER = b'hia-asm.v1 hepta.hia.program.v8 worker_read_capsule\n'
RESULT_HEADER = b'hia-asm.v1 hepta.hia.program.v9 worker_read_capsule\n'
PROFILE = 'declared-retained-read-word-io-development-v1'
LOAD = b'fn f7(v0:mutbuf,v1:u64) -> (u64) effects(read,write,trap) entry(b0)\nblock b0(v0:mutbuf,v1:u64)\n  v2:usize = buffer.len(v0)\n  v3:u64 = int.cast(v2) {"mode":"wrap"}\n  v4:bool = compare.le(v1,v3)\n  branch v4 b1(v0,v1,v3) b3(v0,v1)\nblock b1(v5:mutbuf,v6:u64,v7:u64)\n  v8:u64 = int.sub.wrap(v7,v6)\n  v9:u64 = const() {"value":8}\n  v10:bool = compare.ge(v8,v9)\n  branch v10 b2(v5,v6) b3(v5,v6)\nblock b2(v11:mutbuf,v12:u64)\n  v13:usize = int.cast(v12) {"mode":"wrap"}\n  v14:u64 = buffer.load.u64.le(v11,v13)\n  ret(v14)\nblock b3(v15:mutbuf,v16:u64)\n  v17:u64 = call(v15,v16) {"function":"f9"}\n  ret(v17)\nend\n'
STORE = b'fn f8(v0:mutbuf,v1:u64,v2:u64) -> (u64) effects(read,write,trap) entry(b0)\nblock b0(v0:mutbuf,v1:u64,v2:u64)\n  v3:usize = buffer.len(v0)\n  v4:u64 = int.cast(v3) {"mode":"wrap"}\n  v5:bool = compare.le(v1,v4)\n  branch v5 b1(v0,v1,v2,v4) b3(v0,v1,v2)\nblock b1(v6:mutbuf,v7:u64,v8:u64,v9:u64)\n  v10:u64 = int.sub.wrap(v9,v7)\n  v11:u64 = const() {"value":8}\n  v12:bool = compare.ge(v10,v11)\n  branch v12 b2(v6,v7,v8) b3(v6,v7,v8)\nblock b2(v13:mutbuf,v14:u64,v15:u64)\n  v16:usize = int.cast(v14) {"mode":"wrap"}\n  _ = buffer.store.u64.le(v13,v16,v15)\n  v17:u64 = const() {"value":0}\n  ret(v17)\nblock b3(v18:mutbuf,v19:u64,v20:u64)\n  v21:u64 = call(v18,v19,v20) {"function":"f10"}\n  ret(v21)\nend\n'

def require(value, message):
    if not value:
        raise admission.SourceRefused(message)

def functions(raw, *, original=False):
    require(type(raw) is bytes, 'exact assembly bytes required')
    parts = re.split(b'(?=^fn )', raw, flags=re.MULTILINE)
    require(parts[0] == (SOURCE_HEADER if original else RESULT_HEADER), 'launcher word-I/O source header differs')
    names = [re.match(b'fn (f[0-9]+)\\(', part) for part in parts[1:]]
    require(all((match is not None for match in names)), 'closed numbered functions required')
    expected = [f'f{i}'.encode() for i in range(9 if original else 11)]
    require([match.group(1) for match in names] == expected, 'launcher word-I/O function inventory differs')
    return parts[1:]

def derive(raw):
    require(type(raw) is bytes and admission.pin(raw) == SOURCE_PIN, 'complete original capsule authority source differs')
    old = functions(raw, original=True)
    slow_load = old[7].replace(b'fn f7(', b'fn f9(', 1)
    slow_store = old[8].replace(b'fn f8(', b'fn f10(', 1)
    result = RESULT_HEADER + b''.join(old[:7]) + LOAD + STORE + slow_load + slow_store
    verify_relation(raw, result)
    return result

def verify_relation(original, derived):
    require(type(original) is bytes and admission.pin(original) == SOURCE_PIN, 'complete original capsule authority source differs')
    old, new = (functions(original, original=True), functions(derived))
    require(new[:7] == old[:7] and new[7:9] == [LOAD, STORE] and (new[9] == old[7].replace(b'fn f7(', b'fn f9(', 1)) and (new[10] == old[8].replace(b'fn f8(', b'fn f10(', 1)), 'only the two checked word-I/O helper branches may differ')
    return {'schema': 'hepta.hia.retained-launcher-word-io-relation.v1', 'profile': PROFILE, 'original': admission.pin(original), 'derived': admission.pin(derived), 'unchanged_functions': {f'f{i}': admission.pin(raw) for i, raw in enumerate(old[:7])}, 'fallback_functions': {'f9': {'original': 'f7', **admission.pin(new[9])}, 'f10': {'original': 'f8', **admission.pin(new[10])}}, 'new_operations': ['buffer.load.u64.le', 'buffer.store.u64.le'], 'full_range_required': True, 'original_partial_write_traps_retained': True, 'target': 'linux-x86_64-lp64', 'sha256_algorithm_changed': False, 'authentication_policy_changed': False, 'backend_refinement_proved': False, 'whole_worker_release_qualified': False}

def digest_control_source(derived):
    """Expose the unchanged digest function through the ordinary six-word ABI.

    This control is never used as the installed authentication authority.
    """
    new = functions(derived)
    entry = b'fn f0(v0:readbuf,v1:mutbuf,v2:mutbuf) -> (u32) effects(read,write,trap) entry(b0)\nblock b0(v0:readbuf,v1:mutbuf,v2:mutbuf)\n  v3:u32 = call(v0,v1,v2) {"function":"f4"}\n  ret(v3)\nend\n'
    return RESULT_HEADER + entry + b''.join(new[1:])


# The original word-I/O author above remains a complete predecessor.
# This additional implementation relation expands the captured seven scalar operations.
# f6 retains its original conservative effects(read,write,trap) declaration.
# This checker establishes an exact alpha-renaming/inverse relation, not an
# existing optimization-profile certificate or a backend refinement theorem.
INLINE_INPUT_PIN = {'bytes': 40271, 'sha256': '52c80570ca9130ea02be6336b7ac9ec9db3d704a3ed1cb2c77392f053350ba4e'}
INLINE_F4_PIN = {'bytes': 21197, 'sha256': '95362338ec0018ba9eb727a31106e74a6a1959eeccbf03ec3e5d97c9ea2b492e'}
INLINE_F6_PIN = {'bytes': 325, 'sha256': '34a6367b27210a10070eaa4dee25ce96a123078906190a6c163a522f4c0e50f3'}
INLINE_SITES = (
    (b'v374', b'v367', b'v373'), (b'v376', b'v367', b'v375'),
    (b'v382', b'v372', b'v381'), (b'v384', b'v372', b'v383'),
    (b'v470', b'v451', b'v469'), (b'v472', b'v451', b'v471'),
    (b'v475', b'v451', b'v474'), (b'v494', b'v447', b'v493'),
    (b'v496', b'v447', b'v495'), (b'v499', b'v447', b'v498'),
)
INLINE_CALL = rb'^  (v[0-9]+):u64 = call\((v[0-9]+),(v[0-9]+)\) \{"function":"f6"\}\n'
INLINE_ORIGINAL_F6 = b'fn f6(v0:u64,v1:u64) -> (u64) effects(read,write,trap) entry(b0)\nblock b0(v0:u64,v1:u64)\n  v2:u64 = int.shr.checked(v0,v1)\n  v3:u64 = const() {"value":32}\n  v4:u64 = int.sub.wrap(v3,v1)\n  v5:u64 = int.shl.checked(v0,v4)\n  v6:u64 = const() {"value":4294967295}\n  v7:u64 = bit.and(v5,v6)\n  v8:u64 = bit.or(v2,v7)\n  ret(v8)\nend\n'

def _inline_fragment(index):
    require(type(index) is int and 0 <= index < len(INLINE_SITES),
            'closed rotation call-site index required')
    result, left, right = INLINE_SITES[index]
    body = b''.join(INLINE_ORIGINAL_F6.splitlines(keepends=True)[2:-2])
    require(len(body.splitlines()) == 7 and
            re.findall(rb'^  (v[0-9]+):u64 = ', body, re.MULTILINE) ==
            [f'v{i}'.encode('ascii') for i in range(2, 9)],
            'closed original rotation instruction body differs')
    names = {f'v{i + 2}'.encode('ascii'): f'v{628 + 6 * index + i}'.encode('ascii')
             for i in range(6)}
    names.update({b'v0': left, b'v1': right, b'v8': result})
    return re.sub(rb'\bv[0-9]+\b', lambda match: names[match.group()], body)

def _inline_layout(word):
    require(type(word) is bytes and admission.pin(word) == INLINE_INPUT_PIN,
            'complete word-I/O predecessor bytes differ')
    parts = functions(word)
    require(admission.pin(parts[4]) == INLINE_F4_PIN and
            admission.pin(parts[6]) == INLINE_F6_PIN and parts[6] == INLINE_ORIGINAL_F6,
            'original digest caller or rotation function differs')
    sites = tuple(re.findall(INLINE_CALL, parts[4], flags=re.MULTILINE))
    require(sites == INLINE_SITES and parts[4].count(b'"function":"f6"') == 10,
            'closed original rotation call-site inventory differs')
    old_names = set(re.findall(rb'\bv[0-9]+\b', parts[4]))
    fresh = {f'v{i}'.encode('ascii') for i in range(628, 688)}
    require(max(int(name[1:]) for name in old_names) == 627 and
            not old_names.intersection(fresh),
            'fresh rotation SSA names collide with the captured caller')
    fragments = tuple(_inline_fragment(i) for i in range(10))
    original_body = b''.join(parts[6].splitlines(keepends=True)[2:-2])
    for index, fragment in enumerate(fragments):
        result, left, right = INLINE_SITES[index]
        inverse_names = {left: b'v0', right: b'v1', result: b'v8'}
        inverse_names.update({f'v{628 + 6 * index + i}'.encode('ascii'):
                              f'v{i + 2}'.encode('ascii') for i in range(6)})
        require(len(inverse_names) == 9 and
                set(re.findall(rb'\bv[0-9]+\b', fragment)) == set(inverse_names),
                'rotation parameters, return, or fresh SSA mapping differs')
        require(re.sub(rb'\bv[0-9]+\b',
                       lambda match: inverse_names[match.group()], fragment) == original_body,
                'rotation checked instruction sequence or first-trap order differs')
    cursor = iter(fragments)
    expanded = re.sub(INLINE_CALL, lambda match: next(cursor), parts[4],
                      flags=re.MULTILINE)
    definitions = re.findall(rb'^  (v[0-9]+):u64 = ', expanded, flags=re.MULTILINE)
    require(all(definitions.count(name) == 1 for name in fresh),
            'each fresh rotation SSA value must have one definition')
    require(set(re.findall(rb'\bv[0-9]+\b', expanded)) == old_names | fresh and
            b'"function":"f6"' not in expanded,
            'rotation expansion changed an undeclared variable or retained a call')
    inverse = expanded
    for index, fragment in enumerate(fragments):
        result, left, right = INLINE_SITES[index]
        original_call = (b'  ' + result + b':u64 = call(' + left + b',' + right +
                         b') {"function":"f6"}\n')
        require(inverse.count(fragment) == 1,
                'rotation expansion does not have one exact inverse')
        inverse = inverse.replace(fragment, original_call, 1)
    require(inverse == parts[4] and
            re.findall(rb'^(?:block |  (?:jump|branch|ret)).*$', expanded, re.MULTILINE)
            == re.findall(rb'^(?:block |  (?:jump|branch|ret)).*$', parts[4], re.MULTILINE),
            'rotation expansion changed original control flow')
    return parts, expanded, fragments

def inline_rotate_calls(word):
    parts, expanded, _ = _inline_layout(word)
    return RESULT_HEADER + b''.join(parts[:4]) + expanded + b''.join(parts[5:])

def verify_inline_relation(word, candidate):
    require(type(candidate) is bytes, 'exact inlined candidate bytes required')
    parts, expanded, fragments = _inline_layout(word)
    expected = RESULT_HEADER + b''.join(parts[:4]) + expanded + b''.join(parts[5:])
    require(candidate == expected, 'complete rotation expansion differs')
    records = []
    word_f4_offset = word.index(parts[4])
    word_f6_offset = word.index(parts[6])
    candidate_f4_offset = candidate.index(expanded)
    matches = tuple(re.finditer(INLINE_CALL, parts[4], flags=re.MULTILINE))
    f6_lines = parts[6].splitlines(keepends=True)
    for index, (result, left, right) in enumerate(INLINE_SITES):
        match = matches[index]
        fragment_offset = expanded.index(fragments[index])
        instruction_map = []
        local_offset = 0
        for ordinal, line in enumerate(fragments[index].splitlines(keepends=True), 1):
            old_local = sum(len(raw) for raw in f6_lines[:ordinal + 1])
            new_local = fragment_offset + local_offset
            instruction_map.append({
                'original_instruction_ordinal': ordinal,
                'original_result': f'v{ordinal + 1}',
                'expanded_result': (result.decode('ascii') if ordinal == 7
                                    else f'v{628 + 6 * index + ordinal - 1}'),
                'original_f6_function_line': ordinal + 2,
                'original_word_byte_offset': word_f6_offset + old_local,
                'candidate_function_line': expanded[:new_local].count(b'\n') + 1,
                'candidate_byte_offset': candidate_f4_offset + new_local,
                'expanded_instruction': admission.pin(line),
            })
            local_offset += len(line)
        blocks = re.findall(rb'^block (b[0-9]+)\(', parts[4][:match.start()], re.MULTILINE)
        require(bool(blocks), 'original rotation call block missing')
        records.append({
            'index': index, 'caller': 'f4', 'callee': 'f6',
            'caller_block': blocks[-1].decode('ascii'),
            'original_call': admission.pin(match.group()),
            'original_call_function_line': parts[4][:match.start()].count(b'\n') + 1,
            'original_word_call_byte_offset': word_f4_offset + match.start(),
            'instruction_mapping': instruction_map,
            'parameters': {'v0': left.decode('ascii'), 'v1': right.decode('ascii')},
            'return': {'v8': result.decode('ascii')},
            'temporaries': {f'v{i + 2}': f'v{628 + 6 * index + i}' for i in range(6)},
            'expanded_bytes': admission.pin(fragments[index]),
        })
    return {
        'schema': 'hepta.hia.retained-word-rotation-inline-relation.v1',
        'word_predecessor': admission.pin(word), 'candidate': admission.pin(candidate),
        'original_rotation': admission.pin(parts[6]),
        'call_sites': records, 'call_site_count': 10, 'fresh_ssa_values': 60,
        'operations_per_expansion': 7, 'added_control_flow_blocks': 0,
        'unchanged_functions': {f'f{i}': admission.pin(body)
                                for i, body in enumerate(parts) if i != 4},
        'original_function_retained': True, 'whole_byte_inverse': True,
        'checked_operation_order_unchanged': True,
        'scalar_input_domain': 'exact u64 x exact u64; no 32-bit-value assumption',
        'instruction_relation': 'complete captured seven-operation alpha-renaming',
        'local_relation_precondition': 'verified programs and sufficient evaluator resources',
        'original_effect_declaration': ['read', 'write', 'trap'],
        'resource_operations_in_expanded_body': [],
        'existing_optimization_profile_used': False,
        'fuel_equivalence_claimed': False, 'call_depth_equivalence_claimed': False,
        'trace_equivalence_claimed': False, 'trap_source_location_equivalence_claimed': False,
        'algorithm_or_constants_changed': False, 'authentication_policy_changed': False,
        'backend_refinement_proved': False, 'whole_worker_release_qualified': False,
    }

def derive_candidate(original):
    return inline_rotate_calls(derive(original))

def verify_candidate_relation(original, candidate):
    word = derive(original)
    prior = verify_relation(original, word)
    inline = verify_inline_relation(word, candidate)
    return {
        'schema': 'hepta.hia.retained-launcher-word-inline-relation.v1',
        'profile': PROFILE, 'original': admission.pin(original),
        'derived': admission.pin(candidate), 'word_io_relation': prior,
        'rotation_inline_relation': inline,
        'sha256_algorithm_changed': False, 'authentication_policy_changed': False,
        'backend_refinement_proved': False, 'whole_worker_release_qualified': False,
    }
