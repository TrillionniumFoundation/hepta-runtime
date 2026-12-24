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
