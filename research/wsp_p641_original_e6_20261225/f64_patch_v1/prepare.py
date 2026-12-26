"""Freeze the declared 18-case original-E6 P641 functional qualification.

Preparation uses Python byte operations only. It does not invoke HIA, fit a
candidate, evaluate quality, sample a world or read scientific test outcomes.
"""
from pathlib import Path
import ast
import json
import os
import struct
import sys
import p641

HERE = Path(__file__).resolve().parent
BASE = Path('/workspace/scratch/4ee13ef21c5c/ci/research/wsp_root_policy_edit_20261222_a467/confirmation_models/e6.json.gz')
HEPTA = HERE.parent / 'hepta_efc2597'
WORKER = HERE.parent / 'runtime_candidate/workers/weight'


def main():
    os.umask(0o077)
    root = HERE / 'prepared'
    root.mkdir(mode=0o700, exist_ok=False)
    original = BASE.read_bytes()
    assert p641.pin(original) == p641.BASE_CHECKPOINT
    old = p641.network_bytes(p641.decode(original))
    candidate = bytearray(old)
    for i, index in enumerate(p641.ALLOWED):
        value = struct.unpack_from('<d', old, index * 8)[0]
        delta = (-1. if i % 2 else 1.) * (1 + i % 17) / 100000.
        struct.pack_into('<d', candidate, index * 8, value + delta)
    candidate = bytes(candidate)
    forward = p641.patch(old, candidate)
    assert len(p641.records(old, candidate)) == 147
    radius = '708199901541993/1125899906842624'
    p641.materialize(original, candidate, radius)
    non_f32 = sum(struct.unpack('<f', struct.pack('<f', struct.unpack_from('<d', candidate, i*8)[0]))[0]
                  != struct.unpack_from('<d', candidate, i*8)[0] for i in p641.ALLOWED)
    assert non_f32 > 0
    fixtures = []
    def add(name, patch, payload, status, expected=None):
        value, observed = p641.reference(patch, payload)
        assert value == status and observed == (payload if expected is None else expected)
        fixtures.append((name, patch, payload, status, observed))
    def word(index, before, after):
        return struct.pack('<4sIIIQQ', b'P641', 1, p641.WORD_COUNT, index, before, after)
    def bits(payload, index):
        return struct.unpack_from('<Q', payload, index * 8)[0]
    add('actual_original_all147', forward, old, 0, candidate)
    add('actual_original_zero_record', p641.patch(old, old), old, 0)
    signed = bytearray(old);struct.pack_into('<Q', signed, 4128*8, 0);negative = bytearray(signed);struct.pack_into('<Q', negative, 4128*8, 1<<63)
    add('signed_zero_fixture', word(4128, 0, 1<<63), bytes(signed), 0, bytes(negative))
    add('wrong_magic', b'X641'+forward[4:], old, 10)
    wrong = bytearray(forward);struct.pack_into('<I', wrong, 8, p641.WORD_COUNT-1)
    add('wrong_word_count', bytes(wrong), old, 10)
    wrong = bytearray(forward);struct.pack_into('<I', wrong, 4, 148);wrong.extend(forward[12:32])
    add('too_many_records', bytes(wrong), old, 10)
    add('short_header', forward[:11], old, 10)
    add('short_payload', forward, old[:-1], 10)
    add('trailing_patch_byte', forward+b'\0', old, 10)
    for name,index in [('protected_encoder',0),('protected_belief_weight',4272),('protected_belief_bias',4323)]:
        add(name, word(index,bits(old,index),bits(old,index)), old, 12)
    first, second = forward[12:32], forward[32:52]
    prefix = struct.pack('<4sII', b'P641', 2, p641.WORD_COUNT)
    add('duplicate_index', prefix+first+first, old, 12)
    add('descending_index', prefix+second+first, old, 12)
    add('stale_before_bits', word(4128,bits(old,4128)^1,bits(candidate,4128)), old, 13)
    add('new_infinity', word(4128,bits(old,4128),p641.EXPONENT), old, 11)
    nan_old = bytearray(old);struct.pack_into('<Q',nan_old,0,0x7ff8000000000001)
    add('nonfinite_protected_input', p641.patch(old,old), bytes(nan_old), 11)
    bad_second = word(4129,bits(old,4129),0x7ff8000000000001)[12:]
    add('valid_prefix_then_nan_atomicity', prefix+first+bad_second, old, 11)
    assert len(fixtures) == 18
    cases, descriptions = [], []
    for name, patch, payload, status, expected in fixtures:
        cases.append({'function':p641.FUNCTION,'arguments':[{'bytes_hex':patch.hex()},{'bytes_hex':payload.hex()}],
                      'expected':{'status':'returned','values':[status], 'buffers':[
                          {'argument':0,'kind':'readbuf','byte_length':len(patch),'sha256':p641.pin(patch)['sha256']},
                          {'argument':1,'kind':'mutbuf','byte_length':len(expected),'sha256':p641.pin(expected)['sha256']}]}})
        descriptions.append({'name':name,'expected_code':status,'patch':p641.pin(patch),'input':p641.pin(payload),'output':p641.pin(expected)})
    workload={'schema':'hepta.hia.agent.workload.v2','foreign_buffer_exports':[{'function':p641.FUNCTION,'max_buffer_bytes':p641.ABI_LIMIT}],
              'cases':cases,'warmup_iterations':0,'repetitions':1}
    for name, data in [('BEFORE.private.json.gz',original),('BEFORE.f64le',old),('FIXED_STAGE.f64le',candidate),('WORKLOAD.json',p641.canonical(workload))]:
        (root/name).write_bytes(data)
    for path in HERE.glob('*.py'):
        ast.parse(path.read_bytes())
    def desc(path):return {'path':str(path),**p641.pin(path.read_bytes())}
    source_files={p.name:desc(p) for p in sorted(HERE.glob('*.py'))}
    source_files['patch_head147_f64.hia']=desc(HERE/'patch_head147_f64.hia')
    worker_files={p.name:desc(p) for p in sorted((WORKER/'weight_runtime').glob('*.py'))}
    protocol={'schema':'hepta.original-e6-head147-native-functional-qualification.v1','before':desc(root/'BEFORE.private.json.gz'),
              'before_network':desc(root/'BEFORE.f64le'),'stage_network':desc(root/'FIXED_STAGE.f64le'),
              'workload':desc(root/'WORKLOAD.json'),'cases':descriptions,'sources':source_files,'worker_files':worker_files,
              'hepta_source':str(HEPTA),'hepta_identity':desc(HEPTA/'SOURCE_IDENTITY.json'),
              'worker_source':str(WORKER),'kernel_source':desc(HERE/'patch_head147_f64.hia'),
              'radius':radius,'output':str(HERE/'run_q1'),'wall_seconds':240,
              'max_Core_calls':36,'max_admission_native_calls':36,'max_owned_native_calls':2,'max_total_native_calls':38,
              'all147_fixed_nonzero_edits':True,'stage_words_not_representable_as_f32':non_f32,
              'quality_evaluation':False,'candidate_fit':False,'original_Actor_calls':0,'new_test_worlds':0,
              'production_adoption':False,'on_unknown':'preserve original key/owner/lease, inspect only; never replay',
              'original_runtime_f32_modules_changed':False,'scope':'actual original-E6 F64 parameter words and whole-gzip functional restoration; quality remains separate'}
    (root/'PROTOCOL.json').write_bytes(p641.canonical(protocol))
    print(json.dumps({'prepared':True,'protocol':desc(root/'PROTOCOL.json'),'workload_bytes':len(p641.canonical(workload)),
                      'non_f32_stage_words':non_f32,'Core_calls':0,'native_calls':0},sort_keys=True))


if __name__=='__main__':main()
