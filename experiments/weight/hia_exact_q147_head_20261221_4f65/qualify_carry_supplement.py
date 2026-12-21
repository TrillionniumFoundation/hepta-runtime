"""One precommitted synthetic carry=1 frame; original host104 is never replayed."""
from pathlib import Path
import hashlib
import json
import os
import resource
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parent


def pin(path):
    raw = path.read_bytes()
    return {'path': str(path), 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def save(path, value, raw=False):
    data = value if raw else (json.dumps(value, sort_keys=True, separators=(',', ':'))+'\n').encode()
    with path.open('xb') as stream:
        stream.write(data); stream.flush(); os.fsync(stream.fileno())
    return pin(path)


def freeze():
    q = [0]*147; q[0] = 0x7f7fffff; q[49] = 0xff7fffff
    h = [0]*48+[0x3ff0000000000000]; h[0] = 0x3fe00000ffffffff
    inputs = {'name': 'u24_u53_low_addition_carry_one_both_signs', 'q': q,
        'rows': [{'hidden': h, 'terminal': [0, 0], 'legal': 63, 'safe': 63, 'group_id': 65537}]}
    source = ['qualify_carry_supplement.py', 'source/head_layout.py', 'source/head_wire.py',
              'source/head_reference.py', 'source/head_shadow.py', 'HOST_PREPARATION_PROTOCOL.json']
    protocol = {'execution_key': 'wsp4f65-exact-q147-head-carry-supplement-host-20261221-v1',
        'case': inputs, 'source_pins': [pin(ROOT/path) for path in source],
        'upstream_semantics_sha256': '981c47a22d40c41e456b6bba71c183882366b1afc274f1442d27bea0c2189691',
        'reason': 'Before any native call, add the previously unexercised low64 carry=1 product path; no altered old fixture or candidate search.',
        'budget': {'synthetic_fraction_frames': 1, 'synthetic_limb_frames': 1, 'synthetic_rows': 1,
                   'fraction_products': 147, 'shadow_u64_products': 294, 'carry_witness_u64_products': 2,
                   'native_or_model_or_compiler_calls': 0, 'CPU_hard_seconds': 5},
        'cpu': sorted(os.sched_getaffinity(0))[-1]}
    print(json.dumps(save(ROOT/'CARRY_SUPPLEMENT_PROTOCOL.json', protocol)))


def run():
    cpu, wall = time.process_time(), time.monotonic()
    raw = (ROOT/'CARRY_SUPPLEMENT_PROTOCOL.json').read_bytes(); protocol = json.loads(raw)
    protocol_sha = hashlib.sha256(raw).hexdigest()
    for row in protocol['source_pins']:
        if pin(Path(row['path'])) != row: raise ValueError('frozen supplement input')
    if protocol['cpu'] not in os.sched_getaffinity(0): raise ValueError('fixed CPU unavailable')
    out = ROOT/'host_carry_supplement_v1'; out.mkdir()
    save(out/'CLAIM.json', {'key': protocol['execution_key'], 'protocol_sha256': protocol_sha, 'retry': 0})
    os.sched_setaffinity(0, {protocol['cpu']}); os.nice(15)
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    sys.dont_write_bytecode = True; sys.path.insert(0, str(ROOT/'source'))
    import head_reference, head_shadow
    from head_wire import pack_frame
    reference_counts = head_reference.fresh_counts(); shadow_counts = head_shadow.fresh_counts()
    counts = {'reference_started': 0, 'reference_completed': 0, 'shadow_started': 0, 'shadow_completed': 0,
              'native_or_model_calls': 0, 'old_host_cases_replayed': 0}
    failure = None; record = None
    try:
        case = protocol['case']
        g, expected, size = pack_frame(case['q'], case['rows'], protocol['upstream_semantics_sha256'], protocol_sha, case['name'])
        initial = b'\xa5'*size
        for name, data in [('case104.input.bin', g), ('case104.expected.bin', expected), ('case104.initial.bin', initial)]:
            save(out/name, data, True)
        save(out/'REFERENCE_INTENT.json', {'maximum_frames': 1, 'maximum_products': 147})
        counts['reference_started'] = 1
        status, reference = head_reference.exact_reference(g, expected, initial, reference_counts)
        counts['reference_completed'] = 1
        save(out/'case104.reference.bin', reference, True)
        save(out/'SHADOW_INTENT.json', {'maximum_frames': 1, 'maximum_u64_products': 294})
        counts['shadow_started'] = 1
        shadow = head_shadow.shadow(g, expected, initial, shadow_counts)
        counts['shadow_completed'] = 1
        save(out/'case104.shadow.bin', shadow, True)
        m32, m64 = (1 << 24)-1, (1 << 52)+(1 << 32)-1
        p0 = m32*(m64 & ((1 << 32)-1)); p1 = m32*(m64 >> 32)
        low_sum = p0+((p1 & ((1 << 32)-1)) << 32)
        witness = {'m32': m32, 'm64': m64, 'p0': p0, 'p1': p1, 'low_sum': low_sum,
                   'carry': low_sum >> 64, 'two_nonzero_Q_forms_have_same_magnitude_and_opposite_sign': True,
                   'extra_direct_witness_u64_products': 2}
        save(out/'CARRY_WITNESS.json', witness)
        if status != 0 or reference != shadow or witness['carry'] != 1:
            raise AssertionError('fixed carry qualification')
        if int.from_bytes(reference[544:552], 'little') != 1:
            raise AssertionError('positive first learned action')
        record = {'ordinal': 104, 'name': case['name'], 'status': 0, 'valid_rows': 1,
            'input': pin(out/'case104.input.bin'), 'expected': pin(out/'case104.expected.bin'),
            'initial': pin(out/'case104.initial.bin'), 'reference': pin(out/'case104.reference.bin')}
        save(out/'CASE_COMPLETED.json', record)
    except BaseException:
        failure = traceback.format_exc()
    result = {'passed': failure is None, 'failure': failure, 'protocol_sha256': protocol_sha,
        'counts': counts, 'reference_counts': reference_counts, 'shadow_counts': shadow_counts,
        'completed_case': record, 'CPU_seconds': time.process_time()-cpu, 'wall_seconds': time.monotonic()-wall,
        'original_104_case_protocol_or_inputs_modified': False}
    save(out/'RESULT.json', result)
    print(json.dumps(result, sort_keys=True))
    return 0 if failure is None else 1


if __name__ == '__main__':
    if sys.flags.optimize or not sys.flags.isolated or not sys.flags.no_site or sys.argv[1:] not in (['--freeze'], ['--run']):
        raise RuntimeError('one isolated explicit mode')
    if sys.argv[1] == '--freeze': freeze()
    else: raise SystemExit(run())
