"""SOURCE ONLY: two preselected exact F32 dot products; no model or search."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import struct
import sys
import time


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def parse(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate JSON field')
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs, parse_float=str)


def put(path, raw):
    with path.open('xb') as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    if path.read_bytes() != raw:
        raise ValueError('saved byte readback')


def jb(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + '\n').encode()


def f32_grid149(raw, expected):
    if len(raw) != 4 * expected:
        raise ValueError('F32 word count')
    out = []
    for (word,) in struct.iter_unpack('<I', raw):
        exponent = (word >> 23) & 255
        fraction = word & 0x7fffff
        if exponent == 255:
            raise ValueError('nonfinite F32 word')
        magnitude = fraction if exponent == 0 else ((1 << 23) | fraction) << (exponent - 1)
        integer = -magnitude if word >> 31 else magnitude
        if abs(integer).bit_length() > 277:
            raise ValueError('F32 grid capacity')
        out.append(integer)
    return out


def factor_bytes(adapter, name, shape):
    header_length = struct.unpack_from('<Q', adapter)[0]
    if not 0 < header_length <= 65536 or header_length + 8 >= len(adapter):
        raise ValueError('safetensors header')
    header = parse(adapter[8:8 + header_length])
    info = header[name]
    if info['dtype'] != 'F32' or info['shape'] != shape:
        raise ValueError('factor shape/dtype')
    lo, hi = info['data_offsets']
    if not (type(lo) is int and type(hi) is int and 0 <= lo < hi <= len(adapter) - 8 - header_length):
        raise ValueError('factor extent')
    return adapter[8 + header_length + lo:8 + header_length + hi]


def main():
    program_cpu_start = time.process_time_ns()
    program_wall_start = time.monotonic_ns()
    parser = argparse.ArgumentParser()
    parser.add_argument('--protocol', required=True)
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    protocol_path = Path(args.protocol).resolve()
    protocol_raw = protocol_path.read_bytes()
    protocol = parse(protocol_raw)
    root = protocol_path.parent
    if sha(Path(__file__).read_bytes()) != protocol['worker_sha256']:
        raise ValueError('worker source identity')
    if protocol['key'] != 'wsp601614-pocket4-first-act-guard-two-exact-dots-20261221-v1':
        raise ValueError('fixed diagnostic identity')
    if protocol['selection'] != {'capture_ordinal': 32, 'protection_ordinal': 0, 'marker_index': 0, 'A_rows': [0, 1], 'input_width': 768}:
        raise ValueError('predeclared fixed selection')
    out = Path(args.output).resolve()
    if str(out) != protocol['output_directory'] or out.exists():
        raise ValueError('fresh output directory')
    data = {}
    for role, record in protocol['inputs'].items():
        path = root / record['relative_path']
        if not path.resolve().is_relative_to(root) or path.is_symlink():
            raise ValueError('private input path')
        raw = path.read_bytes()
        if len(raw) != record['bytes'] or len(raw) > 262144 or sha(raw) != record['sha256']:
            raise ValueError('input byte pin: ' + role)
        data[role] = raw
    rank = parse(data['prior_factor_rank'])
    if rank['status'] != 'PASSED' or rank['parent_sha256'] != sha(data['parent_adapter']) or rank['child_sha256'] != sha(data['current_adapter']):
        raise ValueError('prior rank complete input identity')
    for field, expected in [('B_parent', 2), ('B_current', 2), ('B_parent_current_join', 4)]:
        if rank['scorer.1'][field]['rank'] != expected:
            raise ValueError('prior rank premise')
    parent_manifest = parse(data['parent_manifest'])
    current_manifest = parse(data['current_manifest'])
    for value, role, candidate in [(parent_manifest, 'parent_adapter', protocol['parent_candidate_id']), (current_manifest, 'current_adapter', protocol['current_candidate_id'])]:
        if value['base_id'] != protocol['base_id'] or value['adapter_sha256'] != sha(data[role]) or value['candidate_id'] != candidate or value['pretrained_base_unchanged'] is not True:
            raise ValueError('candidate/base/frozen-pretrained identity')
        if value['profile']['targets'] != {'scorer.1': {'rank': 2, 'rows': [0, 1, 2, 3]}, 'scorer.3': {'rank': 1, 'rows': [0]}} or value['profile']['organ_adapter'] != 'FROZEN_IDENTITY':
            raise ValueError('upstream non-edit profile')
    receipt = parse(data['guard_receipt'])
    started = parse(data['capture_started'])['binding']
    manifest = parse(data['capture_manifest'])
    records = {r['name']: r for r in manifest['records']}
    if len(records) != 937 or manifest['status'] != 'CAPTURE_COMPLETE_NOT_REPAIR':
        raise ValueError('capture manifest')
    for name, role in [('STARTED.json', 'capture_started'), ('032_receipt.json', 'guard_receipt'), ('032_scorer1_input.bin', 'guard_full_tap')]:
        if records[name]['sha256'] != sha(data[role]) or records[name]['bytes'] != len(data[role]):
            raise ValueError('capture member binding')
    if receipt['index'] != 32 or receipt['kind'] != 'ACT' or receipt['forward_mode'] != 'EVAL_NO_GRAD':
        raise ValueError('first ACT protection row')
    if any(receipt[k] != started['ordered_rows'][32][k] for k in ('kind', 'row_id', 'input_id')):
        raise ValueError('original row order')
    if started['adapter_sha256'] != sha(data['current_adapter']) or started['base_id'] != protocol['base_id']:
        raise ValueError('capture current/base identity')
    head = parse(data['head_manifest'])
    if head['base_id'] != protocol['base_id'] or head['parent_adapter_sha256'] != sha(data['parent_adapter']) or head['latest_adapter_sha256'] != sha(data['current_adapter']) or head['latest_factor_words'] != started['factor_words']:
        raise ValueError('same-base/factor head snapshot identity')
    tensor = receipt['tensors']['scorer1_input']
    if tensor['shape'] != [1, 7, 768] or tensor['dtype'] != 'torch.float32' or tensor['byte_order'] != 'little' or tensor['sha256'] != sha(data['guard_full_tap']) or tensor['bytes'] != 21504:
        raise ValueError('complete tap profile')
    kraw = data['guard_full_tap'][:3072]
    araw = factor_bytes(data['parent_adapter'], 'model.scorer.1.A', [2, 768])
    if sha(kraw) != protocol['fixed_marker_sha256'] or sha(araw) != protocol['parent_A_sha256']:
        raise ValueError('fixed marker/parent factor byte slice')
    # These are the first numerical operations in this diagnostic.
    k = f32_grid149(kraw, 768)
    a = f32_grid149(araw, 1536)
    counters = {'f32_words_decoded': 2304, 'exact_dot_products': 0, 'integer_products': 0, 'integer_additions': 0, 'max_product_bits': 0, 'max_accumulator_bits': 0}
    out.mkdir(mode=0o700)
    begin_cpu = time.process_time_ns()
    begin_wall = time.monotonic_ns()
    sums = []
    status = 'FAILED'
    error = None
    try:
        with (out / 'TERMS.bin').open('xb') as terms:
            os.fchmod(terms.fileno(), 0o600)
            for row in (0, 1):
                total = 0
                for column in range(768):
                    product = a[row * 768 + column] * k[column]
                    counters['integer_products'] += 1
                    pb = abs(product).bit_length()
                    if pb > 554:
                        raise ValueError('product capacity')
                    total += product
                    counters['integer_additions'] += 1
                    tb = abs(total).bit_length()
                    if tb > 564:
                        raise ValueError('accumulator capacity')
                    counters['max_product_bits'] = max(counters['max_product_bits'], pb)
                    counters['max_accumulator_bits'] = max(counters['max_accumulator_bits'], tb)
                    terms.write(struct.pack('<BB6x', row, int(product < 0)) + abs(product).to_bytes(72, 'little'))
                sums.append(total)
                counters['exact_dot_products'] += 1
            terms.flush()
            os.fsync(terms.fileno())
        if counters['exact_dot_products'] != 2 or counters['integer_products'] != 1536 or counters['integer_additions'] != 1536:
            raise ValueError('fixed operation counts')
        for role, record in protocol['inputs'].items():
            if (root / record['relative_path']).read_bytes() != data[role]:
                raise ValueError('input changed after arithmetic')
        status = 'COMPLETED_TWO_FIXED_DOTS'
    except Exception as exc:
        error = {'type': type(exc).__name__, 'message': str(exc)}
    result = {'schema': 'pocket4.first-act-fixed-guard.exact-dots.v1', 'key': protocol['key'], 'status': status, 'error': error,
              'protocol_sha256': sha(protocol_raw), 'input_pins': protocol['inputs'], 'selection': protocol['selection'],
              'integer_grid': '2^-149 per F32; each dot integer times 2^-298',
              'dot_integer_numerators': [str(x) for x in sums], 'dot_denominator_power_of_two': 298,
              'counts': counters, 'fixed_B_cannot_match_parent_selected_four_channel_real_update_on_this_k': status == 'COMPLETED_TWO_FIXED_DOTS' and any(x != 0 for x in sums),
              'prior_rank_recomputed': False, 'new_model_forward': 0, 'new_moments': 0, 'new_fit': 0, 'new_candidates': 0,
              'scope': 'Exact real LoRA contribution on one saved ACT40 input; not rounded runtime/GELU/ACT or approximate ALTER infeasibility.',
              'cpu_ns_scientific_loop_and_retention': time.process_time_ns() - begin_cpu, 'wall_ns_scientific_loop_and_retention': time.monotonic_ns() - begin_wall,
              'cpu_ns_worker_before_result': time.process_time_ns() - program_cpu_start, 'wall_ns_worker_before_result': time.monotonic_ns() - program_wall_start}
    put(out / 'RESULT.json', jb(result))
    print(json.dumps({'status': status, 'fixed_sample_has_nonzero_parent_A_response': any(x != 0 for x in sums) if status == 'COMPLETED_TWO_FIXED_DOTS' else None, 'counts': counters}))
    return 0 if status == 'COMPLETED_TWO_FIXED_DOTS' else 1


if __name__ == '__main__':
    sys.exit(main())
