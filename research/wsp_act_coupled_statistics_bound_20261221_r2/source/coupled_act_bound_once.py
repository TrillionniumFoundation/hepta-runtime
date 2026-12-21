"""One exact-integer interval evaluation of fixed saved ACT inputs; no model calls."""
from pathlib import Path
from fractions import Fraction
from math import isqrt, factorial
import argparse, hashlib, json, os, struct, time

EVENT = 'wsp4e1f-act-coupled-statistics-real-bound-20261221-r2'
SCALE = 1 << 149
ZDEN = 7 * SCALE * SCALE
HDEN = 2 * ZDEN
MDEN = HDEN * SCALE


def need(ok, why):
    if not ok:
        raise RuntimeError(why)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'),
                       allow_nan=False) + '\n').encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read_pin(path, pin, cap):
    p = Path(path)
    need(p.is_file() and not p.is_symlink() and p.stat().st_size <= cap, 'INPUT_FILE_CAP')
    raw = p.read_bytes()
    need(len(raw) == pin['bytes'] and sha(raw) == pin['sha256'], 'INPUT_PIN:' + p.name)
    return raw


def f32_units(raw, count):
    need(len(raw) == 4 * count, 'F32_WORD_COUNT')
    answer = []
    for (word,) in struct.iter_unpack('<I', raw):
        sign = -1 if word >> 31 else 1
        exponent = (word >> 23) & 255
        mantissa = word & ((1 << 23) - 1)
        need(exponent != 255, 'NONFINITE_STORED_WORD')
        units = mantissa if exponent == 0 else ((1 << 23) + mantissa) << (exponent - 1)
        answer.append(sign * units)
    return answer


def write_once(path, value, cap=2097152):
    raw = canonical(value)
    need(len(raw) <= cap, 'OUTPUT_FILE_CAP')
    with Path(path).open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    need(Path(path).read_bytes() == raw, 'OUTPUT_READBACK')
    return {'bytes': len(raw), 'sha256': sha(raw)}


def ratio(n, d):
    need(d > 0, 'POSITIVE_DENOMINATOR')
    v = Fraction(n, d)
    return {'numerator': str(v.numerator), 'denominator': str(v.denominator)}


def ceiling_div(n, d):
    return -((-n) // d)


def decimal_fixed(integer, digits=3):
    sign = '-' if integer < 0 else ''
    integer = abs(integer)
    return sign + str(integer // 10 ** digits) + '.' + str(integer % 10 ** digits).zfill(digits)


def evaluate(protocol, root, output):
    cpu, wall = time.process_time(), time.monotonic()
    need(protocol['event_key'] == EVENT and protocol['status'] == 'FROZEN_ROOT_RELEASED', 'EXECUTION_SCOPE')
    need(protocol['counts'] == {'rows': 72, 'hidden_units': 256, 'pooled_coordinates': 768,
         'editable_head_columns': 64, 'constant_dot_products': 14174208}, 'FIXED_COUNT_SCOPE')
    need(protocol['radius_denominator'] == 199 and protocol['gelu_relu_envelope'] == '[-1/2,0]', 'FIXED_BOUND_SCOPE')
    mp = protocol['input_manifest']
    manifest = json.loads(read_pin(root / mp['path'], mp, 1048576))
    rows = {item['name']: item for item in manifest['files']}
    needed = {'act0_weight.f32le', 'act0_bias.f32le', 'parent_act2.f32le',
              'base_act2.f32le', 'act2_bias.f32le', 'candidate_manifest.private.json'}
    needed |= {'%03d_act_input.bin' % i for i in range(72)}
    need(needed <= rows.keys(), 'EXACT_REQUIRED_DATA_MEMBERS')
    total = 0
    data = {}
    for name, pin in rows.items():
        rel = Path(pin['path'])
        need(not rel.is_absolute() and '..' not in rel.parts and rel.parts[0] == 'inputs', 'INPUT_RELATIVE_PATH')
        raw = read_pin(root / rel, pin, 1048576)
        total += len(raw)
        need(total <= 4194304, 'TOTAL_INPUT_CAP')
        if name in needed:
            data[name] = raw
    need(data['parent_act2.f32le'] == data['base_act2.f32le'], 'ACT_PARENT_EQUALS_FROZEN_BASE_WORDS')
    candidate = json.loads(data['candidate_manifest.private.json'])
    profile = candidate['action_training_profile']
    temperature = Fraction(str(profile['action_temperature_training_only']))
    need(temperature == Fraction('2688.9150390625'), 'ORIGINAL_FIXED_TEMPERATURE')
    # Proof of the weaker rational threshold; no logarithm approximation.
    x = Fraction(8, 5)
    exp_upper = sum((x ** j / factorial(j) for j in range(9)), Fraction(0))
    exp_upper += (x ** 9 / factorial(9)) / (1 - x / 10)
    need(exp_upper < 5, 'EXACT_EXP_TAYLOR_BOUND')
    threshold = x * temperature
    threshold_units = threshold * MDEN
    weight = f32_units(data['act0_weight.f32le'], 256 * 772)
    bias = f32_units(data['act0_bias.f32le'], 256)
    parent = f32_units(data['parent_act2.f32le'], 2 * 256)
    output_bias = f32_units(data['act2_bias.f32le'], 2)
    parent_norm_squared_units = sum(v * v for v in parent)
    need(parent_norm_squared_units > 0, 'NONZERO_PARENT')
    # The actual captured fixed k word is independently bound to all72 rows.
    # Do not replace device-observed semantics by ideal single-rounding 7/255.
    need(type(protocol.get('captured_k_word')) is int
         and protocol['captured_k_word'] == 1021370594, 'EXACT_CAPTURED_K_WORD')
    fixed_k_units = f32_units(struct.pack('<I', protocol['captured_k_word']), 1)[0]
    r = [parent[j] - parent[256 + j] for j in range(256)]
    results = []
    dot_products = 0
    progress_path = output / 'BOUND_PROGRESS.private.jsonl'
    with progress_path.open('xb') as progress:
        progress.flush()
        os.fsync(progress.fileno())
    for row_index in range(72):
        input_words = f32_units(data['%03d_act_input.bin' % row_index], 772)
        need(input_words[771] == fixed_k_units, 'FIXED_SEVEN_OPTION_K')
        # Captured probability statistics are deliberately unused.
        pooled = input_words[:768]
        upper_margin = (output_bias[0] - output_bias[1]) * HDEN
        first64_norm_squared = 0
        for j in range(256):
            offset = j * 772
            constant = sum(weight[offset + i] * pooled[i] for i in range(768))
            constant += weight[offset + 771] * fixed_k_units
            constant += bias[j] * SCALE
            dot_products += 769
            zlo = zhi = 7 * constant
            for k, lower_factor in ((768, 1), (769, 0), (770, 0)):
                coeff = weight[offset + k] * SCALE
                if coeff >= 0:
                    zlo += lower_factor * coeff
                    zhi += 7 * coeff
                else:
                    zlo += 7 * coeff
                    zhi += lower_factor * coeff
            need(zlo <= zhi, 'LINEAR_INTERVAL_ORDER')
            hlo = 2 * max(0, zlo) - ZDEN
            hhi = 2 * max(0, zhi)
            need(hlo <= hhi, 'GELU_INTERVAL_ORDER')
            upper_margin += r[j] * (hhi if r[j] >= 0 else hlo)
            if j < 64:
                first64_norm_squared += max(abs(hlo), abs(hhi)) ** 2
        # In common margin units, the edit term is sqrt(E)/199.
        e = 2 * parent_norm_squared_units * first64_norm_squared
        root_floor = isqrt(e)
        root_ceiling = root_floor + int(root_floor * root_floor != e)
        edit_upper_units = ceiling_div(root_ceiling, 199)
        need(edit_upper_units >= 0 and (199 * edit_upper_units) ** 2 >= e, 'OUTWARD_SQRT_UPPER')
        complete_upper = upper_margin + edit_upper_units
        gap = threshold_units - upper_margin
        excluded = gap > 0 and gap.numerator ** 2 * 199 ** 2 > e * gap.denominator ** 2
        conservative_slack = threshold_units - complete_upper
        need(not excluded or conservative_slack > 0, 'EXCLUSION_AND_OUTWARD_DISPLAY_AGREE')
        record = {'row_index': row_index,
            'parent_margin_interval_upper': ratio(upper_margin, MDEN),
            'edit_margin_upper': ratio(edit_upper_units, MDEN),
            'total_margin_upper': ratio(complete_upper, MDEN),
            'total_margin_upper_decimal_ceil_3': decimal_fixed(ceiling_div(1000 * complete_upper, MDEN)),
            'slack_to_lower_threshold': ratio(conservative_slack.numerator, conservative_slack.denominator * MDEN),
            'slack_decimal_floor_3': decimal_fixed((1000 * conservative_slack.numerator) // (conservative_slack.denominator * MDEN)),
            'real_effective_matrix_family_excluded': bool(excluded),
            'unconditional_FP32_factor_implementation_excluded': False,
            'exact_squared_comparison': {'positive_gap': gap > 0,
                'left': str(gap.numerator ** 2 * 199 ** 2),
                'right': str(e * gap.denominator ** 2)}}
        results.append(record)
        checkpoint = canonical({'event_key': EVENT, 'completed_rows': len(results),
            'completed_constant_products': dot_products, 'record': record,
            'later_unrecorded_work_is_unknown_not_zero': True})
        need(progress_path.stat().st_size + len(checkpoint) <= 2097152, 'PROGRESS_CAP')
        with progress_path.open('ab') as progress:
            progress.write(checkpoint)
            progress.flush()
            os.fsync(progress.fileno())
    need(len(results) == 72 and dot_products == 14174208, 'FINAL_FIXED_COUNTS')
    max_upper = max(Fraction(int(v['total_margin_upper']['numerator']), int(v['total_margin_upper']['denominator'])) for v in results)
    min_slack = min(Fraction(int(v['slack_to_lower_threshold']['numerator']), int(v['slack_to_lower_threshold']['denominator'])) for v in results)
    rows_pin = write_once(output / 'ROWS.private.json', {'event_key': EVENT, 'rows': results})
    result = {'event_key': EVENT, 'status': 'COMPLETE_FIXED_REAL_SEMANTIC_BOUND',
        'method_scope': 'Fixed captured pooled values; arbitrary seven-class probability statistics; real effective matrix ACT last-layer ball 1/199; not an unconditional GPU/F32 factor guarantee.',
        'excluded_rows': sum(v['real_effective_matrix_family_excluded'] for v in results),
        'unresolved_rows': sum(not v['real_effective_matrix_family_excluded'] for v in results),
        'planned_rows': 72, 'linear_intervals': 18432, 'constant_dot_products': dot_products,
        'hidden_enclosures': 18432, 'Cauchy_bounds': 72, 'squared_threshold_checks': 72,
        'exact_lower_threshold': ratio(threshold.numerator, threshold.denominator),
        'exp_8_over_5_rational_upper': ratio(exp_upper.numerator, exp_upper.denominator),
        'max_margin_upper': ratio(max_upper.numerator, max_upper.denominator),
        'max_margin_upper_decimal_ceil_3': decimal_fixed(ceiling_div(1000 * max_upper.numerator, max_upper.denominator)),
        'min_slack_to_lower_threshold': ratio(min_slack.numerator, min_slack.denominator),
        'min_slack_decimal_floor_3': decimal_fixed((1000 * min_slack.numerator) // min_slack.denominator),
        'parameter_writes': 0, 'model_forwards': 0, 'optimizer_calls': 0,
        'new_quality_scores': 0, 'new_device_reads': 0, 'unconditional_FP32_claim': False,
        'worker_CPU_through_result_construction': time.process_time() - cpu,
        'worker_wall_through_result_construction': time.monotonic() - wall,
        'nested_time_not_total_process_cost': True, 'rows_pin': rows_pin}
    write_once(output / 'RESULT.json', result)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--protocol', required=True)
    parser.add_argument('--sha256', required=True)
    args = parser.parse_args()
    path = Path(args.protocol).resolve()
    raw = path.read_bytes()
    need(len(raw) <= 65536 and sha(raw) == args.sha256, 'FROZEN_PROTOCOL_SHA')
    protocol = json.loads(raw)
    root = path.parent
    output = root / 'actual' / 'worker'
    output.mkdir(mode=0o700)
    write_once(output / 'STARTED.json', {'event_key': EVENT, 'state': 'FIXED_BOUND_STARTED',
        'model_forwards': 0, 'before_all_bound_evaluations': True})
    evaluate(protocol, root, output)


if __name__ == '__main__':
    main()
