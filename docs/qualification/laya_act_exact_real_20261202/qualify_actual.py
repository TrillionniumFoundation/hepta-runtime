#!/usr/bin/env python3
"""Qualify one actual native ACT proof against retained exact results.

This is retrospective. The reference files are comparison targets, never inputs
to the native verifier. No Python proof/model is executed by this harness.
"""
import argparse
import copy
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import resource
import struct
import subprocess
import time


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=False).encode()


def put(path, raw):
    with path.open('xb') as stream:
        stream.write(raw)


def exact(value):
    return (Fraction(int(value['coefficient_hex'], 16),
                     int(value['denominator_hex'], 16))
            * Fraction(2) ** value['exponent'])


def reference(value):
    return Fraction(int(value['numerator']), int(value['denominator']))


def invoke(binary, raw, out, label):
    # Construction and serialization of the request are outside this timer.
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.perf_counter()
    process = subprocess.run([str(binary)], input=raw, capture_output=True,
                             timeout=30)
    elapsed = time.perf_counter() - started
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    put(out / (label + '.stdout.json'), process.stdout)
    put(out / (label + '.stderr'), process.stderr)
    row = {'label': label, 'exit_code': process.returncode,
           'child_CPU_seconds': (after.ru_utime + after.ru_stime
                                 - before.ru_utime - before.ru_stime),
           'wall_seconds': elapsed, 'request_sha256': sha(raw),
           'response_sha256': sha(process.stdout)}
    assert not process.stderr
    return json.loads(process.stdout), row


def mutate_tensor(pinned, name, offset, replacement):
    raw = bytearray.fromhex(pinned['bytes_hex'])
    length = struct.unpack('<Q', raw[:8])[0]
    header = json.loads(raw[8:8+length])
    begin, end = header[name]['data_offsets']
    assert 0 <= offset and offset + len(replacement) <= end - begin
    at = 8 + length + begin + offset
    raw[at:at+len(replacement)] = replacement
    pinned.update(sha256=sha(raw), bytes_hex=raw.hex())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', required=True)
    ap.add_argument('--binary', required=True)
    ap.add_argument('--protocol', required=True)
    args = ap.parse_args()
    root, binary = Path(args.root), Path(args.binary)
    protocol_raw = Path(args.protocol).read_bytes()
    protocol = json.loads(protocol_raw)
    assert protocol['scope'] == 'RETROSPECTIVE_EXACT_REAL_NATIVE_QUALIFICATION_ON_42_RETAINED_ROWS'
    for name, pin in protocol['input_files'].items():
        assert sha((root / name).read_bytes()) == pin, name
    assert sha(binary.read_bytes()) == protocol['binary_sha256']
    assert sha(Path(__file__).read_bytes()) == protocol['harness_sha256']
    out = root / 'actual_v1'
    out.mkdir(exist_ok=False)
    raw = (root / 'ACT.request.private.json').read_bytes()
    req = json.loads(raw)
    result, actual_cost = invoke(binary, raw, out, 'actual_42')
    costs = [actual_cost]
    assert actual_cost['exit_code'] == 0
    assert result['outcome'] == 'PROVED_BOTH_DECLARED_REAL_BALLS'
    assert result['original_ball_all_rows_proved'] is True
    assert result['current_ball_all_rows_proved'] is True
    assert result['request_sha256'] == sha(raw)
    assert result['named_source_binding_sha256'] == protocol['source_binding_sha256']
    assert result['named_source_binding_is_complete_execution_closure'] is False
    body = dict(result)
    payload_sha = body.pop('complete_result_payload_sha256')
    assert sha(encode(body)) == payload_sha
    old = json.loads((root / 'REFERENCE_BASE.private.json').read_text())
    current = json.loads((root / 'REFERENCE_CURRENT.private.json').read_text())
    comparisons = 0
    for got, target, src in [
        ('base_norm_squared', 'base_norm_squared', old),
        ('base_norm_upper', 'base_norm_upper', old),
        ('original_radius_upper', 'radius_upper', old),
        ('sqrt2_upper', 'sqrt2_upper', old),
        ('current_ba_squared_norm_exact', 'current_ba_squared_norm_exact', current),
        ('current_ba_norm_upper', 'current_ba_norm_strict_upper', current),
        ('current_total_radius_about_zero_upper', 'conservative_total_radius_about_zero_act_base', current),
        ('minimum_original_remaining_margin_lower', 'minimum_remaining_margin_lower', old),
        ('minimum_current_remaining_margin_lower', 'minimum_remaining_margin_lower', current),
        ('minimum_required_to_original_radius_ratio_lower', 'minimum_required_to_permitted_radius_ratio_lower', old),
        ('minimum_required_to_current_total_radius_ratio_lower', 'minimum_required_to_conservative_total_radius_ratio_lower', current),
    ]:
        assert exact(result[got]) == reference(src[target]), got
        comparisons += 1
    assert len(result['rows']) == len(old['rows']) == len(current['rows']) == 42
    assert result['identities']['ordered_feature_sha256'] == [p['sha256'] for p in req['features']]
    for got, parent, extended in zip(result['rows'], old['rows'], current['rows']):
        assert got['row'] == parent['row'] == extended['row']
        assert got['feature_sha256'] == parent['feature_sha256']
        assert got['editable_hidden_norm_integer_cap'] == parent['editable_hidden_norm_integer_cap']
        assert got['original_ball_excludes_escalation'] is True
        assert got['current_ball_excludes_escalation'] is True
        for a, b, src in [
            ('parent_margin_lower', 'parent_margin_lower', parent),
            ('maximum_original_ball_margin_drop_upper', 'maximum_original_ball_margin_drop_upper', parent),
            ('remaining_original_margin_lower', 'remaining_margin_lower', parent),
            ('remaining_current_margin_lower', 'remaining_margin_lower', extended),
            ('required_effective_radius_lower', 'required_effective_radius_lower', parent),
            ('required_to_original_radius_ratio_lower', 'required_to_permitted_radius_ratio_lower', parent),
            ('required_to_current_total_radius_ratio_lower', 'required_to_conservative_total_radius_ratio_lower', extended),
        ]:
            assert exact(got[a]) == reference(src[b]), (got['row'], a)
            comparisons += 1
    assert comparisons == 305
    expected_work = {'retained_rows':42, 'exact_hidden_interval_rows':42*256,
        'fixed_affine_products':42*256*769, 'confidence_interval_products':42*256*3*2,
        'real_GELU_evaluations':0, 'model_backbone_forwards':0, 'head_float_forwards':0,
        'gradients':0, 'optimizer_steps':0, 'exact_policy_DP':0, 'candidate_edits':0}
    assert result['work'] == expected_work
    controls = []
    for label, reason in protocol['negative_controls']:
        changed = copy.deepcopy(req)
        if label == 'injected_caller_norm':
            changed['base_norm_upper'] = {'numerator':1, 'denominator':1000}
        elif label == 'feature_sha_mismatch':
            changed['features'][0]['sha256'] = '0'*64
        elif label == 'false_k7_mask':
            mutate_tensor(changed['features'][0], 'marker_mask', 0, b'\x00')
        elif label == 'wrong_k_count':
            mutate_tensor(changed['features'][0], 'act_input', 771*4, b'\x00'*4)
        elif label == 'nonfinite_head':
            mutate_tensor(changed['head'], 'act_head.0.weight', 0, b'\x00\x7c')
        elif label == 'unreviewed_source':
            changed['resident_source']['sha256'] = '0'*64
        else:
            raise AssertionError(label)
        response, cost = invoke(binary, encode(changed), out, label)
        costs.append(cost)
        assert cost['exit_code'] == 2
        assert response['outcome'] == 'REJECTED' and reason in response['error']
        assert response['source_modified'] is False and response['production_eligible'] is False
        controls.append({'label':label, 'rejected':True, 'error':response['error']})
    summary = {'schema':'hepta.laya.act.native-qualification.v1', 'status':'PASS',
        'protocol_sha256':sha(protocol_raw), 'binary_sha256':protocol['binary_sha256'],
        'source_binding_sha256':protocol['source_binding_sha256'],
        'request_sha256':sha(raw), 'actual_response_sha256':actual_cost['response_sha256'],
        'all_exact_fraction_comparisons_passed':comparisons,
        'all_hidden_integer_caps_equal':42, 'retained_rows':42, 'new_holdout_rows':0,
        'new_actual_native_proof_calls':1, 'negative_admission_controls':controls,
        'costs':costs, 'actual_proof_work':result['work'],
        'no_f32_or_full_backbone_certificate':True, 'full_runtime_built':False,
        'production_eligible':False}
    for key in ['minimum_original_remaining_margin_lower',
                'minimum_current_remaining_margin_lower',
                'minimum_required_to_original_radius_ratio_lower',
                'minimum_required_to_current_total_radius_ratio_lower']:
        summary[key] = result[key]
    put(out/'RESULTS.json', json.dumps(summary,indent=2,sort_keys=True).encode()+b'\n')
    print(json.dumps(summary), flush=True)


if __name__ == '__main__':
    main()
