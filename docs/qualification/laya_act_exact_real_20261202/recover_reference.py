#!/usr/bin/env python3
"""Rebuild exact references from original bytes after local result-file loss.

This is a new measured reference computation, not restoration of old result
files. There is no model import, erf/GELU evaluation, float head forward, or edit.
Python integers, Fraction, struct and isqrt are independent of the Rust kernel.
"""
import argparse
from fractions import Fraction as F
import hashlib
import json
import math
from pathlib import Path
import resource
import struct
import time
import zipfile


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def put(path, value):
    with path.open('x') as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write('\n')


def packed(x):
    return {'numerator':str(x.numerator), 'denominator':str(x.denominator)}


def exact(v):
    return F(*v.as_integer_ratio())


def tensor(raw, name):
    length = int.from_bytes(raw[:8], 'little')
    d = json.loads(raw[8:8+length])[name]
    a,b = d['data_offsets']
    fmt = {'F16':'e','F32':'f','BOOL':'B'}[d['dtype']]
    count = math.prod(d['shape'])
    values = struct.unpack('<'+str(count)+fmt, raw[8+length+a:8+length+b])
    assert all(math.isfinite(v) for v in values)
    return d['shape'], values


def fixed(v, power):
    n,d = v.as_integer_ratio()
    n *= 1 << power
    q,r = divmod(n,d)
    assert r == 0
    return q


def norm_cap(squared, grid):
    target = squared.numerator * grid * grid
    low = math.isqrt(target // squared.denominator)
    if low*low*squared.denominator < target:
        low += 1
    assert low*low*squared.denominator >= target
    assert low == 0 or (low-1)*(low-1)*squared.denominator < target
    return F(low, grid)


def pin_bytes(path, expected):
    raw = path.read_bytes()
    assert sha(raw) == expected, str(path)
    return raw


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', required=True)
    ap.add_argument('--plan', required=True)
    args = ap.parse_args()
    root = Path(args.root)
    plan_raw = Path(args.plan).read_bytes()
    plan = json.loads(plan_raw)
    assert sha(Path(__file__).read_bytes()) == plan['reference_source_sha256']
    archive = pin_bytes(root/'FEATURES_42.original.zip', plan['feature_archive_sha256'])
    inputs = root/'recovered_inputs_v1'
    inputs.mkdir(exist_ok=False)
    with zipfile.ZipFile(root/'FEATURES_42.original.zip') as z:
        members = json.loads(z.read('MEMBER_SHA256.json'))
        assert len(members) == 42 and set(z.namelist()) == set(members)|{'MEMBER_SHA256.json'}
        features = []
        for i in range(1,43):
            name = f'FEATURE_{i:03}.safetensors'
            raw = z.read(name)
            assert len(raw) == members[name]['bytes'] and sha(raw) == members[name]['sha256']
            (inputs/name).write_bytes(raw)
            features.append(raw)
    source = Path(plan['immutable_admission_input_root'])
    head = pin_bytes(source/'actual_act_head.safetensors', plan['head_sha256'])
    adapter = pin_bytes(source/'current_adapter.safetensors', plan['adapter_sha256'])
    parent = pin_bytes(source/'parent_adapter.safetensors', plan['parent_adapter_sha256'])
    before = resource.getrusage(resource.RUSAGE_SELF)
    started = time.perf_counter()
    w1shape,w1 = tensor(head,'act_head.0.weight')
    b1shape,b1 = tensor(head,'act_head.0.bias')
    w2shape,w2 = tensor(head,'act_head.2.weight')
    b2shape,b2 = tensor(head,'act_head.2.bias')
    assert (w1shape,b1shape,w2shape,b2shape) == ([256,772],[256],[2,256],[2])
    ashape,a = tensor(adapter,'model.act_head.2.A')
    bshape,b = tensor(adapter,'model.act_head.2.B')
    assert (ashape,bshape) == ([1,64],[2,1])
    x = []
    for raw in features:
        shape, row = tensor(raw,'act_input')
        maskshape,mask = tensor(raw,'marker_mask')
        assert shape == [1,772] and maskshape == [1,7] and mask == (1,)*7
        assert row[771] == struct.unpack('<f',bytes.fromhex('e1e0e03c'))[0]
        assert all(0 <= row[j] <= 1 for j in range(768,771))
        x.append(row)
    base_squared = sum((exact(v)**2 for v in w2),F(0))
    current_squared = sum((exact(v)**2 for v in a),F(0))*sum((exact(v)**2 for v in b),F(0))
    base_upper = norm_cap(base_squared,1000)
    current_upper = norm_cap(current_squared,1000000)
    original_radius = base_upper/200
    current_radius = current_upper+(base_upper+current_upper)/200
    sqrt2 = F(99,70)
    assert sqrt2**2 > 2
    power = max(v.as_integer_ratio()[1].bit_length()-1
                for row in x for j,v in enumerate(row) if j not in (768,769,770))
    scale = max(24+power,34)
    w = [[fixed(v,24) for v in w1[j*772:(j+1)*772]] for j in range(256)]
    bias = [fixed(v,24) for v in b1]
    coefficient = [exact(w2[j])-exact(w2[256+j]) for j in range(256)]
    offset = exact(b2[0])-exact(b2[1])
    rows,extended = [],[]
    for row_index, values in enumerate(x):
        xx = [fixed(v,power) for j,v in enumerate(values) if j not in (768,769,770)]
        lower,upper = [],[]
        for weights,intercept in zip(w,bias):
            ww = weights[:768]+weights[771:772]
            zfixed = sum(v*t for v,t in zip(xx,ww)) + (intercept << power)
            conf_low = sum(v*(-1 if v>=0 else 1025) for v in weights[768:771])
            conf_high = sum(v*(1025 if v>=0 else -1) for v in weights[768:771])
            lo = (zfixed << (scale-24-power)) + (conf_low << (scale-34))
            hi = (zfixed << (scale-24-power)) + (conf_high << (scale-34))
            assert lo <= hi
            lower.append(max(lo,0)-(1 << (scale-1)))
            upper.append(max(hi,0))
        margin = offset + sum((c*F(lower[j] if c>=0 else upper[j],1<<scale)
                               for j,c in enumerate(coefficient)),F(0))
        norm_sq = sum(max(abs(lower[j]),abs(upper[j]))**2 for j in range(64))
        hidden_cap = norm_cap(F(norm_sq,1 << (2*scale)),1).numerator
        sensitivity = sqrt2*hidden_cap
        original_drop = sensitivity*original_radius
        original_remaining = margin-original_drop
        current_remaining = margin-sensitivity*current_radius
        assert original_remaining > 0 and current_remaining > 0
        rows.append({'row':row_index+1,'feature_sha256':sha(features[row_index]),
            'parent_margin_lower':packed(margin),'editable_hidden_norm_integer_cap':hidden_cap,
            'maximum_original_ball_margin_drop_upper':packed(original_drop),
            'remaining_margin_lower':packed(original_remaining),
            'required_effective_radius_lower':packed(margin/sensitivity),
            'required_to_permitted_radius_ratio_lower':packed(margin/original_drop)})
        extended.append({'row':row_index+1,'remaining_margin_lower':packed(current_remaining),
            'required_to_conservative_total_radius_ratio_lower':packed(margin/(sensitivity*current_radius))})
    unpack = lambda d:F(int(d['numerator']),int(d['denominator']))
    base = {'schema':'hepta.laya.act.recovery-python-reference.v1',
        'reference_role':'NEW_EXACT_RECOMPUTATION_AFTER_OLD_RESULT_FILE_LOSS',
        'plan_sha256':sha(plan_raw),'source_sha256':sha(Path(__file__).read_bytes()),
        'old_result_sha256_not_recreated':'3b76a726402ec3bdd0e3205425180049e7d6c29700fb7335288a857d5b5585ca',
        'base_norm_squared':packed(base_squared),'base_norm_upper':packed(base_upper),
        'radius_upper':packed(original_radius),'sqrt2_upper':packed(sqrt2),'rows':rows,
        'minimum_remaining_margin_lower':packed(min(unpack(r['remaining_margin_lower']) for r in rows)),
        'minimum_required_to_permitted_radius_ratio_lower':packed(min(unpack(r['required_to_permitted_radius_ratio_lower']) for r in rows))}
    current = {'schema':'hepta.laya.act.recovery-python-current-reference.v1',
        'reference_role':'NEW_EXACT_RECOMPUTATION_AFTER_OLD_RESULT_FILE_LOSS',
        'plan_sha256':sha(plan_raw),'source_sha256':sha(Path(__file__).read_bytes()),
        'old_result_sha256_not_recreated':'e3f11822278e3b34e65cd7f4819d22153d717854393a33261c4835665d9eba96',
        'current_ba_squared_norm_exact':packed(current_squared),
        'current_ba_norm_strict_upper':packed(current_upper),
        'conservative_total_radius_about_zero_act_base':packed(current_radius),
        'rows':extended,
        'minimum_remaining_margin_lower':packed(min(unpack(r['remaining_margin_lower']) for r in extended)),
        'minimum_required_to_conservative_total_radius_ratio_lower':packed(min(unpack(r['required_to_conservative_total_radius_ratio_lower']) for r in extended))}
    # These old scalar fractions survived in prior receipts/chat. They are
    # cross-checks, not a claim that either lost full result file was recovered.
    assert base_squared == F(192900816252059,281474976710656)
    assert current_squared == F(5158213370718744729916045226930625,2722258935367507707706996859454145691648)
    assert unpack(base['minimum_remaining_margin_lower']) == F(90571634935776774624419866717,36893488147419103232000000)
    assert unpack(current['minimum_remaining_margin_lower']) == F(11300667414372809983657982817641,4611686018427387904000000000)
    assert unpack(base['minimum_required_to_permitted_radius_ratio_lower']) == F(45986404348763428755401153125,251515378699949854389436416)
    assert unpack(current['minimum_required_to_conservative_total_radius_ratio_lower']) == F(5748300543595428594425144140625,41948732719504000646557728768)
    assert base_upper == F(207,250) and current_upper == F(1377,1000000)
    assert current_squared < current_upper**2
    after = resource.getrusage(resource.RUSAGE_SELF)
    ledger = {'schema':'hepta.act-native.reference-recovery-cost.v1','status':'PASS',
        'source_sha256':sha(Path(__file__).read_bytes()),'plan_sha256':sha(plan_raw),
        'self_CPU_seconds':after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,
        'wall_seconds':time.perf_counter()-started, 'exact_interval_rows':42*256,
        'fixed_affine_products':42*256*769,'model_backbone_forwards':0,
        'float_head_forwards':0,'erf_or_GELU_evaluations':0,'gradients':0,
        'candidate_edits':0,'old_scalar_fraction_checks_passed':6,
        'old_complete_result_files_restored':False}
    put(root/'REFERENCE_BASE.private.json',base)
    put(root/'REFERENCE_CURRENT.private.json',current)
    ledger['reference_base_sha256'] = sha((root/'REFERENCE_BASE.private.json').read_bytes())
    ledger['reference_current_sha256'] = sha((root/'REFERENCE_CURRENT.private.json').read_bytes())
    put(root/'REFERENCE_RECOVERY_RESULT.json',ledger)
    print(json.dumps(ledger),flush=True)


if __name__ == '__main__':
    main()
