"""Exercise the actual MCP stdio route with public, deterministic source files.

This synthetic ABI and transport fixture contains no checkpoint or market data.
The private protocol check uses the same driver on the frozen archive bundle.
"""
from pathlib import Path
import argparse
import hashlib
import json
import math
import struct
import subprocess
import sys


def digest(value):
    return hashlib.sha256(value).hexdigest()


def source_forecast_fixture(source, adapter_sha):
    canonical=lambda x:json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
    ids=[f'{j:064x}'for j in range(16)]
    raw=[struct.unpack('<f',struct.pack('<f',1/7))[0]]*7
    mean=[v/sum(raw)for v in raw]
    prior=[(1+16*(j==3))/23 for j in range(7)]
    maximum=min([1.]+[p/m for p,m in zip(prior,mean)if m>p])
    for _ in range(8):
        if all(p-maximum*m>=0 for p,m in zip(prior,mean)):break
        maximum=math.nextafter(maximum,0.)
    else:raise AssertionError('synthetic simplex bound')
    profile=dict(schema='heptatrader.laya-price-calibration.v3',
        output_profile='FROZEN_SAME_PRICE_TRAIN_ROWS_CENTERED_BRIER_V3',
        fit_spec=dict(method='LAPLACE_TRAIN_PRIOR_PLUS_CENTERED_RAW_CHILD',
            fit_population='SAME_UNIQUE_PRICE_TRAINING_ROWS_AS_CHILD_AND_BASELINES',
            loss='MEAN_MULTICLASS_BRIER',optimizer='FLOAT64_CLOSED_FORM_BOUNDED_QUADRATIC_MINIMUM',
            centering='NORMALIZED_FINAL_CHILD_TRAINING_PROBABILITY_MEAN',
            model_weight_upper_bound='MIN_ONE_AND_PRIOR_OVER_POSITIVE_TRAINING_MEAN',
            simplex_bound_roundoff='NEXTAFTER_TOWARD_ZERO_MAX_8_ONLY_IF_NEGATIVE_INTERCEPT',
            constant_training_probabilities='EXACT_FIRST_ROW_MEAN_ZERO_COVARIANCE_AND_VARIANCE',
            constant_training_labels='EXACT_ZERO_COVARIANCE_WITH_REAL_VARIANCE_RETAINED',
            zero_denominator_model_weight=0.,laplace_pseudocount_per_class=1.,
            raw_probability_handling='NORMALIZE_ROUNDOFF_ONLY_NO_FLOOR',
            output_probability_handling='NONNEGATIVE_INTERCEPT_NO_CLIP_NORMALIZE_ROUNDOFF',
            zero_weight_output='EXACT_REQUIRED_TRAIN_PRIOR',checkpoint_selection='FIXED_SOLUTION_NO_FUTURE_SELECTION'),
        parent_id='b'*64,adapter_sha256=adapter_sha,training_cutoff_ms=123,training_rows=16,
        training_row_ids_digest=digest(canonical(ids)),price_baseline_profile_id='c'*64,
        raw_probability_receipt_digest=digest(canonical([dict(row_id=i,raw_probs=raw)for i in ids])),
        real_target_class_counts=[0,0,0,16,0,0,0],train_prior_probs=prior,mean_training_raw_probs=mean,
        model_weight=0.,model_weight_max=maximum,quadratic_numerator=0.,quadratic_denominator=0.,
        raw_logits_scope='ACTUAL_FINAL_CHILD_PRICE_TRAINING_FORWARD_PASSES',calibration_is_train_only=True,
        future_value_proven=False,additional_independent_training_rows=0,model_or_trading_authority=False)
    profile['profile_id']=digest(canonical(profile))
    metadata=dict(price_output_profile=profile['output_profile'],trained_until_ms=123,price_calibration=profile,
        final_price_raw_forward_receipts=[dict(training_row_id=i,target_class=3,raw_probs=raw)for i in ids])
    (source/'profile.json').write_bytes(canonical(profile));(source/'candidate.json').write_bytes(canonical(metadata))
    return dict(profile=str(source/'profile.json'),metadata=str(source/'candidate.json'))


def create(root):
    source = root / 'source'
    source.mkdir(parents=True, exist_ok=False)
    adapter_meta = {}
    offset = 0
    for name, shape, count in [
        ('model.act_head.2.A', [1, 64], 64),
        ('model.act_head.2.B', [2, 1], 2),
        ('model.scorer.1.A', [2, 768], 1536),
        ('model.scorer.1.B', [4, 2], 8),
        ('model.scorer.3.A', [1, 768], 768),
        ('model.scorer.3.B', [1, 1], 1),
    ]:
        adapter_meta[name] = dict(dtype='F32', shape=shape,
                                  data_offsets=[offset, offset + count * 4])
        offset += count * 4
    header = json.dumps(adapter_meta, separators=(',', ':')).encode() + b'     '
    assert len(header) == 464 and offset == 9516
    adapter = struct.pack('<Q', len(header)) + header + bytes(offset - 4) + struct.pack('<f', 1)
    assert len(adapter) == 9988
    (source / 'adapter.safetensors').write_bytes(adapter)
    base_meta = {}
    pieces = []
    offset = 0
    for name, shape, values in [
        ('scorer.1.weight', [768, 768], [float(j == k) for j in range(768) for k in range(768)]),
        ('scorer.1.bias', [768], [0.] * 768),
        ('scorer.3.weight', [1, 768], [0.] * 768),
        ('scorer.3.bias', [1], [0.]),
    ]:
        raw = struct.pack('<' + 'f' * len(values), *values)
        base_meta[name] = dict(dtype='F32', shape=shape,
                               data_offsets=[offset, offset + len(raw)])
        offset += len(raw)
        pieces.append(raw)
    header = json.dumps(base_meta, separators=(',', ':')).encode()
    base = struct.pack('<Q', len(header)) + header + b''.join(pieces)
    (source / 'base.safetensors').write_bytes(base)
    hours, records, vectors = [], [], []
    for h, phase in enumerate(['B', 'C', 'F', 'F']):
        start = 1_700_006_400_000 + h * 86_400_000
        hours.append(dict(day=h, phase=phase, start_ms=start))
        for t in range(4):
            records.append(dict(slot=h * 4 + t, anchor=start + t * 900_000 + 450_000,
                                y=3, quotes=[[(q - 23) * 10_000, 100000, 100001] for q in range(24)],
                                pay=[[0.2, 0.1]] * 3))
            for k in range(7):
                vectors += [k - 3., 3. - k] + [0.] * 766
    x = struct.pack('<' + 'f' * len(vectors), *vectors)
    meta = dict(schema='hepta.wsp.ndu.panel.v1', quote_clock='relative_to_anchor_ms',
                base_sha256=digest(base), adapter_sha256=digest(adapter),
                settled_sha256='1' * 64, manifest_sha256='2' * 64,
                cache_sha256=['3' * 64], x_sha256=digest(x), hours=hours, records=records)
    header = json.dumps(meta, separators=(',', ':')).encode()
    (root / 'panel02.bin').write_bytes(b'W18NDU01' + struct.pack('<Q', len(header)) + header + x)
    return dict(base=str(source / 'base.safetensors'), adapter=str(source / 'adapter.safetensors'),
                **source_forecast_fixture(source,digest(adapter)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    root = args.work.resolve()
    cfg = create(root)
    subprocess.run([sys.executable, '-B', str(Path(__file__).with_name('protocol_test.py')),
                    str(root), str(binary)], input=json.dumps(cfg), text=True, check=True)
