"""Audit fixed v3 post-calibration and the frozen native median partition.

No weights, law, selection or source artifact is modified. Reusing the original
profile with edited adapters is only an explicitly frozen-profile intervention.
Only aggregated counts, numerical discrepancies and source identities leave
the device; probability arrays and calibration coefficients remain private.
"""
from pathlib import Path
from fractions import Fraction as F
import argparse
import hashlib
import json
import math
import struct
import sys

import numpy as np

MARKERS = (-13., -6., -2., 0., 2., 6., 13.)
CANDIDATE_SHA = '4e394fc98e2cce78629ca38f024b403f9fbcf236f5c521167a1dd6861e0ca6a9'
PROFILE_SHA = '3564934514cf804e67e3dcdc709ff88724cf7fb5a8e7f083103488d0f0aeed39'
PROFILE_ID = '8090d993d55edf69e86639f053f02c78325e3f0e01f4351a76ba85ea89a9ec3c'
CALIBRATION_SOURCE_SHA = '623e2e871644d6f68efaba91e331150da0a453b557155aec4665b21b28dd0a96'
DISPATCH_SOURCE_SHA = 'e4a83db996d36c5079691c6dc273de8097f58264f8b1b6c7f1361f49fa421bf1'
ADAPTER_SHA = '94a8a2275e92fa6343b5c2b662c3a440c3cc870f067d73e86bb1c0069b880ee0'
PANEL_SHA = '2e40aa4c76424b1ba1baa18b4d71ad84e18413f6e3f97a6d6c5b3d27ac06aab5'


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def median(values):
    values = sorted(values)
    n = len(values)
    return (0.5 * (values[n//2-1]+values[n//2]) if n % 2 == 0 else values[n//2])


def native_probability(logits):
    top = max(logits)
    weights = [math.exp(float(x)-top) for x in logits]
    total = rust_sum(weights)
    return [x/total for x in weights]


def normal(values):
    values = [float(x) for x in values]
    assert len(values) == 7 and all(math.isfinite(x) and x >= 0 for x in values)
    total = sum(values)
    assert total > 0
    return [x/total for x in values]


def direction(probability):
    return rust_sum(float(x)*m for x, m in zip(probability, MARKERS))


def rust_sum(values):
    value = -0.0
    for x in values:
        value += x
    return value


def audit(root, candidate, torch_file, release, output):
    raw = candidate.read_bytes()
    assert sha(raw) == CANDIDATE_SHA
    document = json.loads(raw)
    profile = document['price_calibration']
    assert profile['profile_id'] == PROFILE_ID and sha(canonical(profile)) == PROFILE_SHA
    without_id = {k:v for k,v in profile.items() if k != 'profile_id'}
    assert sha(canonical(without_id)) == PROFILE_ID
    assert sha((release/'laya_cell/resident_price_calibration_v3.py').read_bytes()) == CALIBRATION_SOURCE_SHA
    assert sha((release/'laya_cell/resident_price_calibration.py').read_bytes()) == DISPATCH_SOURCE_SHA
    sys.dont_write_bytecode = True
    sys.path.insert(0,str(release))
    from laya_cell import resident_price_calibration as dispatch
    from laya_cell import resident_price_calibration_v3 as calibration
    assert calibration.validate(profile) == profile
    formula_checks = 0
    prior = profile['train_prior_probs']
    mean = profile['mean_training_raw_probs']
    weight = profile['model_weight']
    counts = profile['real_target_class_counts']
    assert len(prior) == len(mean) == len(counts) == 7
    assert sum(counts) == 32 and weight == 0.0397510467570488
    assert all(abs(p-(n+1)/39) < 1e-15 for p,n in zip(prior,counts))
    intercept = [p-weight*m for p,m in zip(prior,mean)]
    assert all(x >= 0 for x in intercept)
    exact_mass = sum(F(x) for x in intercept)+F(weight)
    exact_offset = sum(F(x)*F(m) for x,m in zip(intercept,MARKERS))/exact_mass
    exact_slope = F(weight)/exact_mass

    def apply(probability):
        nonlocal formula_checks
        p = normal(probability)
        # Same Python-f64 operation order as the verified v3 formula.
        q = [prior[j]-weight*mean[j]+weight*p[j] for j in range(7)]
        independently_reproduced = normal(q)
        actual = dispatch.apply(profile,[float(x) for x in probability])
        assert actual == independently_reproduced, 'Pinned v3 operation order differs'
        formula_checks += 1
        return actual

    packet = (root/'panel02.bin').read_bytes()
    assert sha(packet) == PANEL_SHA and packet[:8] == b'W18NDU01'
    length = struct.unpack('<Q',packet[8:16])[0]
    meta = json.loads(packet[16:16+length])
    assert meta['adapter_sha256'] == ADAPTER_SHA
    records = meta['records']
    n = len(records)
    phases = [meta['hours'][r['slot']//4]['phase'] for r in records]
    b_rows = [i for i,p in enumerate(phases) if p == 'B']
    assert n == 935 and len(b_rows) == 224
    logits_path = root/'native02/all_logits.f64'
    logits_raw = logits_path.read_bytes()
    logits = np.frombuffer(logits_raw,dtype='<f8').reshape(31,n,7)
    assert np.isfinite(logits).all()
    source = json.loads((root/'native02/source_logits.json').read_bytes())
    assert np.array_equal(logits[0],np.array(source))
    report_path = root/'native02/report.json'
    report = json.loads(report_path.read_bytes())
    assert report['candidates'][0]['sha256'] == ADAPTER_SHA
    images = (root/'native02/all_candidates.bin').read_bytes()
    assert len(images) == 31*9988 and len(report['candidates']) == 31
    assert all(sha(images[i*9988:(i+1)*9988]) == c['sha256'] for i,c in enumerate(report['candidates']))

    def compare(probabilities, native_threshold=None, baseline=None):
        before = [direction(p) for p in probabilities] if baseline is None else baseline
        after = [direction(apply(p)) for p in probabilities]
        first = median([before[i] for i in b_rows])
        second = median([after[i] for i in b_rows])
        decisions = [x > first for x in before]
        changed = [old != (new > second) for old,new in zip(decisions,after)]
        errors = [abs(F(y)-exact_offset-exact_slope*F(x)) for x,y in zip(before,after)]
        median_error = abs(F(second)-exact_offset-exact_slope*F(first))
        certified = [exact_slope*abs(F(x)-F(first)) > error+median_error for x,error in zip(before,errors)]
        assert all(not flip for flip,cert in zip(changed,certified) if cert)
        return dict(rows=n, phase_flips={p:sum(changed[i] for i,q in enumerate(phases) if p==q) for p in ['B','C','F']},
                    total_direction_flips=sum(changed), exact_raw_threshold_ties=sum(x==first for x in before),
                    minimum_raw_threshold_distance=min(abs(x-first) for x in before),
                    minimum_calibrated_threshold_distance=min(abs(x-second) for x in after),
                    maximum_affine_observed_residual=float(max(errors)),
                    median_affine_observed_residual=float(median_error),
                    exact_observed_residual_margin_certified_rows=sum(certified),
                    residual_certificate_arithmetic='Exact Fraction of the observed F64 values and fixed intercepts; finite observed rows only',
                    raw_threshold_matches_native_report=None if native_threshold is None else first==native_threshold,
                    raw_threshold_native_report_error=None if native_threshold is None else abs(first-native_threshold)),decisions,before

    arms = []
    native_base_cells = None
    native_base_direction = None
    for i in range(31):
        assert report['arms'][i]['candidate'] == i
        probabilities = [native_probability(z) for z in logits[i]]
        row,cells,directions = compare(probabilities, report['arms'][i]['partition']['direction_threshold_B'])
        row.update(candidate_index=i,candidate_sha256=report['candidates'][i]['sha256'],
                   valid_original_profile_source=(i==0),
                   scope='Original profile on original adapter' if i==0 else 'Frozen-profile intervention only; profile source binding is stale after editing')
        arms.append(row)
        if i==0:
            native_base_cells=cells
            native_base_direction=directions

    torch = dict(path_present=torch_file.exists())
    if torch_file.exists():
        torch['npz_sha256'] = sha(torch_file.read_bytes())
        with np.load(torch_file,allow_pickle=False) as loaded:
            torch['keys'] = list(loaded.files)
            torch['row_alignment_verified'] = 'ix' in loaded and np.array_equal(loaded['ix'],[r['slot'] for r in records])
            if torch['row_alignment_verified']:
                actual = loaded['original_raw_probs']
                assert actual.shape == (n,7)
                result,cells,_ = compare(actual)
                result['native_f64_vs_deployment_f32_raw_partition_flips'] = sum(x!=y for x,y in zip(cells,native_base_cells))
                torch['original'] = result
                combined,_,_ = compare(actual,baseline=native_base_direction)
                combined['residual_scope'] = 'Includes native F64 versus Torch F32 softmax input discrepancy and post-calibrator floating arithmetic'
                torch['combined_native_f64_to_calibrated_deployment_f32'] = combined

    result = dict(schema='hepta.wsp.calibrated-partition-audit.v1',
                  candidate_metadata_sha256=CANDIDATE_SHA,calibration_profile_id=PROFILE_ID,
                  calibration_profile_canonical_sha256=PROFILE_SHA,source_adapter_sha256=ADAPTER_SHA,
                  calibration_source_sha256=CALIBRATION_SOURCE_SHA,dispatch_source_sha256=DISPATCH_SOURCE_SHA,
                  independent_formula_exact_checks=formula_checks,
                  panel_sha256=PANEL_SHA,logits_sha256=sha(logits_raw),native_report_sha256=sha(report_path.read_bytes()),
                  candidate_images_sha256=sha(images),candidate_image_identity_checks=31,
                  implementation_sha256=sha(Path(__file__).read_bytes()),
                  python_version=sys.version,
                  formula='q=normalize(prior-lambda*mean_training_raw+lambda*normalize(raw_prob)); no clipping',
                  weight=weight,fit_rows=32,native_probability_arithmetic='F64 softmax of frozen native F32 logits',
                  arms=arms,deployment_f32_probability_check=torch,
                  scope='Raw scorer and original post-calibrator partition audit only. No revised law, retraining, model selection, deployment-decision equivalence or production adoption. Edited adapters do not inherit the original profile authority.')
    assert sha(candidate.read_bytes()) == CANDIDATE_SHA
    output.write_text(json.dumps(result,indent=2)+'\n')
    return dict(result_sha256=sha(output.read_bytes()),arms=len(arms),
                original_flips=arms[0]['total_direction_flips'],all_arm_flips=sum(x['total_direction_flips'] for x in arms),
                all_raw_thresholds_match_native=all(x['raw_threshold_matches_native_report'] for x in arms),
                deployment_f32_check=torch)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,required=True)
    p.add_argument('--candidate',type=Path,required=True)
    p.add_argument('--torch',type=Path,required=True)
    p.add_argument('--release',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(audit(a.root,a.candidate,a.torch,a.release,a.output),indent=2))
