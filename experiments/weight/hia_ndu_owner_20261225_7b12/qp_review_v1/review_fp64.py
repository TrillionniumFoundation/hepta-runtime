# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Independent exact arithmetic audit; no model, dot, DP or optimizer calls."""
import hashlib
import io
import json
import math
import os
from pathlib import Path
import time
import zipfile
from fractions import Fraction as F

HERE=Path(__file__).resolve().parent
MATH=HERE.parent.parent/'math'
QP=MATH/'policy_qp_v1'
PINS={
    'fp64_scope.py':'605982a9c95dbeb74ae93b3f3246a8051cc5f618e4e3b5b366a72d56532f0157',
    'FP64_PROTOCOL.json':'9d6755c399cb06d88a34bbf9e9df09de48fedb303fa2714dd7aac3d212d25be7',
    'FP64_RESULT.json':'cd03f51d1ee812f117173a0c335b82ea4d609150e4af4eb81f05a775ec6f10bf'}


def pin(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def read(path,expected=None):
    raw=Path(path).read_bytes()
    if type(expected) is str:
        assert pin(raw)['sha256']==expected
    elif expected is not None:
        assert pin(raw)=={k:expected[k] for k in ('bytes','sha256')}
    return raw


def ceil_norm_squared(value):
    # Different integer formulation: ceil the scaled rational before sqrt.
    numerator=value.numerator << 160
    denominator=value.denominator
    ceiling=(numerator+denominator-1)//denominator
    root=math.isqrt(ceiling)
    root+=root*root<ceiling
    upper=F(root,1<<80)
    assert upper*upper>=value and (root==0 or F(root-1,1<<80)**2<value)
    return upper


def main():
    started,cpu=time.monotonic(),time.process_time()
    for name,sha in PINS.items():read(QP/name,sha)
    protocol=json.loads(read(QP/'FP64_PROTOCOL.json'))
    result=json.loads(read(QP/'FP64_RESULT.json'))
    verification=json.loads(read(QP/'INDEPENDENT_VERIFICATION.json',protocol['verification']))
    execution=json.loads(read(QP/'LOCAL_EXECUTION_RECEIPT.json',protocol['execution']))
    assert result['completed'] and result['protocol']==pin(read(QP/'FP64_PROTOCOL.json'))
    read(MATH/'risk159_v1/policy.py',protocol['policy'])
    with (HERE/'REVIEW_INTENT.json').open('xb') as handle:
        handle.write(json.dumps(dict(source=pin(read(__file__)),input_pins=PINS,
            new_Actor_calls=0,new_QP_queries=0,new_dot_calls=0,completed=False),sort_keys=True).encode())
        handle.flush();os.fsync(handle.fileno())
    import numpy as np
    raw_input=read(protocol['input_path'],protocol['input'])
    with zipfile.ZipFile(io.BytesIO(raw_input)) as archive:
        assert archive.namelist()==['ARRAYS.npz','META.json']
        meta=json.loads(archive.read('META.json'))
        with np.load(io.BytesIO(archive.read('ARRAYS.npz')),allow_pickle=False) as arrays:
            data={key:arrays[key] for key in arrays.files}
    assert data['phi'].shape==(1052,53) and data['base'].shape==(1052,6)
    assert data['phi'].dtype==data['base'].dtype==np.dtype('<f8')
    assert all(len(data[key])==2765 for key in ('row','winner','other','strict'))
    raw_archive=read(Path(execution['output'])/'work/QP_EVIDENCE.private.zip',execution['artifacts']['QP_EVIDENCE.private.zip'])
    with zipfile.ZipFile(io.BytesIO(raw_archive)) as archive:
        names=archive.namelist();manifest=json.loads(archive.read('MANIFEST.json'))
        assert len(names)==len(set(names)) and set(names)==set(manifest)|{'MANIFEST.json'}
        for name,identity in manifest.items():assert pin(archive.read(name))==identity
        raw_lambda=archive.read('CLOSURE_LAMBDA.f64le')
    assert len(raw_lambda)==2765*8
    weights=[F(float(x)) for x in np.frombuffer(raw_lambda,dtype='<f8')]
    assert all(x>=0 for x in weights)
    phi=[[F(float(v)) for v in row] for row in data['phi']]
    base=[[F(float(v)) for v in row] for row in data['base']]
    radius=F(meta['risk_protocol']['fit']['radius'])
    assert radius==F(result['original_radius']) and radius>0
    u,tau,n=F(1,1<<53),F(1,1<<1075),106
    assert u==F(protocol['unit_roundoff']) and tau==F(protocol['underflow_half_unit'])
    assert n==protocol['denominator_stages'] and n*u<1
    gamma=F(n)*u/(1-n*u)
    vector=[F(0)]*159
    beta=weighted_error=uniform_weight=F(0)
    errors=[];largest_sum=largest_q=F(0)
    for feature,baseline in zip(phi,base):
        s=radius*ceil_norm_squared(sum(x*x for x in feature))
        e_dot=gamma*s+F(n)*tau/(1-n*u)
        e=[e_dot+u*(abs(baseline[a])+s+e_dot)+tau for a in (1,2,3)]
        errors.append(e)
        largest_sum=max(largest_sum,s)
        largest_q=max(largest_q,max(abs(baseline[a]) for a in (1,2,3))+s+e_dot)
    products=0
    for weight,row,winner,other in zip(weights,data['row'],data['winner'],data['other']):
        row,winner,other=int(row),int(winner),int(other)
        assert 0<=row<1052 and int(data['teacher'][row])==winner
        assert data['masks'][row,winner] and data['masks'][row,other]
        beta+=weight*(base[row][other]-base[row][winner])
        for action,sign in ((winner,1),(other,-1)):
            if action in (1,2,3):
                weighted_error+=weight*errors[row][action-1]
                uniform_weight+=weight
                if weight:
                    for column in range(53):
                        vector[(action-1)*53+column]+=sign*weight*phi[row][column]
                        products+=1
    norm2=sum(x*x for x in vector)
    assert beta==F(verification['exact_beta'])
    assert norm2==F(verification['exact_combined_norm_squared'])
    assert uniform_weight==F(verification['exact_nonnegative_weighted_score_error_factor'])
    assert beta>0 and beta*beta>radius*radius*norm2
    maximum_error=max(x for row in errors for x in row)
    corrected=beta-weighted_error
    assert maximum_error==F(result['exact_maximum_per_continuation_error'])
    assert weighted_error==F(result['exact_weighted_error_correction'])
    assert corrected==F(result['exact_corrected_beta'])
    assert largest_sum==F(result['exact_maximum_absolute_product_sum_bound'])
    assert largest_q==F(result['exact_maximum_pre_addition_magnitude_bound'])
    assert largest_q<1<<1022 and corrected>0 and corrected*corrected>radius*radius*norm2
    necessary2=corrected*corrected/norm2
    radius_integer=math.isqrt(necessary2.numerator//necessary2.denominator)
    assert radius_integer==result['corrected_required_radius_integer_lower_bound']==291
    assert maximum_error<F(verification['uniform_continuation_score_error_lower_bound'])
    source_names=['fp64_scope.py','FP64_PROTOCOL.json','FP64_RESULT.json','verify_result.py',
        'INDEPENDENT_VERIFICATION.json','qp_core.py','cloud_template.py','build_inputs.py','CONTRACT.zh.md']
    sources={name:pin(read(QP/name)) for name in source_names}
    sources['risk159/policy.py']=pin(read(MATH/'risk159_v1/policy.py'))
    sources['risk159/evaluate.py']=pin(read(MATH/'risk159_v1/evaluate.py'))
    sources['risk159/prepare_teacher.py']=pin(read(MATH/'risk159_v1/prepare_teacher.py'))
    for name,sha in PINS.items():read(QP/name,sha)
    report=dict(schema='hepta.policy159.independent-robust-fp64-review.v1',completed=True,
        review_source=pin(read(__file__)),reviewed_sources=sources,
        private_input=pin(raw_input),multiplier_body=pin(raw_lambda),completed_QP_archive=pin(raw_archive),
        blocking_mathematical_defect_found=False,exact_saved_certificate_recomputed=True,
        arbitrary_nonnegative_dual_vector_valid=True,solver_convergence_required=False,
        exact_sparse_certificate_products=products,exact_error_rows=1052,exact_comparisons=2765,
        maximum_error_matches=True,weighted_correction_matches=True,corrected_beta_matches=True,
        declared_standard_binary64_class_excluded=True,required_radius_integer_lower_bound=radius_integer,
        maximum_error_display=float(maximum_error),weighted_correction_display=float(weighted_error),
        no_overflow_bound_verified=True,
        backend_observation=pin(read(HERE/'CURRENT_BACKEND_OBSERVATION.json')),
        dispatch_observation=pin(read(HERE/'CURRENT_DISPATCH_OBSERVATION.json')),
        original_qp_F64_decoder_calls=0,historical_fenv_proved=False,
        historical_backend_binary_identity_proved=False,arbitrary_BLAS_membership_proved=False,
        new_Actor_calls=0,new_head_forwards=0,new_dot_calls=0,new_QP_queries=0,new_DP_calls=0,
        new_optimizer_iterations=0,new_gradients=0,new_worlds=0,new_parameter_candidates=0,
        source_checks=[
            'The frozen residual expression is parent_q + delta @ phi, with an exact all-zero copy branch.',
            'Evaluation loads candidate words as <f8 shape(3,53); the input compiler and runner require finite <f8 phi/base arrays.',
            'Teacher closure inequalities are necessary even when original first-index comparisons are strict.',
            'Any saved finite lambda>=0 gives beta<=R*||C^T lambda|| for a feasible real-affine policy; g=0,beta>0 is an all-radius obstruction.',
            'Per-comparison rounding allowance is lambda*(E_winner+E_other), counting only variable continuation actions.',
            'The final addition bound includes amplification of the previous dot error, plus q0 magnitude and one underflow half-unit.',
            'The independent square-root ceiling uses ceiling division before integer square-root; all 1052 bounds and the saved correction match exactly.',
            'Current source and pinned CPU disassembly support the standard DOUBLE_gemv path; current mode probes show RNE without FTZ/DAZ.'],
        limitations=[
            'The original QP constructed no eligible candidate and executed no F64 decoder; this review does not add one.',
            'Version and dtype checks alone do not attest historical runtime library bytes, dispatch, or per-thread floating control state.',
            'The current metadata observation and pointer inspection do not reconstruct an earlier dynamic dot trajectory or prove all machine instructions universally.',
            'The numerical exclusion concerns the fixed teacher action system on its retained support and original ball, not all useful policies or population quality.'],
        future_execution_evidence_needed=[
            'Retain exact input dtype/shape/layout, policy and NumPy/BLAS binary identities, resolved DOUBLE_gemv route and fixed dot arithmetic class.',
            'Check and retain current-thread RNE and gradual-underflow controls at the scientific invocation boundary, with no untracked mode or backend changes.',
            'Use the frozen explicit operation/error bound, including all reductions, final q0 addition, and bounded finite intermediates; finite golden tests alone are insufficient.'],
        self_cpu_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-started)
    with (HERE/'INDEPENDENT_REVIEW.json').open('xb') as handle:
        handle.write(json.dumps(report,sort_keys=True,separators=(',',':')).encode())
        handle.flush();os.fsync(handle.fileno())
    print(json.dumps({k:report[k] for k in ('completed','exact_sparse_certificate_products',
        'maximum_error_display','weighted_correction_display','required_radius_integer_lower_bound',
        'self_cpu_seconds','wall_seconds')},sort_keys=True))


if __name__=='__main__':
    main()
