"""Frozen QVI numerical-backend replay; private packets stay outside git.

The HIA solver and word patch execute natively. Schema parsing, parent-gauge
folding and cached-feature readout remain host work. No physical forward,
gradient iteration or official-test parameter choice is performed here.
"""
from __future__ import annotations

import argparse
import datetime
from fractions import Fraction
import importlib.util
import io
import json
import os
from pathlib import Path
import time

os.environ.setdefault('OPENBLAS_NUM_THREADS', '1')
os.environ.setdefault('OMP_NUM_THREADS', '1')
import numpy as np

from api import NativeLDLT9, packet
from qualify import exact_backward_error, BACKWARD_LIMIT, FORWARD_FLOOR, FORWARD_CONDITION_MULTIPLIER
from qvi_support import sha, parse_model, head, fold_delta, serialized_candidate, readout, HEADER_BYTES, HEAD_OFFSET

HERE = Path(__file__).resolve().parent


def save_new(path, value):
    with path.open('x') as f:
        json.dump(value, f, indent=2, sort_keys=True, allow_nan=False); f.write('\n')


def load_npz(raw):
    with np.load(io.BytesIO(raw), allow_pickle=False) as archive:
        return {key:archive[key].copy() for key in archive.files}


def exact_words(a, b):
    a, b = np.asarray(a, dtype='<f8'), np.asarray(b, dtype='<f8')
    return a.shape == b.shape and a.tobytes() == b.tobytes()


def metrics(logits, labels):
    shifted = logits - np.max(logits, axis=1, keepdims=True)
    exponentials = np.exp(shifted)
    normalizer = exponentials.sum(axis=1, keepdims=True)
    probabilities = exponentials / normalizer
    target = np.eye(10)[labels]
    losses = np.log(normalizer[:, 0]) - shifted[np.arange(len(labels)), labels]
    return dict(rows=len(labels), correct=int(np.sum(np.argmax(logits, axis=1) == labels)),
        accuracy=float(np.mean(np.argmax(logits, axis=1) == labels)),
        cross_entropy=float(np.mean(losses)),
        brier=float(np.mean(np.sum((probabilities-target)**2, axis=1))))


def differences(left, right):
    return dict(max_absolute_logit_difference=float(np.max(abs(left-right))),
        rms_logit_difference=float(np.sqrt(np.mean((left-right)**2))),
        argmax_disagreements=int(np.sum(left.argmax(axis=1) != right.argmax(axis=1))))


def original_numpy_readout(features, values):
    weights,bias=head(values)
    result=np.concatenate([features[start:start+64]@weights+bias for start in range(0,len(features),64)])
    if not np.isfinite(result).all():
        raise ArithmeticError('nonfinite original-expression cached head')
    return result


def bound_sources(plan, data_dir):
    relative = ['fit_packets.npz', 'feature_cache.npz']
    for parent in plan['parents']:
        relative.append(f'packets/{parent}.ldlt9.f64le')
        relative.extend(f'models/{parent}__{arm}.hcsnq' for arm in ('parent','full_direct','full_gd'))
    raw = {name:(data_dir/name).read_bytes() for name in relative}
    return raw, {name:dict(bytes=len(value),sha256=sha(value)) for name,value in raw.items()}


def parent_run(parent, plan, raw, fit, cache, private, solver, native_patch, patch_api):
    prefix = parent+'__'
    source = raw[f'models/{parent}__parent.hcsnq']
    values = parse_model(source, expected_sha256=plan['parent_sha256'][parent])
    w, b = head(values)
    if not exact_words(w,fit[prefix+'parent_readout']) or not exact_words(b,fit[prefix+'parent_offset']):
        raise ValueError('fit packet parent head differs from complete original artifact')
    a, rhs = fit[prefix+'G'],fit[prefix+'B']
    mean, scale = fit[prefix+'mu'],fit[prefix+'scale']
    wire = raw[f'packets/{parent}.ldlt9.f64le']
    if wire != packet(a,rhs):
        raise ValueError('raw packet does not preserve G and B transpose bits')
    delta_hia, native_output = solver.solve(wire)
    delta_numpy = np.linalg.solve(a,rhs)
    delta_direct, delta_gd = fit[prefix+'delta_direct'],fit[prefix+'delta_gd']
    condition = float(np.linalg.cond(a))
    backward = {key:exact_backward_error(a,delta,rhs) for key,delta in
        [('hia',delta_hia),('local_numpy',delta_numpy),('producer_direct',delta_direct),('producer_gd',delta_gd)]}
    if backward['hia'] > Fraction(BACKWARD_LIMIT) or backward['local_numpy'] > Fraction(BACKWARD_LIMIT):
        raise ArithmeticError('frozen exact-rational backward-error gate failed')
    relative = float(np.max(abs(delta_hia-delta_numpy))/max(np.max(abs(delta_numpy)),np.finfo(float).tiny))
    relative_limit = max(FORWARD_FLOOR,condition*np.finfo(float).eps*FORWARD_CONDITION_MULTIPLIER)
    if not np.isfinite(relative) or relative > relative_limit:
        raise ArithmeticError('frozen condition-scaled forward gate failed')
    hia_values = fold_delta(values,delta_hia,mean,scale)
    numpy_values = fold_delta(values,delta_numpy,mean,scale)
    expected_file = serialized_candidate(source,hia_values)
    local_numpy_file = serialized_candidate(source,numpy_values)
    old_words = patch_api.unpack_words(source[HEADER_BYTES:])
    new_words = patch_api.unpack_words(expected_file[HEADER_BYTES:])
    edits = [(i,old,new) for i,(old,new) in enumerate(zip(old_words,new_words)) if old != new]
    if any(i < 76 or i >=166 for i,_,_ in edits):
        raise ValueError('native patch exceeded fixed90-word head support')
    forward_patch = patch_api.patch(edits)
    inverse_patch = patch_api.patch([(i,new,old) for i,old,new in edits])
    candidate_payload = native_patch.apply(source[HEADER_BYTES:],forward_patch)
    candidate_file = source[:HEADER_BYTES]+candidate_payload
    if candidate_file != expected_file or candidate_file[:HEAD_OFFSET] != source[:HEAD_OFFSET]:
        raise AssertionError('native patch is not exactly the folded full model')
    loaded_hia = parse_model(candidate_file,expected_sha256=sha(expected_file))
    restored = source[:HEADER_BYTES]+native_patch.apply(candidate_payload,inverse_patch)
    if restored != source:
        raise AssertionError('native inverse failed to restore all1526 source bytes')
    model_values = {'parent':values,'hia':loaded_hia,'local_numpy':numpy_values}
    for arm in ('full_direct','full_gd'):
        model_data = raw[f'models/{parent}__{arm}.hcsnq']
        model_values['producer_'+arm] = parse_model(model_data,expected_sha256=sha(model_data))
        if model_data[:HEAD_OFFSET] != source[:HEAD_OFFSET]:
            raise ValueError('producer reference changed the physical76/header')
    splits = {}
    for split, count in plan['split_rows'].items():
        features = cache[prefix+split+'_features']
        labels = cache[split+'_labels']
        if features.shape != (count,8) or labels.shape != (count,) or not np.array_equal(labels,labels.astype(np.int64)):
            raise ValueError('frozen split cache shape or label dtype differs')
        labels = labels.astype(np.int64)
        if not np.all((labels>=0)&(labels<10)):
            raise ValueError('invalid labels')
        logits = {name:original_numpy_readout(features,item) for name,item in model_values.items()}
        splits[split] = dict(rows=count,metrics={name:metrics(value,labels) for name,value in logits.items()},
            hia_vs={name:differences(logits['hia'],value) for name,value in logits.items() if name!='hia'},
            original_numpy_vs_host_ordered_head={name:differences(logits[name],readout(features,item))
                                                for name,item in model_values.items()},
            interpretation='Fixed cached-feature numerical backend replay, not a newly selected quality arm')
    for name, value in [('hia_solution.bin',native_output),('native_candidate.hcsnq',candidate_file),
                        ('native_inverse.hcsnq',restored),('local_numpy.hcsnq',local_numpy_file),
                        ('forward_patch.bin',forward_patch),('inverse_patch.bin',inverse_patch)]:
        with (private/(parent+'__'+name)).open('xb') as f: f.write(value)
    return dict(parent=parent, parent_sha256=sha(source),packet_sha256=sha(wire),
        native_solution_sha256=sha(native_output),native_candidate_sha256=sha(candidate_file),
        local_numpy_candidate_sha256=sha(local_numpy_file),restored_sha256=sha(restored),
        forward_patch_sha256=sha(forward_patch),inverse_patch_sha256=sha(inverse_patch),
        allowed_head_words=90,changed_head_words=len(edits),protected_prefix_bytes=HEAD_OFFSET,
        protected_prefix_exact=True,complete_1526_byte_inverse=True,serialized_reload_exact=True,
        condition_number_2=condition,exact_rational_backward_error={k:str(v) for k,v in backward.items()},
        backward_error={k:float(v) for k,v in backward.items()},
        delta_relative_difference_numpy=relative,delta_relative_limit=relative_limit,
        folded_head_max_abs_difference_numpy=float(np.max(abs(hia_values[76:]-numpy_values[76:]))),
        folded_head_word_differences_numpy=sum(x!=y for x,y in zip(new_words[76:],patch_api.unpack_words(local_numpy_file[HEAD_OFFSET:]))),
        standardized_delta_class_mean_abs_max=float(np.max(abs(delta_hia.mean(axis=1)))),splits=splits)


def run(args):
    started = time.perf_counter()
    plan_bytes = args.protocol.read_bytes()
    plan = json.loads(plan_bytes)
    if sha(args.science_protocol.read_bytes()) != plan['science_protocol_sha256']:
        raise ValueError('upstream scientific protocol differs')
    for name, expected in plan['source_sha256'].items():
        if sha((HERE/name).read_bytes()) != expected:
            raise ValueError('integration source changed: '+name)
    if sha((HERE/'PROTOCOL_FROZEN.json').read_bytes()) != plan['numerical_protocol_sha256']:
        raise ValueError('qualified numerical protocol changed')
    if sha((HERE/'evidence/qualification.json').read_bytes()) != plan['numerical_qualification_sha256']:
        raise ValueError('qualified numerical result changed')
    receipt_bytes = args.producer_receipt.read_bytes()
    producer = json.loads(receipt_bytes)
    if producer['protocol_sha256'] != plan['science_protocol_sha256']:
        raise ValueError('producer receipt is not bound to the frozen science protocol')
    private = args.private_out.resolve()
    if private.exists() or private.is_relative_to(HERE.parents[1]) or args.report.exists():
        raise ValueError('fresh outputs required; model bytes must remain outside repository')
    raw, identities = bound_sources(plan, args.data_dir)
    fit, cache = load_npz(raw['fit_packets.npz']), load_npz(raw['feature_cache.npz'])
    patch_dir = HERE.with_name('wsp18_native_word_patch')
    for name, expected in plan['patch_source_sha256'].items():
        if sha((patch_dir/name).read_bytes()) != expected:
            raise ValueError('qualified word patch source changed: '+name)
    if sha((args.patch_target/'build.json').read_bytes()) != plan['patch_build_receipt_sha256']:
        raise ValueError('patch build differs from frozen image binding')
    module_spec = importlib.util.spec_from_file_location('_wsp24_bound_native_patch',patch_dir/'qualify.py')
    patch_api = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(patch_api)
    native_patch = patch_api.NativePatch(args.patch_target)
    if native_patch.receipt['build']['artifact_sha256'] != plan['patch_image_sha256']:
        raise ValueError('native word patch image differs')
    solver = NativeLDLT9(args.target, expected_build_sha256=plan['solver_build_receipt_sha256'],
                        expected_image_sha256=plan['solver_image_sha256'])
    private.mkdir(parents=True, exist_ok=False)
    binding = dict(schema='wsp24-qvi-input-binding-before-execution-v1',
        created_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        protocol_sha256=sha(plan_bytes), science_protocol_sha256=plan['science_protocol_sha256'],
        producer_receipt_sha256=sha(receipt_bytes), source_files=identities,
        stage='All input identities sealed before first actual native QVI solve or backend metric replay')
    save_new(private/'INPUTS_BOUND.json', binding)
    results = [parent_run(parent,plan,raw,fit,cache,private,solver,native_patch,patch_api)
               for parent in plan['parents']]
    if any(sha((args.data_dir/name).read_bytes())!=record['sha256'] for name,record in identities.items()):
        raise AssertionError('source files changed during integration')
    report = dict(schema='wsp24-actual-qvi-native-numerical-integration-v1',status='pass',
        protocol_sha256=sha(plan_bytes),science_protocol_sha256=plan['science_protocol_sha256'],
        producer_receipt_sha256=sha(receipt_bytes),input_binding_sha256=sha((private/'INPUTS_BOUND.json').read_bytes()),
        input_file_identities=identities,solver_image_sha256=plan['solver_image_sha256'],
        patch_image_sha256=plan['patch_image_sha256'],source_sha256=plan['source_sha256'],
        native_matrix_solves=2,native_rhs_solutions=20,native_patch_apply_calls=2,native_patch_inverse_calls=2,
        source_files_unchanged=True,parents=results,wall_seconds=time.perf_counter()-started,
        scope='Actual frozen90-word QVI head packets; numerical backend and native parameter-write equivalence only',
        claims=dict(native_ldlt9=True,native_exact_parameter_apply_and_inverse=True,
            head_only_support=True,physical76_unchanged=True,host_cached_feature_readout=True,
            new_physical_forward=False,new_gradient_steps=False,new_selected_efficacy_arm=False,
            official_test_solver_tuning=False,full_native_ndu=False,production_adoption=False))
    save_new(args.report,report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--protocol',type=Path,default=HERE/'QVI_INTEGRATION_FROZEN.json')
    parser.add_argument('--science-protocol',required=True,type=Path)
    parser.add_argument('--producer-receipt',required=True,type=Path)
    parser.add_argument('--data-dir',required=True,type=Path)
    parser.add_argument('--target',required=True,type=Path)
    parser.add_argument('--patch-target',required=True,type=Path)
    parser.add_argument('--private-out',required=True,type=Path)
    parser.add_argument('--report',type=Path,default=HERE/'evidence/qvi_integration.json')
    args=parser.parse_args()
    try:
        report=run(args)
    except Exception as error:
        if not args.report.exists():
            save_new(args.report,dict(schema='wsp24-qvi-native-integration-failure-v1',status='failed',
                protocol_sha256=sha(args.protocol.read_bytes()),error_type=type(error).__name__,
                error=str(error),claim='No successful integration or quality equivalence claimed; retain this first attempt'))
        raise
    print(json.dumps(dict(status=report['status'],native_solves=report['native_matrix_solves'],
                         native_rhs=report['native_rhs_solutions'],source_files_unchanged=True)))


if __name__=='__main__':
    main()
