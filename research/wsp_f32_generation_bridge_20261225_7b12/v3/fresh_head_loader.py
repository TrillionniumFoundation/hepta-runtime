# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Load six factors only into a fresh, unpublished original head.

This is a trusted pinned Python worker, not an arbitrary-callback sandbox.
No current parameter is a copy destination. There is no model forward,
backward, device selection or global precision mutation.
"""
from copy import deepcopy
import functools
import hashlib
import inspect
from pathlib import Path
import struct
import sys
from snapshot_contract import Snapshot, SHAPES, parse_snapshot, pin, need
from owned_patch_bridge import canonical, digest

FACTOR_PATHS = {
    'model.scorer.1.A': 'scorer.0.A', 'model.scorer.1.B': 'scorer.0.B',
    'model.scorer.3.A': 'scorer.2.A', 'model.scorer.3.B': 'scorer.2.B',
    'model.act_head.2.A': 'act_head.2.A', 'model.act_head.2.B': 'act_head.2.B',
}
BASE_PATHS = {'scorer.0.base.weight', 'scorer.0.base.bias',
              'scorer.2.base.weight', 'scorer.2.base.bias',
              'act_head.0.weight', 'act_head.0.bias',
              'act_head.2.base.weight', 'act_head.2.base.bias'}
MODES = {'scorer': False, 'scorer.0': False, 'scorer.0.base': False,
         'scorer.1': False, 'scorer.2': False, 'scorer.2.base': False,
         'act_head': False, 'act_head.0': False, 'act_head.1': False,
         'act_head.2': False, 'act_head.2.base': False}
BUFFER_WORDS = {'scorer.0.row_index': (0, 1, 2, 3), 'scorer.2.row_index': (0,),
                'act_head.2.row_index': (0, 1), 'act_head.2.col_index': tuple(range(64))}


class CandidateDiscarded(RuntimeError):
    """The unpublished instance is invalid and must not enter a registry."""


class ActiveStateChanged(RuntimeError):
    """The active instance changed unexpectedly; its owner must fence it."""


class ActiveStateUnverified(RuntimeError):
    """A device/runtime failure prevents active-state verification; fence it."""


def validate_profile(profile):
    fields = {'schema', 'scope', 'factory_source', 'original_source_sha256',
              'extracted_AST_sha256', 'base_parameters', 'reference_effective',
              'budget_anchor_snapshot', 'numeric', 'module_modes',
              'fixed_noop_result', 'head_manifest_sha256', 'act0_manifest_sha256',
              'device', 'inference_semantics'}
    need(type(profile) is dict and set(profile) == fields
         and profile['schema'] == 'hepta.pocket-six-f32-load-profile.v1'
         and profile['scope'] == 'isolated-original-head-six-factor-development-only',
         'complete isolated-head load profile required')
    need(profile['module_modes'] == MODES
         and all(type(x) is bool for x in profile['module_modes'].values()),
         'every original head module must explicitly be in eval mode')
    need(type(profile['base_parameters']) is dict and set(profile['base_parameters']) == BASE_PATHS,
         'all eight immutable base parameter identities required')
    need(type(profile['reference_effective']) is dict
         and set(profile['reference_effective']) == {'scorer.1', 'scorer.3', 'act_head.2'},
         'complete separately named budget-reference effective weights required')
    for value in list(profile['base_parameters'].values()) + list(profile['reference_effective'].values()):
        need(type(value) is dict and set(value) == {'dtype', 'shape', 'sha256'}
             and value['dtype'] == 'torch.float32' and type(value['shape']) is list
             and all(type(x) is int and 0 < x <= 1024 for x in value['shape'])
             and type(value['sha256']) is str and len(value['sha256']) == 64
             and set(value['sha256']) <= set('0123456789abcdef'),
             'bounded exact base parameter identity required')
    need(profile['device'] in ('cpu', 'cuda:0'), 'explicit single device required')
    semantics = profile['inference_semantics']
    need(type(semantics) is dict and semantics == {
        'unmerged_factors': True, 'GELU_approximate': 'none', 'forward_dtype': 'float32',
        'forward_mode': 'torch.inference_mode', 'autocast_cpu': False,
        'autocast_cuda': False, 'head_boundary': 'frozen-encoder-inputs',
        'encoder_executed_by_loader': False}
        and all(type(semantics[k]) is bool for k in ('unmerged_factors', 'autocast_cpu',
                                                    'autocast_cuda', 'encoder_executed_by_loader')),
        'complete original head semantics required')
    n = profile['numeric']
    need(type(n) is dict and set(n) == {'Python', 'Torch', 'Torch_git_version', 'HIP',
        'threads', 'interop_threads', 'float32_matmul_precision', 'matmul_allow_tf32',
        'grad_enabled', 'autocast_cpu', 'autocast_cuda', 'device_architecture'}
        and n['threads'] == n['interop_threads'] == 1
        and type(n['threads']) is int and type(n['interop_threads']) is int
        and n['float32_matmul_precision'] == 'highest'
        and all(n[k] is False for k in ('matmul_allow_tf32', 'grad_enabled', 'autocast_cpu', 'autocast_cuda')),
        'frozen exact numeric configuration required')
    need(type(profile['original_source_sha256']) is dict
         and set(profile['original_source_sha256']) == {'model.py', 'resident_model.py', 'common.py'}
         and type(profile['extracted_AST_sha256']) is dict
         and set(profile['extracted_AST_sha256']) == {'model_nodes', 'resident_nodes',
                                                      'common_nodes_with_instrumented_return'},
         'complete original-source and extracted-AST binding required')
    hashes = list(profile['original_source_sha256'].values()) + list(profile['extracted_AST_sha256'].values())
    hashes += [profile['head_manifest_sha256'], profile['act0_manifest_sha256']]
    need(all(type(x) is str and len(x) == 64 and set(x) <= set('0123456789abcdef') for x in hashes),
         'exact dependency digests required')
    for key in ('factory_source', 'fixed_noop_result', 'budget_anchor_snapshot'):
        value = profile[key]
        need(type(value) is dict and set(value) == {'bytes', 'sha256'}
             and type(value['bytes']) is int and 0 < value['bytes'] <= 4 * 1024**2
             and type(value['sha256']) is str and len(value['sha256']) == 64
             and set(value['sha256']) <= set('0123456789abcdef'), 'exact source/receipt pin required')
    need(len(canonical(profile)) <= 32768, 'bounded load profile required')
    return deepcopy(profile)


def environment(torch, device):
    architecture = None
    if device == 'cuda:0':
        need(torch.cuda.is_available(), 'bound original device unavailable')
        architecture = str(getattr(torch.cuda.get_device_properties(0), 'gcnArchName', ''))
    return {'Python': sys.version, 'Torch': str(torch.__version__),
            'Torch_git_version': torch.version.git_version, 'HIP': torch.version.hip,
            'threads': torch.get_num_threads(), 'interop_threads': torch.get_num_interop_threads(),
            'float32_matmul_precision': torch.get_float32_matmul_precision(),
            'matmul_allow_tf32': bool(torch.backends.cuda.matmul.allow_tf32),
            'grad_enabled': torch.is_grad_enabled(),
            'autocast_cpu': torch.is_autocast_enabled('cpu'),
            'autocast_cuda': torch.is_autocast_enabled('cuda'),
            'device_architecture': architecture}


def _parameters(receiver):
    result = {}
    for group in ('scorer', 'act_head'):
        for name, parameter in getattr(receiver, group).named_parameters():
            result[group + '.' + name] = parameter
    need(set(result) == BASE_PATHS | set(FACTOR_PATHS.values()), 'complete original head parameters required')
    return result


def _buffers(receiver):
    return {group + '.' + name: value for group in ('scorer', 'act_head')
            for name, value in getattr(receiver, group).named_buffers()}


def _words(value, torch):
    return value.detach().contiguous().view(torch.uint8).cpu().numpy().tobytes()


def _parameter_identities(receiver, torch):
    return {name: {'dtype': str(value.dtype), 'shape': list(value.shape),
                   'sha256': hashlib.sha256(_words(value, torch)).hexdigest()}
            for name, value in _parameters(receiver).items()}


def _storage(value):
    storage = value.untyped_storage()
    return str(value.device), int(storage.data_ptr()), int(storage.nbytes())


def _overlap(a, b):
    return a[0] == b[0] and a[1] < b[1] + b[2] and b[1] < a[1] + a[2]


def _check_head(receiver, torch, profile, *, snapshot=None):
    modes = {group + ('.' + name if name else ''): module.training
             for group in ('scorer', 'act_head')
             for name, module in getattr(receiver, group).named_modules()}
    need(modes == MODES and all(type(v) is bool for v in modes.values()), 'head mode changed')
    need(receiver.scorer[1].approximate == receiver.act_head[1].approximate == 'none',
         'GELU approximation changed')
    parameters = _parameters(receiver)
    need(all(tuple(parameters[FACTOR_PATHS[name]].shape) == shape
             for name, shape in SHAPES.items()),
         'all six target geometries must match before any copy')
    need(all(value.dtype == torch.float32 and not value.requires_grad and value.is_contiguous()
             and str(value.device) == profile['device'] for value in parameters.values()),
         'all head parameters must be frozen contiguous F32 on the bound device')
    buffers = _buffers(receiver)
    need(set(buffers) == set(BUFFER_WORDS), 'complete original action/mask buffers required')
    for name, words in BUFFER_WORDS.items():
        value = buffers[name]
        need(value.dtype == torch.int64 and tuple(value.shape) == (len(words),)
             and str(value.device) == profile['device']
             and _words(value, torch) == struct.pack('<' + 'q' * len(words), *words),
             'original row/column mask changed: ' + name)
    actual = _parameter_identities(receiver, torch)
    need({name: actual[name] for name in BASE_PATHS} == profile['base_parameters'],
         'immutable base parameter words changed')
    references = receiver.parent_effective
    need(type(references) is dict and set(references) == set(profile['reference_effective']),
         'complete budget-reference effective weights required')
    for name, value in references.items():
        need(value.dtype == torch.float32 and not value.requires_grad
             and str(value.device) == profile['device']
             and {'dtype': str(value.dtype), 'shape': list(value.shape),
                  'sha256': hashlib.sha256(_words(value, torch)).hexdigest()}
             == profile['reference_effective'][name], 'budget reference words changed: ' + name)
    if snapshot is not None:
        for span in snapshot.tensors:
            need(actual[FACTOR_PATHS[span.name]] == {'dtype': 'torch.float32',
                 'shape': list(span.shape), 'sha256': span.sha256}, 'factor words differ: ' + span.name)
    return actual


def load_fresh(factory, active, active_snapshot, snapshot, profile, torch, emit):
    """Return an unpublished instance after every check has completed.

    factory is the trusted owner's partial of the pinned make_head function,
    with source-bound base inputs. emit is its durable phase writer. Neither
    is Agent-selectable code. An exception never returns a candidate handle.
    """
    profile = validate_profile(profile)
    profile_sha = digest(profile)
    need(type(snapshot) is Snapshot, 'typed full native-output snapshot required')
    need(snapshot == parse_snapshot(snapshot.raw, pin(snapshot.raw)), 'snapshot fields differ from its bytes')
    need(type(active_snapshot) is Snapshot
         and active_snapshot == parse_snapshot(active_snapshot.raw, pin(active_snapshot.raw)),
         'complete current snapshot identity required')
    need(type(factory) is functools.partial and factory.func.__name__ == 'make_head',
         'fixed original head factory required')
    path = inspect.getsourcefile(factory.func)
    need(path is not None and pin(Path(path).read_bytes()) == profile['factory_source'],
         'loaded head factory source differs')
    need(environment(torch, profile['device']) == profile['numeric'], 'numeric load environment changed')
    current_before = _check_head(active, torch, profile, snapshot=active_snapshot)
    emit({'phase': 'fresh_factory_intent', 'profile_sha256': profile_sha,
          'snapshot': snapshot.identity(), 'factory_attempts': [0, 1], 'target_copy_returns': 0})
    fresh = None
    returned_copies = 0
    try:
        fresh = factory()
        need(fresh is not active, 'factory returned the current instance')
        _check_head(fresh, torch, profile)
        targets = _parameters(fresh)
        current_storages = [_storage(value) for value in list(_parameters(active).values())
                            + list(_buffers(active).values()) + list(active.parent_effective.values())]
        fresh_parameters = _parameters(fresh)
        fresh_protected = list(_buffers(fresh).values()) + list(fresh.parent_effective.values())
        destinations = [(name, _storage(targets[FACTOR_PATHS[name]])) for name in SHAPES]
        for i, (name, storage) in enumerate(destinations):
            need(storage[1] > 0 and storage[2] > 0
                 and not any(_overlap(storage, other) for other in current_storages)
                 and not any(_overlap(storage, other) for _, other in destinations[:i])
                 and not any(_overlap(storage, _storage(other)) for other in fresh_protected)
                 and not any(_overlap(storage, _storage(other)) for key, other in fresh_parameters.items()
                             if key != FACTOR_PATHS[name]),
                 'candidate target overlaps another target or active storage: ' + name)
        prepared = {}
        for span in snapshot.tensors:
            raw = snapshot.payload[span.begin:span.end]
            value = torch.frombuffer(bytearray(raw), dtype=torch.float32).clone().reshape(span.shape)
            value = value.to(device=profile['device'])
            need(_words(value, torch) == raw, 'prepared source conversion changed F32 words')
            prepared[span.name] = value
        emit({'phase': 'fresh_factory_completed', 'profile_sha256': profile_sha,
              'factory_attempts': [1, 1], 'target_copy_returns': 0,
              'all_six_targets_disjoint_from_current': True})
        with torch.no_grad():
            for span in snapshot.tensors:
                emit({'phase': 'copy_intent', 'tensor': span.name, 'target_copy_returns': returned_copies,
                      'this_copy_attempts': [0, 1], 'destination': 'unpublished-new-instance'})
                targets[FACTOR_PATHS[span.name]].copy_(prepared[span.name])
                returned_copies += 1
                emit({'phase': 'copy_returned', 'tensor': span.name,
                      'target_copy_returns': returned_copies, 'device_completion_confirmed': False})
        if profile['device'] == 'cuda:0':
            emit({'phase': 'device_synchronize_intent', 'target_copy_returns': returned_copies})
            torch.cuda.synchronize(0)
        after = _check_head(fresh, torch, profile, snapshot=snapshot)
        need(environment(torch, profile['device']) == profile['numeric'], 'numeric environment changed during load')
        if _check_head(active, torch, profile) != current_before:
            raise ActiveStateChanged('active parameters changed during candidate load')
        receipt = {'schema': 'hepta.pocket-six-f32-isolated-load.v1',
            'profile_sha256': profile_sha, 'snapshot': snapshot.identity(),
            'factory_attempts': [1, 1], 'target_copy_returns': 6,
            'all_six_targets_disjoint_from_current': True, 'active_full_parameters_unchanged': True,
            'candidate_full_parameters': after, 'device_completion_confirmed': True,
            'model_forward_calls': 0, 'encoder_calls': 0, 'gradient_calls': 0,
            'published': False, 'quality_evaluated': False}
        emit({'phase': 'load_completed', 'receipt': receipt})
        return fresh, receipt
    except BaseException as error:
        fresh = None
        try:
            current_after = _check_head(active, torch, profile)
        except BaseException as verification_error:
            raise ActiveStateUnverified('active state cannot be rechecked; owner fencing required') from verification_error
        if current_after != current_before:
            raise ActiveStateChanged('active state changed; owner fencing required') from error
        raise CandidateDiscarded('unpublished candidate discarded after ' +
                                 str(returned_copies) + ' returned target copies') from error
