# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind one existing native ridge response to exact complete Fit53 F32 bytes.

The native planner has no checkpoint authority. This research handoff authenticates
its anchors, reconstructs every lowered edit, checks the represented-number radius,
and maps the explicit intercept column to b2. It adds no optimizer or model owner.
"""
from fractions import Fraction as F
import hashlib
import json
import math
import struct

from weight_runtime.fit53_storage import decode, TENSOR_MAP


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def fail(reason):
    raise ValueError(reason)


def word(value):
    if type(value) not in (int, float) or not math.isfinite(value):
        fail('FINITE_NUMERIC_F32_REQUIRED')
    try:
        raw = struct.pack('<f', value)
    except (OverflowError, struct.error):
        fail('FINITE_NUMERIC_F32_REQUIRED')
    if not math.isfinite(struct.unpack('<f', raw)[0]):
        fail('FINITE_NUMERIC_F32_REQUIRED')
    return raw


def inspected_snapshot(inspect, read, expected_sha256, expected_bytes):
    """Require same descriptor, full-file identity and the complete tensor map."""
    if (inspect.get('record_format') != 'hepta.rea-model-artifact.v1'
            or inspect.get('operation') != 'inspect_model_artifact'
            or inspect.get('format') != 'safetensors'
            or inspect.get('tensor_count') != 4
            or inspect.get('unknown_storage_count') != 0
            or inspect['source'].get('full_sha256') != expected_sha256
            or inspect['source'].get('size_bytes') != expected_bytes
            or inspect['result'].get('total') != 4
            or inspect['result'].get('next_offset') is not None):
        fail('COMPLETE_NATIVE_INSPECTION_REQUIRED')
    rows = inspect['result']['rows']
    if len(rows) != 4 or {row['name'] for row in rows} != set(TENSOR_MAP):
        fail('NATIVE_TENSOR_DIRECTORY')
    for row in rows:
        wanted = TENSOR_MAP[row['name']]
        if (row['dtype'] != 'F32' or row['shape'] != list(map(str, wanted['shape']))
                or row['byte_length'] != wanted['data_offsets'][1]-wanted['data_offsets'][0]
                or row['storage_length_verified'] is not True):
            fail('NATIVE_TENSOR_LAYOUT')
    if read.get('operation') != 'read_model_artifact':
        fail('NATIVE_FULL_MODEL_READ_REQUIRED')
    for key in ('observed_version', 'header_sha256', 'full_sha256', 'size_bytes'):
        if inspect['source'][key] != read['source'][key]:
            fail('NATIVE_READ_INSPECTION_IDENTITY')
    report = read['result']
    if (report['tensor'] is not None or report['file_offset'] != 0
            or report['offset'] != 0 or report['length'] != expected_bytes
            or report['next_offset'] is not None or report['encoding'] != 'hex'):
        fail('NATIVE_FULL_MODEL_RANGE')
    raw = bytes.fromhex(report['bytes_hex'])
    if len(raw) != expected_bytes or sha(raw) != expected_sha256 or report['sha256'] != expected_sha256:
        fail('NATIVE_COMPLETE_SNAPSHOT_SHA')
    decode(raw)
    return raw


def head_anchor(raw):
    arrays = decode(raw)
    return [row + [arrays['b2'][index]] for index, row in enumerate(arrays['w2'])]


def wire_request(sequence, request):
    value = {'jsonrpc':'2.0','id':sequence,'method':'tools/call',
             'params':{'name':'weight_linear_ridge_plan','arguments':request}}
    return json.dumps(value,separators=(',', ':'),allow_nan=False)+'\n'


def verify_native_call(request, plan, call_record, authority):
    """Verify the full response against the same pinned local stdio invocation.

    Rust hashes serde_json's typed serialization, whose binary64 spelling need
    not equal Python JSON spelling. That digest remains native evidence. Here
    the unchanged qualified client matches response ID on its owned stdio pipe;
    its exact sent request and complete received tool result bind the objective.
    This is trusted installation evidence, not an externally signed capability.
    """
    if (type(call_record) is not dict
            or call_record.get('schema') != 'hepta.weight.owned-stdio-call.v1'
            or call_record.get('tool') != 'weight_linear_ridge_plan'
            or call_record.get('binary_sha256') != authority['binary_sha256']
            or call_record.get('client_source_sha256') != authority['client_source_sha256']
            or type(call_record.get('sequence')) is not int or call_record['sequence'] <= 0
            or type(call_record.get('owned_child_pid')) is not int or call_record['owned_child_pid'] <= 0
            or call_record.get('matching_response_id_verified_by_original_client') is not True):
        fail('ORIGINAL_PINNED_STDIO_CALL_REQUIRED')
    expected_wire = wire_request(call_record['sequence'],request)
    if (call_record.get('request_wire') != expected_wire
            or call_record.get('request_wire_sha256') != sha(expected_wire.encode())
            or canonical(call_record.get('arguments')) != canonical(request)):
        fail('FULL_PLANNER_OBJECTIVE_DIFFERS_FROM_AUTHENTICATED_CALL')
    result = call_record['result']
    if (result.get('isError') is True or len(result.get('content',[])) != 1
            or result['content'][0].get('type') != 'text'
            or call_record.get('result_sha256') != sha(canonical(result))):
        fail('COMPLETE_ORIGINAL_PLANNER_RESPONSE_REQUIRED')
    actual = json.loads(result['content'][0]['text'])
    if canonical(actual) != canonical(plan):
        fail('PLANNER_RESPONSE_DIFFERS_FROM_AUTHENTICATED_CALL')
    return sha(canonical(call_record))


def bind_head(raw, expected_sha256, request, plan, radius, *, call_record, authority):
    authenticated_call_sha = verify_native_call(request,plan,call_record,authority)
    if sha(raw) != expected_sha256:
        fail('PINNED_CHECKPOINT_REQUIRED')
    anchors = head_anchor(raw)
    if (type(radius) not in (int, float) or not math.isfinite(radius) or radius < 0
            or request.get('max_update_l2_norm') != radius
            or plan.get('max_update_l2_norm') != radius):
        fail('PREDECLARED_RADIUS_BINDING')
    if (plan.get('schema') != 'hepta.weight.proximal-ridge-plan.v1'
            or plan.get('features') != 49 or plan.get('outputs') != 4
            or plan.get('rows') != len(request['features'])
            or plan.get('f32_tensor_layout') != '[outputs,features], row-major little endian'
            or plan.get('gradient_steps') != 0
            or plan.get('source_weights_verified') is not False
            or plan.get('production_eligible') is not False):
        fail('EXISTING_NATIVE_RIDGE_CONTRACT')
    supplied = request['base_weights']
    lowered = plan['weights_f32']
    if (type(supplied) is not list or type(lowered) is not list
            or len(supplied) != 4 or len(lowered) != 4
            or any(type(row) is not list or len(row) != 49 for row in supplied+lowered)):
        fail('EXPLICIT_FOUR_HEAD_INTERCEPT_LAYOUT')
    for row in range(4):
        for column in range(49):
            anchor_word = word(anchors[row][column])
            value = supplied[row][column]
            if word(value) != anchor_word or struct.unpack('<f', anchor_word)[0] != value:
                fail('PLANNER_ANCHOR_NOT_EXACT_CHECKPOINT_F32')
    if any(row[3] != 0 for row in request['sample_weights']):
        fail('UNFITTED_BELIEF_REQUIRED')
    if any(word(lowered[3][column]) != word(anchors[3][column]) for column in range(49)):
        fail('BELIEF_LOGIT_HEAD_MUST_REMAIN_EXACT')
    if (plan.get('base_f32_rounding_max_absolute') != 0
            or plan.get('f32_update_budget', {}).get('within_budget') is not True):
        fail('NATIVE_EXACT_F32_BUDGET_REQUIRED')
    header_size, = struct.unpack('<Q', raw[:8])
    data_start = 8 + header_size
    candidate = bytearray(raw)
    exact_edits = []
    members = {'network.w2': [], 'network.b2': []}
    squared = F()
    member_squared = {name: F() for name in members}
    for row in range(4):
        for column in range(49):
            old, new = word(anchors[row][column]), word(lowered[row][column])
            if old == new:
                continue
            flat = 49 * row + column
            exact_edits.append({'index': flat, 'expected_hex': old.hex(), 'replacement_hex': new.hex()})
            name, index = ('network.b2', row) if column == 48 else ('network.w2', 48*row+column)
            members[name].append({'index': index, 'expected_hex': old.hex(), 'replacement_hex': new.hex()})
            absolute = data_start + TENSOR_MAP[name]['data_offsets'][0] + 4*index
            if bytes(candidate[absolute:absolute+4]) != old:
                fail('INTERCEPT_TO_TENSOR_OFFSET')
            candidate[absolute:absolute+4] = new
            difference = F(struct.unpack('<f', new)[0]) - F(struct.unpack('<f', old)[0])
            squared += difference*difference
            member_squared[name] += difference*difference
    reported_edits = plan.get('f32_element_edits')
    if (type(reported_edits) is not list or any(type(edit) is not dict
            or set(edit) != {'index', 'expected_hex', 'replacement_hex'}
            or type(edit['index']) is not int for edit in reported_edits)):
        fail('TYPED_NATIVE_ELEMENT_EDITS_REQUIRED')
    if (reported_edits != exact_edits or plan.get('f32_edit_count') != len(exact_edits)
            or not 1 <= len(exact_edits) <= 147):
        fail('ALL_NATIVE_F32_EDITS_MUST_MATCH_LOWERED_WEIGHTS')
    if squared > F(radius)*F(radius):
        fail('EXACT_REPRESENTED_F32_GLOBAL_RADIUS')
    result = bytes(candidate)
    decoded = decode(result)
    before = decode(raw)
    for name in ('w1', 'b1'):
        start, end = TENSOR_MAP['network.'+name]['data_offsets']
        if result[data_start+start:data_start+end] != raw[data_start+start:data_start+end]:
            fail('REPRESENTATION_CHANGED_OUTSIDE_HEAD_PLAN')
    if decoded['w2'][3] != before['w2'][3] or decoded['b2'][3] != before['b2'][3]:
        fail('BELIEF_LOGIT_HEAD_MUST_REMAIN_EXACT')
    mapping = [{'tensor_name': name, 'edits': edits, 'maximum_update_l2_norm': radius}
               for name, edits in sorted(members.items()) if edits]
    receipt = {'schema': 'hepta.fit53.native-ridge-cohort-binding.v1',
        'source_sha256': expected_sha256, 'candidate_sha256': sha(result),
        'planner_input_sha256': sha(canonical(request)),
        'planner_response_sha256': sha(canonical(plan)),
        'native_planner_request_sha256': plan['request_sha256'],
        'owned_stdio_call_sha256': authenticated_call_sha,
        'objective_binding':'complete request and complete response on the same pinned binary/client owned stdio call ID',
        'native_request_digest_independently_reimplemented':False,
        'external_signed_authorization':False,
        'mapping_sha256': sha(canonical(mapping)), 'edits': len(exact_edits),
        'explicit_bias_column': 48, 'global_radius_exact': str(F(radius)),
        'squared_update_exact': str(squared),
        'member_squared_updates_exact': {name: str(value) for name,value in member_squared.items()},
        'all_four_tensors_validated': True, 'belief_49_words_unchanged': True,
        'representation_words_unchanged': True, 'gradient_steps': 0,
        'native_f32_optimality_certified': False, 'task_value_admitted': False,
        'production_eligible': False}
    return mapping, result, receipt
