# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Faults at the real native-plan/cohort seam, before any owner call."""
import copy
import struct

from native_plan_binding import bind_head, word, wire_request, sha, canonical
import json


def qualify(raw, digest, request, plan, radius, *, call_record, authority):
    mutations = []
    r = copy.deepcopy(request)
    bits, = struct.unpack('<I', word(r['base_weights'][0][0]))
    r['base_weights'][0][0] = struct.unpack('<f', struct.pack('<I', bits ^ 1))[0]
    mutations.append(('different_checkpoint_anchor', raw, digest, r, plan, radius))
    r = copy.deepcopy(request)
    r['base_weights'][0].pop()
    mutations.append(('missing_intercept_column', raw, digest, r, plan, radius))
    p = copy.deepcopy(plan)
    p['f32_element_edits'][0]['index'] = (p['f32_element_edits'][0]['index']+1) % 196
    mutations.append(('wrong_flat_to_tensor_index', raw, digest, request, p, radius))
    p = copy.deepcopy(plan)
    p['f32_element_edits'].pop()
    mutations.append(('incomplete_native_edit_list', raw, digest, request, p, radius))
    p = copy.deepcopy(plan)
    p['f32_element_edits'].append(copy.deepcopy(p['f32_element_edits'][0]))
    mutations.append(('duplicate_native_edit', raw, digest, request, p, radius))
    p = copy.deepcopy(plan)
    p['weights_f32'][0][0] = float('nan')
    mutations.append(('nonfinite_lowered_weight', raw, digest, request, p, radius))
    p = copy.deepcopy(plan)
    bits, = struct.unpack('<I', word(p['weights_f32'][3][0]))
    p['weights_f32'][3][0] = struct.unpack('<f', struct.pack('<I', bits ^ 1))[0]
    mutations.append(('unfitted_belief_head_change', raw, digest, request, p, radius))
    mutations.append(('rebound_source_sha256', raw, '0'*64, request, plan, radius))
    mutations.append(('different_predeclared_radius', raw, digest, request, plan, radius/2))
    results = []
    for name, source, source_sha, params, result, bound in mutations:
        # These are explicitly forged copies for independent defensive checks;
        # they are never recorded as actual tool responses or passed to owner.
        fixture_call = copy.deepcopy(call_record)
        fixture_call['arguments'] = params
        fixture_call['request_wire'] = wire_request(fixture_call['sequence'],params)
        fixture_call['request_wire_sha256'] = sha(fixture_call['request_wire'].encode())
        fixture_call['result']['content'][0]['text'] = json.dumps(result,separators=(',',':'))
        fixture_call['result_sha256'] = sha(canonical(fixture_call['result']))
        try:
            bind_head(source, source_sha, params, result, bound,call_record=fixture_call,authority=authority)
        except (ValueError, KeyError, TypeError, IndexError) as error:
            results.append({'fault':name, 'refused':True, 'reason':str(error)})
        else:
            raise ValueError('UNREFUSED_REAL_PLAN_FAULT:'+name)
    for name in ('different_targets_same_anchor_and_radius','different_lambda_same_anchor_and_radius'):
        params = copy.deepcopy(request)
        if name.startswith('different_targets'):
            params['targets'][0][0] += 1.0
        else:
            params['lambda'] *= 2.0
        try:
            # The authentic call is deliberately retained. Same-shaped plans
            # cannot be relabeled as having solved another objective.
            bind_head(raw,digest,params,plan,radius,call_record=call_record,authority=authority)
        except ValueError as error:
            if str(error) != 'FULL_PLANNER_OBJECTIVE_DIFFERS_FROM_AUTHENTICATED_CALL':
                raise
            results.append({'fault':name,'refused':True,'reason':str(error)})
        else:
            raise ValueError('UNREFUSED_PLANNER_OBJECTIVE_REBINDING:'+name)
    return results
