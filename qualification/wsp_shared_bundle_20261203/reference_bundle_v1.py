"""Independent exact qualification of one shared Q147 candidate on two fixed DAGs.

Reuses pinned, previously reviewed pure Fraction/source49 helpers, never their
old per-world operation dispatcher. No hidden/exp/QR computation occurs here.
The graph JSON's oracle/posterior/qstar/optimal fields are never consulted.
All native work and independent arithmetic are reported separately.
"""
from fractions import Fraction as F
import importlib.util
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
OPERATION = 'plan_strict_bundle_transact_neuron_charge244_q147'
SCHEMA = 'hepta.weight.native-strict-two-graph-transaction.v1'
PROFILE = 'original-trunk.fixed-B49.two-native-safe-bfs-goals.shared-Q147.v1'
REGISTRY_PROFILE = 'native-source49.Q-WAIT-READ-REPAIR.weight48-bias1.original-trunk-fixed-B49.v1'
OLD_REFERENCE_SHA = 'baf1845e9a344c47326ba306aa0b2abc6318ea0e39164e6ca4d55b1ed7e94109'
WORK_KEYS = [
    'independent_isa_rne_mul', 'independent_isa_rne_add', 'independent_exact_affine_products',
    'independent_exact_dp_calls', 'independent_exact_dp_states', 'independent_exact_dp_edge_terms',
    'independent_readout_rne_mul', 'independent_readout_rne_add', 'independent_q_score_rows',
    'independent_cover_action_rows', 'independent_cover_edge_terms', 'independent_bfs_visited_states',
    'independent_bfs_examined_edge_terms', 'independent_strict_bound_edge_products',
    'independent_row_derivation_products', 'independent_upward_neighbor_comparisons',
    'independent_rhs_index_comparisons', 'independent_clearance_rows',
    'independent_clearance_neighbor_comparisons', 'independent_clearance_index_comparisons',
    'independent_clearance_point_norm_products', 'independent_presolve_exact_products',
    'independent_union_source_rows', 'independent_union_memberships',
    'hidden_forward_calls', 'new_exp_calls', 'new_qr_calls',
]


def load_prior(path, h):
    h.need(h.sha(path.read_bytes()) == OLD_REFERENCE_SHA, 'pinned prior pure reference source')
    spec = importlib.util.spec_from_file_location('prior_strict_pure_reference', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def save(path, raw):
    with path.open('xb') as file:
        file.write(raw)


def gate_bytes(gate, prior):
    # FullGate is a Rust struct, so its field order is intentional, unlike maps.
    return json.dumps({k:gate[k] for k in prior.GATE_KEYS}, separators=(',', ':'), allow_nan=False).encode()


def prepare_graph(index, directory, gate, record, original, parent_sha, prior, rn, h, work, output):
    h.need(record['graph'] == index and record['gate_request_binding_sha256'] == h.sha(gate_bytes(gate, prior)),
           'ordered graph request identity')
    h.need(gate['minimum_gain_word'] == '0000000000000000' and gate['require_all_states_nondecreasing'] is True,
           'original strict-zero all-state gate')
    graph = h.parse((directory/'GRAPH.json').read_bytes())
    n = len(graph['states'])
    hidden_raw = (directory/'ORIGINAL_H.f64le').read_bytes()
    hidden = list(struct.iter_unpack('<49Q', hidden_raw))
    logits = list(struct.iter_unpack('<4Q', (directory/'ORIGINAL_KEEP_logits.f64le').read_bytes()))
    scores = list(struct.iter_unpack('<6Q', (directory/'ORIGINAL_KEEP_scores.f64le').read_bytes()))
    saved_actions = list(struct.unpack('<'+'q'*n, (directory/'ORIGINAL_KEEP_actions.i64le').read_bytes()))
    h.need(len(hidden) == len(logits) == len(scores) == len(saved_actions) == n, 'complete retained graph arrays')
    h.need(all(abs(h.exact(w)) <= 1 for row in hidden for w in row) and
           all(row[48] == h.word(1.0) for row in hidden), 'complete bounded H49 and exact bias-one')
    goal = record['goal']
    h.need(goal['native_hidden_f64_le_sha256'] == h.sha(hidden_raw), 'native H agrees with original retained words')
    for key in ('graph_sha256','feature_sha256','state_order_sha256','feature_binding_sha256'):
        h.need(goal[key] == gate[key], 'native goal bound original input: '+key)
    h.need(goal['fixed_b49_words_sha256'] == h.sha(struct.pack('<49Q', *original[147:])), 'same fixed B49')
    actions, terminals, trace = prior.readout(original, hidden, logits, scores, prior.masks(graph), rn, h, work, True)
    h.need(actions == saved_actions and trace == goal['native_parent_score_trace_sha256'], 'original source49 full Q/action trace')
    h.need(goal['terminal_score_words_order_0_4_5'] == [[format(row[a],'016x') for a in (0,4,5)] for row in scores],
           'fixed B terminal-score words')
    before = h.exact_dp(graph, actions, work)
    ids = gate['state_ids']
    h.need(h.value_trace(before, ids) == goal['native_parent_exact_values_trace_sha256'], 'all independent original exact values')
    expected_goal, advantages, lower = prior.derive_goal(graph, actions, terminals, before, ids, h, work)
    for key, expected in expected_goal.items():
        h.need(goal[key] == expected, 'complete native safe-BFS goal: '+key)
    h.need(h.sha(h.canonical(goal)) == record['goal_evidence_sha256'], 'entire native goal evidence SHA')
    wire = None
    if goal['available']:
        wire, expected_rows = prior.derive_rows(goal, hidden, original, scores, parent_sha,
                                               record['goal_evidence_sha256'], h, work)
        rows = record['compiled_halfspaces']
        for key, expected in expected_rows.items():
            h.need(rows[key] == expected, 'complete independently derived original P field: '+key)
        h.need(rows['global_infeasibility_claimed'] is False and rows['candidate_existence_proved'] is False,
               'sufficient source family scope')
        save(output/(directory.name+'.SOURCE_P.private.hnplan'), wire)
    else:
        h.need(record['compiled_halfspaces'] is None, 'unavailable goal has no invented rows')
    return dict(index=index, world=directory.name, gate_request=gate, record=record, graph=graph,
                states=n, hidden=hidden, hidden_sha256=h.sha(hidden_raw), logits=logits, scores=scores,
                policy=actions, terminals=terminals, trace=trace, before=before, ids=ids, goal=goal,
                advantages=advantages, lower=lower, wire=wire, after=None, candidate_policy=None)


def merge_rows(graphs, parent_sha, report, h, work):
    unique, lookup, origins, memberships, maps = [], {}, [], [], []
    source_count = 0
    for g in graphs:
        wire, record, index = g['wire'], g['record'], g['index']
        rows = record['compiled_halfspaces']
        dim, count = struct.unpack_from('<II', wire, 8)
        h.need(dim == 147 and len(wire) == 16+count*148*8, 'source P complete fixed geometry')
        mapping = []
        for source_row in range(count):
            raw = wire[16+source_row*148*8:16+(source_row+1)*148*8]
            if raw not in lookup:
                lookup[raw] = len(unique)
                unique.append(raw)
            target = lookup[raw]
            mapping.append(target)
            origins.append({'graph':index,'graph_sha256':g['gate_request']['graph_sha256'],
                            'source_row':source_row,'union_row':target,'complete_row_bytes_sha256':h.sha(raw)})
        source_count += count
        for position, member in enumerate(rows['memberships']):
            memberships.append({'graph':index,'graph_sha256':g['gate_request']['graph_sha256'],
                'source_membership':position,'source_row':member['row'],'union_row':mapping[member['row']],
                'state':member['state'],'state_id':g['ids'][member['state']],
                'witness':member['witness'],'competitor':member['competitor'],'branch':member['branch']})
        maps.append({'graph':index,'graph_sha256':g['gate_request']['graph_sha256'],
                     'goal_evidence_sha256':record['goal_evidence_sha256'],
                     'source_row_binding_sha256':rows['row_binding_sha256'],
                     'source_problem_sha256':h.sha(wire),'source_rows':count,
                     'source_memberships':len(rows['memberships']),'source_row_to_union_row':mapping})
    h.need(unique and source_count == 424 and len(memberships) == 426,
           'fixed two existing complete source systems, not a post-result row selection')
    wire = b'HNPLAN01'+struct.pack('<II',147,len(unique))+b''.join(unique)
    osh, msh, gsh = [h.sha(h.canonical(x)) for x in (origins,memberships,maps)]
    binding = h.framed('hepta.weight.strict-two-graph-semantic-union.v1', [PROFILE.encode(),parent_sha.encode(),
        h.sha(wire).encode(),osh.encode(),msh.encode(),gsh.encode(),struct.pack('<Q',source_count),
        struct.pack('<Q',len(unique)),struct.pack('<Q',len(memberships))])
    expected = {'schema':'hepta.weight.strict-two-graph-semantic-union.v1', 'available':len(unique)<=2048,
        'unavailable_reason':None if len(unique)<=2048 else 'complete unique union exceeds 2048; no rows or memberships were truncated',
        'dimensions':147,'graphs':2,'source_rows':source_count,'complete_unique_rows':len(unique),
        'complete_memberships':len(memberships),'maximum_unique_rows':2048,'truncated_rows':0,'truncated_memberships':0,
        'complete_problem_sha256':h.sha(wire),'unique_rows':[{'row':i,'rhs_word':format(struct.unpack_from('<Q',raw)[0],'016x'),
            'complete_row_bytes_sha256':h.sha(raw)} for i,raw in enumerate(unique)],
        'source_row_origins':origins,'source_row_origins_sha256':osh,'memberships':memberships,
        'memberships_sha256':msh,'graph_maps':maps,'graph_maps_sha256':gsh,'row_binding_sha256':binding,
        'deduplication':'complete F64 RHS and all 147 coefficient bytes only',
        'row_order':'first occurrence in ordered graph then original source row order',
        'graph_permutation_invariance_claimed':False,'one_shared_storage_delta':True,
        'candidate_existence_proved':False,'global_weight_family_infeasibility_claimed':False}
    for key,value in expected.items():
        h.need(report[key] == value, 'lossless complete ordered semantic union: '+key)
    work['independent_union_source_rows'] += source_count
    work['independent_union_memberships'] += len(memberships)
    return wire, binding


def presolve(wire, original, actual, h, work):
    dim, count = struct.unpack_from('<II', wire, 8)
    h.need(dim == 147 and len(wire) == 16+count*148*8, 'presolve wire extent')
    qnorm = sum((h.exact(w)**2 for w in original[:147]), F(0))
    products, processed, previous, certificate = 147, 0, {}, None
    for i in range(count):
        words = struct.unpack_from('<148Q', wire, 16+i*148*8)
        rhs = h.exact(words[0])
        coeff = tuple(h.exact(w) for w in words[1:])
        processed += 1
        if all(x == 0 for x in coeff) and rhs > 0:
            certificate = {'kind':'zero_row_positive_rhs','rows':[i],'positive_rhs':h.scalar(rhs)}
            break
        reverse = tuple(-x for x in coeff)
        if reverse in previous and rhs+previous[reverse][1] > 0:
            old_index, old_rhs = previous[reverse]
            certificate = {'kind':'exact_opposite_rows_positive_rhs_sum','rows':[old_index,i],
                           'positive_rhs_sum':h.scalar(rhs+old_rhs)}
            break
        if rhs > 0:
            squared = sum((a*a for a in coeff), F(0))
            bound = qnorm*squared/4
            products += 147+2
            if rhs*rhs > bound:
                certificate = {'kind':'row_cauchy_excludes_original_ball','rows':[i],
                               'positive_rhs_squared':h.scalar(rhs*rhs),
                               'radius_squared_times_row_norm_squared':h.scalar(bound)}
                break
        if coeff not in previous or rhs > previous[coeff][1]:
            previous[coeff] = (i,rhs)
    expected = {'schema':'hepta.weight.strict-two-graph-scoped-presolve.v1',
        'fixed_semantic_family_in_original_ball_excluded':certificate is not None,
        'certificate':certificate,'rows_processed':processed,'complete_rows':count,
        'exact_multiplications':products,'parameter_coordinates':147,
        'numeric_zero_profile':'both signed zero words map to exact zero; full P bytes remain separately bound',
        'scope':'only the two fixed native safe-witness/BFS sufficient branches in the original Q147 ball',
        'no_certificate_means_feasible':False,'Pplus_was_tested':False,'global_weight_family_infeasibility_claimed':False}
    h.need(actual == expected, 'independent exact zero/opposite/Cauchy scoped presolve')
    work['independent_presolve_exact_products'] += products
    return certificate is not None


def check_summary(summary, report, graphs, original, wire, prior, h):
    sources = []
    for g in graphs:
        i, goal, request = g['index'], g['goal'], g['gate_request']
        sources.extend([
            {'name':f'graph_{i}_compiled_wire','bytes':len(bytes.fromhex(request['graph_wire_hex'])),'sha256':request['graph_sha256']},
            {'name':f'graph_{i}_feature_x85','bytes':len(bytes.fromhex(request['feature_f64_le_hex'])),'sha256':request['feature_sha256']},
            {'name':f'graph_{i}_native_h49','bytes':g['states']*49*8,'sha256':g['hidden_sha256']},
            {'name':f'graph_{i}_native_goal','bytes':len(h.canonical(goal)),'sha256':g['record']['goal_evidence_sha256']},
        ])
    numerical = report['numerical_planning']
    plus = bytes.fromhex(numerical['numerical_problem_wire_hex'])
    certificate = h.canonical(numerical)
    sources.extend([{'name':'native_strict_numerical_problem','bytes':len(plus),'sha256':h.sha(plus)},
                    {'name':'native_strict_clearance_certificate','bytes':len(certificate),'sha256':h.sha(certificate)}])
    h.need(summary['sources'] == sources and bytes.fromhex(summary['problem_wire_hex']) == wire and
           summary['problem_sha256'] == h.sha(wire), 'complete ordered generated sources and semantic P')
    h.need(summary['fixed_b_words'] == [format(w,'016x') for w in original[147:]], 'all fixed B49 words')
    parts = [struct.pack('<Q',len(sources))]
    for source in sources:
        parts.append(h.framed('hepta.weight.conditional-q147-source.v1', [source['name'].encode(),
                     struct.pack('<Q',source['bytes']),source['sha256'].encode()]).encode())
    sources_sha = h.framed('hepta.weight.conditional-q147-sources.v1',parts)
    binding = h.framed('hepta.weight.conditional-q147-summary.v1', [prior.QPROFILE.encode(),
        report['session_parent_sha256'].encode(),report['fixed_noneditable_model_semantics_sha256'].encode(),
        h.sha(wire).encode(),h.sha(struct.pack('<49Q',*original[147:])).encode(),sources_sha.encode(),
        struct.pack('<Q',struct.unpack_from('<I',wire,12)[0]),struct.pack('<Q',147)])
    h.need(summary['summary_binding_sha256'] == binding, 'full shared same-coordinate summary identity')
    return binding


def verify_gate(g, item, proposed, candidate_sha, prior, rn, h, work):
    gate = item['gate']
    h.need(item['graph'] == g['index'] and item['candidate_sha256'] == candidate_sha and item['complete'] is True and
           item['gate_request_binding_sha256'] == g['record']['gate_request_binding_sha256'],
           'same single candidate and original ordered gate')
    actions, terminals, trace = prior.readout(proposed,g['hidden'],g['logits'],g['scores'],prior.masks(g['graph']),rn,h,work,False)
    h.need(terminals == g['terminals'] and gate['parent_actions'] == g['policy'] and gate['candidate_actions'] == actions and
           gate['parent_logit_score_trace_sha256'] == g['trace'] and gate['candidate_logit_score_trace_sha256'] == trace,
           'full same-candidate source49 actions and all score-word traces')
    h.need(gate['parent_hidden_f64_le_sha256'] == g['hidden_sha256'] == gate['candidate_hidden_f64_le_sha256'] and
           gate['candidate_hidden_reused_from_current_parent'] is True and gate['hidden_forwards'] == g['states'] and
           gate['head_forwards'] == 2*g['states'] and gate['exact_policy_evaluations'] == 2,
           'same-call original trunk reuse and exact gate counts')
    after = h.exact_dp(g['graph'],actions,work)
    h.need(gate['parent_exact_values_trace_sha256'] == h.value_trace(g['before'],g['ids']) and
           gate['candidate_exact_values_trace_sha256'] == h.value_trace(after,g['ids']), 'all independent candidate policy values')
    gains = [b-a for a,b in zip(g['before'],after)]
    negative = [i for i,v in enumerate(gains) if v < 0]
    root = g['graph']['initial']
    accepted = gains[root] > 0 and not negative
    h.need(gate['positive_states'] == sum(v>0 for v in gains) and gate['equal_states'] == sum(v==0 for v in gains) and
           [x['state_index'] for x in gate['negative_states']] == negative, 'complete state partition')
    for item in gate['negative_states']:
        i = item['state_index']
        h.need(item['state_id'] == g['ids'][i] and
               h.unscalar({k:item[k] for k in ('coefficient_hex','exponent')}) == gains[i], 'exact negative-state witness')
    for key,value in [('parent_root_value',g['before'][root]),('candidate_root_value',after[root]),('root_gain',gains[root])]:
        h.need(h.unscalar(gate[key]) == value, 'exact gate root quantity: '+key)
    goal = g['goal']
    h.need(all(goal['safe_masks'][i] & (1<<a) and
               (goal['required_actions'][i] is None or goal['required_actions'][i] == a) for i,a in enumerate(actions)),
           'complete actual candidate sufficient-family membership')
    h.need(g['lower'] is not None and gains[root] >= g['lower'] > 0,
           'same original positive BFS path bound attained')
    h.need(gate['internally_compiled_strict_family_membership_verified'] is True and
           gate['internally_compiled_strict_root_bound_verified'] is True and
           gate['accepted'] == accepted and gate['all_states_nondecreasing'] == (not negative) and
           gate['strict_root_gain'] == (gains[root]>0) and gate['require_all_states_nondecreasing'] is True,
           'unchanged full value decision and strict-family certificate')
    g['after'], g['candidate_policy'] = after, actions
    return {'world':g['world'],'states':g['states'],'accepted':accepted,
            'root_gain':h.scalar(gains[root]),'root_gain_f64':float(gains[root]),
            'positive_states':sum(v>0 for v in gains),'equal_states':sum(v==0 for v in gains),'negative_states':negative,
            'action_changes':sum(a!=b for a,b in zip(g['policy'],actions)),
            'strict_root_gain_lower_bound':h.scalar(g['lower']),'candidate_sha256':candidate_sha}


def verify_bundle(inputs, request_raw, report_raw, prior, rn, h, output, expected_native_source):
    request, report = h.parse(request_raw), h.verify_raw_payload(report_raw)
    h.need(request['operation'] == report['operation'] == OPERATION and report['schema'] == SCHEMA and
           report['request_sha256'] == h.sha(request_raw), 'complete captured shared operation identity')
    h.need(report['named_source_binding_sha256'] == expected_native_source and
           report['named_source_binding_is_complete_execution_closure'] is False, 'qualified native source and scope')
    h.need(report['goal_profile'] == request['goal_profile'] == PROFILE and report['per_graph_goal_profile'] == prior.GOAL_PROFILE and
           report['planning_profile'] == request['planning_profile'] == prior.QPROFILE and
           report['objective_profile'] == request['objective_profile'] == prior.OBJECTIVE and
           report['numerical_profile'] == prior.NUMERICAL_PROFILE, 'shared fixed objective/representation/numerical profiles')
    for flag in prior.FALSE_FLAGS + ['unknown_execution_state_is_rollback']:
        h.need(report[flag] is False, 'unsupported shared claim: '+flag)
    for flag in ['original_parent_equals_norm_anchor','one_shared_Q147_delta','all_graphs_required_before_acceptance',
                 'stored_candidate_halfspaces_mandatory']:
        h.need(report[flag] is True, 'missing shared invariant: '+flag)
    h.need(len(request['gates']) == len(report['graphs']) == 2, 'exactly two complete ordered goals')
    parent_raw = bytes.fromhex(request['anchor']['bytes_hex'])
    parent_sha, parent = h.sha(parent_raw), h.parse(parent_raw)
    h.need(parent_sha == request['anchor']['sha256'] == report['session_parent_sha256'] == report['anchor_checkpoint_sha256'],
           'one original parent is the actual norm anchor')
    original = h.head(parent)
    inspected = report['inspection']
    inspected_raw = bytes.fromhex(inspected['serialized_checkpoint_hex'])
    h.need(h.sha(inspected_raw) == inspected['serialized_checkpoint_sha256'] and h.typed(h.parse(inspected_raw)) == h.typed(parent),
           'complete model typed inspection')
    final_raw = bytes.fromhex(report['final_checkpoint_hex'])
    h.need(h.sha(final_raw) == report['final_sha256'], 'complete final artifact SHA')
    domain, registry = report['domain'], report['coordinate_registry']
    norm = sum((h.exact(w)**2 for w in original[:147]),F(0))
    h.need(norm < 4 and h.unscalar(domain['original_q147_squared_norm']) == norm and
           h.unscalar(domain['stored_delta_squared_radius']) == norm/4 and
           domain['opaque_backend_conformance_claimed'] is False and domain['rational_error_bound_verified'] is True,
           'complete original norm and bounded numeric profile')
    u, eta = F(1,1<<53), F(1,1<<1075)
    gamma = 21*98*u/(1-98*u)+98*eta/(1-98*u)+(21*u+49*eta)/(1-u)
    h.need(gamma < 2101*u+149*eta < 2102*u < F(1,1<<40), 'exact uniform source49 error certificate')
    h.need(registry['profile'] == REGISTRY_PROFILE and registry['original_checkpoint_sha256'] == parent_sha and
           registry['named_source_binding_sha256'] == expected_native_source and
           registry['fixed_b49_words_sha256'] == h.sha(struct.pack('<49Q',*original[147:])) and
           registry['coordinate_rows'] == [{'action':1,'role':'WAIT','range':[0,49]},
                                          {'action':2,'role':'READ','range':[49,98]},
                                          {'action':3,'role':'REPAIR','range':[98,147]}] and
           registry['semantic_feature_or_market_provenance_verified'] is False and
           registry['role_names_alone_authorize_parameter_reuse'] is False and
           registry['changing_checkpoint_source_layout_or_routing_requires_new_binding'] is True,
           'fixed original coordinate semantics and explicit provenance boundary')
    h.need(h.sha(h.canonical(registry)) == report['coordinate_registry_sha256'], 'complete coordinate registry binding')
    encoded_gates = b'['+b','.join(gate_bytes(g,prior) for g in request['gates'])+b']'
    h.need(h.sha(encoded_gates) == report['gate_sequence_request_sha256'], 'ordered FullGate struct encoding')
    work = dict.fromkeys(WORK_KEYS,0)
    graphs=[]
    for index,world in enumerate(('IID_000','IID_001')):
        old_request = h.parse((inputs/world/'REQUEST.private.json').read_bytes())
        h.need(old_request['anchor'] == request['anchor'] and old_request['gate'] == request['gates'][index],
               'new shared envelope preserves both prior fixed original requests byte-typed fields')
        graphs.append(prepare_graph(index,inputs/world,request['gates'][index],report['graphs'][index],original,parent_sha,
                                    prior,rn,h,work,output))
    goals_sha = h.framed('hepta.weight.strict-bundle-ordered-goals.v1', [g['record']['goal_evidence_sha256'].encode() for g in graphs])
    h.need(report['ordered_goal_evidence_sha256'] == goals_sha, 'same complete ordered two-goal identity')
    wire = numerical_wire = numerical_reference = None
    row_binding = certificate_sha = summary_binding = program_sha = candidate_sha = decision_sha = ''
    solver_calls = isa_started = isa_completed = materialized_started = materialized_completed = completed = 0
    worlds=[]
    candidate = proposed = None
    outcome={'status':report['status'],'accepted':report['accepted'],'world_order':['IID_000','IID_001'],
             'same_original_anchor_sha256':parent_sha,'one_shared_candidate':True,'work':work,
             'scientific_scope':'fixed two previously seen synthetic-law graphs; no unseen generalization or market authority',
             'fixed_goals':[{'world':g['world'],'available':g['goal']['available'],'target':g['goal']['target'],
                             'path':g['goal']['path'],'strict_root_gain_lower_bound':g['goal']['strict_root_gain_lower_bound']} for g in graphs],
             'both_full_value_gates_exercised':False,'single_candidate_accepted':False,'actual_ISA_single_application_verified':False}
    all_rows = all(g['wire'] is not None and g['record']['compiled_halfspaces']['available'] for g in graphs)
    if all_rows:
        wire,row_binding = merge_rows(graphs,parent_sha,report['semantic_union'],h,work)
        save(output/'SHARED_SEMANTIC_P.private.hnplan',wire)
        if report['semantic_union']['available']:
            excluded=presolve(wire,original,report['presolve'],h,work)
            outcome['fixed_family_presolve_excluded']=excluded
            if not excluded:
                view={'session_parent_sha256':parent_sha,'goal_evidence_sha256':goals_sha,
                      'compiled_halfspaces':report['semantic_union'],'numerical_profile':report['numerical_profile'],
                      'numerical_planning':report['numerical_planning'],
                      'numerical_planning_sha256':report['numerical_planning_sha256']}
                numerical_wire,numerical_reference,certificate_sha=prior.derive_clearance(wire,view,h,work)
                if numerical_wire is not None:
                    summary_binding=check_summary(report['generated_summary'],report,graphs,original,wire,prior,h)
                    save(output/'SHARED_NUMERICAL_PPLUS.private.hnplan',numerical_wire)
    else:
        h.need(report['semantic_union'] is None and report['presolve'] is None, 'incomplete native goals cannot invent a joint problem')
    planning=report['planning']
    if numerical_wire is not None:
        h.need(type(planning) is dict, 'admitted joint P+ has its one bounded proposal result')
    else:
        h.need(planning is None and report['generated_summary'] is None, 'unavailable/excluded branch has no optimizer summary')
    if planning is not None:
        solver_calls=1
        h.need(planning['optimizer_invocations'] == 1 and planning['numerical_planning'] == numerical_reference and
               planning['problem_sha256'] == h.sha(wire) and planning['summary_binding_sha256'] == summary_binding and
               planning['solver']['input_problem_sha256'] == h.sha(numerical_wire) and
               planning['solver']['input_problem_role'] == 'numerical_Pplus', 'exact P versus numerical P+ solver identity')
        for flag in ['candidate_published','policy_quality_verified','exact_optimizer_optimality_verified','source_modified','production_eligible']:
            h.need(planning[flag] is False, 'proposal does not create excess authority: '+flag)
        isa_started,isa_completed=planning['ISA_executions_started'],planning['ISA_executions_completed']
        materialized_started,materialized_completed=planning['candidate_materializations_started'],planning['candidate_materializations_completed']
        h.need(0 <= isa_completed <= isa_started <= 1 and 0 <= materialized_completed <= materialized_started <= isa_completed,
               'one shared ISA and candidate, no hidden repeated per-graph edit')
        program_sha=planning['program_sha256'] or ''
        candidate_sha=planning['planned_candidate_sha256'] or ''
        if isa_completed:
            expected_program=[{'target':'readout','rect':[0,3,0,49],
                'operation':{'opcode':'add','alpha_word':'3ff0000000000000','delta_words':planning['solver']['point_words']}}]
            h.need(planning['program'] == expected_program and h.sha(h.canonical(expected_program)) == program_sha,
                   'one exact actual Q147 add program bound to the shared solver point')
            candidate,original2,proposed=h.apply_one_add(parent,expected_program,rn,work)
            h.need(original2 == original and proposed[147:] == original[147:], 'same original Q147 and protected B49')
            h.need(materialized_completed == 1 and planning['candidate_q147_words'] == [format(w,'016x') for w in proposed[:147]],
                   'complete native candidate storage matches independent RNE64 ISA')
            budget=planning['candidate_budget']
            distance=sum(((h.exact(b)-h.exact(a))**2 for a,b in zip(original[:147],proposed[:147])),F(0))
            h.need(type(budget) is dict and h.unscalar(budget['head_anchor_squared_distance']) == distance and
                   h.unscalar(budget['head_budget_squared']) == norm/4 and budget['head_budget_pass'] == (distance<=norm/4) and
                   budget['structure_budget_pass'] is True and h.unscalar(budget['structure_anchor_squared_distance']) == 0 and
                   h.unscalar(budget['combined_anchor_squared_distance']) == distance and
                   planning['original_trunk_and_b49_storage_verified'] is True, 'actual complete original stored ball and protected trunk')
            outcome['exact_budget']={'distance':h.scalar(distance),'radius_squared':h.scalar(norm/4),'head_budget_pass':distance<=norm/4}
            if planning['stored_candidate_halfspaces'] is not None:
                outcome['exact_halfspaces']=prior.check_stored_semantic_halfspaces(wire,numerical_wire,planning,original,proposed,h,work)
            if planning['proposal_ready']:
                h.need(budget['head_budget_pass'] is True and distance<=norm/4 and
                       planning['stored_candidate_halfspaces']['exact_stored_candidate_satisfies_supplied_halfspaces'] is True,
                       'ready requires original stored radius and every original P row, never just solver success')
            outcome['actual_ISA_single_application_verified']=True
        if planning['proposal_ready']:
            h.need(candidate is not None and proposed is not None and isa_completed == 1 and
                   planning['full_value_gate_started'] is True, 'ready candidate has one real ISA and full gates')
            decision=report['decision']
            h.need(type(decision) is dict and decision['error'] is None and decision['arithmetic_call_counts_complete'] is True and
                   decision['gate_calls_started'] == decision['gate_calls_completed'] == len(decision['gate_results']) == 2,
                   'two complete confirmed gates required for this complete scientific qualification; exceptions remain unconfirmed')
            h.need(decision['candidate_sha256'] == candidate_sha and decision['aggregate_decisions'] == 1 and
                   decision['all_graphs_required'] is True and decision['per_graph_parameter_applications'] == 0,
                   'one aggregate decision on one candidate after both original graph gates')
            for g,item in zip(graphs,decision['gate_results']):
                worlds.append(verify_gate(g,item,proposed,candidate_sha,prior,rn,h,work))
            completed=2
            accepted=all(w['accepted'] for w in worlds)
            h.need(decision['accepted'] == report['accepted'] == accepted, 'atomic all-graph acceptance')
            for key in ['status','final_sha256','final_checkpoint_hex','parent_retained_complete_bytes_verified']:
                h.need(decision[key] == report[key], 'final aggregate transition join: '+key)
            if accepted:
                h.need(h.typed(h.parse(final_raw)) == h.typed(candidate) and report['final_sha256'] == candidate_sha and
                       report['transaction_rollback_verified'] is False and planning['private_parameters_restored'] is False and
                       report['parent_retained_complete_bytes_verified'] is False, 'complete accepted single typed candidate, not rollback')
            else:
                h.need(final_raw == parent_raw and decision['rollback_words_verified'] is True and
                       decision['rollback_complete_source_bytes_verified'] is True and report['transaction_rollback_verified'] is True and
                       planning['private_parameters_restored'] is True, 'complete confirmed aggregate rejection rollback')
            decision_sha=h.sha(h.canonical(decision))
            h.need(report['decision_payload_sha256'] == decision_sha, 'complete aggregate decision serialization')
            outcome.update(both_full_value_gates_exercised=True,single_candidate_accepted=accepted,
                           candidate_sha256=candidate_sha,worlds=worlds)
        else:
            h.need(report['decision'] is None and planning['full_value_gate_started'] is False and
                   planning['private_parameters_restored'] is True, 'planning abstention is not a full value gate or transaction rollback')
            outcome['planning_abstention']=planning['abstention']
    if not completed:
        h.need(report['accepted'] is False and final_raw == parent_raw and report['parent_retained_complete_bytes_verified'] is True and
               report['transaction_rollback_verified'] is False and report['decision'] is None and report['decision_payload_sha256'] is None,
               'unavailable/abstained branch retains original bytes without invented full-gate rollback')
    states=sum(g['states'] for g in graphs)
    expected_work={'graphs_prepared':2,'bound_evidence_admissions':4,'native_hidden_rows':states,
        'native_full_head_rows_at_least':states+(states if completed else 0),
        'native_exact_policy_evaluations_at_least':2+completed,'optimizer_invocations':solver_calls,
        'ISA_executions_started':isa_started,'ISA_executions_completed':isa_completed,
        'candidate_materializations_started':materialized_started,'candidate_materializations_completed':materialized_completed,
        'gate_calls_completed':completed,'arithmetic_call_counts_complete':True,
        'per_graph_parameter_applications':0,'gradient_steps':0,'new_worlds':0,
        'incomplete_call_scope':'completed call counters are lower bounds after an errored gate; unreturned work is not zero'}
    h.need(report['work'] == expected_work, 'complete branch-specific native arithmetic accounting')
    parts=[PROFILE,prior.OBJECTIVE,prior.QPROFILE,parent_sha,report['fixed_noneditable_model_semantics_sha256'],
        report['coordinate_registry_sha256'],report['gate_sequence_request_sha256'],goals_sha,row_binding,certificate_sha,
        summary_binding,program_sha,candidate_sha,decision_sha,report['final_sha256'],report['status'],
        'accepted=true' if report['accepted'] else 'accepted=false']
    h.need(report['bundle_binding_sha256'] == h.framed('hepta.weight.native-strict-two-graph-transaction-binding.v1',[x.encode() for x in parts]),
           'complete shared inspect/compile/plan/edit/verify/final identity chain')
    for g in graphs:
        save(output/(g['world']+'.VALUES.private.json'),h.canonical({'parent':[h.scalar(v) for v in g['before']],
            'candidate':None if g['after'] is None else [h.scalar(v) for v in g['after']]})+b'\n')
    outcome.update(native_work=expected_work,final_checkpoint_sha256=report['final_sha256'],
                   semantic_problem_sha256=None if wire is None else h.sha(wire),
                   numerical_problem_sha256=None if numerical_wire is None else h.sha(numerical_wire),
                   whole_checkpoint_typed_words_verified=True,
                   independent_Rust_float_JSON_byte_serializer_claimed=False,
                   complete_raw_result_payload_SHA_verified=True,old_oracle_or_candidate_used=False,
                   no_reselection_after_failure=True,per_graph_weights_or_candidates_used=False)
    return outcome
