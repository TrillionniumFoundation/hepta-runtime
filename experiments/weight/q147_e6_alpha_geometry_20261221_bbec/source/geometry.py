"""Exact four-ray geometry. No new checkpoint or alpha endpoint construction."""
from common import *
from ieee import check_stored32, path_enclosure, ideal_boundary, unchanged_coordinate
import base64, copy, importlib, struct

def rational_json(value):
    if isinstance(value,F):
        return str(value)
    if isinstance(value,dict):
        return {str(k):rational_json(v) for k,v in value.items()}
    if isinstance(value,(list,tuple)):
        return [rational_json(x) for x in value]
    return value

class Bounds:
    def __init__(self):
        self.linear = F(1)
        self.outer = F(1)
        self.linear_rows = [['declared_alpha_upper',1]]
        self.outer_rows = [['declared_alpha_upper',1]]
    def add(self, identity, slack, slope, error):
        need(slack >= 0 and error >= 0, 'admitted baseline and nonnegative error')
        if slope >= 0:
            return
        for name, value in [('linear',slack/(-slope)),('outer',(slack+error)/(-slope))]:
            previous = getattr(self,name)
            rows = getattr(self,name+'_rows')
            if value < previous:
                setattr(self,name,value)
                setattr(self,name+'_rows',[identity])
            elif value == previous:
                rows.append(identity)
    def result(self):
        need(0 <= self.linear <= self.outer <= 1, 'linear/necessary outer ordering')
        return {'U_linear':self.linear,'linear_tight_rows':self.linear_rows,
                'U_outer_necessary':self.outer,'outer_tight_rows':self.outer_rows}

def model_head(model):
    net = model['network']
    need(len(net['w2']) == len(net['b2']) == 4 and all(len(r)==48 for r in net['w2']),
         'original full4x48+bias head')
    return [finite_word(v) for row,bias in zip(net['w2'],net['b2']) for v in [*row,bias]]

def same_non_q(model,reference):
    obj = copy.deepcopy(model)
    obj['network']['w2'][:3] = copy.deepcopy(reference['network']['w2'][:3])
    obj['network']['b2'][:3] = copy.deepcopy(reference['network']['b2'][:3])
    need(canonical(obj)==canonical(reference), 'all literal non-Q fields fixed')

def load_compiled(root, raws, counts, budget):
    import numpy as np
    sys.path.insert(0,str(Path(root)/'dependencies'))
    loader = importlib.import_module('load_shared_problem')
    data = {n:raws['inputs/original_guard/'+n] for n in loader.rational_codec.SHARED_NAMES}
    cp=raws['inputs/provenance/ADMITTED_COMMON_PROTOCOL.json']
    cr=raws['inputs/provenance/ADMITTED_COMMON_RESULT.json']
    report=decode(cr)['common_report']
    expected={'dense_A_sha256':report['A']['sha256'],'dense_rhs_sha256':report['rhs']['sha256'],
              'identities_canonical_sha256':report['identities_sha256'],
              'fixed_components':{k:{a:report[k][a] for a in ('bytes','sha256')} for k in ('q0','lower','upper')}}
    fixed=data['SHARED_PARAMETERS.f64le']
    expected['components']={role:pin(data[name]) for role,name in loader.ROLES.items()}
    expected['fixed_components'].update(B49=pin(fixed[3528:3920]),parent196=pin(fixed[3920:5488]))
    spec={'admitted_common_protocol':{**pin(cp),'base64':base64.b64encode(cp).decode()},
          'admitted_common_result':{**pin(cr),'base64':base64.b64encode(cr).decode()},
          'shared_decoder_expected':expected}
    return loader.load_problem(np,data,spec,counts,budget.check)

def load_models(raws, compiled, counts):
    frozen=decode(raws['inputs/run_v1/CANDIDATES_FROZEN.json'])
    entries={f['relative_path']:f for f in frozen['files']}
    models,heads,bits={},{},{}
    for arm in ('e6',)+ARMS:
        relative=('baselines/e6' if arm=='e6' else 'candidates/'+arm)+'/MODEL.json.gz'
        raw=raws['inputs/run_v1/'+relative]
        need(pin(raw)=={k:entries[relative][k] for k in ('bytes','sha256')}, 'original candidate identity')
        model=decode(raw,True)
        same_non_q(model,compiled['model'])
        heads[arm]=model_head(model)
        bits[arm]=[check_stored32(v) for v in heads[arm][:147]]
        need(struct.pack('<49d',*heads[arm][147:]) == compiled['theta0'][147:].tobytes(),
             'fixed B49 unchanged from original contract')
        models[arm]=model
        counts['non_Q_model_identity_checks']+=1
        counts['input_Q_F32_word_checks']+=147
    guards=decode(raws['inputs/run_v1/ORIGINAL_GUARDS_ALL_ARMS.json'])
    norms={}
    for arm,head in heads.items():
        norm=sum(((F(x)-c)**2 for x,c in zip(head,compiled['parent_exact'])),F(0))
        need(norm==F(guards[arm]['full196_parent_norm_squared_exact']) and norm<=16,
             'each original full196 endpoint remains in same R4')
        norms[arm]=norm
        counts['endpoint_full196_norm_summands']+=196
    need(guards['e6']['passed'] and guards['e6']['outer_box_passed'], 'saved E6 original gates')
    return heads,bits,guards,norms,frozen

class Forms:
    def __init__(self,compiled,vectors,counts,budget):
        self.c,self.vectors,self.counts,self.budget=compiled,vectors,counts,budget
        self.hidden={}
        self.absolute_hidden={}
        self.cache={}
    def h(self,origin,gid,absolute=False):
        key=(origin,gid)
        if key not in self.hidden:
            raw=self.c['old_H_words'] if origin==0 else self.c['new_H_words']
            offset=392*gid if origin==0 else self.c['new_gid_offsets'][gid]
            self.hidden[key]=tuple(F(v) for v in struct.unpack_from('<49d',raw,offset))
            self.counts['saved_H49_words_decoded_to_Fraction']+=49
        if not absolute:
            return self.hidden[key]
        if key not in self.absolute_hidden:
            self.absolute_hidden[key]=tuple(map(abs,self.hidden[key]))
        return self.absolute_hidden[key]
    def value(self,tag,origin,gid,action,absolute=False):
        if action not in (1,2,3):
            return F(0)
        key=(tag,origin,gid,action,absolute)
        if key not in self.cache:
            h=self.h(origin,gid,absolute)
            q=self.vectors[tag][49*(action-1):49*action]
            self.cache[key]=sum((x*y for x,y in zip(h,q)),F(0))
            self.counts['cached_exact_dot_products']+=1
            self.counts['cached_exact_dot_terms']+=49
        else:
            self.counts['cached_exact_dot_hits']+=1
        return self.cache[key]

def analyze(root,raws,counts,budget,output,partial):
    compiled=load_compiled(root,raws,counts,budget)
    heads,bits,guards,norms,frozen=load_models(raws,compiled,counts)
    e=heads['e6'][:147]
    vectors={'e':tuple(map(F,e))}
    bounds={a:Bounds() for a in ARMS}
    enclosures,initial_boundaries={},{}
    for arm in ARMS:
        enc=[path_enclosure(x,y,F(1)) for x,y in zip(e,heads[arm][:147])]
        enclosures[arm]=enc
        vectors['d:'+arm]=tuple(v['d'] for v in enc)
        vectors['err:'+arm]=tuple(v['total_error_bound'] for v in enc)
        initial_boundaries[arm]=[ideal_boundary(b,c) for b,c in zip(bits['e6'],heads[arm][:147])]
        counts['direction_subtraction_enclosures']+=147
        counts['ideal_boundary_coordinates']+=147
    forms=Forms(compiled,vectors,counts,budget)
    shared_rows=[]
    ray_rows={a:[] for a in ARMS}
    endpoint_fail={a:{0:[],1:[]} for a in ARMS}
    minima={0:compiled['old_constant_min'],1:compiled['new_constant_min']}
    identities=compiled['identities']
    need(len(identities)==len(compiled['original_active_rhs'])==13165,'all original active rows')
    for i,(identity,rhs) in enumerate(zip(identities,compiled['original_active_rhs'])):
        if i%32==0:
            partial['last_active_row_started']=i
            budget.check()
        origin,row_id,gid,w,u=identity
        s=forms.value('e',origin,gid,w)-forms.value('e',origin,gid,u)-rhs
        need(s>=0,'E6 fails original exact active row '+str(identity))
        minima[origin]=min(minima[origin],s)
        shared_rows.append({'identity':identity,'original_rhs':rhs,'E6_slack':s})
        for arm in ARMS:
            m=forms.value('d:'+arm,origin,gid,w)-forms.value('d:'+arm,origin,gid,u)
            error=forms.value('err:'+arm,origin,gid,w,True)+forms.value('err:'+arm,origin,gid,u,True)
            bounds[arm].add(list(identity),s,m,error)
            ray_rows[arm].append({'identity':identity,'slack':s,'slope':m,
                                  'uniform_row_rounding_error_bound':error})
            if s+m<0:
                endpoint_fail[arm][origin].append(row_id)
            counts['active_row_direction_substitutions']+=1
        counts['E6_original_active_rows_checked']+=1
    for origin,name in [(0,'old'),(1,'new')]:
        need(minima[origin]==F(guards['e6'][name+'_minimum_slack_exact']),
             'same baseline minimum as original exact checker')
        for arm in ARMS:
            need(endpoint_fail[arm][origin]==guards[arm][name+'_failed_indices'],
                 'alpha1 algebra agrees with original frozen endpoint guard failures')
    box_rows={a:[] for a in ARMS}
    for j,(x,center) in enumerate(zip(vectors['e'],compiled['parent_exact'][:147])):
        half=compiled['halfside']
        for side,s,sign in [('lower',x-(center-half),1),('upper',(center+half)-x,-1)]:
            need(s>=0,'actual E6 lies in original Fraction outer box')
            identity=['fraction_outer_box',side,j]
            for arm in ARMS:
                m=sign*vectors['d:'+arm][j]
                error=vectors['err:'+arm][j]
                bounds[arm].add(identity,s,m,error)
                box_rows[arm].append({'identity':identity,'slack':s,'slope':m,
                                      'uniform_row_rounding_error_bound':error})
                counts['box_direction_substitutions']+=1
            counts['E6_original_Fraction_box_inequalities_checked']+=1
    pins=[]
    def emit(name,value,compressed=False):
        item=save(output/name,rational_json(value),compressed)
        pins.append(item)
        partial['completed_output_files']=pins.copy()
        return item
    shared_pin=emit('SHARED_ACTIVE_ROWS.json.gz',shared_rows,True)
    results=[]
    for arm in ARMS:
        budget.check()
        c=heads[arm][:147]
        failed_box=[j for j,(v,center) in enumerate(zip(c,compiled['parent_exact'][:147]))
                    if not center-compiled['halfside']<=F(v)<=center+compiled['halfside']]
        need(failed_box==guards[arm]['original_Fraction_outer_box_failed_coordinates'],
             'same saved endpoint Fraction box failures')
        bound=bounds[arm].result()
        ul,uo=bound['U_linear'],bound['U_outer_necessary']
        in_linear=[unchanged_coordinate(b,y,ul) for b,y in zip(bits['e6'],c)]
        in_outer=[unchanged_coordinate(b,y,uo) for b,y in zip(bits['e6'],c)]
        linear_noop=all(x['proved'] for x in in_linear)
        entire_noop=all(x['proved'] for x in in_outer)
        need(not entire_noop or linear_noop,'outer containment implies subinterval containment')
        boundary=initial_boundaries[arm]
        finite=[r['alpha'] for r in boundary if r['alpha'] is not None]
        first=min(finite) if finite else None
        first_rows=[j for j,r in enumerate(boundary) if first is not None and r['alpha']==first]
        error2=sum((x*x for x in vectors['err:'+arm]),F(0))
        endpoint_norm2=max(norms['e6'],norms[arm])
        reserve=16-endpoint_norm2-error2
        rounded_r4=(reserve>=0 and reserve*reserve>=4*endpoint_norm2*error2)
        if entire_noop:
            status='NO_DISTINCT_FEASIBLE_STORED_ENDPOINT_ENTIRE_DECLARED_RAY'
        elif linear_noop:
            status='CONTINUOUS_FEASIBLE_SUBINTERVAL_STORAGE_NOOP_FULL_ROUNDED_RAY_UNRESOLVED'
        else:
            status='GEOMETRY_NOT_EXCLUDED_NO_FEASIBILITY_CLAIM'
        detail={'arm':arm,'bounds':bound,'ideal_first_boundary':first,
                'ideal_first_coordinates':first_rows,'ideal_coordinate_boundaries':boundary,
                'global_rounding_enclosures':enclosures[arm],
                'continuous_subinterval_word_containment':in_linear,
                'necessary_outer_interval_word_containment':in_outer,
                'active_rows':ray_rows[arm],'box_rows':box_rows[arm]}
        detail_pin=emit(arm+'_GEOMETRY.json.gz',detail,True)
        results.append({'arm':arm,'status':status,**bound,
                        'ideal_first_boundary':first,'ideal_first_coordinates':first_rows,
                        'all_actual_words_unchanged_on_continuous_feasible_subinterval_proved':linear_noop,
                        'any_actual_guard_feasible_alpha_in_entire_declared_ray_must_be_E6_proved':entire_noop,
                        'unknown_does_not_assert_feasibility':True,
                        'ideal_full196_R4_entire_segment_by_convexity':True,
                        'rounded_full196_R4_global_sufficient_bound_pass':rounded_r4,
                        'R4_bound_max_endpoint_norm2':endpoint_norm2,
                        'R4_bound_rounding_error_norm2':error2,
                        'detail':detail_pin})
        counts['completed_four_direction_reports']+=1
        counts['interval_containment_coordinate_checks']+=294
        partial['completed_directions']=counts['completed_four_direction_reports']
    need(counts['E6_original_active_rows_checked']==13165 and
         counts['E6_original_Fraction_box_inequalities_checked']==294 and
         counts['saved_old_constant_predicates_checked']==11094 and
         counts['saved_new_constant_predicates_checked']==6022 and
         counts['saved_fixed_B_trust_predicates_checked']==16404,'full original coverage')
    need(counts['cached_exact_dot_terms']<=9*2*13165*49,'predeclared cached term cap')
    return {'directions':results,'shared_active_rows':shared_pin,
            'full_original_predicates':46686,'additional_Fraction_box_inequalities':294,
            'original_active_rhs_not_tightened_solver_rhs':True,
            'all_non_Q_fields_and_fixed_B49_unchanged':True,
            'current_original_endpoint_guard_algebra_crosschecks_passed':True,
            'R4_legacy_center_not_E6_or_ridge_parent':True,
            'input_candidate_freeze':pin(raws['inputs/run_v1/CANDIDATES_FROZEN.json']),
            'actual_alpha_endpoints_evaluated':0,'actual_candidate_models_created':0},pins
