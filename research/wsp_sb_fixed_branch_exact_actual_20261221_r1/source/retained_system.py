"""Bind original archives and reconstruct saved comparisons; no forward."""
import gzip
import json
import re
from fractions import Fraction as F
from archive_inputs import Archive
from saved_bytes_io import need, sha, npz
from q147_linear import comparison, UNIT
import concat_exact_math as old_exact
import exact_branch_core as core

def same(pin, raw):
    return pin == {'bytes':len(raw),'sha256':sha(raw)}

def chunks(archive, spec, prefix='run/'):
    total=0
    for chunk in spec['chunks']:
        name=prefix+chunk['path'];raw=archive.read(name)
        need(same({k:chunk[k] for k in ('bytes','sha256')},raw),'original JSONL chunk identity')
        lines=gzip.decompress(raw).splitlines()
        need(len(lines)==chunk['records'],'original chunk count')
        for line in lines:
            total+=1
            yield json.loads(line)
    need(total==spec['records'],'complete ordered chunk stream')

class RetainedSystem:
    def __init__(self,p,counts,budget):
        self.p,self.c,self.budget=p,counts,budget
        self.archives={}
        for key,pin in p['archives'].items():self.archives[key]=Archive(pin,counts)
        b,s,f=[self.archives[k] for k in ('B177','SB','fixed149')]
        br=b.read('run/RESULT.json');bp=json.loads(br);bo=b.json('owner/OWNER_RESULT.json')
        need(bp['status']=='COMPLETE' and bo['passed'] is True and same(bo['worker_result'],br)
             and bp['baseline_Bellman_equalities_all_exact'] and bp['alias_saved_numerical_identity_qualified']
             and bp['non_Q147_artifact_values_identical'] is True
             and bp['statistics']['groups']==47496 and bp['counts']['states_assigned_to_alias']==76522,
             'original B completed alias/value evidence')
        sr=s.read('run/RESULT.json');sp=json.loads(sr);so=s.json('owner/OWNER_RESULT.json')
        need(sp['status']=='COMPLETE' and sp['accepted_fixed_design'] is False
             and sp['decision']=='SOLE_NUMERICAL_SOLVER_DID_NOT_RETURN_ACCEPTABLE_POINT'
             and sp['protocol_sha256']==p['immutable_original_protocol_sha256']
             and so['passed'] is True and so['child_reaped'] is True and so['returncode']==0
             and same(so['worker_result'],sr),'original numerical-failure event complete')
        numerical_raw=s.read('run/solver/RESULT.json');numerical=json.loads(numerical_raw)
        need(same(sp['solver_result'],numerical_raw) and numerical['solver_status']==2
             and numerical['optimizer_calls_attempted']==numerical['optimizer_calls_returned']==1
             and numerical['point'] is None,'original one solver, no candidate')
        matrix_raw=s.read('run/MATRIX_MANIFEST.private.json');self.matrix=json.loads(matrix_raw)
        need(same(sp['matrix_manifest'],matrix_raw) and self.matrix['shape']==[40589,148]
             and self.matrix['physical_variable_margin']==['0x1','0x100000'],
             'same fixed positive-margin comparison matrix')
        self.plan=s.json('run/UNIQUE_PLAN.private.json')
        self.forced={int(k):int(v) for k,v in self.plan['forced_groups']}
        need(len(self.forced)==len(self.plan['forced_groups'])
             and self.plan['fallback_target_or_witness_search_permitted'] is False,
             'same frozen forced groups without a fallback')
        self.sb=sp
        self.catalog=b.json('preparation/INPUT_CATALOG.private.json')
        pins=b.json('preparation/INPUT_MANIFEST.private.json')['files']
        need(self.catalog['contract']=='B' and self.catalog['old49_baseline']=='candidate_939b'
             and self.catalog['Fresh6_baseline']=='f32_576' and len(pins)==548
             and len(self.catalog['worlds'])==177,'same B contract')
        self.hidden={}
        for name,spec in self.catalog['hidden_sources'].items():
            pin=pins[spec['role']];raw=b.read(pin['path'])
            need(same({k:pin[k] for k in ('bytes','sha256')},raw),'original captured-H member pin')
            arrays=npz(raw,{spec['H_member']:((spec['rows'],49),'<f8'),
                            'masks':((spec['rows'],6),'|b1')},spec['members'])
            self.hidden[name]={'H':arrays[spec['H_member']],'masks':arrays['masks']}
        self.groups=[];self.state_group={}
        for g in chunks(b,bp['groups_artifact']):
            gi=len(self.groups);need(g['group']==gi,'original group order')
            source=self.hidden[g['hidden_source']];off=g['hidden_row']*392
            hraw=source['H'][off:off+392]
            legal=tuple(g['legal_actions']);safe=tuple(g['common_safe_actions'])
            eligible=tuple(g['common_safe_fixed_B_actions'])
            need(legal==tuple(sorted(set(legal))) and all(type(a)is int and 0<=a<6 for a in legal)
                 and set(eligible)<=set(safe)<=set(legal) and eligible,'original legal/safe sets')
            mask=bytes(a in legal for a in range(6))
            need(len(hraw)==392 and sha(hraw)==g['H49_sha256']
                 and sha(hraw+mask)==g['decision_input_sha256']
                 and source['masks'][g['hidden_row']*6:(g['hidden_row']+1)*6]==mask,
                 'complete saved decision input identity')
            fixed=bytes.fromhex(g['fixed_logit_belief_q0_q4_q5_words_hex'])
            need(len(fixed)==40 and g['members'] and g['first_member']==g['members'][0],
                 'fixed terminal-word and representative identity')
            for wi,si in g['members']:
                need(type(wi)is int and type(si)is int and 0<=wi<177
                     and 0<=si<self.catalog['worlds'][wi]['states'] and (wi,si) not in self.state_group,
                     'unique original member')
                self.state_group[wi,si]=gi
            self.groups.append({'legal':legal,'safe':safe,'eligible':eligible,'H':hraw,'fixed':fixed,
                                'first_member':g['first_member'],'H49_sha256':g['H49_sha256']})
            counts['saved_groups_bound']+=1
            if gi%512==0:budget()
        need(len(self.groups)==47496 and len(self.state_group)==76522,'complete fixed alias grouping')
        counts['saved_state_members_bound']=len(self.state_group)
        self.witness=[]
        for w in chunks(s,sp['witness_plan_artifact']):
            gi=len(self.witness);g=self.groups[gi]
            need(w['group']==gi and tuple(w['common_safe'])==g['safe']
                 and tuple(w['fixed_B_eligible'])==g['eligible'] and w['selected'] in g['eligible']
                 and w['forced']==(gi in self.forced)
                 and (gi not in self.forced or w['selected']==self.forced[gi]),
                 'existing witness only; no reselection')
            self.witness.append(w['selected'])
        need(len(self.witness)==47496,'complete existing witness assignments')
        counts['saved_witness_records_bound']=len(self.witness)

    def row(self,gi,a,j):
        g=self.groups[gi]
        need(a in g['legal'] and j in g['legal'],'original legal comparison')
        return comparison(gi,a,j,g['H'],g['fixed'])

    def expected_rows(self):
        for gi,g in enumerate(self.groups):
            a=self.witness[gi]
            for j in g['legal']:
                if j!=a and (gi in self.forced or j not in g['safe']):
                    yield gi,a,j

    def compiled_rows(self):
        expected=iter(self.expected_rows());epigraph=0;comparison_count=0
        for item in chunks(self.archives['SB'],self.matrix['row_order']):
            if 'epigraph_coordinate' in item:
                need(item=={'epigraph_coordinate':epigraph,'two_rows':True},'unchanged epigraph metadata')
                need(next(expected,None) is None,'all comparison records precede epigraph')
                epigraph+=1;continue
            need(epigraph==0,'comparison does not follow epigraph')
            descriptor=next(expected,None)
            need(descriptor==(item['group'],item['desired'],item['other']),'complete fixed branch row order')
            row=self.row(*descriptor)
            need(item['original_strict_tie']==row.strict and item['variable_terms']==len(row.terms)
                 and item['constant_row_exact_only']==(not row.terms),'original exact row type')
            if row.terms:
                biggest=max([abs(-row.constant-(UNIT>>20))]+[abs(v) for _,v in row.terms])
                need(item['positive_row_scale_exponent']==1074-biggest.bit_length(),'same compiler scaling metadata')
            else:
                need(item['positive_row_scale_exponent'] is None
                     and (-row.constant>0 if row.strict else -row.constant>=0),
                     'original constant-only gate still exact')
            yield comparison_count,row
            comparison_count+=1
        need(next(expected,None)is None and comparison_count==113819 and epigraph==147,
             'complete comparison / epigraph totals')

    def old_rows_and_weights(self,limits):
        f=self.archives['fixed149'];raw=f.read('run/RESULT.json');old=json.loads(raw)
        owner=f.json('owner/OWNER_RESULT.json');proof_raw=f.read('run/EXACT_FRACTION_FREE_RESULT.private.json')
        proof=json.loads(proof_raw);weight_raw=f.read('run/FIXED_SUPPORT_MULTIPLIERS.private.json')
        rows=f.json('run/SELECTED_ORIGINAL_ROWS.private.json');weights=json.loads(weight_raw)
        need(old['status']=='COMPLETE' and old['decision']=='PROVEN_IDEAL_ANCHOR_SAFE_EXCLUDED'
             and owner['passed']is True and owner['return_code']==0 and same(owner['worker_result'],raw)
             and same(old['proof'],proof_raw) and proof['passed']is True
             and proof['exact_coefficient_identity']is True and proof['all_original_multipliers_nonnegative']is True
             and proof['objective_upper_bound']==['0x0','0x1'] and proof['support_size']==149
             and proof['support_search']is False and same(proof['proposed_multiplier_artifact'],weight_raw),
             'complete old exact proof and outer acceptance')
        need(weights['support_changed']is False and weights['not_model_parameters']is True
             and weights['support_indices']==rows['indices']
             and len(rows['rows'])==len(weights['weighted_rows'])==149,'same149 no support search')
        out=[];seen=set()
        for idx,obj,w in zip(rows['indices'],rows['rows'],weights['weighted_rows']):
            need(w['row_index']==idx and obj['row_id']==w['row_id'] and obj['row_id'] not in seen,
                 'unchanged original support ordering')
            seen.add(obj['row_id'])
            match=re.fullmatch(r'comparison\.w([0-9]{3})\.s([0-9]+)\.a([0-5])\.j([0-5])',obj['row_id'])
            need(match is not None,'original row must be a comparison, never a box or homogenization row')
            wi,si,a,j=map(int,match.groups());gi=self.state_group[wi,si]
            original=self.row(gi,a,j)
            expected=list(original.terms)
            if original.constant:expected.append((147,original.constant))
            if original.strict:expected.append((148,UNIT))
            terms=tuple((k,core.parse(v,limits)) for k,v in obj['terms'])
            need(all(type(k)is int and 0<=k<149 and v!=0 for k,v in terms)
                 and [k for k,_ in terms]==sorted(set(k for k,_ in terms)),
                 'original sparse coordinates are canonical integer indices')
            need(terms==tuple((k,F(v,UNIT)) for k,v in expected)
                 and obj['rhs']==['0x0','0x1'],'old row equals captured H/fixed scores and original strict tie')
            y=core.parse(w['multiplier'],limits);need(y>=0,'same nonnegative original multiplier')
            oldrow=old_exact.Halfspace(obj['row_id'],terms,F(0))
            out.append({'row':oldrow,'weight':y,'comparison':original,'world':wi,'state':si,
                        'support_index':idx,'group':gi})
            self.c['old_support_rows_bound']+=1
            self.budget()
        return out

    def close(self):
        return {key:a.after() for key,a in self.archives.items()}
