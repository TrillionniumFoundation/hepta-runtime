#!/usr/bin/env python3
"""Read saved records/certificates only; no experiment or native imports/calls."""
import collections, datetime, gzip, hashlib, io, json, math, pathlib, struct, zipfile
from fractions import Fraction

B = pathlib.Path('/workspace/scratch/bd719729a748/recovery_2243/native_shadow_v3_execution')
A, O = B/'actual_once', B/'independent_review_v1'
P = B.parent/'native_shadow_v3_preparation'
FAMILIES = ('static_iid','markov_iid','forced_iid','static_long_shift','markov_high_hazard','double_switch')
REPS, PHASES = ('hcsn','ewma'), ('parent','staged','restored')
inventory = []
def need(x, msg):
    if not x: raise ValueError(msg)
def sha(b): return hashlib.sha256(b).hexdigest()
def desc(b): return dict(bytes=len(b),sha256=sha(b))
def pairs(xs):
    d={}
    for k,v in xs:
        need(k not in d,'duplicate JSON key'); d[k]=v
    return d
def parse(b):
    return json.loads(b, object_pairs_hook=pairs, parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))
def read(p,role=None):
    b=pathlib.Path(p).read_bytes()
    if role: inventory.append(dict(role=role,path=str(p),**desc(b)))
    return b
def emit(name,obj):
    b=(json.dumps(obj,ensure_ascii=False,indent=2,sort_keys=True,allow_nan=False)+'\n').encode()
    with (O/name).open('xb') as f:
        f.write(b); f.flush()
        import os
        os.fsync(f.fileno())
    need(read(O/name)==b,'output readback')
    return dict(file=name,**desc(b))
def main():
    pins={
      A/'RESULT.json':(65460,'918f96078b0a9a3dbfe059b471235bf4d044390fa8066d6cf9d361e4c0b44c87'),
      B/'actual_once.zip':(4942654,'c6e31390560fefc767e9ecac445a27e98b6a01615d3363dc736f08558de5869e'),
      B/'EXTERNAL_TERMINAL_OBSERVATION.json':(1514,'bfefc13c15ab550ce2cb7ef4df803d5d5f35b01afa5e03b3b48e1198363546a7'),
      A/'INPUTS.json':(5569,'b7919672f802ef94b726ce90bb661c5f4427c3d7b9b67cf8a1ec75edec0fdcb5')}
    for p,(n,h) in pins.items():
        b=read(p,'actual/'+p.name); need((len(b),sha(b))==(n,h),'fixed actual '+p.name)
    r=parse(read(A/'RESULT.json')); e=parse(read(B/'EXTERNAL_TERMINAL_OBSERVATION.json'))
    intent=parse(read(B/'ROOT_DISPATCH_INTENT.json','root_dispatch_intent'))
    inputs=parse(read(A/'INPUTS.json')); freeze_raw=read(A/'SOURCE_INPUT_FREEZE.json','source_input_freeze'); freeze=parse(freeze_raw)
    review_raw=read(P/'FINAL_EXECUTION_BINDING_REVIEW.v3.r2.json','final_execution_binding_review')
    need(sha(review_raw)=='1658867be34f19fd37fa45b9620cac967e43bb95e1d330e34f7d344ec6d1341f','final review')
    need(r['status']=='completed' and r['shadow_pass'] is False,'completed/rejected')
    need(e['exit_code']==0 and e['process_reaped'] is True and e['automatic_retry'] is False,'external termination')
    need(e['argv']==intent['argv'] and e['run_id']==intent['run_id']==r['run_id']==inputs['run_id'],'dispatch identity')
    need(intent['dispatch_owner']=='root' and intent['sources_verified']==19 and intent['assets_verified']==18,'root owner')
    need(e['source_input_freeze_sha256']==intent['source_input_freeze_sha256']==r['source_input_freeze_sha256']==sha(freeze_raw),'freeze chain')
    need(e['review_sha256']==intent['review_sha256']==sha(review_raw),'review chain')
    need(freeze['inputs']==inputs and freeze['input_manifest_sha256']==r['input_manifest_sha256']==sha(read(A/'INPUTS.json')),'manifest chain')
    need(freeze['physical_continuation']==r['physical_continuation'] and freeze['cumulative_accounting']==r['cumulative_accounting'],'prior accounting preserved')
    for n in ('stdout.log','stderr.log'): need(desc(read(B/n,'outer/'+n))==e[n],'outer log')
    need(read(B/'stderr.log')==b'','empty stderr')
    need(len(freeze['source_files'])==19,'19 source files')
    for n,d in freeze['source_files'].items(): need(desc(read(A/'sources'/n,'source/'+n))==d,'source freeze '+n)
    assets=inputs['assets']; need(len(assets)==18,'18 input assets')
    for role,d in assets.items():
        need(desc(read(d['path'],'input/'+role))=={'bytes':d['bytes'],'sha256':d['sha256']},'asset '+role)
        need(r['input_sha256'][role]==d['sha256'],'result asset')
    for role in ('field_library','ndu_library','exact_oracle_source','q16_oracle_source'):
        suffix='.so' if role.endswith('_library') else '.py'
        need(sha(read(A/'pinned_native'/(role+suffix)))==assets[role]['sha256'],'native/source snapshot')
    zb=read(B/'actual_once.zip'); artifact=parse(read(B/'actual_once.artifact.json','artifact_receipt'))
    need(artifact['bytes']==len(zb) and artifact['sha256']==sha(zb) and artifact['within_32MiB'] is True,'artifact receipt')
    need(len(zb)<=r['artifact_stored_zip_bound_bytes']<=32*1024**2,'artifact bound')
    members=[]
    with zipfile.ZipFile(io.BytesIO(zb)) as z:
        names=z.namelist(); need(len(names)==len(set(names))==87,'unique archive')
        for name in names:
            p=pathlib.PurePosixPath(name)
            need(not p.is_absolute() and '..' not in p.parts and not name.endswith('/'),'safe archive name')
            b=z.read(name); need(b==read(A/name),'archive/local '+name)
            members.append(dict(member=name,**desc(b)))
        need(set(names)=={str(p.relative_to(A)) for p in A.rglob('*') if p.is_file()},'all actual files archived')
    with zipfile.ZipFile(assets['audit_artifact']['path']) as z: eps=z.read('bound_inputs/0068/EPISODES.jsonl.gz')
    need(sha(eps)=='0066ad620e94aff521319cbc0094d19edf20bb35522255b1c88ff3ee4fb7dd44','fixed panel')
    decoded=gzip.decompress(eps)
    need(sha(decoded)=='2aa75fc5305f33a7f99ddfa67d92d0ee107488ac8df5a46ee9b5955e1b5fc55f','decoded panel')
    rows=[parse(x) for x in decoded.splitlines()]; need(len(rows)==1536,'all panel rows')
    designs={}
    for k,row in enumerate(rows):
        g,pair,mirror=k//256,(k%256)//2,(1 if k%2==0 else -1)
        seed=2026123100+100000*g+pair
        need(tuple(row[x] for x in ('scenario','scenario_index','pair','seed','mirror','row_id'))==(FAMILIES[g],g,pair,seed,mirror,2*seed+int(mirror==-1)),'row identity')
        for rep in REPS:
            v=row['features'][rep]+row['joint']
            need(len(v)==48 and all(math.isfinite(x) for x in v),'finite saved design')
            designs[rep,k]=sha(struct.pack('<48d',*v))

    owners=r['owners']; need(set(owners)=={r['run_id']+'/'+rep for rep in REPS},'two owners')
    fields, field_receipts={},{}
    for rep in REPS:
        oid=r['run_id']+'/'+rep; owner=owners[oid]; stage,restore=owner['native_receipts']
        need(owner['generation']=='2' and owner['observed_byte_state']=='parent','final parent generation')
        need(owner['parent_bytes_exact'] is owner['restore_confirmed'] is owner['canaries_intact'] is True,'restoration')
        need(owner['unconfirmed_transition'] is None and owner['unknown_native_outcome'] is False,'no unknown transition')
        parent,candidate=restore['after_sha256'],stage['after_sha256']
        need(parent==owner['current_sha256']==owner['expected_parent_sha256'],'restored digest')
        fields[rep]=dict(parent=parent,staged=candidate,restored=parent)
        for i,rec in enumerate((stage,restore)):
            before,after=(parent,candidate) if i==0 else (candidate,parent)
            need(rec['kind']=='field96' and rec['bytes']==384 and rec['abi_status']==rec['core_status']==0 and rec['return_u64']=='0','field status')
            need(rec['target_address']==owner['target_address'],'same target')
            need(rec['expected_sha256']==rec['before_sha256']==before and rec['desired_sha256']==rec['after_sha256']==after,'field transition')
            b=bytes.fromhex(rec['after_hex']); need(len(b)==384 and sha(b)==after,'all field bytes')
            need(rec['inputs_unchanged'] is rec['target_canary_unchanged'] is rec['same_allocation'] is True,'field canary/ownership')
            d=rec['binding']
            need(d['owner_id']==oid and d['representation']==rep and d['owner_generation']==str(i) and rec['confirmed_next_generation']==str(i+1),'generation transition')
            need(d['phase']==('stage' if i==0 else 'restore') and d['production_adoption'] is False and d['installed_code_lease'] is None,'isolated scope')
            field_receipts[rec['call']]=rec
    need(len({x['target_address'] for x in owners.values()})==2 and set(field_receipts)=={1,2,3,4},'two targets/four transactions')
    headraw=read(A/'HEAD_READOUTS.jsonl.gz','head_log')
    heads=[parse(x) for x in gzip.decompress(headraw).splitlines()]; need(len(heads)==9216,'head records')
    phases=collections.Counter(); parent_bytes={}; correct=collections.defaultdict(list); max_error=Fraction(); zeros=0
    for n,rec in enumerate(heads):
        rep,phase,k=REPS[n//4608],PHASES[(n%4608)//1536],n%1536; row=rows[k]
        need((rec['representation'],rec['phase'],rec['row_index'])==(rep,phase,k),'head phase/index')
        oid=r['run_id']+'/'+rep
        need(rec['owner_id']==oid and rec['target_address']==owners[oid]['target_address'] and rec['owner_generation']==str(PHASES.index(phase)),'head target/generation')
        need(rec['status']=='qualified' and rec['field_sha256']==fields[rep][phase],'head field')
        role=rep+('_nonnegative_residual' if phase=='staged' else '_parent')
        need(rec['saved_role']==role,'fixed field role')
        need(all(rec[x]==row[x] for x in ('row_id','scenario','pair','mirror','label')),'head row identity')
        need(rec['design_f64le_sha256']==designs[rep,k],'design bytes')
        value,saved=float.fromhex(rec['score_hex']),float.fromhex(rec['saved_score_hex'])
        need(math.isfinite(value) and math.isfinite(saved),'finite scores')
        b=struct.pack('<d',value)
        need(b.hex()==rec['score_f64le_hex'] and struct.pack('<d',saved)==struct.pack('<d',row['scores'][role]),'saved score bits')
        exact,bound=Fraction(rec['exact_score']),Fraction(rec['bound_exact'])
        ae,se=abs(Fraction(value)-exact),abs(Fraction(saved)-exact)
        need(bound>=0 and ae==Fraction(rec['actual_error_exact']) and se==Fraction(rec['saved_error_exact']),'enclosure certificate arithmetic')
        need(ae<=bound and se<=bound and rec['actual_inside'] is rec['saved_inside'] is True,'enclosure inequality')
        need((value>0)==(saved>0) and rec['decision_agrees'] is True,'saved decision')
        need(rec['correct']==int((1 if value>0 else -1)==row['label']),'recorded correctness')
        if phase=='restored': need(rec['parent_score_bytes_restored'] is True and b==parent_bytes[rep,k],'all restored output bytes')
        elif phase=='parent': parent_bytes[rep,k]=b
        correct[rep,phase].append(rec['correct']); phases[oid+'/'+phase]+=1
        max_error=max(max_error,ae,se); zeros+=int(value==0)
    need(dict(phases)=={k:v['qualified'] for k,v in r['counts']['per_phase'].items()},'phase counts')
    need(all(v==dict(attempted=1536,returned=1536,qualified=1536) for v in r['counts']['per_phase'].values()),'complete phases')
    need(all(r['counts'][k]==9216 for k in ('head_attempts','head_returns','head_qualified')),'total heads')
    need(r['counts']['output_dot_products_attempted']==r['counts']['output_dot_products_returned']==18432,'row dots')
    laws=parse(read(A/'SHADOW_LAWS.json','saved_laws')); comparisons=r['comparisons']
    need(len(laws)==len(comparisons)==14,'law comparisons')
    fresh=parse(read(A/'input_evidence/fresh_results.json','logical_unique_panel_results'))
    law_summary=[]; gates=[]; receipts={}
    for j,(law,comp) in enumerate(zip(laws,comparisons)):
        rep,family=REPS[j//7],(*FAMILIES,'six_family_same_index_combination')[j%7]
        need((law['representation'],law['family'])==(rep,family)==(comp['representation'],comp['family']),'law identity')
        need(parse(read(A/'laws'/(rep+'_'+family+'.json')))==law,'individual laws')
        raw_laws={}; certificates={}
        for role,phase in (('parent','parent'),('candidate','staged')):
            groups=[[sum(correct[rep,phase][256*g+2*k:256*g+2*k+2]) for k in range(128)] for g in range(6)]
            counts=groups[j%7] if j%7<6 else [sum(group[k] for group in groups) for k in range(128)]
            d=2 if j%7<6 else 12; item=law[role]
            need(item['correct_counts']==counts and item['denominator']==d,'law recorded correctness')
            values=[float(c/d)-1.25 for c in counts]; b=struct.pack('<128d',*values)
            need(item['values']==values and item['binary64_hex']==[v.hex() for v in values],'law float expression order')
            need(item['bytes']==1024 and item['f64le_hex']==b.hex() and item['f64le_sha256']==sha(b),'law input bytes')
            ideal=[Fraction(c,d)-Fraction(5,4) for c in counts]; errs=[Fraction(v)-x for v,x in zip(values,ideal)]
            need(item['ideal_rational']==[str(x) for x in ideal] and item['stored_minus_ideal_exact']==[str(x) for x in errs],'law rational certificates')
            need(Fraction(item['maximum_absolute_rounding_error_exact'])==max(abs(x) for x in errs),'law rounding bound')
            need(all(Fraction(-9,4)<=Fraction(v)<=Fraction(-1,4) for v in values),'Q16 domain')
            q=[]
            for v in values:
                z=-Fraction(v)*65536+Fraction(1,2); q.append(z.numerator//z.denominator)
            cert=comp['host_q16_oracle']['baseline' if role=='parent' else 'candidate']
            S,T=sum(q),sum(x*x for x in q); aa=(128*65536)**2+128*T-S*S; k=cert['isqrt_A']
            need(cert['S']==S and cert['T']==T and cert['A']==aa and k*k<=aa<(k+1)*(k+1),'integer sqrt witness')
            need(cert['C']==10*S+k and 0<=cert['C']<2**28 and 0<=aa<=2**47,'Q16 integer bounds')
            raw_laws[role]=b; certificates[role]=cert

        diff=certificates['parent']['C']-certificates['candidate']['C']; status=1 if diff>1281 else 2 if diff< -1281 else 0
        oracle=comp['host_q16_oracle']; packed=status|(certificates['parent']['C']<<2)|(certificates['candidate']['C']<<30)
        interval=[Fraction(diff-1281,83886080),Fraction(diff+1281,83886080)]
        need(oracle['C_difference']==diff and oracle['status']==status and oracle['packed']==packed,'Q16 decision')
        need([Fraction(x) for x in oracle['delta_F_interval']]==interval,'Q16 error interval')
        native=comp['native']
        need(native['call']==j+1 and native['kind']=='ndu128_q16' and native['abi_status']==0 and native['core_status']==native['status']==status,'native NDU status')
        need(int(native['return_u64'])==status and int(native['packed_u64'])==packed and native['output_hex']==struct.pack('<Q',packed).hex(),'packed native output')
        need(native['Cbase']==certificates['parent']['C'] and native['Ccandidate']==certificates['candidate']['C'],'native C values')
        need(native['input_bytes']==2048 and native['input_sha256']==sha(raw_laws['parent']+raw_laws['candidate']),'actual NDU input')
        need(native['source_unchanged'] is native['canaries_unchanged'] is True,'NDU canaries')
        need(native['binding']==law['binding'],'law/receipt binding')
        bind=law['binding']
        need(bind['atoms']==128 and bind['probability']=='1/128' and bind['parent_consumption_generation']=='0' and bind['candidate_consumption_generation']=='1' and bind['current_restored_generation']=='2','law generations')
        need(bind['parent_law_sha256']==sha(raw_laws['parent']) and bind['candidate_law_sha256']==sha(raw_laws['candidate']),'law hash binding')
        need(comp['no_sign_claim_about_ideal_rational_law'] is True,'ideal-law boundary')
        if status: need(comp['exact_stored_binary64_law_order']==(1 if status==1 else -1),'saved exact-order consistency')
        receipts['ndu128_q16',j+1]=native
        law_summary.append(dict(representation=rep,family=family,C_difference=diff,status=status,delta_F_interval=[str(x) for x in interval],saved_exact_order=comp['exact_stored_binary64_law_order']))
        if j%7<6:
            difference=sum(law['candidate']['correct_counts'])-sum(law['parent']['correct_counts'])
            required=13 if family in ('static_iid','static_long_shift') else -5; gate=difference>=required
            need(gate is r['original_task_gates'][rep][family] is fresh['task_admission'][rep]['gates'][family],'unchanged original task gate')
            need(difference/256==fresh['task_admission'][rep]['changes'][family],'original accuracy delta')
            original=fresh['summaries'][family]['comparisons'][rep+'_nonnegative_residual__vs__'+rep+'_parent']
            need(difference==original['repairs']-original['regressions'],'original repair/regression counts')
            for role,phase in (('parent','parent'),('nonnegative_residual','staged')):
                total=sum(correct[rep,phase][256*(j%7):256*(j%7+1)])
                summary=fresh['summaries'][family]['methods'][rep+'_'+role]
                need(summary['correct']==total and summary['accuracy']==total/256,'original accuracy')
            gates.append(dict(representation=rep,family=family,correct_change=difference,accuracy_change=difference/256,required_correct_change=required,pass_gate=gate))
    need(sum(x['pass_gate'] for x in gates)==10 and all(x['family']=='markov_high_hazard' for x in gates if not x['pass_gate']),'two task failures')
    need(r['all_original_task_gates'] is False,'task rejection retained')
    for rep in REPS:
        need(r['composite_q16_clear_improvement'][rep] is True and next(x for x in law_summary if x['representation']==rep and x['family']=='six_family_same_index_combination')['status']==1,'combination improvement')
    need(r['shadow_pass']==(all(x['pass_gate'] for x in gates) and all(r['composite_q16_clear_improvement'].values())),'conjunctive acceptance')
    for call,rec in field_receipts.items(): receipts['field96',call]={k:v for k,v in rec.items() if k!='confirmed_next_generation'}
    events=[parse(x) for x in read(A/'NATIVE_RECEIPTS.jsonl','native_event_log').splitlines()]
    need(len(events)==36,'36 native events')
    need([x['monotonic_seconds'] for x in events]==sorted(x['monotonic_seconds'] for x in events),'monotonic native log')
    event_counts=collections.Counter()
    for attempt,returned in zip(events[::2],events[1::2]):
        need(attempt['event']=='native_attempt' and returned['event']=='native_return','attempt-return pairing')
        key=attempt['kind'],attempt['call']; need(key==(returned['kind'],returned['call']),'native pair identity')
        need({k:v for k,v in returned.items() if k not in ('event','monotonic_seconds')}==receipts[key],'event/result equality')
        need(all(returned[k]==v for k,v in attempt.items() if k not in ('event','monotonic_seconds')),'native attempt input retained')
        event_counts[key[0]]+=1
    need(event_counts=={'field96':4,'ndu128_q16':14},'native operation counts')
    need(r['native_counts']==dict(field_attempts=4,field_returns=4,ndu_attempts=14,ndu_returns=14),'result native counts')
    common={'shadow_protocol_sha256':freeze['protocol_sha256'],'shadow_source_input_freeze_sha256':sha(freeze_raw),'fresh_raw_record_sha256':sha(eps),'science_execution_id':freeze['fresh_execution_id']}
    need(all(all(rec['binding'][k]==v for k,v in common.items()) for rec in receipts.values()),'common native provenance')
    for k in ('core_state_forward_calls','generator_calls','new_seed_pairs','new_candidates','lp_calls','training_steps','native_compiles','vm_fallback_calls','production_adoptions','old_qualification_calls_recounted'):
        need(r[k]==0,'zero additional category '+k)
    need(r['saved_rows_loaded']==1536 and r['all_identity_numeric_target_checks_passed'] is r['composite_numeric_qualification'] is r['source_unchanged'] is r['inputs_unchanged'] is True,'identity and numerics')
    physical=r['physical_continuation']
    need(physical['status']==physical['continuation_v2_status']==physical['numerical_audit_v5_status']=='failed','old physical failures preserved')
    need(physical['original_360_second_contract_status']=='CLOSED_FAILED' and physical['refused_unbound_open_attempts']==4 and physical['refused_open_paths']=='UNKNOWN_NOT_RECORDED','failed guard preserved')
    need(physical['numerical_audit_v5_owner_counts_finalized'] is physical['numerical_audit_v5_strict_input_guard_pass'] is physical['numerical_audit_v4_inner_certificate_original_bytes_recovered'] is physical['original_outer_receipt_original_bytes_restored'] is False,'no historical receipts fabricated')
    accounting=r['cumulative_accounting']
    need(accounting['logical_unique_panel_core_calls']==252034 and accounting['cumulative_actual_core_bounds']==[252230,252426],'unique/physical accounting')
    need(accounting['explicit_rng_counts']['rng_calls_zero_claimed'] is False and accounting['explicit_rng_counts']['raw_bit_generator_word_draws'] is None,'historical RNG boundary')
    need(r['full_core_state_error_enclosure'] is r['crash_safe'] is r['atomic'] is False,'limitations retained')
    need(r['elapsed_seconds']<100<120 and e['elapsed_seconds']<180 and r['maximum_rss_bytes']<512*1024**2 and r['resource_state']['affinity_count']==1,'observed resources')
    inv=emit('BINDING_INVENTORY.json',dict(schema='hepta.native-shadow-readonly-bindings.v1',input_bindings=inventory,output_archive_members=members))

    review={
      'schema':'hepta.native-shadow-actual-independent-review.v1',
      'reviewer':'shadow_resume','review_created_at_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
      'review_pass':True,'execution_completion_evidence_pass':True,'identity_numeric_transaction_evidence_pass':True,
      'quality_adoption_admitted':False,'original_shadow_pass':False,'production_adoptions':0,'run_id':r['run_id'],
      'bindings_inventory':inv,
      'verified':{
        'output_zip_members_byte_equal':len(members),'frozen_source_files':19,'frozen_input_assets':18,
        'saved_episode_records':1536,'head_records':9216,'restored_parent_score_bytes':3072,
        'saved_score_enclosure_certificate_inequalities':18432,'same_target_phase_counts':dict(phases),
        'field_stage_restore_native_calls':4,'ndu_native_calls':14,'native_attempt_and_return_records':36,
        'complete_field_byte_snapshots':4,'stored_Q16_integer_witnesses':28,'stored_law_atom_values_verified':3584,
        'maximum_saved_readout_error_exact':str(max_error),'recorded_zero_scores':zeros,
        'original_task_gates_passed':10,'original_task_gates_total':12,
        'ndu_status_counts':dict(collections.Counter(x['status'] for x in law_summary))},
      'original_task_gates':gates,'stored_law_comparisons':law_summary,
      'owner_restoration':{rep:{k:owners[r['run_id']+'/'+rep][k] for k in ('generation','current_sha256','expected_parent_sha256','parent_bytes_exact','restore_confirmed','canaries_intact','unconfirmed_transition','unknown_native_outcome','observed_byte_state')} for rep in REPS},
      'observed_actual_resources':{'external_exit_code':0,'external_process_reaped':True,'outer_elapsed_seconds':e['elapsed_seconds'],'science_elapsed_seconds':r['elapsed_seconds'],'maximum_rss_bytes':r['maximum_rss_bytes'],'resource_state':r['resource_state'],'limits':r['limits']},
      'original_physical_failures_preserved':physical,
      'accounting_boundary':{'historical_logical_unique_core':252034,'historical_actual_core_interval':[252230,252426],'native_run_additional_core':0,'native_run_cached_heads':9216,'native_run_row_dots':18432,'native_run_native_calls':18,'current_review_head_calls':0,'current_review_native_calls':0,'current_review_model_calls':0},
      'interpretation':[
        'The actual native transaction completed and restored both original field targets and all parent score bytes.',
        'Both original high-hazard task gates fail. Combined artificial-law improvements do not override the twelve-gate conjunction.',
        'HCSN forced_iid has a negative artificial-law NDU comparison while its tolerated finite-panel gate passes; EWMA forced_iid has Q16 status 0.',
        'The 128 equally weighted saved mirror-pair correctness atoms and same-pair-index six-family combination are artificial laws, not observed trading-return or scenario-mixture laws.',
        'The native comparison certifies F over stored binary64 atoms. Ideal-rational transfer and real financial Continuation-Q or Call/Put semantics are not established.',
        'Only saved terminal heads were consumed. No state encoder, reset or First-Passage recurrence was rerun; full-state numerical enclosure remains false.',
        'The isolated transaction requires serialized ownership. Crash safety, concurrent atomic adoption and production readiness are not certified.',
        'Historical physical failures and unknown refused-open paths remain unchanged; the independent data-origin admission is separate.'],
      'review_scope':{
        'mode':'read-only saved-artifact and certificate verification',
        'experiment_modules_imported':0,'native_libraries_loaded':0,'head_dot_products':0,'full_model_forwards':0,
        'original_exact_readout_calls':0,'original_q16_oracle_calls':0,'original_exact_law_oracle_calls':0,
        'new_examples_or_random_numbers':0,'bootstrap_reruns':0,'scientific_reexecutions':0,
        'allowed_operations':'JSON/gzip/ZIP decoding, byte digests, saved-record joins, sign and integer/Fraction certificate checks, aggregate recorded correctness counts.',
        'certificate_boundary':'Saved exact readout centers and bounds were checked for arithmetic consistency and interval inclusion. No new weight-vector product or hidden-state recurrence was evaluated. Saved exact-law-order signs were reconciled with the strict Q16 interval, not recomputed through the original exact-law oracle.'}}
    summary=emit('ACTUAL_NATIVE_INDEPENDENT_REVIEW.v1.json',review)
    print(json.dumps(dict(status='passed',review=summary,inventory=inv,quality_adoption_admitted=False,reviewer_head_native_model_calls=0),sort_keys=True))

if __name__=='__main__': main()
