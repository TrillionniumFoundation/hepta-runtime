"""Audit already saved scorer1 outputs; stdlib only, no model/fit/RNG/new weight bound."""
import argparse, csv, hashlib, json, math, struct, time, statistics
from pathlib import Path

def sha(b): return hashlib.sha256(b).hexdigest()
def enc(x): return (json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode()
def pin(p,s=None,n=None):
    b=p.read_bytes()
    if s is not None and sha(b)!=s: raise ValueError('SHA '+str(p))
    if n is not None and len(b)!=n: raise ValueError('size '+str(p))
    return b
def fs(b):
    x=struct.unpack('<'+'f'*(len(b)//4),b)
    assert len(b)%4==0 and all(math.isfinite(v) for v in x)
    return x
def dist(x):
    return dict(count=len(x),minimum=min(x),median=statistics.median(x),maximum=max(x),mean=math.fsum(x)/len(x))
def argmax(z): return max(range(len(z)),key=lambda j:z[j])
def metric(z,y):
    peak=max(z);e=[math.exp(v-peak) for v in z];d=math.fsum(e);p=[v/d for v in e];w=argmax(z)
    return dict(correct=w==y,prediction=w,CE=peak+math.log(d)-z[y],
                Brier=math.fsum((v-int(k==y))**2 for k,v in enumerate(p)),
                true_margin=z[y]-max(z[k] for k in range(7) if k!=y),
                winner_margin=z[w]-max(z[k] for k in range(7) if k!=w))
def metrics(zs,ys):
    q=[metric(z,y) for z,y in zip(zs,ys)]
    return dict(rows=len(q),correct=sum(v['correct'] for v in q),mean_CE=math.fsum(v['CE'] for v in q)/len(q),
                mean_Brier=math.fsum(v['Brier'] for v in q)/len(q),target_class_counts=[ys.count(k) for k in range(7)],
                prediction_counts=[sum(v['prediction']==k for v in q) for k in range(7)],
                true_class_margin=dist([v['true_margin'] for v in q]),winner_margin=dist([v['winner_margin'] for v in q])),q
def diff(b,c):
    x,y=fs(b),fs(c);assert len(x)==len(y)
    d=[abs(v-w) for v,w in zip(x,y)];t=[32*2.**-23*max(1.,abs(v)) for v in x]
    return dict(words=len(x),changed_words=sum(b[i:i+4]!=c[i:i+4] for i in range(0,len(b),4)),byte_exact_tensor=b==c,
                max_absolute_drift=max(d),max_fraction_of_declared_tolerance=max(a/z for a,z in zip(d,t)),passed=all(a<=z for a,z in zip(d,t)))
def ag_diff(xs):
    n=sum(x['words'] for x in xs);c=sum(x['changed_words'] for x in xs)
    return dict(tensors=len(xs),words=n,changed_words=c,unchanged_words=n-c,word_equality_fraction=(n-c)/n,
                byte_exact_tensors=sum(x['byte_exact_tensor'] for x in xs),passed_tensors=sum(x['passed'] for x in xs),
                max_absolute_drift=max(x['max_absolute_drift'] for x in xs),max_fraction_of_declared_tolerance=max(x['max_fraction_of_declared_tolerance'] for x in xs))

def main():
    ap=argparse.ArgumentParser()
    for k in ('prepared','completed','original-files-manifest','prior','output'):ap.add_argument('--'+k,required=True)
    a=ap.parse_args();p,c,prior,o=map(Path,(a.prepared,a.completed,a.prior,a.output));wall,cpu=time.monotonic(),time.process_time()
    o.mkdir(parents=False,exist_ok=False)
    fr=pin(p/'preparation/FREEZE.json','d5c670dc10e2343b980a745dd8854ab1d273ded106c52c08ac9e9c145b92f880')
    f=json.loads(fr);assert len(f['files'])==996
    for r in f['files']:pin(p/r['path'],r['sha256'],r['bytes'])
    omr=pin(Path(a.original_files_manifest),'79ee24b17ffd961d7051ee39ee263c1b86ef1006b6f19625f28d7d76d13d2c9f')
    om=json.loads(omr);assert len(om['files'])==343
    for r in om['files']:pin(c/r['path'],r['sha256'],r['bytes'])
    rr=pin(c/'worker/RESULT.json','1765fa8e941d5244ad2dea3343d40d131999d64dcd5bc69942c94c5e5be20903');result=json.loads(rr)
    owner=json.loads(pin(c/'OWNER_RESULT.json','aefb0f2d9804f0b5b251d6c0351454ed81688d9fe2de5f292d42c4abd12e825f'))
    old=p/'inputs/original72_capture';cm=json.loads(pin(old/'MANIFEST.json','275be5f17c125871fbc7cc319722336d00d0a53db55f8f86a9a0f92796284180'));assert len(cm['records'])==937
    for r in cm['records']:pin(old/r['name'],r['sha256'],r['bytes'])
    mr=pin(p/'inputs/original_pinned_config_or_candidate/candidate_manifest.private.json','4e394fc98e2cce78629ca38f024b403f9fbcf236f5c521167a1dd6861e0ca6a9',219353);m=json.loads(mr)
    ds={k:[] for k in ('scorer3_input','price_logits','action_logits')};labels=[];before=[];after=[];details=[];meta=[]
    for i,r in enumerate(result['rows']):
        row=json.loads((old/f'{i:03d}_receipt.json').read_bytes());assert row['index']==r['index']==i and row['kind']==('PRICE' if i<32 else 'ACT')
        meta.append(row);labels.append(row['target_class']);q=dict(index=i,kind=row['kind'],target_class=row['target_class'])
        for name,key in [('scorer3_input','scorer3_input_compatibility'),('price_logits','raw_PRICE_compatibility')]:
            b=(old/row['tensors'][name]['name']).read_bytes();v=(c/'worker'/r['output_artifacts'][name]['path']).read_bytes();d=diff(b,v)
            assert d['changed_words']==r[key]['changed_F32_words'] and d['max_absolute_drift']==r[key]['max_absolute_drift'] and d['passed']==r[key]['within_declared_residual']
            ds[name].append(d);q[name]=d
            if name=='price_logits':before.append(fs(b));after.append(fs(v))
        if i>=32:
            d=diff((old/row['tensors']['action_logits']['name']).read_bytes(),(c/'worker'/r['ACT_output_artifact']['path']).read_bytes())
            assert d['changed_words']==r['ACT_compatibility']['changed_F32_words'] and d['max_absolute_drift']==r['ACT_compatibility']['max_absolute_drift']
            ds['action_logits'].append(d);q['action_logits']=d
        details.append(q)
    ms={}
    for name,start,end in [('PRICE_training32',0,32),('selected_ACT40_PRICE_descriptive_only',32,72)]:
        b,bq=metrics(before[start:end],labels[start:end]);v,vq=metrics(after[start:end],labels[start:end])
        ms[name]=dict(original_saved_ROCm_logits=b,new_CPU_double_layer_logits=v,mean_CE_new_minus_saved=v['mean_CE']-b['mean_CE'],
                      argmax_changes=sum(x['prediction']!=y['prediction'] for x,y in zip(bq,vq)),
                      max_true_class_margin_drift=max(abs(x['true_margin']-y['true_margin']) for x,y in zip(bq,vq)),
                      max_winner_margin_drift=max(abs(x['winner_margin']-y['winner_margin']) for x,y in zip(bq,vq)))
        for i,(x,y) in enumerate(zip(bq,vq),start):details[i].update(saved_metrics=x,new_metrics=y)
    parent=m['parent_price_forward_receipts'];initial=m['initial_child_price_forward_receipts'];final=m['final_price_raw_forward_receipts']
    assert len(parent)==len(initial)==len(final)==32
    for i,(x,y,z) in enumerate(zip(parent,initial,final)):
        assert x['raw_probs']==y['raw_probs'] and z['target_class']==labels[i]
        for q in (x,y,z):assert q['training_row_id']==meta[i]['row_id'] and q['price_input_id']==meta[i]['input_id']
    pm={}
    for name,rs in [('historical_parent_adapter',parent),('historical_final_child_adapter',final)]:
        ps=[q['raw_probs'] for q in rs]
        pm[name]=dict(rows=32,correct=sum(argmax(q)==y for q,y in zip(ps,labels[:32])),
                      mean_NLL_from_saved_probabilities=math.fsum(-math.log(q[y]) for q,y in zip(ps,labels[:32]))/32,
                      prediction_counts=[sum(argmax(q)==k for q in ps) for k in range(7)],renormalized=False,new_forward=False,
                      probability_sum_min=min(math.fsum(q) for q in ps),probability_sum_max=max(math.fsum(q) for q in ps))
    report=pin(prior/'PRICE_PHASE_A_REPORT_R2_ZH.md','c869571bb07b9ad09e03c422714c6fd2d20e1d56953b92368749feb2c9420baf')
    arms=list(csv.DictReader((prior/'ARM_TABLE.csv').read_text().splitlines()));assert len(arms)==24
    control_names=['original_latest_noop','unprotected__direct_ridge','unprotected__ridge_pgd_1000','unprotected__ce_pgd_1000','unprotected__permuted_ridge','unprotected__norm_matched_random','protect40__direct_ridge']
    controls=[]
    for n in control_names:
        q=next(x for x in arms if x['arm']==n)
        controls.append(dict(arm=n,correct=int(q['correct_of_32']),mean_CE=float(q['CE']),protection_pass=q['protection_pass']=='True',
                             fail_PRICE_residual=int(q['fail_PRICE_residual']),fail_margin_certificate=int(q['fail_finite_point_margin_certificate']),artifact_sha256=q['artifact_sha256']))
    wb=pin(c/'worker/PARAMETER_WORD_IDENTITIES_BEFORE.json');wa=pin(c/'worker/PARAMETER_WORD_IDENTITIES_AFTER.json');assert wb==wa
    cpu_states=[json.loads((c/'worker'/n).read_text()) for n in ['CPU_STATE_BEFORE_CONSTRUCTOR.json','CPU_STATE_AFTER_CONSTRUCTOR_BEFORE_HEAD.json','CPU_STATE_AFTER_HEADS.json']]
    s=dict(schema='wsp.scorer1.saved_output.audit.v1',status='ALL_SAVED_BYTE_AND_METRIC_CHECKS_PASSED',
           scope='Retrospective scalar reporting of stored outputs; 0 new model/fit/encoder/RNG/weight-space bound evaluations.',
           source_pins=dict(prepared_FREEZE=sha(fr),completed_output_manifest=sha(omr),worker_RESULT=sha(rr),candidate_manifest=sha(mr),prior_PhaseA_report=sha(report),
                            prior_PhaseA_audit=sha((prior/'AUDIT_SUMMARY.json').read_bytes()),prior_PhaseA_arm_table=sha((prior/'ARM_TABLE.csv').read_bytes())),
           verified_prepared_files=996,verified_completed_files=343,original_output_bytes=sum(r['bytes'] for r in om['files']),
           current_adapter_sha256=m['adapter_sha256'],current_candidate_id=m['candidate_id'],historical_parent_id=m['parent_id'],
           base_only=dict(status='NOT_MEASURED',reason='Only base storage reconstruction/word binding; no adapter-free classifier forward or comparable saved base-only receipt.'),
           tensor_parity={k:ag_diff(v) for k,v in ds.items()},pre_GELU=dict(new_tensors=72,new_words=387072,original_saved_comparator_available=False),
           raw_PRICE_metrics=ms,historical_raw_probability_metrics=pm,old_calibration_record_only=m['price_calibration_training_measurement'],
           prior_PhaseA_main_controls=controls,prior_PhaseA_scope='Previously completed fixed-scorer3-feature run; no rerun and no transfer claim to altered scorer1 features.',
           finite_point_certificates_passed_from_original_receipts=sum(r['raw_PRICE_argmax']['finite_point_stability_certified'] for r in result['rows']),
           minimum_saved_winner_margin_over72=min(r['raw_PRICE_argmax']['baseline_winner_margin'] for r in result['rows']),
           maximum_recorded_two_logit_drift_over72=max(r['raw_PRICE_argmax']['actual_point_drift_margin_bound'] for r in result['rows']),
           ACT_research_decisions_unchanged=sum(r.get('ACT_research_signal_equal',False) for r in result['rows']),
           empirical_compatibility_scale_eps32=32,wrapper_parameter_identity_records_byte_equal=True,
           parameter_word_identity_scope='3 LoRA wrappers base.weight/base.bias/A/B only; ACT0 input-bound but not in before/after memory hash set.',
           CPU_boundary_records=cpu_states,original_counts=result['counts'],original_owner_cost=owner,
           new_model_calls=0,new_fit_calls=0,new_encoder_calls=0,new_rng_calls=0,new_weight_space_bound_evaluations=0,fresh_rows=0,quality_admission=False,live_deployment_observation=False)
    (o/'AUDIT_SUMMARY.json').write_bytes(enc(s));(o/'ROW_METRICS.private.json').write_bytes(enc(dict(rows=details)))
    cost=dict(CPU_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-wall,timing_excludes_final_receipt_write=True,numeric_framework_imports=0,kind='saved-output stdlib audit')
    (o/'AUDIT_COST.json').write_bytes(enc(cost))
    print(json.dumps(dict(status=s['status'],PRICE32=ms['PRICE_training32'],historical=pm,parity=s['tensor_parity'],cost=cost),sort_keys=True))
if __name__=='__main__':main()
