"""Independent arithmetic check of retained certificates; no producer imports."""
from pathlib import Path
from fractions import Fraction as F
import hashlib,json,math,time,zipfile

ROOT=Path('/tmp/wsp31_ce_ray_collected_5177_v1')
OUT=Path('/tmp/wsp31_ce_ray_root_review_5177_v1')
EXPECTED='87f85dbcfc08781e67e4b5a9046960cf9b2df1a9e28e943d60412a215d8df5ea'
Q=1<<256
def sha(x):return hashlib.sha256(x).hexdigest()
def frac(r):
    assert set(r)=={'numerator','denominator'}
    n,d=int(r['numerator']),int(r['denominator']);assert d>0
    return F(n,d)
def grid(v,upper=False):
    a=v.numerator*Q;b=v.denominator
    return F((a+b-1)//b if upper else a//b,Q)
def main():
    started=time.monotonic();raw=(ROOT/'PRIVATE_EVIDENCE.zip').read_bytes()
    assert len(raw)==236432 and sha(raw)==EXPECTED
    manifest=json.loads((ROOT/'public/MANIFEST.json').read_bytes())
    result=json.loads((ROOT/'public/RESULTS.json').read_bytes())
    assert result['status']=='FIXED_POOL_DIAGNOSTIC_COMPLETE'
    counter={'records':0,'exponential_intervals':0,'zero_arguments':0,'taylor_terms_rechecked':0,'outward_square_steps':0}
    counts={};pairs={};verified=[]
    with zipfile.ZipFile(ROOT/'PRIVATE_EVIDENCE.zip') as z:
        assert z.testzip() is None
        expected={x['name']:x for x in manifest['private_files']}
        assert set(z.namelist())==set(expected) and len(expected)==34
        data={}
        for n in z.namelist():
            b=z.read(n);assert len(b)==expected[n]['bytes'] and sha(b)==expected[n]['sha256'];data[n]=json.loads(b)
        selected=data['SELECTION.json']['selected_rows'];assert len(selected)==16
        assert [r['original_row_id'] for r in selected]==sorted(r['original_row_id'] for r in selected)
        for n in sorted(k for k in data if k.startswith('row_')):
            r=data[n];family=r['family'];rank=r['selection_rank'];choice=selected[rank]
            assert all(r[k]==choice[k] for k in ('selection_rank','original_row_id','fit_position'))
            z0=list(map(frac,r['logits']));d=list(map(frac,r['direction_logits']));y=r['label']
            assert len(z0)==len(d)==10 and 0<=y<10 and frac(r['maximum_intercept'])==max(z0)
            assert len(r['exp_intervals'])==10
            intervals=[]
            for j,e in enumerate(r['exp_intervals']):
                assert e['class_index']==j
                x=z0[j]-max(z0);assert frac(e['argument'])==x<=0
                lower,upper=frac(e['lower']),frac(e['upper']);c=e['construction']
                assert 0<=lower<=upper<=1
                if x==0:
                    assert c['method']=='exact_zero' and c['range_squarings']==0 and lower==upper==1
                    counter['zero_arguments']+=1
                else:
                    m=c['range_squarings'];a=frac(c['reduced_positive_r'])
                    assert 0<=m<=16 and a==-x/F(2**m) and 0<a<=1
                    assert m==0 or 2*a>1
                    assert c['taylor_degree']==64 and c['precision_bits']==256
                    # Independently use rational powers/factorials, not producer recurrence.
                    S=sum((a**k/F(math.factorial(k)) for k in range(65)),F(0))
                    tail=a**65/F(math.factorial(65))/(1-a/F(66))
                    lo=grid(1/(S+tail));hi=min(F(1),grid(1/S,True))
                    trace=c['outward_trace'];assert len(trace)==m+1
                    for k,t in enumerate(trace):
                        if k:lo=grid(lo*lo);hi=min(F(1),grid(hi*hi,True));counter['outward_square_steps']+=1
                        assert t['after_squarings']==k and frac(t['lower'])==lo and frac(t['upper'])==hi
                    assert (lo,hi)==(lower,upper);counter['taylor_terms_rechecked']+=65
                intervals.append((lower,upper));counter['exponential_intervals']+=1
            a=[dj-d[y] for dj in d];assert list(map(frac,r['direction_contrasts']))==a
            lo=sum((v*(l if v>=0 else h) for v,(l,h) in zip(a,intervals)),F(0))
            hi=sum((v*(h if v>=0 else l) for v,(l,h) in zip(a,intervals)),F(0))
            dl=sum((l for l,h in intervals),F(0));dh=sum((h for l,h in intervals),F(0))
            assert lo<=hi and 1<=dl<=dh
            assert [frac(r[k]) for k in ('numerator_lower','numerator_upper','denominator_lower','denominator_upper')]==[lo,hi,dl,dh]
            bounds=[n0/d0 for n0 in (lo,hi) for d0 in (dl,dh)]
            assert frac(r['derivative_lower'])==min(bounds) and frac(r['derivative_upper'])==max(bounds)
            status='CERTIFIED_POSITIVE_DERIVATIVE' if lo>0 else 'CERTIFIED_NONPOSITIVE_DERIVATIVE' if hi<=0 else 'UNRESOLVED_SIGN_INTERVAL'
            assert r['status']==status and r['strict_positive']==(lo>0)
            records=result['families'][family]['records'];pub=records[rank]
            assert pub['status']==status and pub['private_witness']==expected[n]
            if lo>0:assert frac(pub['derivative_lower_bound'])==min(bounds)>0
            counts.setdefault(family,{'positive':0,'nonpositive':0,'unresolved':0})['positive' if lo>0 else 'nonpositive' if hi<=0 else 'unresolved']+=1
            pairs.setdefault(rank,[]).append(r)
            verified.append({'file':n,'sha256':expected[n]['sha256'],'status':status})
            counter['records']+=1
        for rank,rr in pairs.items():
            assert len(rr)==2
            for k in ('label','features_with_bias','direction_logits','original_row_id','fit_position'):assert rr[0][k]==rr[1][k]
        assert len(pairs)==16 and all(v=={'positive':15,'nonpositive':1,'unresolved':0} for v in counts.values())
    assert counter=={'records':32,'exponential_intervals':320,'zero_arguments':32,'taylor_terms_rechecked':18720,'outward_square_steps':1162}
    report={'schema':'wsp31-ce-ray-independent-root-certificate-audit-v1','status':'PASS','input_archive':{'bytes':len(raw),'sha256':sha(raw)},'source_sha256':sha(Path(__file__).read_bytes()),'private_members_hash_verified':34,'arithmetic_verification_counts':counter,'family_counts':counts,'verified_certificates':verified,'wall_seconds':time.monotonic()-started,'model_calls':0,'solver_calls':0,'candidate_encodings':0,'new_witness_selection':0,'producer_modules_imported':False,'scope':'Independent arithmetic verification of all retained interval certificates; original H/head/LP input provenance remains the separately bound original executor chain. Convex CE excludes positive real scales only on each stated affine ray. No full-head or F64-encoded impossibility claim.'}
    OUT.mkdir(exist_ok=False)
    with (OUT/'ROOT_CERTIFICATE_AUDIT.json').open('x') as f:json.dump(report,f,indent=2,sort_keys=True);f.write('\n')
    print(json.dumps({k:v for k,v in report.items() if k!='verified_certificates'},sort_keys=True))
if __name__=='__main__':main()
