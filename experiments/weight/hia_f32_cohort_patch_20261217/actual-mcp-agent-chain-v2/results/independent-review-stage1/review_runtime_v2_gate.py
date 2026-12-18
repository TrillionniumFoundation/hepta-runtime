"""Independent saved-row/F32-byte audit; no MCP, HIA, solver or Actor calls."""
from pathlib import Path
from fractions import Fraction as F
import hashlib,json,math,struct,time
INPUT=Path('/tmp/wsp2a7-mcp-agent-evidence-direct')
FREEZE=Path('/tmp/wsp2a7-mcp-agent-interface-v2')
PROVIDER=Path('/tmp/wsp2a7-fit53-provider')
OUT=Path('/tmp/hepta-literature-postcutoff-20261217/runtime_v2_gate_review')
LEDGER={}
def sha(b):return hashlib.sha256(b).hexdigest()
def read(p):
    b=p.read_bytes();LEDGER[str(p)]={'bytes':len(b),'sha256':sha(b)};return b
def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
def tensors(raw):
    n=struct.unpack('<Q',raw[:8])[0];header=json.loads(raw[8:8+n]);data=raw[8+n:];decoded={};ranges=[]
    assert set(header)=={'network.w1','network.b1','network.w2','network.b2'}
    for name,h in header.items():
        assert h['dtype']=='F32';start,end=h['data_offsets'];count=math.prod(h['shape'])
        assert end-start==4*count and 0<=start<end<=len(data)
        words=struct.unpack('<'+'I'*count,data[start:end]);values=struct.unpack('<'+'f'*count,data[start:end])
        assert all(math.isfinite(v) for v in values)
        decoded[name]={'shape':h['shape'],'words':words,'values':values};ranges.append((start,end))
    ranges.sort();assert ranges[0][0]==0 and ranges[-1][1]==len(data)==4324*4
    assert all(a[1]==b[0] for a,b in zip(ranges,ranges[1:]))
    return header,decoded
def main():
    begin=time.perf_counter();OUT.mkdir(exist_ok=False);protocol=json.loads(read(FREEZE/'PROTOCOL_FROZEN.json'))
    for name,pin in protocol['source_files'].items():
        b=read(FREEZE/name);assert len(b)==pin['bytes'] and sha(b)==pin['sha256']
    rb=read(INPUT/'rows.json');cb=read(INPUT/'receipt.json')
    assert sha(rb)=='aff73de09acf182379d5a6499631d4dd9c45592a41a0098669cc8eed9c42d1f4'
    assert sha(cb)=='41de3d7c08dbdc5fe85932b81316d15d2926529c2a3da30158f4133423aaddd4'
    rows=json.loads(rb);receipt=json.loads(cb)
    assert sha(canonical({k:v for k,v in receipt.items() if k!='receipt_sha256'}))==receipt['receipt_sha256']
    assert receipt['rows_sha256']==sha(rb) and receipt['status']=='completed' and receipt['error'] is None
    assert len(rows)==128 and [r['seed'] for r in rows]==protocol['evaluation_fixed_seeds']==list(range(128))
    spec=protocol['gate_unchanged'];lo=F(spec['utility_min']);hi=F(spec['utility_max']);gain=F(spec['minimum_gain']);scale=spec['quantization_scale']
    differences=[];quantized=[];base=[];candidate=[]
    for row in rows:
        assert set(row)=={'seed','baseline_utility','candidate_utility','quantized_gain'}
        a,b=F(row['baseline_utility']),F(row['candidate_utility']);assert lo<=a<=hi and lo<=b<=hi
        d=b-a;q=math.floor(d*scale);assert q==row['quantized_gain'] and F(q,scale)<=d<F(q+1,scale)
        base.append(a);candidate.append(b);differences.append(d);quantized.append(q)
    n=len(rows);pos=sum(max(q,0) for q in quantized);neg=sum(max(-q,0) for q in quantized)
    bound=math.ceil((hi-lo)*scale);gain_units=math.ceil(gain*scale);slot=receipt['slot']
    bits=spec['family_alpha_bits']+(slot*(slot+1)-1).bit_length();args=[n,pos,neg,gain_units,bound,bits]
    assert args==receipt['integer_gate_arguments']==[128,78960,40320,0,3000,5]
    assert receipt['alpha_bits']==bits and receipt['alpha_numerator']==1 and int(receipt['alpha_denominator'])==2**bits
    assert all(type(v) is int and 0<=v<2**64 for v in args)
    assert 1<=n<=16384 and 1<=bound<=4096 and 0<=gain_units<=4096 and 1<=bits<=64
    assert pos<=n*bound and neg<=n*bound and pos+neg<=n*bound
    excess=pos-neg-n*gain_units;lhs=2*excess**2;rhs=n*(2*bound)**2*bits
    gate=0 if excess<=0 else int(lhs>rhs)
    assert gate==0 and receipt['statistical_gate_passed'] is False and receipt['native_gate_checked'] is True
    observed=sum(differences,F(0))/n;qm=F(sum(quantized),n*scale)
    assert str(observed)==receipt['observed_mean_gain'] and str(qm)==receipt['quantized_mean_gain']
    assert 0<=observed-qm<F(1,scale)
    assert receipt['paired_policy_evaluations_completed']==256 and receipt['episodes_completed']==128 and receipt['production_eligible'] is False
    gs=read(PROVIDER/'source/gate-install/ndu_gate.hepta');gr=read(PROVIDER/'source/gate-install/paired_ndu.py')
    qb=read(PROVIDER/'source/gate-install/qualification.json');qr=json.loads(qb)
    assert sha(qb)==receipt['native_qualification_sha256'] and qr['source_sha256']==sha(gs) and qr['reference_sha256']==sha(gr)
    assert qr['build_receipt']['artifact_sha256']==receipt['native_artifact_sha256']==sha(read(PROVIDER/'source/gate-install/ndu_gate.so'))
    child=read(INPUT/'CANDIDATE_FROZEN.safetensors');parent=read(PROVIDER/'inputs/parent_f32.safetensors')
    assert sha(child)==receipt['request']['candidate_sha256'] and sha(parent)==receipt['request']['baseline_sha256']==protocol['baseline_sha256']
    h0,t0=tensors(parent);h1,t1=tensors(child);assert h0==h1
    changed={};sq=F(0)
    for name in t0:
        ix=[i for i,(a,b) in enumerate(zip(t0[name]['words'],t1[name]['words'])) if a!=b];changed[name]=len(ix)
        for i in ix:sq+=(F(t1[name]['values'][i])-F(t0[name]['values'][i]))**2
    assert changed['network.w1']==changed['network.b1']==0
    assert t0['network.w2']['shape']==t1['network.w2']['shape']==[4,48] and t0['network.b2']['shape']==t1['network.b2']['shape']==[4]
    assert t0['network.w2']['words'][144:192]==t1['network.w2']['words'][144:192] and t0['network.b2']['words'][3]==t1['network.b2']['words'][3]
    assert 1<=sum(changed.values())<=147 and sq<=F(protocol['global_radius'])**2
    groups={}
    for parity,name in [(0,'even_contract_independent'),(1,'odd_contract_learned')]:
        ds=[d for row,d in zip(rows,differences) if row['seed']%2==parity]
        groups[name]={'pairs':len(ds),'mean_exact':str(sum(ds,F(0))/len(ds)),'mean':float(sum(ds,F(0))/len(ds)),
            'negative_pairs':sum(d<0 for d in ds),'zero_pairs':sum(d==0 for d in ds),'positive_pairs':sum(d>0 for d in ds)}
    out={'status':'PASS','scope':'Saved 128 paired utility rows, exact receipt identity, pinned gate files and complete parent/candidate F32 bytes. Full episode traces and owner restoration receipts are not inputs to this stage.',
        'source_sha256':sha(Path(__file__).read_bytes()),'protocol_sha256':LEDGER[str(FREEZE/'PROTOCOL_FROZEN.json')]['sha256'],
        'receipt_file_sha256':sha(cb),'row_file_sha256':sha(rb),'candidate_sha256':sha(child),'pairs':n,
        'observed_mean_gain_exact':str(observed),'observed_mean_gain':float(observed),'quantized_mean_gain_exact':str(qm),
        'quantization_loss_exact':str(observed-qm),'baseline_mean_exact':str(sum(base,F(0))/n),'candidate_mean_exact':str(sum(candidate,F(0))/n),
        'integer_gate_arguments':args,'excess':excess,'lhs':lhs,'rhs':rhs,'rhs_minus_lhs':rhs-lhs,'recomputed_gate_return_word':gate,
        'strict_threshold_utility_units':bound/scale*math.sqrt(2*bits/n),
        'maximum_intermediates_under_declared_caps':{'cap':2**26,'target':2**27,'lhs':2**53,'rhs':2**46},
        'gate_source_and_qualified_artifact_hashes_verified':True,'changed_f32_words_by_tensor':changed,
        'squared_update_exact':str(sq),'l2_update_norm':math.sqrt(float(sq)),'radius_exact':str(F(protocol['global_radius'])),
        'within_exact_represented_f32_radius':True,'all_49_belief_words_unchanged':True,'all_w1_b1_words_unchanged':True,
        'descriptive_seed_groups':groups,'law_grouping_scope':'Even/odd grouping follows frozen provider source; per-episode tape labels not yet read.',
        'new_actor_calls':0,'new_hia_calls':0,'new_mcp_calls':0,'new_solver_calls':0,'new_policy_evaluations':0,
        'statistical_admission_claim':False,'production_admission_claim':False,'fresh_alpha_claim':False,
        'admission_boundary':'Exposed fixed fixture and seeds 0..127. Mean is descriptive; no fresh-sample confidence statement.',
        'wall_seconds':time.perf_counter()-begin}
    (OUT/'REVIEW.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');(OUT/'READ_LEDGER.json').write_text(json.dumps(LEDGER,sort_keys=True,indent=2)+'\n')
    print(json.dumps(out))
if __name__=='__main__':main()
