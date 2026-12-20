#!/usr/bin/env python3
"""Single frozen conditional bound; no model, optimizer or candidate."""
import argparse, hashlib, importlib.util, json, math, os, platform, resource
import struct, time, traceback
from datetime import datetime, timezone
from decimal import Decimal, localcontext
from fractions import Fraction as F
from pathlib import Path
PROTOCOL_SHA='4c08135b9c1887d6b88b201fc57146565e9c88fee58db690cc736273b862482c'
LOADER_SHA='008ef6ab4f00a182021b3e37573081a2d8da73293006e0974c726fcc1b8529c2'
TAIL_FILE_SHA='8af15689b263a35514ea9d0a3e1d82873d5d008830048911795029435c359e46'
BITS=128
def require(ok,msg):
    if not ok: raise ValueError(msg)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def write_new(path,obj):
    with Path(path).open('x',encoding='utf-8') as f:
        f.write(json.dumps(obj,ensure_ascii=False,indent=2,sort_keys=True)+'\n')
def pack(q):
    q=F(q)
    with localcontext() as c:
        c.prec=50
        dec=str(Decimal(q.numerator)/Decimal(q.denominator))
    return {'numerator':str(q.numerator),'denominator':str(q.denominator),'decimal_approx':dec}
def binary(x):
    x=float(x)
    require(math.isfinite(x),'Non-finite stored value')
    return F.from_float(x)
def sqrt_up(q):
    """Least multiple of 2^-128 enclosing sqrt(q) from above."""
    q=F(q);require(q>=0,'Negative square-root input');s=1<<BITS
    n,d=q.numerator*s*s,q.denominator;k=math.isqrt(n//d)
    if k*k*d<n:k+=1
    r=F(k,s);require(r*r>=q,'Square-root underbound')
    if k:require(F(k-1,s)**2<q,'Nonminimal dyadic enclosure')
    return r
def norm_up(xs):return sqrt_up(sum((x*x for x in xs),F(0)))
def self_checks():
    cases=(F(0),F(1),F(2),F(1,2**700),F(2**700),F(7,11))
    for q in cases:require(sqrt_up(q)**2>=q,'Boundary self-check failed')
    require(sqrt_up(0)==0 and sqrt_up(1)==1,'Exact-square self-check failed')
    s=2*sum((F(2,3)**(2*j+1)/(2*j+1) for j in range(4)),F(0))
    require(s>F(8,5),'log5 lower-bound proof failed')
    c=binary(struct.unpack('<f',struct.pack('<f',1e-9))[0])
    require(F(1,10**9)>F(1,2**30) and c>F(1,2**30),'Clamp scalar bound failed')
    return {'sqrt_boundary_cases':len(cases),'all_passed':True,'log5_partial_sum':pack(s),'clamp_f32_scalar':pack(c)}
def compute(args,wall0,cpu0):
    public,private=Path(args.public),Path(args.private)
    raw=(public/'UPSTREAM_BOUND_PROTOCOL.json').read_bytes()
    require(sha(raw)==PROTOCOL_SHA,'Protocol identity mismatch');protocol=json.loads(raw)
    freeze_raw=(public/'IMPLEMENTATION_FREEZE.json').read_bytes();freeze=json.loads(freeze_raw)
    for name,binding in freeze['public_sources'].items():
        raw=(public/name).read_bytes()
        require(sha(raw)==binding['sha256'] and len(raw)==binding['bytes'],'Frozen source mismatch: '+name)
    require(protocol['sqrt_upward_dyadic_bits']==BITS,'Precision changed')
    require(protocol['stats_difference_box']==['1','1','30'],'Box changed')
    require(protocol['GELU_real_lipschitz']=='5/4','Lipschitz bound changed')
    expected={args.input:protocol['fixed72_sha256'],args.loader:LOADER_SHA,args.tail:TAIL_FILE_SHA,args.common:protocol['source_common_sha256']}
    for path,h in expected.items():require(sha(Path(path).read_bytes())==h,'Input/source identity mismatch: '+Path(path).name)
    checks=self_checks();tail=json.loads(Path(args.tail).read_text())
    require(tail['selected_columns']==[768,769,770],'Wrong ACT input columns')
    require(tail['selected_shape']==[256,3] and tail['dtype']=='F16','Tail layout mismatch')
    require(tail['layout']['shape']==[256,772],'ACT first-layer shape mismatch')
    require(tail['base_sha256']==tail['base_sha256_after']==protocol['base_sha256'],'Captured base changed')
    require(tail['source_stable'] is True and tail['new_model_forwards']==0 and tail['parameter_mutations']==0,'Unexpected capture operation')
    words=tail['uint16_words']
    require(len(words)==768 and all(type(x) is int and 0<=x<65536 for x in words),'Invalid F16 words')
    tail_raw=struct.pack('<768H',*words)
    require(len(tail_raw)==tail['bytes']==1536,'Tail byte count mismatch')
    require(sha(tail_raw)==tail['sha256']==protocol['act0_tail_sha256'],'Tail byte identity mismatch')
    vals=[binary(x) for x in struct.unpack('<768e',tail_raw)]
    J=[vals[3*i:3*i+3] for i in range(256)]
    v=[F(5,4)*sum((abs(a)*d for a,d in zip(row,(1,1,30))),F(0)) for row in J]
    # Import no deployed model or torch; never call fwd/run/direct/pgd.
    for k in ('OPENBLAS_NUM_THREADS','OMP_NUM_THREADS','MKL_NUM_THREADS'):os.environ[k]='1'
    spec=importlib.util.spec_from_file_location('frozen_action_input_decoder',args.loader)
    mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    data,Hn,_L,_W,Pn,bn,_raw,_hd,_t,_off=mod.load(Path(args.input).read_bytes())
    require(data['base_model_sha256']==protocol['base_sha256'],'Saved base identity mismatch')
    require(Hn.shape==(72,256) and Pn.shape==(2,256),'Saved tensor shape mismatch')
    H=[[binary(x) for x in row] for row in Hn];P=[[binary(x) for x in row] for row in Pn]
    b=[binary(x) for x in bn];w=[P[0][j]-P[1][j] for j in range(256)]
    T=binary(mod.T);require(T==F(2753449,1024) and T>0,'Frozen temperature changed')
    threshold=T*F(8,5);pnorm=norm_up(x for row in P for x in row);radius=pnorm/200
    rho=sqrt_up(2)*radius;v64norm=norm_up(v[:64]);wnorm=norm_up(w)
    base_move=sum((abs(a)*z for a,z in zip(w,v)),F(0));c1=wnorm+rho
    require(c1>0,'Degenerate c1 requires separate frozen handling')
    rows,c0s,slacks,allowances=[],[],[],[]
    for i,h in enumerate(H):
        observed=sum((a*z for a,z in zip(w,h)),F(0))+b[0]-b[1];h64norm=norm_up(h[:64])
        c0=observed+base_move+rho*(h64norm+v64norm);slack=threshold-c0;allowance=slack/c1
        c0s.append(c0);slacks.append(slack);allowances.append(allowance)
        rows.append({'saved_row_index':i,'saved_hidden_sha256':data['source_record_hashes'][i]['hidden_sha256'],'observed_stored_linear_margin':pack(observed),'hidden64_norm_upper':pack(h64norm),'c0':pack(c0),'threshold_lower_minus_c0':pack(slack),'strict_anchor_epsilon_allowance':pack(allowance)})
    minimum=min(allowances);floor=minimum.numerator//minimum.denominator
    require(all(sha(Path(p).read_bytes())==h for p,h in expected.items()),'Input/source changed during calculation')
    write_new(private/'ROWS.private.json',{'schema':'hepta.act-upstream-box-bound.private-rows.v1','input_sha256':protocol['fixed72_sha256'],'rows':rows})
    private_raw=(private/'ROWS.private.json').read_bytes()
    result={
      'schema':'hepta.act-upstream-box-bound.result.v1','status':'CONDITIONAL_REAL_GRAPH_BOUND_ONLY',
      'identities':{'protocol_sha256':PROTOCOL_SHA,'implementation_freeze_sha256':sha(freeze_raw),'fixed72_input_sha256':protocol['fixed72_sha256'],'base_model_sha256_from_captures':protocol['base_sha256'],'act_first_linear_tail_raw_sha256':protocol['act0_tail_sha256'],'source_common_sha256':protocol['source_common_sha256'],'input_loader_sha256':LOADER_SHA},
      'protocol_wording_correction':{'data_capture_preceded_protocol':True,'bound_numeric_analysis_started_after_protocol':True,'data_blind_preregistration_claimed':False,'original_field_interpretation':'selected_numeric_data_loaded_before_protocol=false is overbroad: raw uint16 words had been captured before protocol; only converted-value/bound analysis had not started. Original protocol bytes preserved.'},
      'scope':{'saved_rows':72,'variable_statistic_columns':[768,769,770],'fixed_count_column':771,'head_editable_columns':64,'labels_used':0,'fresh_holdout_rows':0,'input_and_source_bytes_unchanged':True,'anchor_epsilon_verified':False,'physical_F32_factor_and_kernel_bound_verified':False,'full_graph_numerical_proof_claimed':False,'model_quality_improvement_claimed':False},
      'fixed_constants':{'L_GELU':'5/4','difference_box':[1,1,30],'sqrt_upward_dyadic_bits':BITS,'temperature':pack(T),'threshold_lower_T_times_8_over_5':pack(threshold)},
      'common_bounds':{'parent_head_Frobenius_norm_upper':pack(pnorm),'head_Frobenius_radius_upper':pack(radius),'head_difference_radius_upper_rho':pack(rho),'base_margin_statistic_move_upper':pack(base_move),'v64_norm_upper':pack(v64norm),'base_difference_w_norm_upper':pack(wnorm),'c1':pack(c1)},
      'all_72_aggregate':{'max_c0':pack(max(c0s)),'min_threshold_lower_minus_c0':pack(min(slacks)),'min_strict_anchor_epsilon_allowance':pack(minimum),'floor_min_anchor_epsilon_allowance':floor,'rows_with_positive_threshold_slack':sum(x>0 for x in slacks),'all_rows_excluded_when_epsilon_zero_under_ideal_assumptions':min(slacks)>0,'epsilon_at_most_floor_is_strictly_safe_under_ideal_assumptions':floor>=0 and F(floor)<minimum},
      'interpretation':'Each ideal edited margin <= c0_i+c1*epsilon. If 0<=epsilon<min allowance and all ideal-graph/edit-budget hypotheses hold, no row reaches T*log(5). The integer floor is a non-strict safe epsilon limit only when its safety boolean is true.',
      'private_rows_identity':{'sha256':sha(private_raw),'bytes':len(private_raw),'published':False},
      'arithmetic_self_checks':checks,
      'counts':{'encoder_or_full_model_forwards':0,'saved_hidden_linear_arithmetic_rows':72,'optimizer_calls':0,'new_parameter_candidates':0,'training_updates':0,'model_parameter_mutations':0,'new_live_trades':0,'scientific_runs':1},
      'cost':{'wall_seconds':time.perf_counter()-wall0,'process_cpu_seconds':time.process_time()-cpu0,'max_rss_KiB_linux':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'python_version':platform.python_version(),'numpy_version':mod.np.__version__,'blas_threads':1,'arithmetic':'Fraction and integer isqrt','scope':'one process through input verification, decoding, bounds and private row write; excludes authoring and delivery'}}
    write_new(public/'RESULT.json',result);return result

def main():
    p=argparse.ArgumentParser()
    for key in ('public','private','input','loader','tail','common'):p.add_argument('--'+key,required=True)
    args=p.parse_args();wall0,cpu0=time.perf_counter(),time.process_time()
    private=Path(args.private);private.mkdir(parents=True,exist_ok=True)
    write_new(private/'RUN_STARTED.private.json',{'schema':'hepta.act-upstream-box-bound.single-start.v1','started_utc':datetime.now(timezone.utc).isoformat(),'pid':os.getpid(),'single_run_guard':True})
    try:
        r=compute(args,wall0,cpu0)
        print(json.dumps({k:r[k] for k in ('status','all_72_aggregate','cost','counts')},indent=2))
    except BaseException as exc:
        write_new(private/'FAILURE.private.json',{'type':type(exc).__name__,'message':str(exc),'traceback':traceback.format_exc(),'wall_seconds':time.perf_counter()-wall0,'process_cpu_seconds':time.process_time()-cpu0,'automatic_retry':False})
        raise
if __name__=='__main__':main()
