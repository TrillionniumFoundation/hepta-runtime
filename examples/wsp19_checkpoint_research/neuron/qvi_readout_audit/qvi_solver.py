"""Frozen standardized-delta ridge and identical-objective gradient baselines."""
import time
import numpy as np
from qvi_io import require, sha

def normalized_residual(a,x,b):
    return float(np.linalg.norm(a@x-b,ord=np.inf)/(1+np.linalg.norm(a,ord=np.inf)*np.linalg.norm(x,ord=np.inf)+np.linalg.norm(b,ord=np.inf)))

def objective(x,residual,delta,ridge):
    error=x@delta-residual
    return float(np.sum(error*error)/len(x)+ridge*np.sum(delta*delta))

def solve_parent(features,labels,params,protocol):
    started=time.perf_counter()
    ridge=protocol['coordinate_system']['ridge_lambda']
    mu=features.mean(axis=0)
    scale=np.maximum(np.sqrt(np.mean((features-mu)**2,axis=0)),1e-4)
    x=np.concatenate(((features-mu)/scale,np.ones((len(features),1))),axis=1)
    theta=np.vstack((scale[:,None]*params['readout'],params['offset']+mu@params['readout']))
    theta0=theta-theta.mean(axis=1,keepdims=True)
    target=np.eye(10)[labels]-.1
    residual=target-x@theta0
    gram=x.T@x/len(x)
    gram=(gram+gram.T)/2+ridge*np.eye(9)
    rhs=x.T@residual/len(x)
    require(np.isfinite(gram).all() and np.isfinite(rhs).all(),'nonfinite fit system')
    system_seconds=time.perf_counter()-started
    start=time.perf_counter()
    direct=np.linalg.solve(gram,rhs)
    direct_seconds=time.perf_counter()-start
    direct_residual=normalized_residual(gram,direct,rhs)
    require(direct_residual<=protocol['direct_residual_gate']['normalized_infinity_max'],'full direct residual failed')
    eigenvalues=np.linalg.eigvalsh(gram)
    require(eigenvalues[0]>0 and np.isfinite(eigenvalues).all(),'nonpositive Gram spectrum')
    step=1/((eigenvalues[-1]+eigenvalues[0])*(1+1e-12))
    delta=np.zeros_like(rhs)
    denominator=1+2*np.linalg.norm(rhs)
    trace=[]
    start=time.perf_counter()
    maximum=protocol['gradient']['maximum_iterations']
    threshold=protocol['gradient']['relative_gradient_stop_le']
    for updates in range(maximum+1):
        gradient=2*(gram@delta-rhs)
        relative_gradient=float(np.linalg.norm(gradient)/denominator)
        if updates in (0,1,10,100,1000,10000,100000) or relative_gradient<=threshold or updates==maximum:
            trace.append(dict(updates=updates,relative_gradient=relative_gradient))
        if relative_gradient<=threshold or updates==maximum:break
        delta-=step*gradient
    gd_seconds=time.perf_counter()-start
    bias=np.zeros_like(rhs)
    bias[8]=rhs[8]/gram[8,8]
    bias_residual=normalized_residual(gram[8:,8:],bias[8:],rhs[8:])
    mapping=np.vstack((np.eye(8),(mu/scale)[None,:]))
    restricted_gram=mapping.T@gram@mapping
    restricted_rhs=mapping.T@rhs
    start=time.perf_counter()
    weights_solution=np.linalg.solve(restricted_gram,restricted_rhs)
    weights=mapping@weights_solution
    weights_seconds=time.perf_counter()-start
    weights_residual=normalized_residual(restricted_gram,weights_solution,restricted_rhs)
    require(max(bias_residual,weights_residual)<=protocol['direct_residual_gate']['normalized_infinity_max'],'support direct residual failed')
    deltas=dict(full_direct=direct,full_gd=delta,bias_only_direct=bias,physical_weights_only_direct=weights)
    metadata=dict(system_seconds=system_seconds,lambda_standardized_delta=ridge,
        eigenvalues=eigenvalues.tolist(),condition_number=float(eigenvalues[-1]/eigenvalues[0]),
        parent_centered_target_objective=objective(x,residual,np.zeros_like(rhs),ridge),
        direct=dict(seconds=direct_seconds,normalized_infinity_residual=direct_residual),
        gradient=dict(seconds=gd_seconds,updates=updates,maximum_updates=maximum,converged=relative_gradient<=threshold,
            relative_gradient=relative_gradient,step=float(step),trace=trace,
            delta_frobenius_from_direct=float(np.linalg.norm(delta-direct))),
        bias_only=dict(normalized_infinity_residual=bias_residual),
        physical_weights_only=dict(seconds=weights_seconds,normalized_infinity_residual=weights_residual),
        objectives={name:objective(x,residual,value,ridge) for name,value in deltas.items()})
    return dict(G=gram,B=rhs,mu=mu,scale=scale,theta0=theta0,parent_readout=params['readout'],parent_offset=params['offset'],
        delta_direct=direct,delta_gd=delta,deltas=deltas,metadata=metadata,x=x,residual=residual)

def encode_candidate(parent,delta,fit,arm,fmt,protocol):
    params={k:v.copy() for k,v in parent['params'].items()}
    dw=delta[:8]/fit['scale'][:,None]
    db=delta[8]-fit['mu']@dw
    if arm=='bias_only_direct':require(np.count_nonzero(dw)==0,'bias-only weight update')
    if arm=='physical_weights_only_direct':db=np.zeros_like(db)
    params['readout']=np.where(dw==0,params['readout'],params['readout']+dw)
    params['offset']=np.where(db==0,params['offset'],params['offset']+db)
    encoded=fmt.encode(params)
    reread=fmt.decode(encoded)
    require(fmt.encode(reread)==encoded,'candidate serialize roundtrip')
    require(len(encoded)==1526 and encoded[:806]==parent['bytes'][:806],'candidate changed protected prefix')
    before=np.frombuffer(parent['bytes'][806:],dtype='<u8')
    after=np.frombuffer(encoded[806:],dtype='<u8')
    changed=np.flatnonzero(before!=after)
    allowed=set(range(90))
    if arm=='bias_only_direct':allowed=set(range(80,90))
    if arm=='physical_weights_only_direct':allowed=set(range(80))
    require(set(changed).issubset(allowed),'candidate support exceeds declared budget')
    old=np.frombuffer(parent['bytes'][806:],dtype='<f8')
    new=np.frombuffer(encoded[806:],dtype='<f8')
    require(np.isfinite(new).all(),'nonfinite candidate parameters')
    represented_dw=reread['readout']-parent['params']['readout']
    represented_db=reread['offset']-parent['params']['offset']
    represented_delta=np.vstack((fit['scale'][:,None]*represented_dw,represented_db+fit['mu']@represented_dw))
    result=dict(parent_sha256=sha(parent['bytes']),candidate_sha256=sha(encoded),bytes=len(encoded),arm=arm,
        changed_native_head_words=len(changed),allowed_native_head_words=sorted(allowed),immutable_prefix_bytes=806,
        immutable_prefix_sha256=sha(encoded[:806]),native_displacement_frobenius=float(np.linalg.norm(new-old)),
        standardized_displacement_frobenius=float(np.linalg.norm(represented_delta)),
        represented_delta_error_frobenius=float(np.linalg.norm(represented_delta-delta)),
        represented_training_objective=objective(fit['x'],fit['residual'],represented_delta,protocol['coordinate_system']['ridge_lambda']),
        program=[dict(head_word=int(i),payload_word=int(76+i),absolute_byte=int(806+8*i),
            expected_old_u64_hex=f'{int(before[i]):016x}',new_u64_hex=f'{int(after[i]):016x}',
            expected_old_float_hex=float(old[i]).hex(),new_float_hex=float(new[i]).hex()) for i in changed])
    return encoded,reread,result

def head_logits(features,params,batch=64):
    return np.concatenate([features[start:start+batch]@params['readout']+params['offset'] for start in range(0,len(features),batch)])

def scores(logits,labels):
    shifted=logits-logits.max(axis=1,keepdims=True)
    exponential=np.exp(shifted)
    normalizer=exponential.sum(axis=1)
    probability=exponential/normalizer[:,None]
    ce=np.log(normalizer)-shifted[np.arange(len(labels)),labels]
    brier=np.sum((probability-np.eye(10)[labels])**2,axis=1)
    prediction=np.argmax(logits,axis=1)
    correct=prediction==labels
    require(np.isfinite(ce).all() and np.isfinite(brier).all(),'nonfinite score')
    return dict(rows=len(labels),correct=int(correct.sum()),accuracy=float(correct.mean()),cross_entropy=float(ce.mean()),
        brier=float(brier.mean())),dict(logits=logits,prediction=prediction,correct=correct,ce=ce,brier=brier)

def paired(candidate,parent):
    def signs(delta):
        return dict(improved=int(np.sum(delta<0)),degraded=int(np.sum(delta>0)),unchanged=int(np.sum(delta==0)),
            improved_beyond_1e12=int(np.sum(delta<-1e-12)),degraded_beyond_1e12=int(np.sum(delta>1e-12)),
            within_1e12=int(np.sum(abs(delta)<=1e-12)),mean_delta=float(delta.mean()),
            worst_increase=float(delta.max()),largest_decrease=float(delta.min()))
    return dict(wrong_to_correct=int(np.sum(candidate['correct']&~parent['correct'])),
        correct_to_wrong=int(np.sum(~candidate['correct']&parent['correct'])),
        prediction_changes=int(np.sum(candidate['prediction']!=parent['prediction'])),
        cross_entropy=signs(candidate['ce']-parent['ce']),brier=signs(candidate['brier']-parent['brier']))
