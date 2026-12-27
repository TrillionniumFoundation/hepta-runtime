"""Pure CPU controls. All continuation comparisons start at the same pending microbatch."""
from make_input import sources,REV,FILES,HERE
from train import (Ref,step,initial,pack,parent,loss,edit,run,choose,bits,valid_clock,identity,
                   encode,sha,replace,quality,gradient,State)
from pathlib import Path
from collections import Counter
import json,sys,math,struct
import numpy as np

EPS=2.**-20


def advance(e,a,n):
    for _ in range(n):
        a,_=step(Ref,e,a)
        yield a


def masked_ratio(e,a):
    """Scale the next bias-corrected numerator and denominator by two at slot 0."""
    b,g=step(Ref,e,a)
    t=b.clock[0]
    correction=1-31**t/32**t
    radius=math.sqrt(b.v[0]/correction)
    desired=correction*(2*radius+EPS)**2
    m0=(2*b.m[0]-.125*g[0])/.875
    v0=(desired-.03125*g[0]**2)/.96875
    assert v0>=0
    return a._replace(m=replace(a.m,0,m0),v=replace(a.v,0,v0))


def contamination(e,a,b):
    out=dict(complete=a,weights_only=b._replace(w=a.w),first=a._replace(m=b.m),second=a._replace(v=b.v),
             pending=a._replace(g=b.g),clock=a._replace(clock=b.clock),
             second_ulp=a._replace(v=replace(a.v,0,math.nextafter(a.v[0],math.inf))),
             adjusted_moments=masked_ratio(e,a))
    for i,name in enumerate(('step_index','learning_rate','sample_cursor','random_state')):
        out[name]=a._replace(clock=replace(a.clock,i,b.clock[i]))
    out['adjacent_rng']=a._replace(clock=replace(a.clock,3,a.clock[3]+1))
    out['wrong_tag']=a._replace(clock=replace(a.clock,5,5 if a.clock[5]!=5 else 6))
    return out


def changed(w,v):
    return sum(bits(x)!=bits(y) for x,y in zip(w,v,strict=True))


def drift(seed,e,a,b):
    ref=list(advance(e,a,16))
    out={}
    for name,z in contamination(e,a,b).items():
        assert changed(z.w,a.w)==0
        path=list(advance(e,z,16))
        ds=[changed(s.w,t.w) for s,t in zip(path,ref,strict=True)]
        first=next((i for i,d in enumerate(ds,1) if d),0)
        out[name]=dict(bad_clock=int(not valid_clock(Ref,seed,z)),
             changed_words=ds[0],immediate=int(bool(ds[0])),state_step1=int(pack(path[0])!=pack(ref[0])),
             by16=int(bool(first)),delayed=int(first>1),first_step=first,
             peak_delta=max(abs(x-y) for x,y in zip(path[0].w,ref[0].w,strict=True)),
             excess_step1=loss(e,path[0].w)-loss(e,ref[0].w),
             excess_step16=loss(e,path[-1].w)-loss(e,ref[-1].w))
    return out


def methods(e,a):
    j,u,amount=choose(Ref,e,a.w)
    x=edit(Ref,e,a)
    assert abs(loss(e,a.w)-loss(e,x.w)-amount)<1.e-12
    stale=edit(Ref,e,a,'stale')
    assert changed(stale.g,x.g)==4
    row=j//4
    row_clean=a.g[:4*row]+x.g[4*row:4*row+4]+a.g[4*row+4:]
    assert row_clean==x.g
    out=dict(original=a,analytic=x,keep=edit(Ref,e,a,'keep'),
             all_reset=x._replace(m=(0.,)*32,v=(0.,)*32),stale=stale,
             empty=edit(Ref,e,a,'zero'),one_grad=stale._replace(g=replace(a.g,j,x.g[j])),
             whole_row=x._replace(g=row_clean),reverse=edit(Ref,e,a,'reverse'))
    grads=[gradient(e,a.w,k,8) for k in range(8)]
    g=tuple(map(math.fsum,zip(*grads)))
    k=max(range(32),key=lambda t:abs(g[t]))
    rate=-g[k]/math.fsum(z*z for z in e[(k%4)*8:(k%4)*8+8])
    def relocate(w,m,v):
        return State(w,m,v,gradient(e,w,a.clock[4],a.clock[5]),a.clock)
    out['raw_gradient']=relocate(replace(a.w,k,a.w[k]+rate),replace(a.m,k,0.),replace(a.v,k,0.))
    norm=math.fsum(z*z for z in g)
    den=math.fsum(math.fsum(g[i*4+c]*e[c*8+r] for c in range(4))**2 for i in range(8) for r in range(8))
    eta=min(norm/den,abs(u)/math.sqrt(norm))
    dense=tuple(old-eta*value for old,value in zip(a.w,g))
    assert math.dist(dense,a.w)<=abs(u)+1.e-12
    out['dense_gradient']=relocate(dense,(0.,)*32,(0.,)*32)
    return out


def trajectory(e,a):
    observed={}
    path={}
    for key,s in methods(e,a).items():
        z=[s]+list(advance(e,s,16))
        path[key]=z
        observed[key]={'words':changed(a.w,s.w),'edit_norm':math.dist(a.w,s.w),
            **{'loss_'+str(t):loss(e,z[t].w) for t in (0,1,2,16)}}
    assert observed['whole_row']==observed['analytic']
    for name,row in observed.items():
        for t in (0,1,2,16):
            k='loss_'+str(t)
            row['lower_base_'+str(t)]=int(row[k]<observed['original'][k])
            row['lower_direct_'+str(t)]=int(row[k]<observed['analytic'][k])
        row['step_weight_difference']=changed(path[name][1].w,path['analytic'][1].w)
    return observed


def independently_train(net,e,w,seed):
    """Independent NumPy mini-batch differentiation and Adam, without any native helpers."""
    matrix=np.asarray(e).reshape(4,8)
    decoder=np.asarray(w).reshape(8,4)
    m=np.zeros_like(decoder)
    v=np.zeros_like(decoder)
    states=[initial(Ref,e,w,seed)]
    states.extend(advance(e,states[0],10))
    largest=0.
    rng=103721+197*seed
    def compare(arr,reference):
        err=float(np.max(abs(arr.ravel()-np.asarray(reference))))
        assert err<3.e-13
        return err
    for t,current in enumerate(states):
        gt=np.zeros_like(decoder)
        for micro in (0,1):
            rng=48271*rng%2147483647
            code=5+(rng>>29)
            x=np.eye(8)[:,(2*t+micro)%8]*(code/8)
            hidden=np.maximum(matrix@x,0)
            g=np.outer(decoder@hidden-x,hidden)
            if micro==0:
                assert current.clock==(t,math.ldexp(1.,-5-t//4),(2*t+1)%8,rng,2*t%8,code,1)
                largest=max(largest,compare(g,current.g),compare(m,current.m),
                            compare(v,current.v),compare(decoder,current.w))
                assert abs(net.recovery_error(matrix,decoder)-loss(e,current.w))<3.e-12
            gt+=g/2
        m=(7*m+gt)/8
        v=(31*v+gt*gt)/32
        decoder=decoder-current.clock[1]*(m/(1-.875**(t+1)))/(np.sqrt(v/(1-.96875**(t+1)))+EPS)
    return largest


def aggregate(rows):
    summarised={}
    for method in sorted(rows[0]):
        group={}
        for k in rows[0][method]:
            values=[r[method][k] for r in rows]
            if k in ('bad_clock','immediate','state_step1','by16','delayed') or k.startswith('lower_'):
                group[k]=sum(values)
            elif k=='first_step':
                group[k]={str(i):values.count(i) for i in sorted(set(values))}
            else:
                group[k]=[min(values),math.fsum(values)/len(values),max(values)]
        summarised[method]=group
    return summarised


def study(root):
    net,_=sources(root)
    result={'code':{f:sha((HERE/f).read_bytes()) for f in ('PROTOCOL.md','CONTROLS.md','study.py','train.py')},
            'revision':REV,'files':FILES}
    for label,seeds in [('initial',range(244,260)),('new',range(260,324))]:
        diff=[]
        method=[]
        observations=[]
        check=[]
        for seed in seeds:
            source=net.generate(8,seed)
            e,w=[tuple(map(float,source[key].astype('<f4').ravel())) for key in ('enc','dec')]
            check.append(independently_train(net,e,w,seed))
            a=parent(Ref,e,w,seed)
            x,b,c,g=run(Ref,e,a)
            events=drift(seed,e,a,b)
            methods=trajectory(e,a)
            diff.append(events)
            method.append(methods)
            observations.append(dict(seed=seed,events=sha(encode(events)),methods=sha(encode(methods)),
                                     ok=quality(Ref,e,a,b,c)))
        result[label]=dict(seeds=len(seeds),max_numpy_error=max(check),ok=sum(v['ok'] for v in observations),
                           rows=observations,drift=aggregate(diff),methods=aggregate(method))
    return result


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('enable assertions')
    res=study(Path(sys.argv[1]))
    if '--check' in sys.argv:
        assert res==json.loads((HERE/'study.json').read_bytes())
        print('independent trajectory and ablations OK')
    else:
        print(encode(res).decode())
