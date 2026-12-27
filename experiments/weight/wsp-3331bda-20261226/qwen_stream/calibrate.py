"""Successive linear programming proposals. Only exact integer arithmetic can accept."""
import os
for key in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS','HIGHS_THREADS'):
    os.environ[key]='1'
from projection import (ALPHA,SCALE,intersection,MODES,Cells,Ref,H,W,LAYERS,Path,sys,sha,digest,encode,
                        BEFORE,AFTER,HERE,metadata,rows,value,to_int,validate,compress,replay,certify,
                        json,zlib,math)
from blind import score,preprocess,predict,ratios
from release import PATCH,PINS
from contextlib import contextmanager
import tempfile,warnings
import numpy as np
import scipy
from scipy.sparse import coo_matrix,eye,hstack,vstack
from scipy.optimize import linprog,OptimizeWarning


@contextmanager
def assets(root):
    """Use either release.py layout or the prior tensor_replay.py read-only cache."""
    if (root/PATCH).is_file():
        yield root
        return
    with tempfile.TemporaryDirectory() as tmp:
        view=Path(tmp)
        for name in PINS:
            dst=view/name
            dst.parent.mkdir(exist_ok=True,parents=True)
            dst.symlink_to((root/'runs/p50c'/name).resolve(strict=True))
        for k in LAYERS:
            (view/f'span-{k}').symlink_to((root/f'span-{k}').resolve(strict=True))
        yield view


def region(observation):
    hidden=[j for j,(x,y) in enumerate(observation[0]) if y is None]
    visible=[j for j,(x,y) in enumerate(observation[0]) if y is not None]
    assert visible and all(y is None for line in observation for j,(x,y) in enumerate(line) if j in hidden)
    X=[[value(line[j][0]) for j in visible] for line in observation]
    U=[[value(line[j][0]) for j in hidden] for line in observation]
    cells=Cells(Ref)
    boxes=[[intersection([cells.delta(line[j][0],line[j][1],m) for m in MODES])
            for j in visible] for line in observation]
    b,lo,hi,k=ratios(boxes)
    arr=np.array([[x/SCALE for x in row] for row in X])
    lower=np.array([[p[0]/SCALE for p in row] for row in boxes])
    upper=np.array([[p[1]/SCALE for p in row] for row in boxes])
    hint=np.array([1. if not row or row[-1]>=0 else -1. for row in U])
    return X,U,boxes,k,(arr,np.array(b),np.array(lo),np.array(hi),lower,upper,hint)


def propose(problem,side,steps=4):
    """Jointly adjust a,b. Local constraints only, no LP optimality claim."""
    X,b,lo,hi,L,U,hint=problem
    center=(lo+hi)/2
    width=(hi-lo)/2
    a=center+side*.2*hint*width
    n,m=X.shape
    # Each step minimizes the maximum scaled displacement. Start with four cuts per row.
    ca=np.maximum(np.abs(a)*1e-6,np.maximum(width,1e-12))
    cb=np.maximum(np.abs(b)*1e-6,1e-12)
    gauge=int(np.argmax(abs(b)))
    half=(U-L)*.5
    assert np.all(half>0)
    bounds=[(-2048,2048)]*(n+m)+[(0,2048)]
    eye0=eye(n+m,format='csr')
    trust=hstack((vstack((eye0,-eye0)),np.full((2*n+2*m,1),-1.)),format='csr')
    margin_goal=np.maximum(1.e-7,2.**(-30)*np.abs(a[:,None]*b[None,:])/half).ravel()
    bounds[n+gauge]=(0,0)
    for step in range(steps):
        x=a[:,None]*b[None,:]
        left=((x-L)/half).ravel()
        right=((U-x)/half).ravel()
        A=(ca[:,None]*b[None,:]/half).ravel()
        B=(a[:,None]*cb[None,:]/half).ravel()
        norm=a@a
        J=(X.T+(2/ALPHA)*b[:,None]*a[None,:])*ca
        E=np.column_stack((J,np.diag(cb*norm/ALPHA),np.zeros(m)))
        y=-X.T@a-b*(norm/ALPHA)
        s=np.maximum(np.max(abs(E),axis=1),1e-20)
        E/=s[:,None];y/=s
        margin=np.minimum(left,right).reshape(n,m)
        mask=np.zeros((n,m),dtype=bool)
        nearest=np.argpartition(margin,min(m-1,4),axis=1)[:,:min(m,4)]
        mask[np.arange(n)[:,None],nearest]=True
        selected=mask.ravel()
        obj=np.zeros(n+m+1);obj[-1]=1
        # Directional bias enters via the starting point. The same constraints apply to all three.
        active=bounds
        accepted=False
        for cut in range(8):
            inds=np.flatnonzero(selected)
            ii,jj=np.divmod(inds,m)
            p=len(inds)
            row=np.repeat(np.arange(p*2),3)
            col=np.tile(np.column_stack((ii,n+jj,np.full(p,n+m))).ravel(),2)
            val=np.vstack((np.column_stack((-A[inds],-B[inds],np.zeros(p))),
                           np.column_stack(( A[inds], B[inds],np.zeros(p))))).ravel()
            G=coo_matrix((val,(row,col)),shape=(2*p,n+m+1)).tocsr()
            G=vstack((G,trust),format='csr')
            h=np.concatenate((left[inds]-margin_goal[inds],right[inds]-margin_goal[inds],np.zeros(2*n+2*m)))
            with warnings.catch_warnings():
                warnings.simplefilter('ignore',OptimizeWarning)
                out=linprog(obj,A_ub=G,b_ub=h,A_eq=E,b_eq=y,bounds=active,method='highs-ipm',
                    options=dict(threads=1,time_limit=60,presolve=True,
                                 dual_feasibility_tolerance=1e-9,primal_feasibility_tolerance=1e-9))
            if not out.success and cut==0:
                margin_goal=np.full(n*m,1.e-8)
                continue
            if not out.success:
                yield None,dict(step=step,status=int(out.status),cut=cut)
                return
            delta=out.x
            test=A*np.repeat(delta[:n],m)+B*np.tile(delta[n:n+m],n)
            bad=np.minimum(left+test,right-test)<margin_goal-1e-8
            missing=bad&~selected
            if not missing.any():
                accepted=True
                break
            selected|=missing
        if not accepted:
            yield None,dict(step=step,status=-1,cut=cut)
            return
        a=a+ca*delta[:n]
        b=b+cb*delta[n:n+m]
        yield to_int(a),dict(step=step+1,status=0,cut=cut,active=p,movement=float(delta[-1]))


def fit(observation,writer=None):
    X,U,boxes,k,problem=region(observation)
    targets=[y for line in observation for x,y in line if y is not None]
    public=[]
    predictions={}
    for side in ((0,1,-1) if U[0] else (0,)):
        record=dict(side=side,trace=[],verified=False)
        for A,stat in propose(problem,side):
            record['trace'].append(stat)
            if A is None:
                break
            item=certify(A,X,boxes)
            stat['missed']=item['missed']
            if item['missed']:
                continue
            info=validate(A,X,boxes)
            guesses={}
            for mode in MODES:
                assert predict(A,X,mode)==targets
                if U[0]:
                    guesses[mode]=predict(A,U,mode)
            if guesses:
                info['prediction_sha']=sha(encode(guesses))
                predictions[str(side)]=guesses
            record.update(verified=True,witness=info)
            if writer:
                record['encoding']=writer(A,X,boxes)
            break
        public.append(record)
    return dict(slack_bits=k,visible=len(targets),hidden=len(U[0])*len(X),trials=public),predictions


def run(root,reply):
    cols=metadata(root)
    results={}
    for j,k in enumerate(LAYERS):
        data=list(rows(root,j,cols[j]))
        runs={}
        for n in (0,1,8):
            hidden=[(64//n)*q-1 for q in range(1,n+1)]
            def writer(A,X,boxes):
                code,direction=compress(A,X,boxes)
                code['replay']=replay(direction,root,j,cols[j],MODES)
                code['mask_bits']=(math.comb(W,64)-1).bit_length()
                return code
            info,predictions=fit(preprocess(data,hidden),None if hidden else writer)
            labels=[line[c][1] for line in data for c in hidden]
            runs[str(n)]=score(info,predictions,labels) if hidden else info
            print(k,n,[t['verified'] for t in info['trials']],runs[str(n)].get('guaranteed_worst_case_errors'),flush=True)
        results[str(k)]=runs
    out=dict(layers=results,bases=BEFORE,targets=AFTER,
        versions=dict(numpy=np.__version__,scipy=scipy.__version__,python=sys.version.split()[0]),
        files={f:digest(HERE/f) for f in ('calibrate.py','blind.py','projection.py','tiles.py','geometry.py','release.py')})
    data=encode(out)
    reply.write_bytes(zlib.compress(data,9))
    print(json.dumps(dict(result=sha(data),bytes=len(data))))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    with assets(Path(sys.argv[1])) as root:
        run(root,Path(sys.argv[2]))
