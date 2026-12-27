"""Direct checks of all 16,400 decoder locations/levels against frontier pruning."""
from export_grid import CASES,bundle
from audit import np,sources,matrices
from continuous import solve
from emit_grid import generate_grid
from grid import (HERE,B,T,DELTA,Fine,check,trial,simulate,load,RUNTIME,TAPE,
                  fine_plan,targets,safefile,sha,encode,json,zlib,Path,sys)


def direct_grid(source,sign,observations):
    """All replaced encoder endpoints plus no change. No computed breakpoints."""
    e,d=matrices(source)
    w=np.rint(e*B).astype(np.int64)
    u=np.rint(d*B).astype(np.int64)
    hidden=(w@observations.astype(np.int64)).reshape(8,8,8).transpose(1,0,2)
    rows=np.tile(hidden[None,:,:,:],(17,1,1,1))
    for j in range(8):
        for k,g in enumerate((-1024,1023)):
            rows[1+2*j+k,:,j,:]+=g*DELTA-w[j,:8,None]
    rows=np.maximum(rows,0)
    y=np.array(sign,dtype=np.int64)
    v=(u[1]-u[0])[None,None,:,None]*y[None,:,None,None]
    margin=(rows*v).sum(axis=2)
    winner=None
    for i,old in enumerate(u.flatten()):
        a,k=divmod(i,8)
        slopes=rows[:,:,k,:]*(2*a-1)*y[None,:,None]
        for j in range(-512,513,64):
            grid=np.arange(j,min(513,j+64))
            offset=grid*DELTA-old
            scores=margin[None,:,:,:]+offset[:,None,None,None]*slopes[None,:,:,:]
            possible=(scores>=T).all(axis=3)
            full=possible.any(axis=1).all(axis=1)&(offset!=0)
            count=1+(~possible[:,0]).sum(axis=1)
            rank=((8*B+1)*count+abs(offset))*16400+1025*i+512+grid
            if np.any(full):
                best=int(rank[full].min())
                if winner is None or best<winner:
                    winner=best
    return winner if winner is not None else -1


def inspect(root,reply,native):
    assert reply['input']==TAPE and not reply['activated']
    for path,digest in reply['sources'].items():
        assert sha((HERE/path).read_bytes())==digest
    assert (HERE/'atlas.hia').read_bytes()==generate_grid()
    assert reply['checks']==check(Fine)
    if native:
        assert reply['compiler']['source']==reply['sources']['atlas.hia']
        assert reply['runtime']==RUNTIME
    _,env=sources(root)
    v=env.observations(8,2,4)
    batch=list(load(bundle(root)))
    duplicate=trial(Fine,batch,simulate)
    assert encode(duplicate)==encode(reply['records'])
    rows=[]
    logs=[]
    for (serial,source,p,r),rec,(seed,balanced) in zip(batch,reply['records'],CASES,strict=True):
        y=targets(Fine,p,r)
        p=np.array(p).reshape(8,8)
        r=np.array(r).reshape(8,2)
        assert 2*env.optimal_table(p,r,4).sum()-8==sum(y)
        assert np.array_equal(env.optimal_table(p,r,4)*2-1,y)
        assert direct_grid(source,y,v)==rec['winner']
        lower,_,_=solve(source,y)
        words=np.frombuffer(source[-512:],dtype='<f4').copy()
        for j,g in rec['edits']:
            assert (112<=j<128 and abs(g)<=512) or (0<=j<112 and j%14<8 and -1024<=g<=1023)
            words[j]=g/128
        data=safefile(words.tobytes())
        assert sha(data)==rec['new'] and sha(source)==rec['restore']
        e,d=matrices(data)
        gap=np.diff(d@np.maximum(e@v,0),axis=0).ravel()*np.repeat(y,8)
        assert gap.min()>=1 and abs(gap.min()-rec['margin']/B**2)<300/B
        actual=env.policy_actions(e,d,8,2,4)
        expected=np.repeat(env.optimal_table(p,r,4),8)
        assert np.array_equal(actual,expected)
        gain=env.gain(p,r,actual,4)
        assert abs(gain-env.ceiling(p,r,4))<1.e-9
        before=len(rec['first']);after=len(rec['edits'])
        assert lower['cost']<=after<=before
        rows.append(dict(seed=seed,balanced=balanced,tried=rec['tried'],known=serial<4,first=before,
                         grid=after,lower=lower['cost'],gain=gain,margin=float(gap.min())))
        logs.append([serial,sha(data),sha(source)])
    if native:
        assert logs==[v[:3] for v in reply['events']]
        assert reply['calls']==dict(rea_model_session_open=12,rea_model_session_read=36,
                                    weight_artifact_patch=12,weight_artifact_restore=12)
    summary={}
    for name,group in [('known',rows[:4]),('fresh',rows[4:])]:
        summary[name]=dict(n=len(group),fewer=sum(r['grid']<r['first'] for r in group),
            matches=sum(r['grid']==r['lower'] for r in group),
            initial=sum(r['first'] for r in group),actual=sum(r['grid'] for r in group),
            evaluated=sum(r['tried'] for r in group))
    return dict(receipt=reply,receipt_sha=sha(encode(reply)),summary=summary,cases=rows)


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('enable assertions')
    root=Path(sys.argv[1])
    file=Path(sys.argv[2])
    if file.suffix=='.json':
        old=json.loads(file.read_bytes())
        assert inspect(root,old['receipt'],True)==old
        print('all grid points and native replays OK')
    else:
        result=inspect(root,json.loads(zlib.decompress(file.read_bytes())),'--reference' not in sys.argv)
        print(json.dumps(result,sort_keys=True,indent=1,allow_nan=False))
