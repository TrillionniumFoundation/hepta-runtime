"""Re-run each cold transition in fresh interpreters; independently verify payloads."""
from make_input import build,sources,HERE,REV,FILES
from train import (Ref,pack,identity,step,parent,run,sample,PIN,sha,encode,quality,loss,choose)
from journal import RUNTIME,CASES
from execute import run as replay,qualify
from emit import generate
from pathlib import Path
import json,zlib,sys,tempfile
import numpy as np


def verify(root,receipt,native):
    assert not receipt['activated'] and receipt['input']==PIN
    for path,digest in receipt['sources'].items():
        assert sha((HERE/path).read_bytes())==digest
    assert generate()==(HERE/'training.hia').read_bytes()
    assert receipt['checks']==qualify(Ref)
    packet=build(root)
    assert sha(packet)==PIN
    with tempfile.TemporaryDirectory() as tmp:
        file=Path(tmp)/'tape.z'
        out=Path(tmp)/'answer.z'
        file.write_bytes(zlib.compress(packet,9))
        import contextlib,io
        with contextlib.redirect_stdout(io.StringIO()):
            replay(file,out,True)
        oracle=json.loads(zlib.decompress(out.read_bytes()))
    for field in ('records','processes','checks','activated','sources','input'):
        assert receipt[field]==oracle[field]
    assert receipt['processes']==28
    if native:
        assert receipt['runtime']==RUNTIME
        assert receipt['compiler']['source']==receipt['sources']['training.hia']
        assert receipt['calls']==dict(rea_model_session_open=138,rea_model_session_read=138,
            weight_artifact_patch=43,weight_artifact_restore=43)
    else:
        assert not receipt['calls'] and receipt['compiler'] is None
    net,_=sources(root)
    audit=[]
    totals={'written':0,'restored':0,'normal_child_reads':0,'before_commit_denials':0,'post_commit_denials':0}
    for (seed,kind),row in zip(CASES,receipt['records'],strict=True):
        stage,cold,final=(row[k] for k in ('stage','cold','final'))
        e,w=sample(packet,seed)
        a=parent(Ref,e,w,seed)
        pure,_=step(Ref,e,a)
        x,b,c,g=run(Ref,e,a)
        assert stage['original']==identity(seed,a)==final['after']
        assert identity(seed,pure)==final['next']
        assert stage['before']==final['objects']==list(map(sha,pack(a)))
        undo=cold['restored']+row.get('again',{}).get('restored',[])
        check=list(reversed(range(len(stage['written']))))
        assert undo==check and row.get('again',cold)['remaining']==0
        totals['written']+=len(check)
        totals['restored']+=len(undo)
        totals['before_commit_denials']+=int(bool(stage['stage']['reason']))
        totals['post_commit_denials']+=int(stage['published'] and not cold['read_child'])
        if cold['read_child']:
            totals['normal_child_reads']+=1
            assert kind in ('repair','restart_inverse')
            assert cold['selected']==identity(seed,b) and cold['following']==identity(seed,c)
            assert stage['published'] and quality(Ref,e,a,b,c)
            assert stage['written']==list(map(sha,pack(b)))
        else:
            assert cold['selected']==identity(seed,a) and cold['following']==identity(seed,pure)
        if 'again' in row:
            assert row['again']['selected']==identity(seed,a)
            assert row['again']['following']==identity(seed,pure)
        if kind=='repair':
            idx,delta,gain=choose(Ref,e,a.w)
            scores={}
            for label,z in [('root',a),('clean_step',pure),('edited',x),('trial_step',b),('following',c)]:
                v=net.recovery_error(np.asarray(e).reshape(4,8),np.asarray(z.w).reshape(8,4))
                assert abs(v-loss(e,z.w))<2.e-13
                scores[label]=float(v)
            assert abs(scores['root']-scores['edited']-gain)<2.e-13
            audit.append(dict(seed=seed,coordinate=idx,proposed_delta=delta,error=scores,
                gradient=sha(encode(g)),lr_before=a.clock[1],lr_after=b.clock[1],
                refreshed_gradients=sum(x!=y for x,y in zip(a.g,x.g,strict=True))))
    return dict(receipt=receipt,receipt_sha=sha(encode(receipt)),revision=REV,upstream=FILES,
                checks=totals,optimizations=audit)


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('enable assertions')
    root,file=map(Path,sys.argv[1:3])
    if file.suffix=='.json':
        saved=json.loads(file.read_bytes())
        assert saved==verify(root,saved['receipt'],True)
        print('training generation, cold read, undo and continuation OK')
    else:
        result=verify(root,json.loads(zlib.decompress(file.read_bytes())),'--reference' not in sys.argv)
        print(json.dumps(result,sort_keys=True,indent=1,allow_nan=False))
