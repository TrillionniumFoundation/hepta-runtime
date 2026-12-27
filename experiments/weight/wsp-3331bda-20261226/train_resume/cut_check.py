"""CPU-only boundary analysis plus a logged-object fallback, independent of native receipts."""
from make_input import build,HERE
from train import (pack,unpack,ROLES,SIZE,BAD,State,Ref,sha,encode,parent,step,run,
                   replace,sample,actual,audit,identity,valid_clock,seal)
from journal import (Backend,atomic,pointer,save,stage,recover,final)
from pathlib import Path
from collections import Counter
import tempfile,sys,math,json


def rebuild_missing(ops,store,e,a,seed,kind):
    """Only replace absent inverse witnesses from the trusted replay and an existing receipt."""
    folder=store.base
    j=json.loads((folder/'tx.json').read_bytes())
    current=tuple(store.source(i,'A').read_bytes() for i in range(5))
    wanted=pack(actual(ops,e,a,kind))
    assert pack(a)==current and seal(seed,current)==j['parent']
    assert j['seed']==seed and j['kind']==kind and seal(seed,wanted)==j['child']
    n=j['remaining']
    assert 0<=n<=len(j['records'])<=5
    entries=[]
    for idx,(i,token,recorded) in enumerate(j['records'][:n]):
        assert i==idx and sha(wanted[i])==recorded and token
        path=folder/'inverse'/(ROLES[i]+'.bytes')
        if path.is_file():
            assert sha(path.read_bytes())==recorded
        else:
            entries.append((path,wanted[i]))
    for path,data in entries:
        atomic(path,data)
    return len(entries)


def flip_examples(ops,seed,e,a):
    _,b,_,_=run(ops,e,a)
    counts={}
    for i,name in enumerate(ROLES):
        row=Counter()
        for j in range(SIZE[i]):
            for direction in (-math.inf,math.inf):
                bad=math.nextafter(float(b[i][j]),direction)
                candidate=State(*replace(b,i,replace(b[i],j,bad)))
                verdict=audit(ops,e,seed,a,pack(candidate),'repair',True,True)
                row['total']+=1
                row['same_next_weights']+=int(verdict['next_weight'])
                row['same_next_state']+=int(verdict['replay'])
                row['other_tests_pass']+=int(verdict['reason']==1)
                row['rejected']+=int(bool(verdict['reason']))
                assert verdict['mask']==31-(1<<i) and verdict['reason']&1
        counts[name]=dict(row)
    return counts


def fake_transaction(ops,base,seed,e,a,mutation,arg):
    """No Runtime calls. The local storage adapter verifies actual per-word edits."""
    backend=Backend(base)
    kind='repair'
    opening=stage(ops,backend,seed,kind,e,a)
    assert opening['published']
    j=json.loads((base/'tx.json').read_bytes())
    want=0
    restored=5
    if mutation=='mix':
        for i in range(5):
            if not arg>>i&1:
                atomic(backend.source(i,'B'),backend.source(i,'A').read_bytes())
        want=int(arg==31)
    elif mutation in ('after_publish','before_publish'):
        # Project onto cuts with 0..5 durable handles, by discarding the unused suffix.
        j['records']=j['records'][:arg]
        restored=j['remaining']=arg
        save(base,j)
        if mutation=='before_publish':
            pointer(base,'A',j['parent'])
        else:
            want=int(arg==5)
    elif mutation=='missing':
        backend.source(arg,'B').unlink()
    elif mutation=='prior':
        atomic(backend.source(arg,'A'),backend.source(arg,'B').read_bytes())
        try:
            recover(ops,backend,seed,kind,e,a,1)
        except ValueError as exc:
            assert str(exc)=='no trusted parent'
            return 'hold'
        raise AssertionError('mixed trusted parent was read')
    elif mutation=='missing_inverse':
        # Model the logged-ID / inverse-copy gap. No unrecorded ID can be synthesized.
        j['records']=j['records'][:arg+1]
        restored=j['remaining']=arg+1
        save(base,j)
        pointer(base,'A',j['parent'])
        (base/'inverse'/(ROLES[arg]+'.bytes')).unlink()
        backend.source(arg,'B').unlink()
        assert rebuild_missing(ops,backend,e,a,seed,kind)==1
    elif mutation=='stale_pointer':
        pointer(base,'B',j['parent'])
    else:
        raise ValueError(mutation)
    read=recover(ops,backend,seed,kind,e,a,1)
    assert read['read_child']==want
    assert read['restored']==list(reversed(range(restored)))
    assert read['remaining']==0
    after=final(ops,backend,seed,kind,e,a)
    assert after['objects']==opening['before']
    return 'B' if want else 'A'


def boundaries(root):
    packet=build(root)
    result={}
    flips={}
    for seed in (244,245):
        e,w=sample(packet,seed)
        a=parent(Ref,e,w,seed)
        flips[str(seed)]=flip_examples(Ref,seed,e,a)
        if seed==244:
            for label,n in [('mix',32),('after_publish',6),('before_publish',6),('missing',5),
                            ('prior',5),('missing_inverse',5),('stale_pointer',1)]:
                stat=Counter()
                for i in range(n):
                    with tempfile.TemporaryDirectory() as root_dir:
                        action=fake_transaction(Ref,Path(root_dir),seed,e,a,label,i)
                    stat[action]+=1
                result[label]=dict(stat)
    counts=Counter()
    for trial in flips.values():
        for slot in trial.values():
            counts.update(slot)
    return dict(local=True,files={f:sha((HERE/f).read_bytes()) for f in
                    ('cut_check.py','journal.py','train.py','training.hia')},
                scenarios=result,ulp=flips,counts=counts)


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    result=boundaries(Path(sys.argv[1]))
    if '--check' in sys.argv:
        assert result==json.loads((HERE/'cuts.json').read_bytes())
        print('local boundary cases OK')
    else:
        print(json.dumps(result,sort_keys=True,indent=1))
