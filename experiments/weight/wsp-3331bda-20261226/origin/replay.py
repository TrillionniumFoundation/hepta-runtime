"""Reload the exact returned edit vector, then check against the ReLU policy."""
from pathlib import Path
import sys,json,hashlib
sys.path.insert(0,str(Path(sys.argv[1]).resolve()/'looped'))
from geometry import source,variant,np,verify,csv_rows,digest
from export import encoded
from apply import START,AFTER,oracle

HERE=Path(__file__).resolve().parent
def execute(study,up,data):
    record=json.loads((HERE/'receipt.json').read_bytes())
    assert record['source']==record['restored']==record['restart']
    assert record['before']==START and record['after']==AFTER
    assert digest((HERE/'position.hia').read_bytes())==record['hia']['source']
    run,grid=source(up)
    clean=grid.load()
    model=variant(clean,'bf16')
    payload=encoded(model)
    assert digest(payload)==START
    words=np.frombuffer(payload,dtype='<u2').copy()
    seen=set()
    for i,b in record['changes']:
        assert i not in seen
        seen.add(i)
        new=int.from_bytes(bytes.fromhex(b),'little')
        assert int(words[i])!=new==oracle(i,int(words[i]),30)
        words[i]=new
    assert len(seen)==118 and digest(words.tobytes())==AFTER
    arrays=(words.astype('<u4')<<16).view('<f4').astype(float).reshape(2,128,35)
    model['emb.row'],model['emb.col']=arrays
    expected=variant(clean,'shift')
    assert all(model[k].tobytes()==expected[k].tobytes() for k in model)
    exact=digest(b''.join(model[k].astype('<f8').tobytes() for k in sorted(model)))
    passed=[]
    for q,target in csv_rows(data,'train')[:8]:
        rows=[q[i:i+30] for i in range(0,900,30)]
        out,n=grid.solve(model,rows)
        pred=''.join(out)
        assert pred==target and all(verify(q,pred,30)[0])
        passed.append(n)
    return dict(native=AFTER,all_weights=exact,full_grid_loops=passed,correct=len(passed),activated=False)
if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    print(json.dumps(execute(*[Path(t).resolve() for t in sys.argv[1:]]),indent=2))
