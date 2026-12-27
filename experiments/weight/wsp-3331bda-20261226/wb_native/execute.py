"""Run only on temporary, generated TR04 copies. No account or activation APIs."""
from control import (Q,B,T,DELTA,MAX,KEY,UNIT,BAD,MONEY,UNSAFE,Reference,HERE,PIN,
                     encode,sha,bits,targets,parse,loads,lowest,plan,materialize,certify)
from contextlib import contextmanager,nullcontext
from collections import Counter
from pathlib import Path
import sys,os,json,tempfile,random,ctypes,time,struct,zlib

RUNTIME='1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52'
sys.path.append(str(HERE.parent/'bridge'))
ABI=dict(step=17,sign=4,pre=8,coefficient=3,margin=16,bound=4,choose=19,elect_row=2,
         fuse=9,elect=4,word=6,reject=5)


def compile_kernel(folder):
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    src=(HERE/'horizon.hia').read_bytes()
    prog=assemble_program(src)
    path=folder/'horizon.so'
    compile_program_machine(emit_program_machine(prog),program=prog,output=path,
                            linker='ld',timeout_seconds=90)
    ops=ctypes.CDLL(str(path))
    for name,n in ABI.items():
        f=getattr(ops,'wb_'+name)
        f.argtypes=[ctypes.c_int64]*n
        f.restype=ctypes.c_int64
        setattr(ops,name,f)
    return ops,dict(source=sha(src),binary=sha(path.read_bytes()),program=prog.sha256)


def qualify(ops):
    rng=random.Random(331509)
    count=Counter()
    def check(name,*args):
        expected=getattr(Reference,name)(*args)
        actual=getattr(ops,name)(*args)
        assert len(args)==ABI[name] and expected==actual,(name,args,expected,actual)
        count[name]+=1
    fixtures=dict(step=[1]+[Q//8]*8+[Q//3]*8,sign=[0,Q//2,Q-1,Q],pre=[3,0]+[B]*6,
                  coefficient=[1,B,-2*B],margin=[B]*8+[B//2]*8,
                  bound=[B,0,0,T-B*B],choose=[1,B,0]+[B]*8+[T-1]*8,
                  elect_row=[5,7],fuse=[B]+[0,1,8,0,22,0,0,9],
                  elect=[UNIT+10,2*UNIT+6,4,0],
                  word=[1,1,-7,bits(.3),bits(.3),0],reject=[T,0,8,8,8])
    extremes=[-2**63,-4*B-1,-1,0,1,2,7,8,9,16,127,128,1023,1024,4*B,Q,Q+1,
              UNIT,(MAX+1)*KEY,2**63-1]
    for name,row in fixtures.items():
        for j in range(len(row)):
            for v in extremes:
                other=row[:]
                other[j]=v
                check(name,*other)
    for grid in range(-1024,1024):
        anchor=bits(.333)
        check('word',0,0,grid,anchor,anchor,0)
        check('word',0,0,grid,anchor,bits(grid/128),8)
    for _ in range(400):
        rand=rng.randint
        c=rand(-8*B,8*B)
        z=[rand(-16*B,16*B) for j in range(8)]
        scores=[rand(-5*T,5*T) for j in z]
        old=rand(-4*B,4*B)
        check('choose',rand(0,7),c,old,*z,*scores)
        check('bound',c,old,z[0],scores[0])
        check('margin',*([c]*8),*z)
        check('elect',rand(-1,10*UNIT),rand(-1,10*UNIT),rand(0,9),rand(0,1))
        check('fuse',c,*(rand(1,KEY*(MAX+1)) for j in z))
        check('step',rand(0,1),*([Q//8]*8),*(rand(0,Q+1) for j in z))
        i=rand(0,127)
        check('word',i,i,rand(-1024,1023),bits(.5),bits(.5),0)
    return dict(count)


def run_case(ops,seed,source,p,r,stage):
    goal=targets(ops,p,r)
    assert goal is not None
    decisions=plan(ops,source,goal)
    controls=dict(tie=targets(ops,p,(.5,)*16) is None,
                  no_budget=ops.elect(decisions.get('words',(-1,None))[0],-1,0,0)==-1,
                  protected=ops.word(8,8,1,bits(.5),bits(.5),0)==-1,
                  stale=ops.word(2,2,128,bits(.5),bits(.4),0)==-1)
    assert all(controls.values())
    cases=[]
    def one(method,proposal,contaminate=False):
        if proposal is None:
            cases.append(dict(method=method,skipped=True))
            return
        rank,edits=proposal
        actual=list(edits)
        if contaminate:
            j=next((k for k,(i,g) in enumerate(edits) if i<112),None)
            if j is None:
                raise AssertionError('no encoder edit to perturb')
            i,g=actual[j]
            actual[j]=(i,g+1 if g<1023 else g-1)
        candidate,packet=materialize(ops,source,actual)
        with stage(packet,candidate) as observed:
            low,reason=certify(ops,source,observed,edits,goal,9)
            inverse,_=materialize(ops,source,actual,reason=reason or 8,readback=observed)
            assert inverse==source
            already=None
            if method in ('words','norm'):
                assert not reason
                already=plan(ops,observed,goal)['words']==(0,[])
                assert already
            if contaminate:
                assert reason&2
            cases.append(dict(method=method,rank=rank,edits=actual,planned=edits,
                              projected_margin=low,reason=reason,idempotent=already,
                              candidate=sha(observed),inverse=sha(inverse)))
    for name in ('words','norm'):
        one(name,decisions.get(name))
    if seed in (192,193):
        clock=targets(ops,p,r,1)
        wrong=targets(ops,p,tuple(r[i^1] for i in range(16)))
        one('early',plan(ops,source,clock).get('words'))
        one('swap',plan(ops,source,wrong).get('words'))
        one('altered',decisions.get('words'),True)
    return dict(seed=seed,goal=goal,before=sha(source),controls=controls,
                frozen=decisions.get('frozen'),cases=cases)


def trial(ops,items,open_case):
    output=[]
    for seed,source,p,r in items:
        with open_case(seed,source) as (file,stage):
            output.append(run_case(ops,seed,file,p,r,stage))
    return output


@contextmanager
def simulate(seed,source):
    yield source,lambda entries,expected:nullcontext(expected)


def machine(base,ops,items):
    from stdio_local import server
    runtime=Path(os.environ['RUNTIME']).resolve(strict=True)
    assert sha(runtime.read_bytes())==RUNTIME
    logs=[]
    calls=Counter()
    @contextmanager
    def open_case(seed,source):
        folder=base/str(seed)
        work=folder/'inputs'
        work.mkdir(mode=0o700,parents=True)
        cfg=folder/'local.json'
        cfg.write_text(json.dumps(dict(state_dir=str(folder/'state'),
            controller_workspace_roots=[str(work)],hosts={'inert':dict(
            ssh_target='offline.invalid',platform='linux',remote_state_dir='/offline',
            allow_execute=False,allow_write=False,allow_pty=False)})))
        name=work/'horizon.safetensors'
        name.write_bytes(source)
        src=dict(path=str(name),expected_sha256=sha(source))
        with server(runtime,work,cfg) as raw:
            def call(op,**args):
                assert op in ('rea_model_session_open','rea_model_session_read',
                              'weight_artifact_patch','weight_artifact_restore')
                calls[op]+=1
                return raw(op,**args)
            rec=call('rea_model_session_open',**src)
            assert rec['snapshot_sha256']==sha(source) and not rec['source_modified']
            assert rec['tensor_count']==1
            def read():
                packet=call('rea_model_session_read',session_id=rec['session_id'],
                            offset=0,length=len(source))
                data=bytes.fromhex(packet['bytes_hex'])
                assert data==name.read_bytes()==source
                return data
            def fetch(item):
                file=Path(item['artifact_path']).resolve(strict=True)
                file.relative_to((folder/'state').resolve(strict=True))
                data=file.read_bytes()
                assert sha(data)==item['sha256']
                return data
            @contextmanager
            def stage(entries,candidate):
                before=time.monotonic_ns()
                item=call('weight_artifact_patch',**src,tensor_name='delayed',edits=entries)
                try:
                    data=fetch(item)
                    assert item['source_sha256']==sha(source) and data==candidate
                    yield data
                finally:
                    original=fetch(call('weight_artifact_restore',artifact_id=item['artifact_id']))
                    assert original==source==read()
                    logs.append([seed,sha(candidate),sha(original),time.monotonic_ns()-before])
            yield read(),stage
            assert read()==source
    records=trial(ops,items,open_case)
    assert calls['weight_artifact_patch']==calls['weight_artifact_restore']==len(logs)
    return dict(records=records,calls=calls,events=logs,runtime=RUNTIME)


def run(source,reply,reference):
    if not __debug__:
        raise RuntimeError('assertions required')
    data=zlib.decompress(Path(source).read_bytes())
    items=list(loads(data))
    if reference:
        records=trial(Reference,items,simulate)
        result=dict(records=records,checks=qualify(Reference),compiler=None)
    else:
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            ops,meta=compile_kernel(root)
            counts=qualify(ops)
            result=machine(root,ops,items)
            result.update(checks=counts,compiler=meta)
    result.update(activated=False,input=sha(data),sources={k:sha((HERE/k).read_bytes())
                  for k in ('execute.py','control.py','horizon.hia','../bridge/stdio_local.py')})
    encoded=encode(result)
    Path(reply).write_bytes(zlib.compress(encoded,9))
    print(json.dumps(dict(receipt=sha(encoded),size=len(encoded),cases=len(result['records']),
                          checks=sum(result['checks'].values()),calls=result.get('calls'))))


if __name__=='__main__':
    run(sys.argv[1],sys.argv[2],'--reference' in sys.argv)
