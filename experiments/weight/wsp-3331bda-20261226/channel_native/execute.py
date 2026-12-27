"""Public synthetic experiment. All mutations are temporary test artifacts."""
from common import (HERE,Q,G,D,L,V,C,R,N,S,H,BAD,PARENT,BASE_WORDS,SCENES,BUDGET,
                    words,file_of,dataset,encode,sha,bits,RUNTIME,MIN_GAIN)
from engine import (fit,packet,reverse,judge,flatten,perturb,validate,loss,checked)
from oracle import audit
from contextlib import contextmanager
from pathlib import Path
from collections import Counter
import os,sys,time,json,zlib,tempfile,ctypes,struct
import emit
sys.path.append(str(HERE.parent/'bridge'))


def compile_kernel(folder):
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    src=(HERE/'channel.hia').read_bytes()
    assert src==emit.generate()
    program=assemble_program(src)
    lib=folder/'channel.so'
    compile_program_machine(emit_program_machine(program),program=program,output=lib,
                            linker='ld',timeout_seconds=90)
    handle=ctypes.CDLL(str(lib))
    for name,n in emit.EXPORTS.items():
        func=getattr(handle,name)
        func.argtypes=[ctypes.c_int64]*n
        func.restype=ctypes.c_int64
        setattr(handle,name[3:],func)
    return handle,dict(source=sha(src),program=program.sha256,binary=sha(lib.read_bytes()))


class Counted:
    def __init__(self,ops):
        self.calls=Counter()
        for name,n in emit.EXPORTS.items():
            short=name[3:]
            op=getattr(ops,short)
            def run(*args,op=op,key=short,count=n):
                assert len(args)==count
                self.calls[key]+=1
                return op(*args)
            setattr(self,short,run)


def controls(ops):
    valid=dataset('rotation')
    negative=valid[:]
    p,y=valid[0]
    bad=p.copy()
    bad[3]=-1
    invalid=[valid[:-1],[(p,-1)]+valid[1:],[(p,7)]+valid[1:],
             [([D]*7,0)]+valid[1:],[(bad,1)]+valid[1:]]
    for data in invalid:
        try:
            validate(ops,data,N)
        except ValueError:
            continue
        raise AssertionError('accepted malformed input')
    assert ops.permit(49,48,1,1)==ops.permit(48,49,1,1)==ops.permit(49,49,0,1)==0
    assert ops.permit(49,49,1,0)==0
    assert ops.decision(1,63,MIN_GAIN,0,0,0,0)==1
    assert ops.decision(1,64,MIN_GAIN,0,0,0,Q//512+1)==16
    assert ops.decision(1,64,MIN_GAIN-1,0,0,0,0)==4
    assert ops.decision(1,64,MIN_GAIN,0,0,0,0)==0
    assert ops.elim(Q,0,0,0)==ops.bound(9*Q,0)==ops.cover(4097)==BAD
    assert ops.word(0,1,0,0,0)==ops.word(0,1,BASE_WORDS[0],0,0)==BAD
    assert ops.word(0,1,BASE_WORDS[0],0,1)==BAD
    nums=sorted({a+d for k in range(24) for a in [1<<k] for d in (-1,0,1) if 0<a+d<G})
    for v in nums:
        assert ops.word(0,v,BASE_WORDS[0],BASE_WORDS[0],0)==bits(v/G)
        assert ops.word(0,v,BASE_WORDS[0],bits(v/G),1)==BASE_WORDS[0]
    return dict(malformed=len(invalid),gate=8,arithmetic=3,stale=3,fp32=2*len(nums))


@contextmanager
def simulate(folder,entries,calls):
    values=BASE_WORDS.copy()
    for i,e in enumerate(entries):
        assert i==e['index'] and bytes.fromhex(e['expected_hex'])==struct.pack('<I',values[i])
        values[i]=int.from_bytes(bytes.fromhex(e['replacement_hex']),'little')
    yield PARENT,file_of(values)


@contextmanager
def runtime(folder,entries,calls):
    from stdio_local import server
    binary=Path(os.environ['RUNTIME']).resolve(strict=True)
    assert sha(binary.read_bytes())==RUNTIME
    work=folder/'inputs'
    work.mkdir(mode=0o700)
    cfg=folder/'local.json'
    cfg.write_bytes(encode(dict(state_dir=str(folder/'state'),controller_workspace_roots=[str(work)],
        hosts={'inert':dict(ssh_target='offline.invalid',platform='linux',remote_state_dir='/offline',
                           allow_execute=False,allow_write=False,allow_pty=False)})))
    path=work/'source.safetensors'
    path.write_bytes(PARENT)
    key=dict(path=str(path),expected_sha256=sha(PARENT))
    def receive(info):
        artifact=Path(info['artifact_path']).resolve(strict=True)
        artifact.relative_to((folder/'state').resolve(strict=True))
        data=artifact.read_bytes()
        assert sha(data)==info['sha256']
        return data
    def snapshot(send,filename,expected):
        item=send('rea_model_session_open',path=str(filename),expected_sha256=sha(expected))
        calls['open']+=1
        assert item['tensor_count']==1 and not item['source_modified'] and item['snapshot_sha256']==sha(expected)
        block=send('rea_model_session_read',session_id=item['session_id'],offset=0,length=len(expected))
        calls['read']+=1
        raw=bytes.fromhex(block['bytes_hex'])
        assert raw==filename.read_bytes()==expected
        return raw
    ticket=folder/'ticket.json'
    try:
        with server(binary,work,cfg) as send:
            calls['writer']+=1
            before=snapshot(send,path,PARENT)
            item=send('weight_artifact_patch',**key,tensor_name='channel',edits=entries)
            calls['patch']+=1
            calls['words']+=len(entries)
            ticket.write_bytes(encode([item['artifact_id'],sha(PARENT)]))
            assert item['source_sha256']==sha(before)
            observed=receive(item)
            # Re-open the exact returned bytes as a separate model snapshot.
            second=work/'readback.safetensors'
            second.write_bytes(observed)
            after=snapshot(send,second,observed)
            assert path.read_bytes()==before
            yield before,after
    finally:
        if ticket.exists():
            token,expected=json.loads(ticket.read_bytes())
            with server(binary,work,cfg) as send:
                calls['cold']+=1
                info=send('weight_artifact_restore',artifact_id=token)
                calls['restore']+=1
                raw=receive(info)
                assert sha(raw)==expected and raw==path.read_bytes()==PARENT
                third=work/'cold.safetensors'
                third.write_bytes(raw)
                assert snapshot(send,third,PARENT)==PARENT


def trial(ops,name,root,stage,calls):
    samples=dataset(name)
    validation=dataset(name,True)
    # Neither scores nor validation labels enter fit().
    contract=dict(parent=sha(PARENT),budget=BUDGET,train=sha(encode(samples)),
                  validation=sha(encode(validation)),controls=[MIN_GAIN,Q//512,V],
                  code=sha((HERE/'channel.hia').read_bytes()))
    plan=fit(ops,samples)
    assert plan['examples']==contract['train']
    proof=audit(plan,samples,validation)
    approved=ops.permit(49,BUDGET,int(contract['parent']==sha(PARENT)),int(plan['limit']<=Q//512))
    assert approved and not ops.permit(49,BUDGET-1,1,1)
    variants=[]
    for fault in ([False,True] if name=='rotation' else [False]):
        trial_q=perturb(plan['q']) if fault else plan['q']
        candidate,entries=packet(ops,PARENT,trial_q)
        assert words(candidate)==[bits(x/G) for x in flatten(trial_q)]
        assert len(entries)==contract['budget'] and contract['validation']==sha(encode(validation))
        with tempfile.TemporaryDirectory(dir=root) as temp:
            with stage(Path(temp),entries,calls) as (before,observed):
                assert observed==candidate and sha(before)==contract['parent']
                report=judge(ops,plan,validation,before,observed,BUDGET)
                inverse=reverse(ops,before,trial_q,observed)
                assert inverse==before
                assert report['mismatch']==2*int(fault)
                if fault:
                    assert report['decision']==2
                else:
                    assert (report['decision']==0)==proof['score_pass']
                    for fixed,pure in zip(report['scores'],proof['ideal_scores'][:3],strict=True):
                        assert abs(fixed/(V*G*G)-pure)<=7/G
                variants.append(dict(fault=fault,after=sha(observed),inverse=sha(inverse),**report))
        assert not Path(temp).exists()
    return dict(name=name,contract=sha(encode(contract)),plan=plan,proof=proof,variants=variants)


def run(ops,folder,native):
    ops=Counted(ops)
    checks=controls(ops)
    calls=Counter()
    cases=[trial(ops,name,folder,runtime if native else simulate,calls) for name in SCENES]
    assert cases[0]['plan']==cases[-1]['plan']
    assert set(ops.calls)=={name[3:] for name in emit.EXPORTS}
    if native:
        assert calls==Counter(open=18,read=18,patch=6,restore=6,writer=6,cold=6,words=294)
    return dict(controls=checks,calls=dict(ops.calls),runtime_calls=dict(calls),cases=cases,parent=sha(PARENT))


def main(path):
    start=time.monotonic_ns()
    with tempfile.TemporaryDirectory() as temp:
        folder=Path(temp)
        ops,compiler=compile_kernel(folder)
        data=run(ops,folder,True)
    data.update(compiler=compiler,runtime=RUNTIME,enabled=False,elapsed_ns=time.monotonic_ns()-start,
        sources={f:sha((HERE/f).read_bytes()) for f in
                 ['common.py','channel.hia','emit.py','oracle.py','engine.py','execute.py','../bridge/stdio_local.py']})
    raw=encode(data)
    path.write_bytes(zlib.compress(raw,9))
    print(json.dumps(dict(receipt=sha(raw),runtime=data['runtime_calls'],native=sum(data['calls'].values()),
                          decisions=[[v['decision'] for v in item['variants']] for item in data['cases']])))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    main(Path(sys.argv[1]))
