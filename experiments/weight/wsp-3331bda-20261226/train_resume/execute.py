"""Compile once, then use fresh trainer and Runtime processes for each cold phase."""
from pathlib import Path
from collections import Counter
from train import HERE,PIN,BAD,P,Q,Ref,sha,encode,bits
from journal import RUNTIME,CASES,ABI,library
import os,sys,random,tempfile,json,zlib,subprocess


def compile_hia(folder):
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    src=(HERE/'training.hia').read_bytes()
    prog=assemble_program(src)
    file=folder/'training.so'
    compile_program_machine(emit_program_machine(prog),program=prog,output=file,
                            linker='ld',timeout_seconds=90)
    return file,dict(source=sha(src),binary=sha(file.read_bytes()),program=prog.sha256)


def qualify(ops):
    counts=Counter()
    def test(k,*args):
        assert len(args)==ABI[k]
        a=getattr(ops,k)(*args)
        b=getattr(Ref,k)(*args)
        assert a==b,(k,args,a,b)
        counts[k]+=1
    fixture=dict(draw=[15],amplitude=[487],clock=[7,bits(1/64),7,2241,2241,6,5,1],
                 choose=[0,552,0],moments=[Q,Q,Q,Q,Q],word=[0,17,bits(-.03),bits(-.03),bits(.05),0],
                 binding=[4,15,1],gate=[31,1,1,1,1,1,1],reader=[1,0,1])
    for name,row in fixture.items():
        for i in range(len(row)):
            for v in (-2**63,-Q,-1,0,1,2,3,4,5,6,7,8,31,32,127,128,129,Q,P-1,P,2**54,BAD,2**63-1):
                actual=row[:]
                actual[i]=v
                test(name,*actual)
    rng=random.Random(482672)
    for _ in range(800):
        i=rng.randrange(5)
        a=rng.uniform(-2,2)
        b=rng.uniform(-1,1)
        inv=rng.randrange(2)
        test('word',i,rng.randrange(32),bits(a),bits(b if inv else a),bits(b),inv)
        test('choose',rng.randrange(32),rng.randrange(2**54),rng.randrange(2**61))
        g,m,v=rng.uniform(-8,8),rng.uniform(-8,8),rng.uniform(0,64)
        diff=rng.randrange(-100,101)
        test('moments',round(g*Q),round(m*Q),round(v*Q),round((7*m+g)*Q/8),
             round((31*v+g*g)*Q/32)+diff)
    for code in range(128):
        row=[31 if code&1 else 0]+[(code>>i)&1 for i in range(1,7)]
        test('gate',*row)
        for head in (0,1):
            test('reader',head,code,1)
    return dict(counts)


def run(src,out,reference):
    if not __debug__:
        raise RuntimeError('enable assertions')
    tape=Path(src).resolve(strict=True)
    assert sha(zlib.decompress(tape.read_bytes()))==PIN
    records=[]
    calls=Counter()
    starts=0
    with tempfile.TemporaryDirectory() as tmp:
        base=Path(tmp)
        file,meta=(None,None) if reference else compile_hia(base)
        checks=qualify(library(file))
        for n,(seed,kind) in enumerate(CASES):
            root=base/str(n)
            (root/'inputs').mkdir(parents=True,mode=0o700)
            row=dict(seed=seed,kind=kind)
            phases=['stage','cold']+(['again'] if kind=='restart_inverse' else [])+['final']
            for phase in phases:
                # Closing this interpreter drops its entire model, optimizer, cursor and RNG.
                cmd=[sys.executable,'-B',str(HERE/'journal.py'),str(root),str(tape),
                     str(file) if file else 'none',str(seed),kind,phase]
                result=json.loads(subprocess.check_output(cmd))
                calls.update(result.pop('calls'))
                row[phase]=result
                starts+=1
            staged=row['stage']
            cold=row['cold']
            end=row['final']
            assert staged['original']==end['after'] and staged['before']==end['objects']
            restored=cold['restored']+row.get('again',{}).get('restored',[])
            assert restored==list(reversed(range(len(staged['changed']))))
            assert row.get('again',cold)['remaining']==0
            assert cold['read_child']==int(kind in ('repair','restart_inverse'))
            records.append(row)
    if not reference:
        total=sum(len(row['stage']['written']) for row in records)
        assert calls['weight_artifact_patch']==calls['weight_artifact_restore']==total
    report=dict(input=PIN,compiler=meta,runtime=None if reference else RUNTIME,processes=starts,
                checks=checks,calls=calls,records=records,activated=False,
                sources={k:sha((HERE/k).read_bytes()) for k in
                         ('execute.py','journal.py','train.py','training.hia','../bridge/stdio_local.py')})
    data=encode(report)
    Path(out).write_bytes(zlib.compress(data,9))
    print(json.dumps(dict(receipt=sha(data),calls=calls,checks=sum(checks.values()),
                          processes=starts,bytes=len(data))))


if __name__=='__main__':
    run(sys.argv[1],sys.argv[2],'--reference' in sys.argv)
