"""Native HIA and REA runner. Only the Python standard library is needed."""
from contextlib import contextmanager,nullcontext
from pathlib import Path
from collections import Counter
import ctypes,itertools,json,os,random,struct,sys,tempfile,time,zlib
from oracle import (load,Golden,evaluate,sha,bits,MAX,Q,ORDER,encode,PIN)

HERE=Path(__file__).resolve().parent
sys.path.append(str(HERE.parent/'bridge'))
RUNTIME='1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52'


def kernel(root):
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import compile_program_machine,emit_program_machine
    src=(HERE/'solver.hia').read_bytes()
    p=assemble_program(src)
    path=root/'sparse.so'
    compile_program_machine(emit_program_machine(p),program=p,output=path,linker='ld',timeout_seconds=45)
    lib=ctypes.CDLL(str(path))
    for key,n in [('order',2),('rank',8),('add',4),('confirm',5),('decide',4)]:
        fn=getattr(lib,'wsp_'+key)
        fn.argtypes=[ctypes.c_int64]*n
        fn.restype=ctypes.c_int64
        setattr(lib,key,fn)
    return lib,dict(source=sha(src),program=p.sha256,binary=sha(path.read_bytes()))


def check(ops):
    counts=Counter()
    def test(name,*args):
        expected=getattr(Golden,name)(*args)
        got=getattr(ops,name)(*args)
        assert got==expected,(name,args,expected,got)
        counts[name]+=1
    rng=random.Random(6736304)
    vals=[-(1<<63),-ORDER-1,-ORDER,-MAX,-1,0,1,2,3,4,5,48,49,195,196,197,2047,2048,
          MAX-1,MAX,MAX+1,16*Q,16*Q+1,ORDER,ORDER+1,(1<<63)-1]
    for name,base in [('order',[ORDER,0]),('rank',[1,MAX//2,5,-1,195,MAX//3,3,1]),
                      ('rank',[48,2101,196,0,196,0,1,1]),('confirm',[2,5,5,2048,1]),
                      ('add',[0,1,0,0])]:
        for j in range(len(base)):
            for val in vals:
                v=base[:]
                v[j]=val
                test(name,*v)
    for args in itertools.product(range(-1,5),range(-1,5),range(-1,3),range(-1,7)):
        test('decide',*args)
    for x in [0.,-0.,float('inf'),float('nan'),.5,1.,2.,2.**-10,2.**-11]:
        for d in (-MAX,-1,0,1,MAX):
            test('add',bits(x),d,15,bits(x))
    for _ in range(8000):
        w=(rng.randint(1013,1023)<<52)|rng.getrandbits(52)
        if rng.getrandbits(1):
            w-=1<<63
        d=rng.randint(-MAX,MAX)
        test('add',w,d,rng.randrange(196),w)
        test('order',rng.randint(-ORDER,ORDER),rng.randrange(49))
        n=rng.randint(1,3)
        indices=sorted(rng.sample(range(196),n))
        pairs=[(i,rng.randint(-MAX,MAX)) for i in indices]+[(196,0)]*(3-n)
        test('rank',*(v for pair in pairs for v in pair),rng.choice([n,3]),1)
    for d in [-MAX,-2000000,1700000,MAX]:
        for i in range(-4,5):
            word=bits(-d/Q)+i
            test('add',word,d,1,word)
    return counts


def crosscheck(case,actual,expected):
    assert actual==expected,(case,actual,expected)
    if case in ("two_only","inverted"):
        assert actual["required"]==3 and actual["verified"]==1
        assert actual["actions"]==[actual["prior"]]*2


def execute(tape,target,reference=False):
    if not __debug__:
        raise RuntimeError("enable assertions")
    original,rows=load(tape)
    assert len(rows)==13
    seq=[]
    records=[]
    times=[]
    counts=Counter()
    def run_cases(ops,batch,stage):
        for row in batch:
            rec=evaluate(ops,original,row,stage)
            expected=evaluate(Golden,original,row,lambda entry,after:nullcontext(after))
            crosscheck(row["case"],rec,expected)
            counts["cases"]+=1
            counts["untouched"]+=int(not rec["records"])
            counts["accepted_cases"]+=int(bool(rec["verified"]) and rec["verified"]==rec["required"])
            for r in rec["records"]:
                counts["words_"+str(r["words"])]+=1
                counts["failed_after_reload"]+=int(not r["allow"])
            records.append(rec)
    def group(ops,root,exe,batch):
        from stdio_local import server
        work=root/'inputs'
        work.mkdir(mode=0o700)
        source=work/'frozen.safetensors'
        source.write_bytes(original)
        src=dict(path=str(source),expected_sha256=sha(original))
        cfg=root/'runtime.json'
        cfg.write_text(json.dumps(dict(state_dir=str(root/'state'),controller_workspace_roots=[str(work)],
            hosts={'offline':dict(ssh_target='offline.invalid',platform='linux',remote_state_dir='/offline',
                        allow_execute=False,allow_write=False,allow_pty=False)})))
        with server(exe,work,cfg) as call:
            s=call('rea_model_session_open',**src)
            assert s['snapshot_sha256']==sha(original) and s["tensor_count"]==3 and not s["source_modified"]
            def read():
                parts=[]
                for k in range(0,len(original),4096):
                    a=call('rea_model_session_read',session_id=s['session_id'],offset=k,
                            length=min(4096,len(original)-k))
                    parts.append(bytes.fromhex(a['bytes_hex']))
                current=b''.join(parts)
                assert current==source.read_bytes()==original
                return current
            def fetch(item):
                path=Path(item["artifact_path"]).resolve(strict=True)
                path.relative_to((root/'state').resolve(strict=True))
                data=path.read_bytes()
                assert sha(data)==item["sha256"]
                return data
            assert read()==original
            @contextmanager
            def stage(entries,expected):
                start=time.monotonic_ns()
                item=call('weight_artifact_patch',**src,tensor_name="readout",edits=entries)
                try:
                    data=fetch(item)
                    assert data==expected and item['source_sha256']==sha(original)
                    seq.append(sha(data))
                    counts["patch"]+=1
                    yield data
                finally:
                    restored=fetch(call('weight_artifact_restore',artifact_id=item['artifact_id']))
                    assert restored==read()==original
                    counts["rollback"]+=1
                    times.append(round((time.monotonic_ns()-start)/1.e6,4))
            run_cases(ops,batch,stage)
            assert read()==original
    with tempfile.TemporaryDirectory() as temp:
        frozen=Path(temp)
        if reference:
            ops,meta=Golden,None
            checked=None
            run_cases(ops,rows,lambda entries,expected:nullcontext(expected))
        else:
            exe=Path(os.environ["RUNTIME"]).resolve(strict=True)
            assert sha(exe.read_bytes())==RUNTIME
            ops,meta=kernel(frozen)
            checked=check(ops)
            for pos in range(0,len(rows),4):
                with tempfile.TemporaryDirectory(dir=temp) as box:
                    group(ops,Path(box),exe,rows[pos:pos+4])
            assert counts["rollback"]==counts["patch"]==14
    assert counts["cases"]==13 and counts["untouched"]==4 and counts["failed_after_reload"]==1
    result=dict(tape=PIN,base=sha(original),native=meta,runtime=None if reference else RUNTIME,
        oracle=sha((HERE/'oracle.py').read_bytes()),executor=sha(Path(__file__).read_bytes()),
        checks=checked,counts=counts,records=records,artifact_sequence=sha(encode(seq)),
        median_roundtrip_ms=sorted(times)[len(times)//2] if times else None,activated=False)
    Path(target).write_bytes(zlib.compress(encode(result),9))
    print(json.dumps(dict(counts=counts,checks=checked,native=meta,reply=sha(encode(result))),sort_keys=True))


if __name__=='__main__':
    execute(sys.argv[1],sys.argv[2],reference='--oracle' in sys.argv)
