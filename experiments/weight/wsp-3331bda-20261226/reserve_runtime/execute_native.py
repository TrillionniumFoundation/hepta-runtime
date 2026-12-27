"""Two read-only REA sessions. No Runtime write, artifact or activation API."""
from readonly import (HERE,old,prepare,decide,sha,table,encode,load_extra,EXTRA,Golden,
                      F,Q,S,Counter,math,json,sys,itertools,struct,zlib)
from pathlib import Path
from contextlib import nullcontext
import random,tempfile,os,ctypes,time
import execute as previous
sys.path.append(str(HERE.parent/"bridge"))
TABLE="8b553271b4f8257b769ffa12c9d20c7bfc895b26a00c9a3a1aca1acfe7fdc47d"


def kernel(folder):
    sys.path.insert(0,os.environ["COMPILER"])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    src=(HERE/"dispatch.hia").read_bytes()
    program=assemble_program(src)
    file=folder/"dispatch.so"
    compile_program_machine(emit_program_machine(program),program=program,output=file,
                            linker="ld",timeout_seconds=60)
    lib=ctypes.CDLL(str(file))
    for name,n in [("atom",7),("cap",2),("reduce",3),("prob",2),("live",4),("pick",4),
                   ("best",3),("more",6),("verify",6),("decide",4)]:
        fn=getattr(lib,"wsp_"+name)
        fn.argtypes=[ctypes.c_int64]*n
        fn.restype=ctypes.c_int64
        setattr(lib,name,fn)
    return lib,dict(source=sha(src),program=program.sha256,binary=sha(file.read_bytes()))


def qualify(ops):
    rng=random.Random(5434182)
    checks=Counter()
    def compare(name,*args):
        observed=getattr(ops,name)(*args)
        exact=getattr(Golden,name)(*args)
        assert observed==exact,(name,args,observed,exact)
        checks[name]+=1
    examples=dict(atom=[Q,Q//2,Q,1,Q//4,Q//3,Q*Q],cap=[Q*Q,0],reduce=[Q,Q//2,0],
                  prob=[Q,Q//3],live=[Q,0,1,4],pick=[S//3,S//2,-S//8,3],
                  more=[S//2,S//2,-S//4,5,S-1,S-1],best=[S,45,1],
                  verify=[1,3,5,5,S>>17,1],decide=[3,3,1,2])
    values=[-2**63,-2*S-1,-1,0,1,2,3,4,5,6,27,48,511,512,S,S+1,Q,Q+1,3*Q*Q,2**63-1]
    for name,args in examples.items():
        for i in range(len(args)):
            for val in values:
                actual=args[:]
                actual[i]=val
                compare(name,*actual)
    for _ in range(3000):
        a,b,c,t,k=(rng.randint(0,Q) for _ in range(5))
        y=rng.randrange(2)
        acc=rng.randint(0,3*Q*Q)
        compare("atom",a,b,c,y,t,k,acc)
        compare("cap",acc,t)
        pair=a*(Q+1)+b
        compare("reduce",pair,c,y)
        compare("prob",pair,t)
        compare("live",pair,c,y,rng.randrange(1,28))
        l,r,z=(rng.randint(-2*S,2*S) for _ in range(3))
        compare("pick",l,r,z,rng.randint(1,5))
        compare("more",l,r,z,5,k//8,t//8)
        compare("best",t//8,rng.randrange(48),rng.randint(0,S*64+48))
    return checks


def independent(ops,tape,row,w):
    """Check all risk knots via exact rational arithmetic, outside the timing loop."""
    h,s,z,a=old.forward(w,row["x"],row["legal"])
    if a in (4,5):
        return 0
    count=0
    for label,atoms,knots in tape:
        assert sum(math.prod(probs,start=F(1)) for _,_,_,probs,_ in atoms)==1
        for t,lower,upper in knots:
            exact=F(0)
            acc=0
            for abc,wrong,c,probs,fee in atoms:
                acc=ops.atom(*abc,wrong,c,upper,acc)
                exact+=math.prod(probs,start=F(1))*max(0,2*wrong+fee-t)
            bound=ops.cap(acc,lower)
            gap=Q*min(1,exact/(2-t))-bound
            assert 0<=gap<=16*len(atoms)+8
            count+=1
    return count


def old_approach(ops,source,row):
    return old.evaluate(ops,source,row,lambda entries,candidate:nullcontext(candidate))


def evaluate(ops,baseline,source,raw,rows):
    w=old.parse(source)
    ref,loc=table(w)
    assert sha(raw)==TABLE and raw==ref
    bank=struct.unpack("<127d",raw),loc
    t=time.process_time_ns()
    prepared=[prepare(r) for r in rows]
    prep=time.process_time_ns()-t
    outputs=[]
    counts=Counter()
    for i,(r,tape) in enumerate(zip(rows,prepared)):
        exact=decide(ops,w,bank,r,tape,True)
        inner=decide(ops,w,bank,r,tape,False)
        assert exact==decide(Golden,w,bank,r,tape,True)
        assert inner==decide(Golden,w,bank,r,tape,False)
        assert exact["lines"]==independent(ops,tape,r,w)
        h,s,z,act=old.forward(w,r["x"],r["legal"])
        q=None if act>=4 else old.certificate(r,1/(1+math.exp(-z)))
        assert exact["q"]==(str(q) if q is not None else None)
        assert q is not None or inner["q"] is None
        if inner["q"] is not None:
            lo,hi=divmod(inner["bounds"],Q+1)
            assert lo<=Q*F(inner["q"])<=hi
        if i<13:
            prev=old_approach(baseline,source,r)
            assert all(exact[k]==prev[k] for k in ("prior","q","required","verified","actions"))
            counts["matched_sparse"]+=1
        same=all(inner[k]==exact[k] for k in ("prior","required","verified","actions"))
        counts["conservative_matches"]+=int(same)
        counts["exact_bounds"]+=exact["active"]
        counts["all_bounds"]+=exact["lines"]
        counts["certified"]+=int(bool(exact["required"]) and exact["required"]==exact["verified"])
        counts["readouts"]+=len(exact["records"])
        outputs.append(dict(exact,inner_q=inner["q"],inner_same=same))
    return outputs,counts,prepared,prep


def timed(ops,baseline,source,words,rows,prepared):
    w=old.parse(source)
    _,loc=table(w)
    bank=struct.unpack("<127d",words),loc
    methods={
        "sparse_memory":lambda r,t:old_approach(baseline,source,r),
        "fixed_exact_cold":lambda r,t:decide(ops,w,bank,r,prepare(r),True),
        "fixed_exact":lambda r,t:decide(ops,w,bank,r,t,True),
        "fixed_inner":lambda r,t:decide(ops,w,bank,r,t,False)}
    rng=random.Random(5741120088)
    times={name:[] for name in methods}
    wall={name:[] for name in methods}
    for i in range(14):
        ids=list(range(13))
        names=list(methods)
        rng.shuffle(names)
        rng.shuffle(ids)
        for key in names:
            f=methods[key]
            clock=time.monotonic_ns()
            t=time.process_time_ns()
            for j in ids:
                f(rows[j],prepared[j])
            cpu=time.process_time_ns()-t
            elapsed=time.monotonic_ns()-clock
            if i>=3:
                times[key].append(round(cpu/13000,4))
                wall[key].append(round(elapsed/13000,4))
    return {k:dict(cpu_us=v,wall_us=wall[k],median_cpu_us=sorted(v)[5],
                   median_wall_us=sorted(wall[k])[5]) for k,v in times.items()}


def container(raw):
    head=b'{"frozen":{"dtype":"F64","shape":[127],"data_offsets":[0,1016]}}'
    head+=b" "*(-len(head)%8)
    return struct.pack("<Q",len(head))+head+raw


def native(source,words,rows):
    from stdio_local import server
    runtime=Path(os.environ["RUNTIME"]).resolve(strict=True)
    assert sha(runtime.read_bytes())==previous.RUNTIME
    with tempfile.TemporaryDirectory() as tmp:
        base=Path(tmp)
        oldops,oldmeta=previous.kernel(base)
        ops,meta=kernel(base)
        checks=qualify(ops)
        work=base/"inputs"
        work.mkdir(mode=0o700)
        config=base/"offline.json"
        config.write_text(json.dumps(dict(state_dir=str(base/"state"),controller_workspace_roots=[str(work)],
            hosts={"inert":dict(ssh_target="offline.invalid",platform="linux",remote_state_dir="/offline",
                                allow_execute=False,allow_write=False,allow_pty=False)})))
        calls=Counter()
        with server(runtime,work,config) as raw_call:
            def call(name,**kw):
                assert name in ("rea_model_session_open","rea_model_session_read")
                calls[name]+=1
                return raw_call(name,**kw)
            def open_source(name,data,tensors):
                path=work/(name+".safetensors")
                path.write_bytes(data)
                path.chmod(0o400)
                rec=call("rea_model_session_open",path=str(path),expected_sha256=sha(data))
                assert rec["snapshot_sha256"]==sha(data) and rec["tensor_count"]==tensors
                assert not rec["source_modified"]
                def read():
                    parts=[]
                    for i in range(0,len(data),4096):
                        packet=call("rea_model_session_read",session_id=rec["session_id"],
                                    offset=i,length=min(4096,len(data)-i))
                        parts.append(bytes.fromhex(packet["bytes_hex"]))
                    observed=b"".join(parts)
                    assert observed==path.read_bytes()==data
                    return observed
                return read
            start=time.monotonic_ns()
            f=open_source("model",source,3)
            g=open_source("bank",container(words),1)
            snapshot=f()
            lookup=g()[-1016:]
            loaded=time.monotonic_ns()-start
            records,stats,tapes,prep=evaluate(ops,oldops,snapshot,lookup,rows)
            benchmark=timed(ops,oldops,snapshot,lookup,rows,tapes)
            assert f()==snapshot and g()==container(lookup)
        return dict(records=records,counts=stats,benchmark=benchmark,prepared_ns=prep,
                    read_ns=loaded,checks=checks,source=meta,baseline=oldmeta,calls=calls,
                    runtime=previous.RUNTIME)


def run(model,extra,answer,reference):
    if not __debug__:
        raise RuntimeError("need assertions")
    source,records=old.load(model)
    assert len(records)==13
    records+=load_extra(extra)
    assert len(records)==92
    words,_=table(old.parse(source))
    if reference:
        log,counts,prepared,prep=evaluate(Golden,old.Golden,source,words,records)
        response=dict(records=log,counts=counts)
    else:
        response=native(source,words,records)
    response.update(native=not reference,inputs=[old.PIN,EXTRA],bank=sha(words),model=sha(source),
                    activated=False,sources={p:sha((HERE/p).read_bytes()) for p in
                    ("execute_native.py","readonly.py","dispatch.hia","../sparse_runtime/solver.hia",
                     "../sparse_runtime/oracle.py","../sparse_runtime/execute.py")})
    data=encode(response)
    Path(answer).write_bytes(zlib.compress(data,9))
    print(json.dumps(dict(reply=sha(data),counts=response["counts"],bytes=len(data),native=not reference)))


if __name__=="__main__":
    run(*sys.argv[1:4],reference="--reference" in sys.argv)
