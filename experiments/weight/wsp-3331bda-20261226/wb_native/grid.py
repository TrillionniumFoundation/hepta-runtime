"""Fine decoder lattice. Same readback checks and closed-loop rollback as TR04 main."""
from control import (B,T,KEY,UNIT,DELTA,MONEY,MAX,HERE,Reference,sha,encode,
                     safefile,parse,targets,plan,inputs,logits,unpack,materialize,certify)
from execute import RUNTIME,ABI,simulate
from pathlib import Path
from collections import Counter
from contextlib import contextmanager
import sys,os,struct,json,ctypes,tempfile,random,time,zlib

TAPE='e29c637c3cb6c44d9cc1d7070be42fb1c5d91b9b4a9dbccc38ddbaf3751471f1'


class Fine(Reference):
    @staticmethod
    def front(sign,old,z,total,same,coeff,cur,base,grid):
        if not (abs(sign)==1 and abs(old)<=4*B and abs(z)<=16*B and abs(total)<=MONEY and
                same in (0,1) and abs(coeff)<=8*B and abs(cur)<=16*B and abs(base)<=4*B
                and grid in (-1024,0,1023)):
            return 514
        after=max(0,cur if not grid else cur-base+grid*DELTA)
        margin=total+coeff*(after-max(0,cur))
        h=after if same else max(z,0)
        lhs=T-margin+(4*B+sign*old)*h
        if lhs<=0:
            return -512
        if not h:
            return 513
        return min(513,(lhs+h*DELTA-1)//(h*DELTA)-512)

    @staticmethod
    def grid_rank(i,old,grid,*items):
        delta=abs(grid*DELTA-old)
        if not (0<=i<16 and abs(old)<=4*B and -512<=grid<=512 and delta):
            return -1
        words=1
        for p in items:
            a,b=divmod(abs(p),1027)
            fixed,flex=a-513,b-513
            oriented=grid if p>0 else -grid
            if not -512<=flex<=512 or not flex<=fixed<=513 or oriented<flex:
                return -1
            words+=int(oriented<fixed)
        return ((8*B+1)*words+delta)*16400+1025*i+512+grid

    @staticmethod
    def word(i,planned,grid,parent,current,reason):
        if 112<=i<128 and i==planned and abs(grid)<=512:
            return Reference.word(0,0,grid,parent,current,reason)
        if i<112:
            return Reference.word(i,planned,grid,parent,current,reason)
        return -1


def load(data):
    assert sha(data)==TAPE and len(data)==12*1152
    for i in range(12):
        offset=1152*i
        b=data[offset:offset+1152]
        pr=struct.unpack('<80d',b[512:])
        yield i,safefile(b[:512]),pr[:64],pr[64:]


def breakpoints(ops,w,states,y,i):
    row,k=divmod(i,8)
    old=w[i+112]
    knots={-512,512,old//DELTA,old//DELTA+1}
    codes=[]
    for x,(coeff,pre,values) in enumerate(states):
        sign=y[x]*(2*row-1)
        def cut(j,g):
            out=max(ops.front(sign,old,z[k],v,int(j==k),coeff[j],z[j],w[14*j+x],g)
                    for z,v in zip(pre,values,strict=True))
            if not -512<=out<=513:
                raise ArithmeticError('out-of-domain query')
            return out
        fixed=cut(k,0)
        flex=min([fixed]+[cut(j,g) for j in range(8) for g in (-1024,1023)])
        codes.append(sign*((fixed+513)*1027+flex+513))
        knots.update((sign*fixed,sign*flex))
    return sorted(knots),codes


def expand(ops,w,pre,y,winner):
    score,current=divmod(winner,16400)
    index,value=divmod(current,1025)
    grid=value-512
    dec=list(w[112:])
    shift=grid*DELTA-dec[index]
    dec[index]=grid*DELTA
    keys=[]
    for x,(coeff,z,v) in enumerate(logits(ops,pre,dec,y)):
        best=-1
        for j in range(8):
            trial=ops.choose(j,coeff[j],w[14*j+x],*(p[j] for p in z),*v)
            best=ops.elect_row(trial,best)
        keys.append(best)
    packed=ops.fuse(shift,*keys)
    assert packed>=0 and packed//UNIT==score//(8*B+1)
    return unpack((index,grid,keys))


def fine_plan(ops,source,goal,exhaustive=False):
    first=plan(ops,source,goal)
    if goal is None:
        return
    baseline=first.get('words',(0,None))[1]
    w=parse(source)
    pre=inputs(ops,w)
    states=list(logits(ops,pre,w[112:],goal))
    winner=-1
    tried=0
    for i in range(16):
        knots,codes=breakpoints(ops,w,states,goal,i)
        for t in (range(-512,513) if exhaustive else knots):
            if -512<=t<=512:
                rank=ops.grid_rank(i,w[112+i],t,*codes)
                winner=ops.elect_row(rank,winner)
                tried+=1
    chosen=baseline
    if winner>=0:
        proposed=expand(ops,w,pre,goal,winner)
        if chosen is None or len(proposed)<len(chosen):
            chosen=proposed
    return dict(first=baseline,edits=chosen,tried=tried,winner=winner)


def trial(ops,items,open_case):
    records=[]
    for serial,source,p,r in items:
        with open_case(serial,source) as (data,stage):
            goal=targets(ops,p,r)
            item=fine_plan(ops,data,goal)
            if item is not None and item['edits']:
                selected=item['edits']
                candidate,packet=materialize(ops,data,selected)
                with stage(packet,candidate) as got:
                    low,reason=certify(ops,data,got,selected,goal,9)
                    inverse,_=materialize(ops,data,selected,reason or 8,got)
                    assert not reason and inverse==source
                    item.update(new=sha(got),margin=low,restore=sha(inverse))
            records.append(item)
    return records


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


def compile_grid(folder):
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine,compile_program_machine
    src=(HERE/'atlas.hia').read_bytes()
    prog=assemble_program(src)
    path=folder/'atlas.so'
    compile_program_machine(emit_program_machine(prog),program=prog,output=path,
                            linker='ld',timeout_seconds=90)
    ops=ctypes.CDLL(str(path))
    for name,n in dict(ABI,front=9,grid_rank=11,word_grid=6).items():
        f=getattr(ops,'wb_'+name)
        f.argtypes=[ctypes.c_int64]*n
        f.restype=ctypes.c_int64
        setattr(ops,'word' if name=='word_grid' else name,f)
    return ops,dict(source=sha(src),binary=sha(path.read_bytes()),program=prog.sha256)


def check(ops):
    rng=random.Random(814031)
    checks=Counter()
    def compare(name,*args):
        expected=getattr(Fine,name)(*args)
        actual=getattr(ops,name)(*args)
        assert expected==actual,(name,args,expected,actual)
        checks[name]+=1
    for g in range(-513,514):
        compare('word',123,123,g,1,1,0)
        compare('grid_rank',6,123,g,*([513*1027+1]*8))
    choose=rng.randint
    for _ in range(900):
        compare('front',rng.choice([-1,1]),choose(-4*B,4*B),choose(-16*B,16*B),
                choose(-8*T,8*T),choose(0,1),choose(-8*B,8*B),choose(-16*B,16*B),
                choose(-4*B,4*B),rng.choice([-1024,0,1023]))
        items=[]
        for i in range(8):
            a=choose(1,1026)
            b=choose(1,a)
            items.append(rng.choice([1,-1])*(a*1027+b))
        compare('grid_rank',choose(0,15),choose(-4*B,4*B),choose(-512,512),*items)
    return dict(checks)


def run(tape,target,reference):
    if not __debug__:
        raise RuntimeError('enable assertions')
    items=list(load(zlib.decompress(Path(tape).read_bytes())))
    if reference:
        result=dict(records=trial(Fine,items,simulate),checks=check(Fine),compiler=None)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            ops,meta=compile_grid(root)
            tested=check(ops)
            result=machine(root,ops,items)
            result.update(checks=tested,compiler=meta)
    result.update(activated=False,input=TAPE,sources={k:sha((HERE/k).read_bytes())
                  for k in ('grid.py','execute.py','control.py','atlas.hia','../bridge/stdio_local.py')})
    encoded=encode(result)
    Path(target).write_bytes(zlib.compress(encoded,9))
    print(json.dumps(dict(receipt=sha(encoded),size=len(encoded),cases=len(result['records']),
                       checks=sum(result['checks'].values()),calls=result.get('calls'))))


if __name__=='__main__':
    run(sys.argv[1],sys.argv[2],'--reference' in sys.argv)
