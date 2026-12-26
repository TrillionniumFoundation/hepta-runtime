"""Compile the native decision function and exercise a local isolated Runtime."""
import ctypes,random,tempfile,zlib,time,math
from collections import Counter
from pathlib import Path
import os,sys,struct,json
sys.path.append(str(Path(__file__).resolve().parent.parent/'bridge'))
from stdio_local import sha,server
PIN='9edd39fd1cfb2b850b9a6424f83aa8933b010e46aa4ab8a5089a9a8f979d01f8'
RUNTIME='1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52'
Q=1<<40
MAX=Q*5//8
PAD=1<<24
FAIL=0x7ff8000000000000

def bits(x):
    return struct.unpack('<q',struct.pack('<d',x))[0]
def oracle(a,b,l,r,p,q,flags,natural,upper,lower,mode,cost):
    if ((a,b) not in ((1,2),(2,1)) or (l,r)!=(2,1) or flags!=7 or natural not in (0,1)
         or p not in (10,50,120) or q not in (10,50,120) or not 0<=cost<=120
         or (q-p if a==1 else p-q)<=cost or not -16*Q<=lower<=upper<=16*Q):
        return 0
    if mode==0:
        return 1
    gap=upper-lower+PAD
    return gap if mode==natural==1 and gap<=MAX else 0

def kernel(root):
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import compile_program_machine,emit_program_machine
    src=Path(__file__).with_name('retime.hia').read_bytes()
    p=assemble_program(src)
    path=root/'retime.so'
    compile_program_machine(emit_program_machine(p),program=p,output=path,linker='ld',timeout_seconds=30)
    lib=ctypes.CDLL(str(path))
    dec,word=lib.wsp_decide,lib.wsp_actuator
    for n,fn in [(12,dec),(5,word)]:
        fn.argtypes=[ctypes.c_int64]*n
        fn.restype=ctypes.c_int64
    return dec,word,dict(source=sha(src),program=p.sha256,binary=sha(path.read_bytes()))

def check(dec,word):
    n=0
    rng=random.Random(7288017)
    ref=[1,2,2,1,10,120,7,1,Q//4,Q//7,1,0]
    vals=[-2**63,-Q*16-1,-1,0,1,2,7,10,49,50,51,110,120,121,16*Q+1,2**63-1]
    for i in range(len(ref)):
        for v in vals:
            for mode in (0,1):
                a=ref.copy()
                a[10]=mode
                a[i]=v
                assert dec(*a)==oracle(*a)
                n+=1
    for _ in range(8192):
        pos=rng.randint(0,1)
        anchor=rng.randint(-Q,Q)
        delta=rng.randint(PAD,MAX)
        w=bits(anchor/Q)
        args=[w,anchor,delta,pos+1,pos]
        assert word(*args)==bits((anchor+delta)/Q)
        i=rng.randrange(5)
        args[i]=rng.choice(vals)
        w,x,s,b,j=args
        ok=(-Q<=x<=Q and PAD<=s<=MAX and 0<=j<=1 and j+1==b and w==bits(x/Q))
        assert word(*args)==(bits((x+s)/Q) if ok else FAIL)
        n+=2
    return n

def run(tape,target):
    if not __debug__:
        raise RuntimeError('enable checks')
    raw=zlib.decompress(Path(tape).read_bytes())
    assert sha(raw)==PIN
    rows=json.loads(raw)
    anchors=rows['bias']
    assert len(anchors)==3 and len(rows['rows'])==1024
    payload=struct.pack('<3d',*(v/Q for v in anchors))
    header=b'{"b2":{"dtype":"F64","shape":[3],"data_offsets":[0,24]}}'
    header+=b' '*(-len(header)%8)
    prefix=struct.pack('<Q',len(header))+header
    before=prefix+payload
    answers=[]
    counts=Counter()
    times=[]
    artifacts=[]
    exe=Path(os.environ['RUNTIME']).resolve(strict=True)
    assert sha(exe.read_bytes())==RUNTIME
    with tempfile.TemporaryDirectory() as temp:
        base=Path(temp)
        dec,word,hia=kernel(base)
        checked=check(dec,word)
        def isolated(base,batch_rows):
            root=base/'inputs'
            root.mkdir(mode=0o700)
            source=root/'bias.safetensors'
            source.write_bytes(before)
            src=dict(path=str(source),expected_sha256=sha(before))
            cfg=base/'config.json'
            cfg.write_text(json.dumps(dict(state_dir=str(base/'state'),controller_workspace_roots=[str(root)],
                hosts={'simulation':dict(ssh_target='offline.invalid',platform='linux',remote_state_dir='/offline',
                             allow_execute=False,allow_write=False,allow_pty=False)})))
            with server(exe,root,cfg) as call:
                session=call('rea_model_session_open',**src)
                assert session['tensor_count']==1 and not session['source_modified'] and session['snapshot_sha256']==sha(before)
                def read():
                    part=call('rea_model_session_read',session_id=session['session_id'],offset=0,length=len(before))
                    raw=bytes.fromhex(part['bytes_hex'])
                    assert raw==before==source.read_bytes()
                    return raw[-24:]
                def fetch(item):
                    path=Path(item['artifact_path']).resolve(strict=True)
                    path.relative_to((base/'state').resolve(strict=True))
                    raw=path.read_bytes()
                    assert sha(raw)==item['sha256']
                    return raw
                biases=struct.unpack('<3q',read())
                for world in batch_rows:
                    batch=[]
                    for line in world:
                        counts['blocks']+=1
                        a,b,l,r,p,q,events,neutral,upper,lower=line
                        assert upper>=lower
                        choices=[]
                        for mode,cost in [(0,0),(1,0),(1,50),(1,120)]:
                            actual=dec(*line,mode,cost)
                            assert actual==oracle(*line,mode,cost)
                            choices.append(actual)
                        free,step,small,big=choices
                        if not free:
                            counts['skip']+=1
                            assert not (step or small or big)
                            batch.append(None)
                            continue
                        assert free==1 and not big and small in (0,step)
                        counts['decoder']+=1
                        if not step:
                            counts['no_one_word']+=1
                            batch.append([1,None,0,0])
                            continue
                        j=b-1
                        old=biases[j]
                        new=word(old,anchors[j],step,b,j)
                        assert new==bits((anchors[j]+step)/Q) and new!=FAIL
                        entry=dict(index=j,expected_hex=struct.pack('<q',old).hex(),replacement_hex=struct.pack('<q',new).hex())
                        start=time.monotonic_ns()
                        item=call('weight_artifact_patch',**src,tensor_name='b2',edits=[entry])
                        try:
                            assert item['source_sha256']==sha(before)
                            actual=fetch(item)
                            expected=list(biases)
                            expected[j]=new
                            assert actual==prefix+struct.pack('<3q',*expected)
                            response=actual[-24+8*j:-16+8*j]
                            assert response.hex()==entry['replacement_hex']
                            artifacts.append(item['sha256'])
                            batch.append([1,response.hex(),int(small>0),0])
                            counts['shift_early' if b==2 else 'shift_late']+=1
                            counts['priced']+=int(small>0)
                        finally:
                            original=call('weight_artifact_restore',artifact_id=item['artifact_id'])
                            assert fetch(original)==before and read()==payload
                            counts['restored']+=1
                            times.append((time.monotonic_ns()-start)/1.e6)
                    answers.append(batch)
                assert read()==payload
        # Each group has separate temporary state. Enforce the Runtime's
        # bounded artifact store over the entire panel.
        for start in range(0,len(rows['rows']),8):
            with tempfile.TemporaryDirectory(dir=temp) as group:
                isolated(Path(group),rows['rows'][start:start+8])
    summary=dict(tape=PIN,hia=hia,runtime=RUNTIME,checks=checked,answers=answers,
        base=sha(before),counts=dict(counts),artifact_sequence=sha(json.dumps(artifacts).encode()),
        median_roundtrip_ms=sorted(times)[len(times)//2] if times else None,activated=False)
    Path(target).write_bytes(zlib.compress(json.dumps(summary,sort_keys=True,separators=(',',':')).encode(),9))
    print(json.dumps(counts))
if __name__=='__main__':
    run(*sys.argv[1:])
