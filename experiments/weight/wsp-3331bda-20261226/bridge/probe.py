import ctypes, tempfile
from stdio_local import *
HERE=Path(__file__).resolve().parent
PIN='58135eeff12a968599a95a875f854ba42b915be5e13d74419271eecc97f913d2'
NAME='e6.continuation'
def fixture():
    buf=Path('fixture.bin').read_bytes()
    assert len(buf)==21708 and sha(buf)==PIN
    rows=[list(struct.unpack_from('<49f',buf,588+i*196)) for i in range(96)]
    ref=[list(struct.unpack_from('<3d',buf,19404+i*24)) for i in range(96)]
    return buf[:588],rows,ref
def safetensors(w):
    h=json.dumps({NAME:dict(dtype='F32',shape=[3,49],data_offsets=[0,588])},separators=(',',':')).encode()
    h+=b' '*(-len(h)%8)
    return struct.pack('<Q',len(h))+h+w
def compile_hia(work):
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import compile_program_machine,emit_program_machine
    src=(HERE/'locate.hia').read_bytes()
    p=assemble_program(src)
    out=work/'locate.so'
    compile_program_machine(emit_program_machine(p),program=p,output=out,linker='ld',timeout_seconds=30)
    lib=ctypes.CDLL(str(out))
    f,g=lib.wsp_match,lib.wsp_word
    for n,fn in [(3,f),(4,g)]:
        fn.argtypes=[ctypes.c_int64]*n
        fn.restype=ctypes.c_int64
    return f,g,dict(source=sha(src),program=p.sha256,binary=sha(out.read_bytes()))
def config(root,trial):
    cfg=trial/'config.json'
    cfg.write_text(json.dumps(dict(state_dir=str(trial/'state'),controller_workspace_roots=[str(root)],
        hosts={'fixture':dict(ssh_target='offline.invalid',platform='linux',remote_state_dir='/offline',
                         allow_execute=False,allow_write=False,allow_pty=False)})))
    return cfg

S=1<<20
def locate(source,x,teacher,observed,match,word):
    """The locator has no access to the fault position or pristine weights."""
    assert len(source)==588 and len(x)==len(teacher)==len(observed)==32
    diff=[[round(S*(teacher[i][k]-observed[i][k])) for i in range(32)] for k in range(3)]
    bad=[k for k in range(3) if max(map(abs,diff[k]))>64]
    if len(bad)!=1:
        return None,'no_residual' if not bad else 'multiple_outputs'
    k=bad[0]
    matches=[]
    for j in range(49):
        idx=k*49+j
        w=round(S*struct.unpack_from('<f',source,idx*4)[0])
        fit=[match(w,round(S*x[i][j]),diff[k][i]) for i in range(32)]
        if min(fit)<0:
            raise ArithmeticError('outside fixed-point domain')
        if sum(fit)==32:
            matches.append(idx)
    if len(matches)!=1:
        return None,'nonunique_or_unsupported'
    idx=matches[0]
    before=source[4*idx:4*idx+4]
    val=word(int.from_bytes(before,'little'),32,len(x),len(matches))
    if val<0:
        return None,'rejected_word'
    return dict(index=idx,expected_hex=before.hex(),replacement_hex=val.to_bytes(4,'little').hex()),'single'

def qualify(match,word):
    import random
    rnd=random.Random(102938)
    n=0
    for _ in range(8192):
        w=rnd.randint(-16*S,16*S)
        x=rnd.randint(-S,S)
        r=round(-2*w*x/S)+rnd.randint(-128,128)
        assert match(w,x,r)==int(abs(r*S+2*w*x)<=64*S)
        n+=1
    for v in [2**63-1,2**63*-1,64*S+1,-64*S-1]:
        assert match(v,0,0)==match(0,v,0)==match(0,0,v)==-1
    for u in [0,1,2**31-1,2**31,2**31+1,2**32,0x7f800000,0xff800000,-1,2**63-1,-2**63]+[rnd.randrange(2**32) for _ in range(1024)]:
        for hits,rows,sols in ((32,32,1),(31,32,1),(32,32,2),(33,33,1)):
            good=0<=u<2**32 and 0<u%2**31<0x7f800000 and hits==rows==32 and sols==1
            assert word(u,hits,rows,sols)==(u^2**31 if good else -1)
            n+=1
    return n+12

def peak(a,b):
    assert len(a)==len(b) and len(a)>0
    return max(abs(x-y) for u,v in zip(a,b,strict=True) for x,y in zip(u,v,strict=True))
def run():
    if not __debug__:
        raise RuntimeError('require checks')
    exe=Path(os.environ['RUNTIME']).resolve(strict=True)
    binary=sha(exe.read_bytes())
    if binary!='1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52':
        raise ValueError('runtime')
    w,x,y=fixture()
    records=[]
    with tempfile.TemporaryDirectory() as d:
        t=Path(d)
        root=t/'inputs'
        root.mkdir(mode=0o700)
        match,word,ids=compile_hia(t)
        verified=qualify(match,word)
        cfg=config(root,t)
        with server(exe,root,cfg) as call:
            def materialize(name,weight):
                path=root/(name+'.safetensors')
                raw=safetensors(weight)
                path.write_bytes(raw)
                return dict(path=str(path),expected_sha256=sha(raw))
            def linear(s,rows):
                result=call('weight_linear_forward',source=dict(tensor_name=NAME,**s),inputs=rows)
                assert not result['production_eligible'] and not result['training']
                assert result['weight_shape']==[3,49] and len(result['outputs'])==len(rows)
                return result['outputs']
            teacher=materialize('reference',w)
            ref=linear(dict(kind='path',**teacher),x[:32])
            confirm=linear(dict(kind='path',**teacher),x[32:])
            precision=peak(ref+confirm,y)
            assert precision<2.e-5
            cases=[('clean',()),('wait',(5,)),('read',(65,)),('repair',(143,)),
                ('mixed',(5,65)),('same_row',(5,11)),('disagree',(48,))]
            for case,positions in cases:
                b=bytearray(w)
                for i in positions:
                    b[4*i+3]^=128
                src=materialize(case,b)
                snapshot=call('rea_model_session_open',**src)
                assert snapshot['tensor_count']==1 and not snapshot['source_modified']
                assert snapshot['snapshot_sha256']==src['expected_sha256']
                def read():
                    row=call('rea_model_session_read',session_id=snapshot['session_id'],offset=0,length=len(safetensors(b)))
                    raw=bytes.fromhex(row['bytes_hex'])
                    assert sha(raw)==src['expected_sha256'] and raw==Path(src['path']).read_bytes()
                    return raw
                before=read()
                observed=linear(dict(kind='path',**src),x[:32])
                edit,why=locate(before[-588:],x[:32],ref,observed,match,word)
                rec=dict(case=case,location=why,fit_max=peak(observed,ref),source=sha(before))
                records.append(rec)
                if edit is None:
                    assert len(positions)!=1
                    rec.update(disposition='NO_CHANGE',original_unchanged=read()==before)
                    continue
                assert positions==(edit['index'],)
                obj=call('weight_artifact_patch',**src,tensor_name=NAME,edits=[edit])
                try:
                    rec['predicted_index']=edit['index']
                    art=Path(obj['artifact_path']).read_bytes()
                    rec.update(candidate=sha(art),exact_reference=art==safetensors(w))
                    assert rec['exact_reference']
                    outputs=linear(dict(kind='artifact',artifact_id=obj['artifact_id']),x[32:])
                    expected=[u[:] for u in confirm]
                    if case=='disagree':
                        expected[-1][2]+=.01
                    gap=peak(outputs,expected)
                    rec.update(validation_max=gap,disposition='REJECT' if gap!=0 else 'REPAIRED_IN_SANDBOX')
                    assert (gap!=0)==(case=='disagree')
                finally:
                    restored=call('weight_artifact_restore',artifact_id=obj['artifact_id'])
                    rec.update(restored=sha(Path(restored['artifact_path']).read_bytes()),original_unchanged=read()==before)
                    assert rec['restored']==rec['source'] and rec['original_unchanged']
                if case=='disagree':
                    cold=obj['artifact_id']
                    coldsha=sha(before)
        with server(exe,root,cfg) as call:
            again=call('weight_artifact_restore',artifact_id=cold)
            assert sha(Path(again['artifact_path']).read_bytes())==coldsha
    return dict(runtime=binary,hia=ids,fixture=PIN,qualification=verified,f32_vs_f64=precision,
        observation_rows=32,confirmation_rows=64,cases=records,cold_restore=True,activated=False)
if __name__=='__main__':
    print(json.dumps(run(),sort_keys=True))
