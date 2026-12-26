"""Native isolated positional-table transaction. No serving configuration."""
import sys,os,tempfile,ctypes,zlib,json,struct
from pathlib import Path
sys.path.append(str(Path(__file__).resolve().parent.parent/'bridge'))
from stdio_local import sha,server
START='b15d9739c3806390b9c66cd4c4c3c0190ed2b02ba0b1a5b4be5cb48ef4b4c0b9'
AFTER='a7e1d0f9f77caa40a6a24e48d1de5489ab41013beefeddd00118fc314dce8f01'
RUNTIME='1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52'
def kernel(root):
    sys.path.insert(0,os.environ['COMPILER'])
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import compile_program_machine,emit_program_machine
    src=Path(__file__).with_name('position.hia').read_bytes()
    p=assemble_program(src)
    path=root/'origin.so'
    compile_program_machine(emit_program_machine(p),program=p,output=path,linker='ld',timeout_seconds=30)
    lib=ctypes.CDLL(str(path))
    pos,bf=lib.wsp_position,lib.wsp_bf
    for n,fn in [(3,pos),(1,bf)]:
        fn.argtypes=[ctypes.c_int64]*n
        fn.restype=ctypes.c_int64
    return pos,bf,dict(source=sha(src),program=p.sha256,binary=sha(path.read_bytes()))

def rounded(n):
    u=struct.unpack('<I',struct.pack('<f',float(n)))[0]
    return (u+32767+((u>>16)&1))>>16

def oracle(i,u,side):
    if not 0<=i<8960 or side!=30:
        return -1
    bank,local=divmod(i,4480)
    row,j=divmod(local,35)
    if row>=30 or j not in (bank+1,3):
        return -1
    d=2 if j==3 else 1
    f=lambda r:rounded(r**d)
    return f(row-14) if u==f(row) and u!=f(row-14) else -1
def plan(payload,pos,bf):
    assert sha(payload)==START
    checks=0
    for n in [-2**63,2**63-1,*range(-842,843)]:
        assert bf(n)==(rounded(n) if abs(n)<=841 else -1)
        checks+=1
    edits=[]
    candidate=bytearray(payload)
    for i,(v,) in enumerate(struct.iter_unpack('<H',payload)):
        value=pos(i,v,30)
        for source,side in [(v,30),(v^1,30),(v,31)]:
            assert pos(i,source,side)==oracle(i,source,side)
            checks+=1
        if value!=-1:
            b=struct.pack('<H',value)
            edits.append(dict(index=i,expected_hex=payload[2*i:2*i+2].hex(),replacement_hex=b.hex()))
            candidate[2*i:2*i+2]=b
    assert len(edits)==118 and sha(candidate)==AFTER
    return edits,bytes(candidate),checks

def main(path):
    if not __debug__:
        raise RuntimeError('enable assertions')
    exe=Path(os.environ['RUNTIME']).resolve(strict=True)
    assert sha(exe.read_bytes())==RUNTIME
    data=zlib.decompress(path.read_bytes())
    assert len(data)==17920 and sha(data)==START
    name='maze.position'
    header=json.dumps({name:dict(shape=[2,128,35],dtype='BF16',data_offsets=[0,len(data)])},separators=(',',':')).encode()
    header+=b' '*(-len(header)%8)
    prefix=struct.pack('<Q',len(header))+header
    file=prefix+data
    with tempfile.TemporaryDirectory() as d:
        tmp=Path(d)
        pos,bf,ids=kernel(tmp)
        root=tmp/'inputs'
        root.mkdir(mode=0o700)
        source=root/'position.safetensors'
        source.write_bytes(file)
        src=dict(path=str(source),expected_sha256=sha(file))
        cfg=tmp/'offline.json'
        cfg.write_text(json.dumps(dict(state_dir=str(tmp/'state'),controller_workspace_roots=[str(root)],
            hosts={'inert':dict(ssh_target='offline.invalid',platform='linux',remote_state_dir='/offline',
                         allow_execute=False,allow_write=False,allow_pty=False)})))
        def fetch(item):
            path=Path(item['artifact_path']).resolve(strict=True)
            path.relative_to((tmp/'state').resolve(strict=True))
            blob=path.read_bytes()
            assert sha(blob)==item['sha256']
            return blob
        with server(exe,root,cfg) as call:
            session=call('rea_model_session_open',**src)
            assert session['tensor_count']==1 and session['snapshot_sha256']==sha(file) and not session['source_modified']
            def read():
                parts=[]
                for k in range(0,len(file),4096):
                    r=call('rea_model_session_read',session_id=session['session_id'],offset=k,length=min(4096,len(file)-k))
                    parts.append(bytes.fromhex(r['bytes_hex']))
                a=b''.join(parts)
                assert a==source.read_bytes()==file
                return a[len(prefix):]
            edits,candidate,checked=plan(read(),pos,bf)
            item=call('weight_artifact_patch',**src,tensor_name=name,edits=edits)
            try:
                blob=fetch(item)
                assert item['source_sha256']==sha(file) and blob==prefix+candidate
                assert sha(blob[len(prefix):])==AFTER
                changes=[(e['index'],e['replacement_hex']) for e in edits]
            finally:
                restored=fetch(call('weight_artifact_restore',artifact_id=item['artifact_id']))
                assert restored==file and read()==data
        with server(exe,root,cfg) as call:
            cold=fetch(call('weight_artifact_restore',artifact_id=item['artifact_id']))
            assert cold==file==source.read_bytes()
    return dict(before=START,after=AFTER,hia=ids,runtime=RUNTIME,checks=checked,words=len(edits),
         source=sha(file),artifact=sha(blob),restored=sha(restored),restart=sha(cold),
         changes=changes,activated=False)
if __name__=='__main__':
    print(json.dumps(main(Path(sys.argv[1])),sort_keys=True))
