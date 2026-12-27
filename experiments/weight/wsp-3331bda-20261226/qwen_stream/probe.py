"""Runtime support probe on synthetic one-dimensional BF16 tensors."""
from release import RUNTIME,sha,encode,Path,json,os
from stdio_local import server
import struct,tempfile


def test(root,exe,n):
    data=b'\0\0'*n
    head=encode({'x':dict(dtype='BF16',shape=[n],data_offsets=[0,len(data)])})
    head+=b' '*(-len(head)%8)
    blob=struct.pack('<Q',len(head))+head+data
    work=root/'inputs'
    work.mkdir(mode=0o700)
    cfg=root/'local.json'
    cfg.write_bytes(encode(dict(state_dir=str(root/'state'),controller_workspace_roots=[str(work)],
        hosts={'inert':dict(ssh_target='offline.invalid',platform='linux',remote_state_dir='/offline',
                allow_execute=False,allow_write=False,allow_pty=False)})))
    path=work/'probe.safetensors'
    path.write_bytes(blob)
    params=dict(path=str(path),expected_sha256=sha(blob))
    with server(exe,work,cfg) as call:
        item=call('rea_model_session_open',**params)
        assert item['snapshot_sha256']==sha(blob)
        read=call('rea_model_session_read',session_id=item['session_id'],offset=0,length=min(len(blob),4096))
        assert bytes.fromhex(read['bytes_hex'])==blob[:4096]
        entries=[dict(index=i,expected_hex='0000',replacement_hex='803f') for i in range(n)]
        art=call('weight_artifact_patch',**params,tensor_name='x',edits=entries)
        assert Path(art['artifact_path']).read_bytes()[-2*n:]==b'\x80\x3f'*n
    with server(exe,work,cfg) as call:
        out=call('weight_artifact_restore',artifact_id=art['artifact_id'])
        assert Path(out['artifact_path']).read_bytes()==path.read_bytes()==blob


if __name__=='__main__':
    exe=Path(os.environ['RUNTIME']).resolve(strict=True)
    assert sha(exe.read_bytes())==RUNTIME and __debug__
    for n in (4096,2048,1024,512,256,128,64,1):
        try:
            with tempfile.TemporaryDirectory() as folder:
                test(Path(folder),exe,n)
            print('supported',n,flush=True)
            break
        except Exception as err:
            print('failed',n,type(err).__name__,str(err)[:200],flush=True)
