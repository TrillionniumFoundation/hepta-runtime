"""Discover the disk schema inside a fresh, isolated synthetic REA state only."""
from pathlib import Path
import hashlib,json,sys,os,struct,tempfile
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'bridge'))
from stdio_local import server
RUNTIME='1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52'


def sha(b):
    return hashlib.sha256(b).hexdigest()


def encode(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':')).encode()


def tensor(a):
    head=encode({'q':dict(dtype='F64',shape=[4],data_offsets=[0,32])})
    head+=b' '*(-len(head)%8)
    return struct.pack('<Q',len(head))+head+struct.pack('<4d',0.25,-0.5,a,0.125)


def setup(folder):
    work=folder/'inputs'
    work.mkdir(mode=0o700)
    cfg=folder/'local.json'
    cfg.write_bytes(encode(dict(state_dir=str(folder/'state'),controller_workspace_roots=[str(work)],
        hosts={'inert':dict(ssh_target='offline.invalid',platform='linux',remote_state_dir='/offline',
               allow_execute=False,allow_write=False,allow_pty=False)})))
    src=work/'parent.safetensors'
    src.write_bytes(tensor(0.0))
    return work,cfg,src


def test(native):
    with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent,prefix='schema-') as d:
        base=Path(d)
        root=base/'state'
        work,cfg,path=setup(base)
        args=dict(path=str(path),expected_sha256=sha(tensor(0.0)),tensor_name='q',
                  edits=[dict(index=2,expected_hex='00'*8,replacement_hex=struct.pack('<d',.75).hex())])
        def show(*values):
            print(' '.join(str(v) for v in values).replace(str(base),'$TMP')[:2000],flush=True)
        def inspect(first):
            for p in sorted(root.rglob('*')):
                assert not p.is_symlink()
                if not p.is_file() or p in first:
                    continue
                vals=''
                if p.suffix=='.json' and p.stat().st_size<20000:
                    obj=json.loads(p.read_bytes())
                    if isinstance(obj,dict):
                        vals=list(obj)
                        if {'artifact_id','source_sha256','sha256'}&set(obj):
                            vals=obj
                show(p.relative_to(root),p.stat().st_size,vals)
        with server(native,work,cfg) as call:
            first=set(root.rglob('*'))
            rec=call('weight_artifact_patch',**args)
            show('patch',rec)
            assert Path(rec['artifact_path']).resolve(strict=True).is_relative_to(root)
            assert Path(rec['artifact_path']).read_bytes()==tensor(.75)
        inspect(first)
        first=set(root.rglob('*'))
        with server(native,work,cfg) as call:
            out=call('weight_artifact_restore',artifact_id=rec['artifact_id'])
            show('restore',out)
            assert Path(out['artifact_path']).resolve(strict=True).is_relative_to(root)
            assert Path(out['artifact_path']).read_bytes()==path.read_bytes()==tensor(0.0)
        inspect(first)


if __name__=='__main__':
    exe=Path(os.environ['RUNTIME']).resolve(strict=True)
    assert sha(exe.read_bytes())==RUNTIME and __debug__
    test(exe)
