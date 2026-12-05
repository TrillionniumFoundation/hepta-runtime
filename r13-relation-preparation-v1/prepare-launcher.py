from pathlib import Path
import hashlib,io,json,os,stat,tarfile
os.umask(0o022)
root=Path('/home/alex/HeptaRuntimeTasks/hia-r13-final-current-source-195-a0c846c577cc-v1')
source=Path('/home/alex/HeptaRuntimeTasks/hia-r13-final-current-source-195-input-a0c846c577cc-v1.tar.gz')
expected={'bytes': 819042, 'sha256': '4aff0ba28b633cc557f9bf5fbfbc32dd4a591bb03f86e8dec62dc99a22e94c0c', 'git_blob': '39a1bb0af9d9bac291858def8122f723e37e1edc'}
members={'prepare_r13_inputs.py': {'bytes': 20105, 'sha256': '7fe8bc06ccd8014832e659995973a6550e667ed8497bd43d155b0d9ca7917c67', 'git_blob': '640b9ca6ac06e8799384664a8d3ccbda657818d0'}, 'frozen-preparation-spec.json': {'bytes': 3858826, 'sha256': 'd3678dc9cd65beb91e1358c8f9c792db469be6f837568b38369528e0bc052e59', 'git_blob': '7e4bafd0bf5dc25e76f91fcfe96c7989c1fa8ec5'}}
fields=('st_dev','st_ino','st_mode','st_nlink','st_uid','st_gid','st_size','st_mtime_ns','st_ctime_ns')
stamp=lambda s:tuple(getattr(s,k) for k in fields)
def pin(b):
    return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
assert source.resolve(strict=True)==source
before=source.lstat()
fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW)
with os.fdopen(fd,'rb') as stream:
    held=os.fstat(stream.fileno())
    assert stat.S_ISREG(held.st_mode) and held.st_nlink==1 and stamp(held)==stamp(before)
    raw=stream.read()
    assert pin(raw)==expected and stamp(os.fstat(stream.fileno()))==stamp(held)
assert stamp(source.lstat())==stamp(held)
assert root.parent.resolve(strict=True)==root.parent and not root.exists()
root.mkdir(mode=0o700)
with tarfile.open(fileobj=io.BytesIO(raw),mode='r:gz') as ar:
    entries=ar.getmembers()
    assert len(entries)==len(members) and {m.name for m in entries}==set(members)
    for m in entries:
        assert m.isfile() and m.mode==0o644 and m.uid==m.gid==0 and m.linkname=='' and '/' not in m.name
        body=ar.extractfile(m).read()
        assert pin(body)==members[m.name]
        target=root/m.name
        with os.fdopen(os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644),'wb') as out:
            assert out.write(body)==len(body)
            out.flush();os.fsync(out.fileno())
        assert target.read_bytes()==body and stat.S_IMODE(target.lstat().st_mode)==0o644
os.chdir(root)
os.execv('/usr/bin/python3',['/usr/bin/python3','-I','-B',str(root/'prepare_r13_inputs.py')])
