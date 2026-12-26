"""Copy 514 exactly bound original files into a fresh source-layout root."""
import hashlib, json, os, stat
from pathlib import Path
HERE=Path(__file__).resolve().parent
INPUTS_SHA='7521cae8f635581dd5f2f2eef7b9a31a498e06da999a7e3b39040034b7586e55'
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def read(path,expected):
    p=Path(path);assert p.resolve(strict=True)==p and not p.is_symlink()
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as f:
        before=os.fstat(f.fileno());assert stat.S_ISREG(before.st_mode) and before.st_nlink==1
        assert before.st_uid in (0,os.getuid()) and not before.st_mode&0o022
        raw=f.read(8*1024*1024+1);after=os.fstat(f.fileno())
    assert len(raw)<=8*1024*1024 and all(getattr(before,k)==getattr(after,k) for k in ('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns'))
    assert pin(raw)==expected;return raw
def main():
    os.umask(0o077);raw=(HERE/'LAYOUT_INPUTS.json').read_bytes();assert pin(raw)['sha256']==INPUTS_SHA;m=json.loads(raw)
    target=Path(m['target']);assert str(target)=='/dev/shm/e044_f64_linear_local_v3/source'
    assert not target.parent.exists() and not target.parent.is_symlink() and target.parent.parent.resolve(strict=True)==target.parent.parent
    assert len(m['source_files'])==m['restored_file_count']==514
    assert sum(x['bytes'] for x in m['source_files'].values())<=m['maximum_copy_bytes']==40*1024*1024
    for name,desc in m['source_files'].items():
        rel=Path(name);assert not rel.is_absolute() and '..' not in rel.parts and '__pycache__' not in rel.parts
        read(desc['path'],{k:desc[k] for k in ('bytes','sha256')})
    target.parent.mkdir(mode=0o700);target.mkdir(mode=0o700)
    for name,desc in sorted(m['source_files'].items()):
        raw=read(desc['path'],{k:desc[k] for k in ('bytes','sha256')});out=target/name;out.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        with out.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
        out.chmod(0o600);assert read(out,{k:desc[k] for k in ('bytes','sha256')})==raw
    result={'schema':'hepta.f64-local-v3-source-layout-preparation.v1','prepared':True,'source_files':514,
        'source_bytes':sum(x['bytes'] for x in m['source_files'].values()),'target':str(target),
        'inputs':pin((HERE/'LAYOUT_INPUTS.json').read_bytes()),'old_layout_unchanged':True,
        'Core_calls':0,'native_invocations':0,'HIA_imports':0,'source':pin(Path(__file__).read_bytes())}
    with (HERE/'LAYOUT_PREPARATION.json').open('x') as f:f.write(json.dumps(result,sort_keys=True,indent=2)+'\n');f.flush();os.fsync(f.fileno())
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
