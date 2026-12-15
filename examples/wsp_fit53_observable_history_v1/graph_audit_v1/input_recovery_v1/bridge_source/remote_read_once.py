import os,stat,hashlib,json,sys,signal,resource
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
resource.setrlimit(resource.RLIMIT_CPU,(10,10))
signal.alarm(20)
path="/home/qian-qi/wsp30_platform_identity_20261214_5177_v1/run_v1/wsp30_platform_identity_evidence.zip"
expected="3e1e137a721d33c6344adcfc4c0332413573eb8d8e7b7647983d771d399e193f"
version="66306:27461532:440923:1797236824358981683:1797236824358981683"
def ident(s):return [s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_nlink]
def ver(s):return ":".join(map(str,ident(s)[:5]))
fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
with os.fdopen(fd,"rb") as f:
    before=os.fstat(f.fileno())
    assert stat.S_ISREG(before.st_mode) and ver(before)==version
    raw=f.read(440924)
    after=os.fstat(f.fileno())
after_path=os.lstat(path)
assert ident(before)==ident(after)==ident(after_path)
assert len(raw)==440923 and hashlib.sha256(raw).hexdigest()==expected
header=dict(schema="original-wsp30-single-file-read-v1",path=path,bytes=len(raw),sha256=expected,version=version,stat_before=ident(before),stat_after=ident(after),path_stat_after=ident(after_path),source_open_mode="O_RDONLY|O_NOFOLLOW",archive_reads=1,graph_decodes=0,model_calls=0,CPU_affinity=sorted(os.sched_getaffinity(0)))
sys.stdout.buffer.write((json.dumps(header,sort_keys=True)+"\n").encode())
sys.stdout.buffer.write(raw)
sys.stdout.buffer.flush()
