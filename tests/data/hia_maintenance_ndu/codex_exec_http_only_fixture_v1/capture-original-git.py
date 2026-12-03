import pathlib,json,subprocess,sys,hashlib,os,stat
argv=json.loads(sys.argv[1]);cwd=pathlib.Path(sys.argv[2]);target=pathlib.Path(sys.argv[3])
assert argv and argv[0]=="/usr/bin/git"
target.mkdir(mode=0o700,exist_ok=False)
paths=[target/"stdout",target/"stderr"]
fds=[os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600) for p in paths]
try:
 result=subprocess.run(argv,cwd=cwd,stdin=subprocess.DEVNULL,stdout=fds[0],stderr=fds[1],check=False)
 for fd in fds:os.fsync(fd)
finally:
 for fd in fds:os.close(fd)
files={}
for key,p in zip(("stdout","stderr"),paths):
 before=p.lstat();assert stat.S_ISREG(before.st_mode) and before.st_nlink==1
 raw=p.read_bytes();after=p.lstat()
 assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
 files[key]={"path":str(p),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
print(json.dumps({"schema":"hepta.codex.original-git-direct-capture.v1","argv":argv,"cwd":str(cwd),"returncode":result.returncode,"files":files}),flush=True)
sys.exit(0 if result.returncode==0 else 1)
