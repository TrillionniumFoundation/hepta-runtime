import hashlib,json,os,pathlib,signal,subprocess,sys,time
root=pathlib.Path(__file__).resolve().parent
out=root/"source-controls-v1"
out.mkdir(mode=0o700,exist_ok=False)
names=("read_fixed_bytes_success.py","test_fixed_bytes_success.py","transport_original_artifact.py")
def snapshot():
    result={}
    for n in names:
        p=root/n;s=p.lstat();b=p.read_bytes()
        result[n]={"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest(),
          "git_blob":hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest(),
          "stat":{k:getattr(s,k) for k in ("st_dev","st_ino","st_mode","st_nlink","st_uid","st_gid","st_size","st_mtime_ns","st_ctime_ns")}}
    return result
def save(n,v):
    p=out/n
    with p.open("x") as f:json.dump(v,f,sort_keys=True,indent=2);f.write("\n");f.flush();os.fsync(f.fileno())
before=snapshot();save("source-before.json",before)
start=time.monotonic_ns()
cmd=[sys.executable,"-I","-B",str(root/names[1])]
p=subprocess.Popen(cmd,cwd=root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
row={"argv":cmd,"pid":p.pid,"work_seconds":60,"cleanup_seconds":3,"timed_out":False}
try:
    stdout,stderr=p.communicate(timeout=60)
except subprocess.TimeoutExpired:
    row["timed_out"]=True
    stop=time.monotonic()+3
    try:os.killpg(p.pid,signal.SIGKILL)
    except ProcessLookupError:pass
    stdout,stderr=p.communicate(timeout=max(.001,stop-time.monotonic()))
row.update(returncode=p.returncode,elapsed_ns=time.monotonic_ns()-start,leader_reaped=p.poll() is not None)
(out/"stdout").write_bytes(stdout);(out/"stderr").write_bytes(stderr)
after=snapshot();save("source-after.json",after)
row.update(source_before_after_equal=before==after,source_files=len(before),
    stdout={"bytes":len(stdout),"sha256":hashlib.sha256(stdout).hexdigest()},
    stderr={"bytes":len(stderr),"sha256":hashlib.sha256(stderr).hexdigest()},
    status="PASS" if p.returncode==0 and not row["timed_out"] and before==after else "HOLD")
save("report.json",row)
print(json.dumps(row,sort_keys=True))
sys.exit(0 if row["status"]=="PASS" else 1)
