import pathlib,subprocess,shlex,hashlib,json,time,os,sys
REMOTE_SOURCE="import os,stat,hashlib,json,sys,signal,resource\nos.sched_setaffinity(0,{min(os.sched_getaffinity(0))})\nresource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))\nresource.setrlimit(resource.RLIMIT_CPU,(10,10))\nsignal.alarm(20)\npath=\"/home/qian-qi/wsp30_platform_identity_20261214_5177_v1/run_v1/wsp30_platform_identity_evidence.zip\"\nexpected=\"3e1e137a721d33c6344adcfc4c0332413573eb8d8e7b7647983d771d399e193f\"\nversion=\"66306:27461532:440923:1797236824358981683:1797236824358981683\"\ndef ident(s):return [s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_mode,s.st_nlink]\ndef ver(s):return \":\".join(map(str,ident(s)[:5]))\nfd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)\nwith os.fdopen(fd,\"rb\") as f:\n    before=os.fstat(f.fileno())\n    assert stat.S_ISREG(before.st_mode) and ver(before)==version\n    raw=f.read(440924)\n    after=os.fstat(f.fileno())\nafter_path=os.lstat(path)\nassert ident(before)==ident(after)==ident(after_path)\nassert len(raw)==440923 and hashlib.sha256(raw).hexdigest()==expected\nheader=dict(schema=\"original-wsp30-single-file-read-v1\",path=path,bytes=len(raw),sha256=expected,version=version,stat_before=ident(before),stat_after=ident(after),path_stat_after=ident(after_path),source_open_mode=\"O_RDONLY|O_NOFOLLOW\",archive_reads=1,graph_decodes=0,model_calls=0,CPU_affinity=sorted(os.sched_getaffinity(0)))\nsys.stdout.buffer.write((json.dumps(header,sort_keys=True)+\"\\n\").encode())\nsys.stdout.buffer.write(raw)\nsys.stdout.buffer.flush()\n"
OUT=pathlib.Path("/private/tmp/wsp30_original_zip_bridge_20261215_5177_v1")
EXPECTED="3e1e137a721d33c6344adcfc4c0332413573eb8d8e7b7647983d771d399e193f"
os.umask(0o077)
OUT.mkdir(mode=0o700,exist_ok=False)
def write(name,obj):
    with (OUT/name).open("x") as f:json.dump(obj,f,sort_keys=True,indent=2);f.write("\n")
argv=["/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12","-I","-B","-c",REMOTE_SOURCE]
cmd=["/usr/bin/ssh","-o","BatchMode=yes","-o","ConnectTimeout=10","-o","ConnectionAttempts=1","-o","LogLevel=ERROR","rog-ts",shlex.join(argv)]
write("ATTEMPT_CLAIM.json",dict(schema="original-zip-one-ssh-read-claim-v1",ssh_attempts_planned=1,remote_source_sha256=hashlib.sha256(REMOTE_SOURCE.encode()).hexdigest(),expected_bytes=440923,expected_sha256=EXPECTED,scientific_dispatches=0))
start=time.monotonic();receipt=dict(schema="original-zip-one-ssh-read-receipt-v1",status="STARTED",ssh_attempts=1,scientific_dispatches=0,original_writes=0,graph_decodes=0,model_solver_DP_calls=0)
try:
    p=subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=45,check=False)
    (OUT/"SSH_STDOUT.raw").write_bytes(p.stdout);(OUT/"SSH_STDERR.raw").write_bytes(p.stderr)
    receipt["ssh_returncode"]=p.returncode
    assert p.returncode==0
    assert len(p.stdout)<=449115
    line,raw=p.stdout.split(b"\n",1);assert len(line)<=8192
    header=json.loads(line)
    assert header["bytes"]==440923 and header["sha256"]==EXPECTED
    assert header["version"]=="66306:27461532:440923:1797236824358981683:1797236824358981683"
    assert header["stat_before"]==header["stat_after"]==header["path_stat_after"]
    assert len(raw)==440923 and hashlib.sha256(raw).hexdigest()==EXPECTED
    target=OUT/"wsp30_platform_identity_evidence.zip"
    with target.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
    assert hashlib.sha256(target.read_bytes()).hexdigest()==EXPECTED
    write("REMOTE_READ_HEADER.json",header)
    receipt.update(status="RECOVERED_ON_MAC",path=str(target),bytes=len(raw),sha256=EXPECTED,remote_header=header)
except subprocess.TimeoutExpired as e:
    (OUT/"SSH_STDOUT.partial").write_bytes(e.stdout or b"");(OUT/"SSH_STDERR.partial").write_bytes(e.stderr or b"")
    receipt.update(status="TRANSPORT_UNKNOWN_TIMEOUT",failure_type=type(e).__name__)
except BaseException as e:
    receipt.update(status="FAILED_NO_RETRY",failure_type=type(e).__name__,detail=str(e))
receipt["wall_seconds"]=time.monotonic()-start
write("TRANSFER_RECEIPT.json",receipt)
print(json.dumps(receipt,sort_keys=True))
sys.exit(0 if receipt["status"]=="RECOVERED_ON_MAC" else 1)
