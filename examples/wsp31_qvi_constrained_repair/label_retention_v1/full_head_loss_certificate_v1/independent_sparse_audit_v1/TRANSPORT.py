import hashlib,json,shlex,subprocess,sys,time
started=time.monotonic()
packet=json.loads(sys.stdin.buffer.read(131073))
source=packet["source"];plan=packet["plan"]
if hashlib.sha256(source.encode()).hexdigest()!=sys.argv[1] or hashlib.sha256(plan.encode()).hexdigest()!=sys.argv[2]:raise ValueError("immutable input")
remote=[packet["python"],"-I","-B","-c",source,sys.argv[1],sys.argv[2]]
p=subprocess.Popen(["/usr/bin/ssh","-T","-o","BatchMode=yes","-o","ConnectTimeout=10","-o","ConnectionAttempts=1","-o","LogLevel=ERROR","rog-ts",shlex.join(remote)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
try:
    out,err=p.communicate(plan.encode(),timeout=75)
except BaseException:
    p.kill();p.communicate(timeout=2);raise
if len(out)>32768 or len(err)>8192:raise ValueError("bounded output")
print(json.dumps({"status":"SSH_RETURNED","returncode":p.returncode,"stdout":out.decode(),"stderr":err.decode(),"wall_seconds":time.monotonic()-started},sort_keys=True))
raise SystemExit(0 if p.returncode==0 else 1)
