import sys,json,subprocess,hashlib,shlex,time
REMOTE="import os,json,pathlib,shutil,subprocess,socket,resource,signal\nsignal.alarm(25)\nresource.setrlimit(resource.RLIMIT_CPU,(10,10))\nP=pathlib.Path\ne=dict(os.environ,RUSTUP_AUTO_INSTALL=\"0\",RUSTUP_SKIP_UPDATE_CHECK=\"1\",CARGO_NET_OFFLINE=\"true\")\nr={\"host\":socket.gethostname(),\"cwd\":str(P.cwd()),\"versions\":[],\"crates\":[],\"install_build_test\":0}\ndef call(a):\n try:\n  p=subprocess.run(a,stdin=subprocess.DEVNULL,capture_output=True,timeout=3,env=e)\n  return {\"argv\":a,\"exit\":p.returncode,\"stdout\":p.stdout[:4096].decode(errors=\"replace\"),\"stderr_bytes\":len(p.stderr)}\n except Exception as x:return {\"argv\":a,\"error\":type(x).__name__}\nr[\"tools\"]={n:shutil.which(n) for n in (\"rustc\",\"cargo\",\"rustup\",\"cargo-nextest\")}\nt=P(os.environ.get(\"RUSTUP_HOME\",str(P.home()/\".rustup\")))/\"toolchains\"\nnames=sorted(p.name for p in t.iterdir() if p.is_dir()) if t.is_dir() else []\nr[\"toolchains\"]=names[:32];r[\"total\"]=len(names)\nchosen=next((t/n for n in names if n.startswith(\"1.95.0-\")),None)\nfor n in (\"rustc\",\"cargo\"):\n p=chosen/\"bin\"/n if chosen else P(r[\"tools\"][n]).resolve() if r[\"tools\"][n] else None\n if p and p.is_file() and p.name!=\"rustup\":r[\"versions\"].append(call([str(p),\"--version\"]))\nn=r[\"tools\"][\"cargo-nextest\"]\nif n and P(n).resolve().name!=\"rustup\":r[\"versions\"].append(call([n,\"--version\"]))\nroots=[P.cwd(),P.home()/\"hepta-runtime\",P.home()/\"code/hepta-runtime\",P.home()/\"src/hepta-runtime\",P.home()/\"workspace/hepta-runtime\"]\nimport hashlib\nfor p in dict.fromkeys(roots):\n q=p/\"Cargo.toml\"\n if q.is_file() and q.stat().st_size<=1048576:\n  d={\"path\":str(p),\"files\":{}}\n  for n in (\"Cargo.toml\",\"Cargo.lock\",\"rust-toolchain.toml\",\"AGENTS.md\"):\n   f=p/n\n   if f.is_file() and f.stat().st_size<=1048576:\n    b=f.read_bytes();d[\"files\"][n]={\"bytes\":len(b),\"sha256\":hashlib.sha256(b).hexdigest()}\n  d[\"git_head\"]=call([\"git\",\"-C\",str(p),\"rev-parse\",\"HEAD\"]);r[\"crates\"].append(d)\nr[\"scope\"]=\"five fixed crate paths\"\nprint(json.dumps(r,separators=(\",\",\":\")))\n"
mode,host=sys.argv[1:3]
assert mode in ("config","probe") and host in ("rog","ai395","desktop")
start=time.monotonic()
if mode=="config":args=["/usr/bin/ssh","-G","-o","BatchMode=yes","dev"]
else:
 opts=["BatchMode=yes","ConnectTimeout=8","ConnectionAttempts=1","StrictHostKeyChecking=yes","UpdateHostKeys=no","ControlMaster=no","ControlPath=none","ClearAllForwardings=yes","ForwardAgent=no","ForwardX11=no","PermitLocalCommand=no","RemoteCommand=none","RequestTTY=no"]
 args=["/usr/bin/ssh"]+sum((["-o",x] for x in opts),[])+["-T","dev",shlex.join(["python3","-c",REMOTE])]
r={"schema":"dev-alias-readonly-v1","host":host,"mode":mode,"build_test_install":0}
try:
 p=subprocess.run(args,stdin=subprocess.DEVNULL,capture_output=True,timeout=10 if mode=="config" else 30)
 assert max(len(p.stdout),len(p.stderr))<131072
 r.update(exit_code=p.returncode,stdout_bytes=len(p.stdout),stderr_bytes=len(p.stderr),stdout_sha256=hashlib.sha256(p.stdout).hexdigest())
 if mode=="config" and p.returncode==0:
  d=dict(line.split(" ",1) for line in p.stdout.decode().splitlines() if " " in line)
  r.update(hostname=d.get("hostname"),port=d.get("port"),nonliteral_hostname=d.get("hostname") not in (None,"dev"),proxyjump=d.get("proxyjump","none")!="none",proxycommand=d.get("proxycommand","none")!="none")
 elif mode=="probe" and p.returncode==0:r["remote"]=json.loads(p.stdout)
 else:
  s=p.stderr.decode(errors="replace").lower()
  r["failure_class"]=next((x for x in ("could not resolve hostname","permission denied","host key verification failed","connection refused","connection timed out") if x in s),"other")
except Exception as e:r.update(error_type=type(e).__name__,ssh_result_unknown=isinstance(e,subprocess.TimeoutExpired))
r["wall_seconds"]=time.monotonic()-start
print(json.dumps(r,separators=(",",":")))
