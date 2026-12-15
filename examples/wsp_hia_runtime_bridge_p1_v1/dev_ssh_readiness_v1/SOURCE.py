import json,subprocess,shlex,signal,time,resource
signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.setitimer(signal.ITIMER_REAL,25);resource.setrlimit(resource.RLIMIT_CPU,(8,8))
probe='import json,os,shutil,subprocess; names=["rustc","cargo","cargo-nextest"]; found={n:shutil.which(n) for n in names}; versions={n:subprocess.run([p,"--version"],capture_output=True,text=True,timeout=3).stdout[:300] for n,p in found.items() if p}; print(json.dumps({"cwd":os.getcwd(),"tools":found,"versions":versions,"builds":0,"tests":0,"writes":0}))'
command=shlex.join(["python3","-c",probe])
start=time.monotonic()
try:
 p=subprocess.run(["/usr/bin/ssh","-oBatchMode=yes","-oConnectTimeout=8","-oConnectionAttempts=1","-oNumberOfPasswordPrompts=0","dev",command],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20,check=False)
 result={"exit_code":p.returncode,"stdout":p.stdout.decode(errors="replace")[:4096],"stderr":p.stderr.decode(errors="replace")[:2048],"status":"READONLY_SSH_ATTEMPT_COMPLETE"}
except subprocess.TimeoutExpired:
 result={"status":"READONLY_SSH_ATTEMPT_TIMEOUT","remote_effects":"Only fixed metadata and versions requested; completion unknown"}
print(json.dumps({"schema":"wsp-existing-dev-ssh-readiness-v1","declared_project_host":"dev","command":command,"result":result,"wall_seconds":time.monotonic()-start,"builds_requested":0,"tests_requested":0,"network_or_ssh_config_changes":0,"package_installs":0,"credential_output":False}),flush=True)
