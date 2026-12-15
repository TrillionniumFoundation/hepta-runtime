import hashlib,json,os,resource,signal,subprocess,time
resource.setrlimit(resource.RLIMIT_CPU,(15,15))
resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
resource.setrlimit(resource.RLIMIT_CORE,(0,0))
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
signal.signal(signal.SIGALRM,signal.SIG_DFL)
signal.setitimer(signal.ITIMER_REAL,68)
commands=[
["/home/qian-qi/.local/bin/hepta-compute","inspect","--request-id","wsp-fit53-additional-frozen32-20261215-5177-v1"],
["/home/qian-qi/.local/bin/hepta-compute","evaluate","--provider","kaggle","--accelerator","cpu","--timeout","600"]]
for argv in commands:
    t=time.monotonic()
    try:
        p=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=False)
        if len(p.stdout)>24576 or len(p.stderr)>4096:raise ValueError("bounded metadata output")
        value={"argv":argv,"returncode":p.returncode,"stdout":p.stdout.decode("utf-8","strict"),"stderr":p.stderr.decode("utf-8","replace"),"stdout_sha256":hashlib.sha256(p.stdout).hexdigest(),"wall_seconds":time.monotonic()-t}
    except subprocess.TimeoutExpired as e:
        value={"argv":argv,"error":"OWNED_DIRECT_CLI_TIMEOUT_KILLED_AND_WAITED_BY_SUBPROCESS_RUN","wall_seconds":time.monotonic()-t}
    value.update(schema="wsp-readonly-compute-discovery-v1",allocation_execute_called=False,science_calls=0)
    print(json.dumps(value,sort_keys=True,allow_nan=False),flush=True)
