import hashlib,json,os,pathlib,stat,subprocess,sys,time,traceback,uuid
base=pathlib.Path("/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-terminal-cgroup-probe-38b4-v1")
base.mkdir(mode=0o700)
unit="hepta-hia-quiescence-38b4-v1.service"
nonce=uuid.uuid4().hex
description="Hepta HIA owned quiescence probe "+nonce
env=os.environ.copy()
env.setdefault("XDG_RUNTIME_DIR","/run/user/"+str(os.getuid()))
env.setdefault("DBUS_SESSION_BUS_ADDRESS","unix:path="+env["XDG_RUNTIME_DIR"]+"/bus")
report={"schema":"hepta.hia.cgroup-observation-experiment.v1","scope":"one finite owned user unit; no existing Worker, release lease, GC or repository source mutation","status":"HOLD","unit":unit,"description":description,"observations":[],"commands":[]}
fd=None
invocation=None
launched=False
def command(argv,timeout=8):
    start=time.monotonic_ns()
    p=subprocess.run(argv,capture_output=True,text=True,env=env,timeout=timeout)
    row={"argv":argv,"returncode":p.returncode,"stdout":p.stdout,"stderr":p.stderr,"elapsed_ns":time.monotonic_ns()-start}
    report["commands"].append(row)
    return p
def show():
    p=command(["systemctl","--user","show",unit,"--no-pager","--property=LoadState,ActiveState,SubState,Result,MainPID,ExecMainPID,InvocationID,Description,ControlGroup,RemainAfterExit,ExitType,Restart,KillMode,ProtectControlGroups,NoNewPrivileges"])
    props=dict(line.split("=",1) for line in p.stdout.splitlines() if "=" in line)
    return props
def write(name,value):
    raw=(json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2)+"\n").encode()
    path=base/name
    with path.open("xb") as stream:
        os.chmod(path,0o600);stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return {"path":str(path),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
try:
    prior=show()
    report["before"]=prior
    if prior.get("LoadState")!="not-found":raise ValueError("owned probe name already exists")
    child_code='import pathlib,os,time;pathlib.Path('+repr(str(base/"descendant.json"))+').write_text(__import__("json").dumps({"pid":os.getpid(),"ppid":os.getppid(),"cgroup":pathlib.Path("/proc/self/cgroup").read_text()}));time.sleep(1.8)'
    main_code='import subprocess,sys,time;subprocess.Popen([sys.executable,"-I","-S","-c",'+repr(child_code)+'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True,close_fds=True);time.sleep(0.25)'
    argv=["systemd-run","--user","--quiet","--collect","--unit",unit,
        "--property","Description="+description,"--property","Type=exec",
        "--property","RemainAfterExit=yes","--property","Restart=no",
        "--property","KillMode=control-group","--property","TimeoutStopSec=2s",
        "--property","NoNewPrivileges=yes","--property","RestrictSUIDSGID=yes",
        "--property","ProtectControlGroups=yes",
        "--","/usr/bin/python3","-I","-S","-c",main_code]
    p=command(argv)
    if p.returncode!=0:raise ValueError("owned systemd probe launch refused")
    launched=True
    props=show()
    report["first"]=props
    if props.get("Description")!=description:raise ValueError("original description differs")
    invocation=props.get("InvocationID")
    if not invocation or len(invocation)!=32:raise ValueError("no original invocation")
    cg=props.get("ControlGroup","")
    if not cg.startswith("/") or any(x in ("",".","..") for x in cg.split("/")[1:]):raise ValueError("invalid original cgroup")
    fd=os.open("/sys/fs/cgroup",os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW)
    for part in cg.split("/")[1:]:
        next_fd=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW,dir_fd=fd)
        os.close(fd);fd=next_fd
    st=os.fstat(fd)
    report["cgroup_identity"]={"path":cg,"device":st.st_dev,"inode":st.st_ino,"boot_id":pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip(),"fdinfo":pathlib.Path("/proc/self/fdinfo/"+str(fd)).read_text(),"mountinfo":pathlib.Path("/proc/self/mountinfo").read_text()}
    deadline=time.monotonic()+6
    while time.monotonic()<deadline:
        props=show()
        if props.get("Description")!=description or props.get("InvocationID")!=invocation or props.get("ControlGroup")!=cg:raise ValueError("original systemd/cgroup binding changed")
        eventfd=os.open("cgroup.events",os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW,dir_fd=fd)
        try: raw=os.read(eventfd,4097)
        finally:os.close(eventfd)
        if len(raw)>4096:raise ValueError("cgroup event bound exceeded")
        events=dict(line.split(" ",1) for line in raw.decode("ascii").splitlines())
        current=os.fstat(fd)
        if (current.st_dev,current.st_ino)!=(st.st_dev,st.st_ino):raise ValueError("original cgroup descriptor changed")
        row={"monotonic_ns":time.monotonic_ns(),"events":events,"events_raw":raw.decode(),"unit":props}
        report["observations"].append(row)
        if events.get("populated")=="0":break
        time.sleep(0.08)
    report["descendant"]=json.loads((base/"descendant.json").read_text())
    observations=report["observations"]
    report["leader_exited_while_descendant_populated"]=any(x["unit"].get("MainPID")=="0" and x["unit"].get("SubState")=="exited" and x["events"].get("populated")=="1" for x in observations)
    report["original_cgroup_reaches_empty"]=bool(observations and observations[-1]["events"].get("populated")=="0")
    report["original_invocation_stable"]=all(x["unit"].get("InvocationID")==invocation for x in observations)
    report["remain_after_exit_effective"]=all(x["unit"].get("RemainAfterExit")=="yes" for x in observations)
    report["protect_control_groups_effective"]=all(x["unit"].get("ProtectControlGroups")=="yes" for x in observations)
    report["production_qualification"]=False
    report["release_or_deletion_authorized"]=False
    if not all(report[k] for k in ("leader_exited_while_descendant_populated","original_cgroup_reaches_empty","original_invocation_stable","remain_after_exit_effective","protect_control_groups_effective")):raise ValueError("finite cgroup experiment did not meet all original conditions")
    report["status"]="FINITE_OWNED_CGROUP_OBSERVATION_PASS"
except Exception:
    report["error"]=traceback.format_exc()
finally:
    if fd is not None:os.close(fd)
    if launched:
        try:
            current=show()
            if current.get("Description")!=description or (invocation is not None and current.get("InvocationID")!=invocation):raise ValueError("cleanup cannot identify the original owned unit")
            stopped=command(["systemctl","--user","stop",unit])
            report["cleanup"]={"owned_unit_stopped":stopped.returncode==0,"after":show()}
            if stopped.returncode!=0:raise ValueError("owned unit stop failed")
        except Exception:
            report["cleanup_error"]=traceback.format_exc()
            report["status"]="HOLD"
    result=write("RESULT.json",report)
    print(json.dumps({"status":report["status"],"result":result,"observations":len(report["observations"]),"error":report.get("error"),"cleanup":report.get("cleanup")},sort_keys=True))
raise SystemExit(0 if report["status"]=="FINITE_OWNED_CGROUP_OBSERVATION_PASS" else 1)
