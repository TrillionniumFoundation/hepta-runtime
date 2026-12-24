#!/usr/bin/env python3
"""Owned disposable Ubuntu CI account, user manager and private loopback SSH.

This module is an explicit fixture administrator. It never enables lingering,
changes global kernel/LSM policy, adopts an existing account or enables Runtime
detached fallback. A caller must retain the object until its exact cleanup.
"""
import hashlib,json,os,pwd,re,selectors,signal,socket,stat,subprocess,time
from pathlib import Path
SCHEMA="hepta.audit.native-read-owned-ci-environment.v1"
SYSTEMCTL="/usr/bin/systemctl"
PROPERTIES=("Id","LoadState","ActiveState","SubState","MainPID","InvocationID","ControlGroup","User")
PRIVATE_OPTIONS=(
 ("IdentitiesOnly","yes"),("IdentityAgent","none"),("BatchMode","yes"),
 ("StrictHostKeyChecking","yes"),("GlobalKnownHostsFile","/dev/null"),
 ("UpdateHostKeys","no"),("CheckHostIP","no"),("ControlMaster","no"),
 ("ControlPath","none"),("CanonicalizeHostname","no"),("PermitLocalCommand","no"),
 ("RemoteCommand","none"),("ForwardAgent","no"),("ForwardX11","no"),
 ("AddKeysToAgent","no"),("Tunnel","no"),("PasswordAuthentication","no"),
 ("KbdInteractiveAuthentication","no"),("ConnectTimeout","8"),("RequestTTY","no"),
 ("ClearAllForwardings","yes"))
def need(value,message):
    if not value:raise ValueError(message)
def wire(value):
    return (json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def original_stat(s):
    return [s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def directory_stat(s):
    return [s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid]
def publish(path,raw,mode=0o600,uid=None,gid=None):
    path=Path(path);fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_CLOEXEC|os.O_NOFOLLOW,mode)
    primary=None
    try:
        cursor=0
        while cursor<len(raw):
            count=os.write(fd,raw[cursor:]);need(type(count)is int and count>0,"publication stopped")
            cursor+=count
        os.fchmod(fd,mode)
        if uid is not None:os.fchown(fd,uid,gid)
        os.fsync(fd)
    except BaseException as error:primary=error;raise
    finally:
        try:os.close(fd)
        except BaseException as error:
            if primary is None:raise
            primary.add_note("publication close: "+repr(error))
    return {"path":str(path),"bytes":len(raw),"sha256":sha(raw)}
def small_file(path,maximum):
    p=Path(path);fd=os.open(p,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
    primary=None
    try:
        first=os.fstat(fd)
        need(stat.S_ISREG(first.st_mode)and first.st_nlink==1 and 0<=first.st_size<=maximum,"small regular file")
        parts=[];total=0
        while True:
            block=os.read(fd,min(65536,maximum+1-total))
            if not block:break
            parts.append(block);total+=len(block);need(total<=maximum,"small file limit")
        raw=b"".join(parts)
        need(len(raw)==first.st_size and original_stat(first)==original_stat(os.fstat(fd))==original_stat(p.lstat()),"small file changed")
        return raw,original_stat(first)
    except BaseException as error:primary=error;raise
    finally:
        try:os.close(fd)
        except BaseException as error:
            if primary is None:raise
            primary.add_note("small file close: "+repr(error))
def proc_bytes(path,maximum=65536):
    # procfs reports a zero st_size. These bytes are observations, not disk inputs.
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW);primary=None
    try:
        result=b""
        while True:
            block=os.read(fd,min(65536,maximum+1-len(result)))
            if not block:break
            result+=block;need(len(result)<=maximum,"proc observation bound")
        return result
    except BaseException as error:primary=error;raise
    finally:
        try:os.close(fd)
        except BaseException as error:
            if primary is None:raise
            primary.add_note("proc observation close: "+repr(error))
def start_ticks(raw,pid):
    need(type(pid)is int and pid>0 and raw.startswith((str(pid)+" (").encode()),"proc PID prefix")
    end=raw.rfind(b") ");need(end>0,"proc stat name delimiter")
    fields=raw[end+2:].split();need(len(fields)>=20,"proc stat fields")
    value=fields[19];need(re.fullmatch(rb"[1-9][0-9]*",value)is not None,"proc start ticks")
    return int(value)
def parse_properties(raw):
    need(type(raw)is bytes and 0<len(raw)<=16384,"unit property output bound")
    result={}
    for line in raw.decode("ascii").splitlines():
        key,sep,value=line.partition("=")
        need(sep and key in PROPERTIES and key not in result,"unit property closed fields")
        result[key]=value
    need(set(result)==set(PROPERTIES),"unit property completeness")
    return result
def inactive_manager(value,uid):
    need(type(uid)is int and uid>0 and value["Id"]=="user@"+str(uid)+".service","owned user unit")
    need(value["LoadState"]in("loaded","not-found")and value["ActiveState"]=="inactive"
        and value["SubState"]=="dead"and value["MainPID"]=="0"and value["ControlGroup"]=="",
        "preexisting user manager must not be adopted")
    need(value["InvocationID"]in("","0"*32),"preexisting manager invocation")
def active_manager(value,uid):
    need(type(uid)is int and uid>0 and value["Id"]=="user@"+str(uid)+".service","owned user unit")
    need(value["LoadState"]=="loaded"and value["ActiveState"]=="active"and value["SubState"]=="running",
        "owned user manager not running")
    need(re.fullmatch("[1-9][0-9]*",value["MainPID"])is not None
        and re.fullmatch("[0-9a-f]{32}",value["InvocationID"])is not None
        and value["InvocationID"]!="0"*32,"owned manager identity")
    need(value["User"]==str(uid)and value["ControlGroup"]=="/user.slice/user-"+str(uid)+".slice/user@"+str(uid)+".service",
        "owned manager UID/cgroup")
    return int(value["MainPID"])
def process_identity(pid,uid):
    first=proc_bytes("/proc/"+str(pid)+"/stat")
    status=proc_bytes("/proc/"+str(pid)+"/status")
    rows=[line.split()[1:]for line in status.splitlines()if line.startswith(b"Uid:")]
    need(rows==[[str(uid).encode()]*4],"manager effective UID differs")
    cmdline=proc_bytes("/proc/"+str(pid)+"/cmdline")
    need(cmdline.split(b"\0")[:-1]==[b"/lib/systemd/systemd",b"--user"]
        or cmdline.split(b"\0")[:-1]==[b"/usr/lib/systemd/systemd",b"--user"],"manager command differs")
    second=proc_bytes("/proc/"+str(pid)+"/stat")
    need(start_ticks(first,pid)==start_ticks(second,pid),"manager changed while observing")
    return {"pid":pid,"start_ticks":start_ticks(first,pid),"uid":uid,
        "cmdline_sha256":sha(cmdline),"status_sha256":sha(status)}
def unchanged_manager(first,current,process):
    need(current==first["unit"],"owned manager unit or invocation changed")
    need(all(process[k]==first["process"][k]for k in("pid","start_ticks","uid","cmdline_sha256")),
        "owned manager process changed")
def private_config(user,port,directory):
    need(type(user)is str and re.fullmatch("[a-z_][a-z0-9_-]{0,31}",user)and user!="root","private SSH user")
    need(type(port)is int and 1023<port<65536,"private SSH port")
    directory=Path(directory)
    need(directory.is_absolute()and str(directory)==os.path.normpath(str(directory))
        and not any(c in str(directory)for c in "\0\r\n\t "),"private SSH directory")
    lines=["Host *","Hostname 127.0.0.1","User "+user,"Port "+str(port),
        "IdentityFile "+str(directory/"identity"),"UserKnownHostsFile "+str(directory/"known_hosts")]
    lines.extend(k+" "+v for k,v in PRIVATE_OPTIONS)
    return ("\n".join(lines)+"\n").encode()
def known_host(port,public):
    words=public.decode("ascii").strip().split()
    need(len(words)in(2,3)and words[0]=="ssh-ed25519"
        and re.fullmatch("[A-Za-z0-9+/]+={0,2}",words[1]),"original Ed25519 host public key")
    return ("[127.0.0.1]:"+str(port)+" "+words[0]+" "+words[1]+"\n").encode()
def drain(child,buffers,end):
    with selectors.DefaultSelector()as selected:
        for name in("stdout","stderr"):
            stream=getattr(child,name)
            if stream is not None and not stream.closed:
                os.set_blocking(stream.fileno(),False)
                selected.register(stream,selectors.EVENT_READ,name)
        while selected.get_map():
            left=end-time.monotonic();need(left>0,"fixture command stream deadline")
            for key,_ in selected.select(min(left,.25)):
                raw=os.read(key.fd,min(65536,(8<<20)+1-len(buffers[key.data])))
                if not raw:selected.unregister(key.fileobj)
                else:
                    buffers[key.data].extend(raw)
                    need(len(buffers[key.data])<=8<<20,"fixture output bound")
def bounded(argv,out,label,timeout=60,env=None):
    need(type(timeout)is int and 1<=timeout<=90,"fixture command deadline")
    need(type(argv)is list and argv and all(type(x)is str and "\0"not in x for x in argv),"fixture argv")
    out=Path(out);started=time.monotonic();primary=None;child=None;buffers={"stdout":bytearray(),"stderr":bytearray()}
    receipt={"argv":argv,"deadline_seconds":timeout,"cleanup_seconds":3,"automatic_retry":False}
    try:
        child=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            start_new_session=True,close_fds=True,env=env or {"PATH":"/usr/sbin:/usr/bin:/sbin:/bin",
            "LANG":"C","LC_ALL":"C","PYTHONDONTWRITEBYTECODE":"1"})
        receipt["pid"]=child.pid
        drain(child,buffers,started+timeout)
        child.wait(timeout=max(.001,started+timeout-time.monotonic()))
    except BaseException as error:primary=error
    finally:
        end=time.monotonic()+3
        if child is not None and child.returncode is None:
            try:
                # This direct child has not been reaped. Its PID still fixes the group.
                try:os.killpg(child.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                try:drain(child,buffers,end)
                except BaseException as error:
                    if primary is None:primary=error
                    else:primary.add_note("fixture cleanup streams: "+repr(error))
                child.wait(timeout=max(.001,end-time.monotonic()))
                need(time.monotonic()<=end,"fixture cleanup deadline")
            except BaseException as error:
                if primary is None:primary=error
                else:primary.add_note("fixture cleanup: "+repr(error))
        if child is not None:
            for stream in(child.stdout,child.stderr):
                if stream is not None:
                    try:stream.close()
                    except BaseException as error:
                        if primary is None:primary=error
                        else:primary.add_note("fixture stream close: "+repr(error))
        receipt.update(returncode=None if child is None else child.returncode,
            elapsed_seconds=time.monotonic()-started,error=None if primary is None else repr(primary),
            cleanup_completed=child is None or child.returncode is not None,
            complete_family_or_ECHILD_claimed=False)
        for name,raw in buffers.items():
            try:receipt[name]=publish(out/(label+"."+name),bytes(raw))
            except BaseException as error:
                if primary is None:primary=error
                else:primary.add_note("fixture stream publication: "+repr(error))
        try:publish(out/(label+".json"),wire(receipt))
        except BaseException as error:
            if primary is None:primary=error
            else:primary.add_note("fixture receipt publication: "+repr(error))
    if primary is not None:raise primary
    return receipt,bytes(buffers["stdout"]),bytes(buffers["stderr"])
def success(argv,out,label,timeout=60):
    r,stdout,stderr=bounded(argv,out,label,timeout)
    need(r["returncode"]==0,label+" failed: "+stderr[-2000:].decode("utf-8","replace"))
    return r,stdout

SESSION_PROPERTIES=("Id","User","Name","Leader","Service","Type","Class","Remote","RemoteHost","Scope","State")
SESSION_CODE=r'''import json,os,re,sys
from pathlib import Path
pid=os.getpid()
raw=Path("/proc/self/stat").read_bytes()
end=raw.rfind(b") ")
fields=raw[end+2:].split()
session=os.environ.get("XDG_SESSION_ID","")
assert re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",session) and session not in (".","..")
assert os.getuid()==os.geteuid()>0 and len(fields)>=20
record={"schema":"hepta.audit.owned-ci-pam-session.v1","state":"READY","pid":pid,
"start_ticks":int(fields[19]),"uid":os.getuid(),"gid":os.getgid(),"session_id":session,
"cgroup":Path("/proc/self/cgroup").read_text(),
"boot_id":Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
print(json.dumps(record,sort_keys=True,separators=(",",":")),flush=True)
value=sys.stdin.buffer.readline(64)
if value!=b"finish-owned-ci-session\n":raise SystemExit(3)
record["state"]="CLOSED"
print(json.dumps(record,sort_keys=True,separators=(",",":")),flush=True)
'''
def session_properties(raw,account,session):
    need(type(raw)is bytes and 0<len(raw)<=16384,"session property output bound")
    result={}
    for line in raw.decode("ascii").splitlines():
        key,sep,value=line.partition("=")
        need(sep and key in SESSION_PROPERTIES and key not in result,"session property closed fields")
        result[key]=value
    need(set(result)==set(SESSION_PROPERTIES),"session property completeness")
    need(re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",session)is not None
        and session not in(".",".."),"canonical original PAM session")
    need(result["Id"]==session and result["User"]==str(account["uid"])
        and result["Name"]==account["name"]and result["Service"]=="sshd"
        and result["Remote"]=="yes"and result["RemoteHost"]=="127.0.0.1"
        and result["Class"]=="user"and result["State"]in("active","online")
        and result["Scope"]=="session-"+session+".scope","owned private SSH/PAM session differs")
    need(re.fullmatch("[1-9][0-9]*",result["Leader"])is not None,"original PAM session leader")
    return result
def process_observation(pid,uid=None,argv=None):
    first=proc_bytes("/proc/"+str(pid)+"/stat")
    status=proc_bytes("/proc/"+str(pid)+"/status")
    values=[line.split()[1:]for line in status.splitlines()if line.startswith(b"Uid:")]
    need(len(values)==1 and len(values[0])==4 and all(x.isdigit()for x in values[0]),"process UID observation")
    if uid is not None:need(values==[[str(uid).encode()]*4],"owned session process UID")
    cmd=proc_bytes("/proc/"+str(pid)+"/cmdline")
    if argv is not None:need(cmd==b"\0".join(x.encode()for x in argv)+b"\0","owned session process argv")
    cgroup=proc_bytes("/proc/"+str(pid)+"/cgroup")
    second=proc_bytes("/proc/"+str(pid)+"/stat")
    need(start_ticks(first,pid)==start_ticks(second,pid),"owned process changed during capture")
    return {"pid":pid,"start_ticks":start_ticks(first,pid),"uids":[int(x)for x in values[0]],
        "cmdline_sha256":sha(cmd),"cgroup":cgroup.decode("ascii")}
def same_session(first,current,leader,remote,client):
    need({k:v for k,v in current.items()if k!="State"}==
        {k:v for k,v in first["properties"].items()if k!="State"},"original PAM session changed")
    for label,actual in(("leader",leader),("remote",remote),("client",client)):
        need(actual==first[label],"original session "+label+" identity changed")

class Environment:
    def __init__(self,token,out):
        need(type(token)is str and re.fullmatch("[0-9]{1,15}-[0-9]{1,3}",token),"CI run-attempt token")
        self.token=token;self.out=Path(out);self.username="hiaci"+token.replace("-","a")
        self.base=Path("/var/lib/hepta-native-read-installed-ci-"+token)
        self.home=self.base/"operator";self.account=None;self.manager=None;self.manager_pidfd=None
        self.sshd=None;self.sshd_pidfd=None;self.sshd_identity=None;self.ssh_streams=[]
        self.ssh=None;self.sshdir=None;self.ssh_files={};self.manager_start_attempted=False
        self.session=None;self.session_client=None;self.session_streams=[]
        self.session_client_pidfd=None;self.session_remote_pidfd=None;self.session_leader_pidfd=None
        self.report={"schema":SCHEMA,"account_created":False,"manager_started":False,"manager_removed":False,
            "global_policy_changed":False,"detached_fallback_enabled":False,"native_qualification":False,
            "cleanup_errors":[]}
    def admit(self):
        need(os.getuid()==os.geteuid()==os.getgid()==os.getegid()==0
            and sys_flags(),"explicit isolated administrator fixture required")
        expected={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted",
            "GITHUB_REPOSITORY":"TrillionniumFoundation/hepta-runtime"}
        need(all(os.environ.get(k)==v for k,v in expected.items()),"explicit hosted CI identity")
        need(os.environ.get("GITHUB_RUN_ID","")+"-"+os.environ.get("GITHUB_RUN_ATTEMPT","")==self.token,
            "CI run/attempt differs")
        release_path=Path("/etc/os-release").resolve(strict=True)
        release,release_identity=small_file(release_path,65536)
        need(release_identity[4:6]==[0,0],"original OS declaration ownership")
        need(b'VERSION_ID="24.04"'in release and b"\nID=ubuntu\n"in release,"Ubuntu 24.04 fixture required")
        self.report["ci_identity"]={k:os.environ[k]for k in(*expected,"GITHUB_RUN_ID","GITHUB_RUN_ATTEMPT")}
        self.report["os_release"]={"bytes":len(release),"sha256":sha(release)}
        self.report["kernel_before"]=kernel_policy()
        try:pwd.getpwnam(self.username)
        except KeyError:pass
        else:raise ValueError("existing fixture account is never adopted")
        need(not self.base.exists()and not self.base.is_symlink(),"fresh fixture root")
        self.base.mkdir(mode=0o755);os.chmod(self.base,0o755)
        success(["/usr/sbin/useradd","--system","--user-group","--create-home","--home-dir",
            str(self.home),"--shell","/bin/bash",self.username],self.out,"create-owned-operator")
        a=pwd.getpwnam(self.username)
        need(a.pw_uid>0 and a.pw_gid>0 and a.pw_dir==str(self.home)and a.pw_shell=="/bin/bash","new account identity")
        self.account={"name":a.pw_name,"uid":a.pw_uid,"gid":a.pw_gid,"home":a.pw_dir,"shell":a.pw_shell}
        self.report["account_created"]=True;self.report["account"]=dict(self.account)
        self.check_account()
    def check_account(self):
        need(self.account is not None,"fixture account absent")
        a=pwd.getpwnam(self.account["name"])
        need((a.pw_uid,a.pw_gid,a.pw_dir,a.pw_shell)==tuple(self.account[k]for k in("uid","gid","home","shell")),
            "fixture account changed")
        s=self.home.lstat()
        need(stat.S_ISDIR(s.st_mode)and s.st_uid==a.pw_uid and s.st_gid==a.pw_gid
            and not stat.S_IMODE(s.st_mode)&0o022,"fixture home ownership")
        return a
    def operator_argv(self,argv):
        a=self.check_account()
        return ["/usr/bin/setpriv","--reuid",str(a.pw_uid),"--regid",str(a.pw_gid),"--init-groups","--",
            "/usr/bin/env","-i","HOME="+a.pw_dir,"USER="+a.pw_name,"LOGNAME="+a.pw_name,
            "PATH=/usr/bin:/bin","LANG=C","LC_ALL=C","PYTHONDONTWRITEBYTECODE=1",*argv]
    def show_manager(self,label):
        uid=self.account["uid"];unit="user@"+str(uid)+".service"
        r,raw,stderr=bounded([SYSTEMCTL,"--system","--no-ask-password","show",unit,
            "--property="+",".join(PROPERTIES)],self.out,label,20)
        need(not stderr and r["returncode"]in(0,1),"user unit observation failed")
        return parse_properties(raw)
    def start_manager(self):
        a=self.check_account();runtime=Path("/run/user")/str(a.pw_uid)
        need(not runtime.exists()and not runtime.is_symlink(),"new UID already has runtime state")
        before=self.show_manager("owned-user-manager-before");inactive_manager(before,a.pw_uid)
        self.report["manager_before"]=before;self.manager_start_attempted=True
        success([SYSTEMCTL,"--system","--no-ask-password","start","user@"+str(a.pw_uid)+".service"],
            self.out,"start-exact-owned-user-manager",60)
        current=self.show_manager("owned-user-manager-after")
        pid=active_manager(current,a.pw_uid)
        fd=os.pidfd_open(pid,0)
        try:
            process=process_identity(pid,a.pw_uid)
            need(self.show_manager("owned-user-manager-after-identity")==current,"user unit changed during admission")
            s=runtime.lstat()
            need(stat.S_ISDIR(s.st_mode)and stat.S_IMODE(s.st_mode)==0o700
                and(s.st_uid,s.st_gid)==(a.pw_uid,a.pw_gid),"owned XDG runtime directory")
            bus=runtime/"bus";bs=bus.lstat()
            need(stat.S_ISSOCK(bs.st_mode)and bs.st_uid==a.pw_uid,"owned user bus")
            self.manager={"unit":current,"process":process,"runtime":str(runtime),
                "runtime_identity":directory_stat(s),"bus_identity":directory_stat(bs),
                "boot_id":proc_bytes("/proc/sys/kernel/random/boot_id",128).decode("ascii").strip()}
            self.manager_pidfd=fd;fd=None
            self.report["manager"]=self.manager;self.report["manager_started"]=True
        finally:
            if fd is not None:os.close(fd)
    def check_manager(self,label):
        self.check_account();need(self.manager is not None and self.manager_pidfd is not None,"owned manager missing")
        signal.pidfd_send_signal(self.manager_pidfd,0,None,0)
        current=self.show_manager(label);pid=active_manager(current,self.account["uid"])
        identity=process_identity(pid,self.account["uid"]);unchanged_manager(self.manager,current,identity)
        need(proc_bytes("/proc/sys/kernel/random/boot_id",128).decode("ascii").strip()==self.manager["boot_id"],
            "manager boot changed")
        runtime=Path(self.manager["runtime"])
        need(directory_stat(runtime.lstat())==self.manager["runtime_identity"]
            and directory_stat((runtime/"bus").lstat())==self.manager["bus_identity"],"user runtime/bus replaced")
        if self.session is not None:self.check_session(label+"-held-pam")

    def show_session(self,label,session):
        r,raw,err=bounded(["/usr/bin/loginctl","--no-pager","show-session",session,
            "--property="+",".join(SESSION_PROPERTIES)],self.out,label,20)
        need(r["returncode"]==0 and not err,"actual original PAM session unavailable")
        return session_properties(raw,self.account,session)
    def start_session(self,client):
        a=self.check_account();script=client/"hold_original_pam_session.py"
        publish(script,SESSION_CODE.encode(),0o400,a.pw_uid,a.pw_gid)
        raw,physical=small_file(script,65536)
        self.ssh_files[str(script)]={"bytes":len(raw),"sha256":sha(raw),"physical":physical}
        argv=self.operator_argv(["/usr/bin/ssh","-F",str(client/"config"),self.ssh["target"],
            "/usr/bin/python3","-I","-S","-B",str(script)])
        streams=[];primary=None
        try:
            for name in("stdout","stderr"):streams.append(open(self.out/("held-session."+name),"xb",buffering=0))
            self.session_streams=streams
            self.session_client=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=streams[0],stderr=streams[1],
                close_fds=True,start_new_session=True,env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C"})
            self.session_client_pidfd=os.pidfd_open(self.session_client.pid,0)
            end=time.monotonic()+8
            while True:
                signal.pidfd_send_signal(self.session_client_pidfd,0,None,0)
                raw,_=small_file(self.out/"held-session.stdout",65536)
                if raw.endswith(b"\n"):break
                need(time.monotonic()<end,"owned PAM session readiness deadline")
                time.sleep(.02)
            need(len(raw.splitlines())==1,"one original held-session readiness record")
            ready=json.loads(raw)
            need(type(ready)is dict and set(ready)=={"schema","state","pid","start_ticks","uid","gid",
                "session_id","cgroup","boot_id"}and ready["schema"]=="hepta.audit.owned-ci-pam-session.v1"
                and ready["state"]=="READY"and type(ready["pid"])is int and type(ready["start_ticks"])is int
                and ready["uid"]==a.pw_uid and ready["gid"]==a.pw_gid
                and ready["boot_id"]==self.manager["boot_id"],"original held-session record")
            properties=self.show_session("held-session-original-properties",ready["session_id"])
            remote_argv=["/usr/bin/python3","-I","-S","-B",str(script)]
            remote=process_observation(ready["pid"],a.pw_uid,remote_argv)
            need(remote["start_ticks"]==ready["start_ticks"]and remote["cgroup"]==ready["cgroup"]
                and remote["cgroup"]=="0::/user.slice/user-"+str(a.pw_uid)+".slice/"+properties["Scope"]+"\n",
                "remote process belongs to its actual original PAM scope")
            client_argv=["/usr/bin/ssh","-F",str(client/"config"),self.ssh["target"],*remote_argv]
            client_process=process_observation(self.session_client.pid,a.pw_uid,client_argv)
            leader=process_observation(int(properties["Leader"]))
            self.session_remote_pidfd=os.pidfd_open(remote["pid"],0)
            self.session_leader_pidfd=os.pidfd_open(leader["pid"],0)
            self.session={"properties":properties,"leader":leader,"remote":remote,"client":client_process,
                "ready":ready,"ready_raw":{"bytes":len(raw),"sha256":sha(raw)},
                "script":{"path":str(script),"bytes":len(SESSION_CODE.encode()),"sha256":sha(SESSION_CODE.encode())}}
            self.check_session("held-session-admitted")
            self.report["held_pam_session"]=self.session
            self.report["held_pam_session_started"]=True
        except BaseException as error:
            primary=error
            # Once the client was launched its outcome must be reconciled through
            # the same retained object. Do not stop a daemon or another session.
            self.report["held_pam_session_start_incomplete"]=True
            raise
        finally:
            if self.session_client is None:
                close_primary=None
                for stream in reversed(streams):
                    try:stream.close()
                    except BaseException as error:
                        if primary is not None:primary.add_note("session output close: "+repr(error))
                        elif close_primary is None:close_primary=error
                        else:close_primary.add_note("session output close: "+repr(error))
                if close_primary is not None:raise close_primary
    def check_session(self,label):
        need(self.session is not None and self.session_client is not None,"owned persistent PAM session missing")
        for fd in(self.session_client_pidfd,self.session_remote_pidfd,self.session_leader_pidfd):
            need(fd is not None,"held-session original descriptor missing")
            signal.pidfd_send_signal(fd,0,None,0)
        original=self.session
        properties=self.show_session(label+"-properties",original["properties"]["Id"])
        remote=process_observation(original["remote"]["pid"])
        client=process_observation(original["client"]["pid"])
        leader=process_observation(original["leader"]["pid"])
        same_session(original,properties,leader,remote,client)
        raw,_=small_file(self.out/"held-session.stdout",65536)
        need({"bytes":len(raw),"sha256":sha(raw)}==original["ready_raw"],"held session ended or wrote extra output")
        self.check_ssh_files()
    def stop_session(self):
        if self.session_client is None:return
        need(self.session is not None,"unconfirmed held session retained")
        self.check_session("held-session-before-original-close")
        primary=None;end=time.monotonic()+3
        try:
            count=self.session_client.stdin.write(b"finish-owned-ci-session\n")
            need(count==len(b"finish-owned-ci-session\n"),"short held-session close request")
            self.session_client.stdin.flush()
            self.session_client.stdin.close()
            self.session_client.wait(timeout=max(.001,end-time.monotonic()))
            need(self.session_client.returncode==0 and time.monotonic()<=end,"original held session did not close")
            for stream in self.session_streams:stream.flush()
            stdout,_=small_file(self.out/"held-session.stdout",65536)
            stderr,_=small_file(self.out/"held-session.stderr",1<<20)
            lines=stdout.splitlines(keepends=True)
            expected=dict(self.session["ready"]);expected["state"]="CLOSED"
            need(len(lines)==2 and {"bytes":len(lines[0]),"sha256":sha(lines[0])}==self.session["ready_raw"]
                and json.loads(lines[1])==expected and not stderr,"complete original PAM-session close transcript")
            need(not Path("/proc/"+str(self.session["remote"]["pid"])).exists(),
                "original PAM holder process remains")
            need(time.monotonic()<=end,"original held-session complete cleanup deadline")
            self.report["held_pam_session_closed"]={"original_client_pid":self.session_client.pid,
                "original_session_id":self.session["properties"]["Id"],"returncode":0,"cleanup_seconds":3,
                "stdout":{"bytes":len(stdout),"sha256":sha(stdout)},"stderr":{"bytes":0,"sha256":sha(b"")}}
        except BaseException as error:primary=error
        finally:
            for stream in self.session_streams:
                try:stream.close()
                except BaseException as error:
                    if primary is None:primary=error
                    else:primary.add_note("held-session stream close: "+repr(error))
            if self.session_client.returncode is not None:
                for attr in("session_client_pidfd","session_remote_pidfd","session_leader_pidfd"):
                    fd=getattr(self,attr)
                    if fd is not None:
                        try:os.close(fd);setattr(self,attr,None)
                        except BaseException as error:
                            if primary is None:primary=error
                            else:primary.add_note("held-session PIDFD close: "+repr(error))
        if primary is not None:raise primary
    def stop_runtime_directory(self):
        if not self.manager_start_attempted:return
        need(self.report.get("user_manager_stopped")is True,"owned user manager has not stopped")
        runtime=Path(self.manager["runtime"])
        if runtime.exists():
            success([SYSTEMCTL,"--system","--no-ask-password","stop",
                "user-runtime-dir@"+str(self.account["uid"])+".service"],
                self.out,"stop-exact-owned-runtime-dir",60)
        need(not runtime.exists()and not runtime.is_symlink(),"owned runtime directory retained")
        self.report["manager_removed"]=True

    def confirm_session_removed(self):
        if self.session_client is None:return
        need(self.report.get("held_pam_session_closed")is not None,"original held session not closed")
        scope=self.session["properties"]["Scope"]
        r,raw,err=bounded([SYSTEMCTL,"--system","--no-ask-password","show",scope,
            "--property=Id,LoadState,ActiveState,SubState,ControlGroup"],self.out,"held-session-scope-after",20)
        need(r["returncode"]==0 and not err,"original session scope unavailable")
        rows={}
        for line in raw.decode("ascii").splitlines():
            key,sep,value=line.partition("=")
            need(sep and key in("Id","LoadState","ActiveState","SubState","ControlGroup")and key not in rows,
                "closed final session scope")
            rows[key]=value
        need(set(rows)=={"Id","LoadState","ActiveState","SubState","ControlGroup"}
            and rows["Id"]==scope and rows["LoadState"]in("loaded","not-found")
            and rows["ActiveState"]=="inactive"and rows["SubState"]=="dead"
            and rows["ControlGroup"]=="","original PAM scope still active")
        self.report["held_pam_session_removed"]=True
        self.report["held_pam_session_scope_after"]=rows

    def install_account_ssh_config(self,client,authorized,port):
        """Bind bare-ssh consumers to the same exact private fixture route."""
        a=self.check_account();client=Path(client);authorized=Path(authorized)
        need(client==self.home/".hia-private-ssh"and authorized==self.home/".ssh",
            "private account SSH configuration coordinates differ")
        for path in(client,authorized):
            value=path.lstat()
            need(stat.S_ISDIR(value.st_mode)and not stat.S_ISLNK(value.st_mode)
                and stat.S_IMODE(value.st_mode)==0o700
                and(value.st_uid,value.st_gid)==(a.pw_uid,a.pw_gid),"owned private SSH directory differs")
        raw,original=small_file(client/"config",65536)
        need(raw==private_config(a.pw_name,port,client),"original private SSH route differs")
        target=authorized/"config"
        publish(target,raw,0o600,a.pw_uid,a.pw_gid)
        copied,physical=small_file(target,65536)
        need(copied==raw and physical[4:6]==[a.pw_uid,a.pw_gid]
            and stat.S_IMODE(physical[2])==0o600,"bare SSH route publication differs")
        after,identity=small_file(client/"config",65536)
        need(after==raw and identity==original,"original private SSH route changed")
        self.ssh_files[str(client/"config")]={"bytes":len(raw),"sha256":sha(raw),"physical":original}
        self.ssh_files[str(target)]={"bytes":len(copied),"sha256":sha(copied),"physical":physical}
        row={"private_config":str(client/"config"),"account_config":str(target),"bytes":len(raw),
            "sha256":sha(raw),"same_complete_bytes":True,"account_uid":a.pw_uid,"account_gid":a.pw_gid,
            "configuration_scope":"this newly created disposable account only"}
        self.report["bare_ssh_route"]=row
        return row

    def start_ssh(self):
        self.check_manager("manager-before-private-ssh")
        a=self.check_account();admin=self.base/"administrator-ssh";admin.mkdir(mode=0o700)
        client=self.home/".hia-private-ssh";client.mkdir(mode=0o700);os.chown(client,a.pw_uid,a.pw_gid)
        authorized=self.home/".ssh";authorized.mkdir(mode=0o700);os.chown(authorized,a.pw_uid,a.pw_gid)
        success(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-C","hia-ci-host-"+self.token,
            "-f",str(admin/"hostkey")],self.out,"create-fixture-host-key",20)
        success(self.operator_argv(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-C",
            "hia-ci-operator-"+self.token,"-f",str(client/"identity")]),self.out,"create-fixture-client-key",20)
        hostpublic,_=small_file(admin/"hostkey.pub",4096);clientpublic,_=small_file(client/"identity.pub",4096)
        publish(authorized/"authorized_keys",clientpublic,0o600,a.pw_uid,a.pw_gid)
        sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        try:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        finally:sock.close()
        need(port>1023,"private SSH high port")
        publish(client/"known_hosts",known_host(port,hostpublic),0o600,a.pw_uid,a.pw_gid)
        publish(client/"config",private_config(a.pw_name,port,client),0o600,a.pw_uid,a.pw_gid)
        self.install_account_ssh_config(client,authorized,port)
        server=("\n".join(["Port "+str(port),"ListenAddress 127.0.0.1",
            "HostKey "+str(admin/"hostkey"),"PidFile "+str(admin/"sshd.pid"),
            "AuthorizedKeysFile "+str(authorized/"authorized_keys"),"AllowUsers "+a.pw_name,
            "UsePAM yes","StrictModes yes","PermitRootLogin no","PasswordAuthentication no",
            "KbdInteractiveAuthentication no","AuthenticationMethods publickey","PubkeyAuthentication yes",
            "PermitEmptyPasswords no","PermitUserEnvironment no","AllowAgentForwarding no",
            "AllowTcpForwarding no","X11Forwarding no","PermitTunnel no","GatewayPorts no",
            "PrintMotd no","PrintLastLog no","LogLevel VERBOSE"])+"\n").encode()
        publish(admin/"sshd_config",server)
        success(["/usr/sbin/sshd","-t","-f",str(admin/"sshd_config")],self.out,"validate-private-sshd",10)
        stdout=open(self.out/"private-sshd.stdout","xb",buffering=0)
        try:stderr=open(self.out/"private-sshd.stderr","xb",buffering=0)
        except BaseException:stdout.close();raise
        self.ssh_streams=[stdout,stderr]
        self.sshd=subprocess.Popen(["/usr/sbin/sshd","-D","-e","-f",str(admin/"sshd_config")],
            stdin=subprocess.DEVNULL,stdout=stdout,stderr=stderr,close_fds=True,start_new_session=True,
            env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C","LC_ALL":"C"})
        self.sshd_pidfd=os.pidfd_open(self.sshd.pid,0)
        self.sshd_identity={"pid":self.sshd.pid,"start_ticks":start_ticks(proc_bytes("/proc/"+str(self.sshd.pid)+"/stat"),self.sshd.pid)}
        end=time.monotonic()+8
        while not (admin/"sshd.pid").exists():
            need(time.monotonic()<end,"private SSH readiness deadline")
            signal.pidfd_send_signal(self.sshd_pidfd,0,None,0);time.sleep(.02)
        pidraw,_=small_file(admin/"sshd.pid",128)
        need(pidraw==str(self.sshd.pid).encode()+b"\n","private SSH original PID file")
        target="ssh://"+a.pw_name+"@127.0.0.1:"+str(port)
        self.ssh={"target":target,"config":str(client/"config"),"port":port,"user":a.pw_name,
            "pid":dict(self.sshd_identity),"public_host_key_sha256":sha(hostpublic)}
        self.sshdir=client
        # Never retain private key bytes in artifacts. Identity metadata and the
        # public key are sufficient here; Runtime independently captures its key.
        for p in(client/"config",client/"known_hosts",authorized/"authorized_keys"):
            raw,physical=small_file(p,65536);self.ssh_files[str(p)]={"bytes":len(raw),"sha256":sha(raw),"physical":physical}
        self.start_session(client)
        receipt,raw,err=bounded(self.operator_argv(["/usr/bin/ssh","-F",str(client/"config"),target,
            "/usr/bin/env","XDG_RUNTIME_DIR=/run/user/"+str(a.pw_uid),
            "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/"+str(a.pw_uid)+"/bus",
            "/usr/bin/systemctl","--user","--no-ask-password","is-system-running","--wait"]),
            self.out,"original-private-ssh-user-manager",60)
        need(not err and((receipt["returncode"]==0 and raw==b"running\n")
            or(receipt["returncode"]==1 and raw==b"degraded\n")),"actual SSH user manager unavailable")
        self.check_manager("manager-after-private-ssh")
        self.report["private_ssh"]=dict(self.ssh);self.report["private_ssh_user_manager"]=receipt
        return dict(self.ssh)

    def check_ssh_files(self):
        for path,expected in self.ssh_files.items():
            raw,physical=small_file(path,65536)
            need(len(raw)==expected["bytes"]and sha(raw)==expected["sha256"]and physical==expected["physical"],
                "private SSH captured file changed")
    def stop_ssh(self):
        if self.sshd is None:return
        primary=None;end=time.monotonic()+3
        try:
            need(self.sshd_pidfd is not None and self.sshd_identity is not None,"unbound SSH daemon; retained")
            signal.pidfd_send_signal(self.sshd_pidfd,0,None,0)
            need(start_ticks(proc_bytes("/proc/"+str(self.sshd.pid)+"/stat"),self.sshd.pid)
                ==self.sshd_identity["start_ticks"],"SSH daemon identity changed")
            signal.pidfd_send_signal(self.sshd_pidfd,signal.SIGTERM,None,0)
            try:self.sshd.wait(timeout=max(.001,min(2,end-time.monotonic())))
            except subprocess.TimeoutExpired:
                signal.pidfd_send_signal(self.sshd_pidfd,signal.SIGKILL,None,0)
                self.sshd.wait(timeout=max(.001,end-time.monotonic()))
            need(time.monotonic()<=end,"SSH daemon cleanup deadline")
            self.report["private_ssh_removed"]={"pid":self.sshd.pid,"returncode":self.sshd.returncode,
                "original_pidfd":True,"cleanup_seconds":3,"deadline_exceeded":False}
        except BaseException as error:primary=error
        finally:
            for stream in self.ssh_streams:
                try:stream.close()
                except BaseException as error:
                    if primary is None:primary=error
                    else:primary.add_note("private SSH stream close: "+repr(error))
            if self.sshd_pidfd is not None:
                try:os.close(self.sshd_pidfd)
                except BaseException as error:
                    if primary is None:primary=error
                    else:primary.add_note("private SSH pidfd close: "+repr(error))
                self.sshd_pidfd=None
            for name in("stdout","stderr"):
                try:
                    raw,physical=small_file(self.out/("private-sshd."+name),8<<20)
                    self.report["private_ssh_"+name]={"bytes":len(raw),"sha256":sha(raw),"physical":physical}
                except BaseException as error:
                    if primary is None:primary=error
                    else:primary.add_note("private SSH original stream: "+repr(error))
        if primary is not None:raise primary
    def stop_manager(self):
        if not self.manager_start_attempted:return
        need(self.manager is not None,"manager start result unknown; retained without adoption")
        self.check_manager("manager-before-original-stop")
        unit=self.manager["unit"]["Id"]
        success([SYSTEMCTL,"--system","--no-ask-password","stop",unit],self.out,"stop-exact-owned-user-manager",60)
        after=self.show_manager("owned-user-manager-stopped")
        need(after["Id"]==unit and after["ActiveState"]=="inactive"and after["SubState"]=="dead"
            and after["MainPID"]=="0"and after["ControlGroup"]=="","owned user manager stop incomplete")
        self.report["user_manager_stopped"]=True
        if self.manager_pidfd is not None:os.close(self.manager_pidfd);self.manager_pidfd=None
    def finish(self,*,original_processes_closed,gateway_removed):
        """The orchestrator derives both permissions from actual original records."""
        try:
            if self.account is not None:
                need(original_processes_closed is True and gateway_removed is True,
                    "original job or installed authority remains unknown; retain account, SSH and manager")
            need(self.session_client is None or self.session is not None,"unconfirmed held PAM session; retain services")
            self.check_ssh_files()
            if self.account is not None:self.stop_manager()
            self.stop_session()
            self.confirm_session_removed()
            self.stop_ssh()
            if self.account is not None:
                self.stop_runtime_directory()
                self.check_account()
                success(["/usr/sbin/userdel","--remove",self.account["name"]],self.out,"remove-exact-owned-operator",60)
                try:pwd.getpwnam(self.account["name"])
                except KeyError:pass
                else:raise ValueError("owned operator removal unconfirmed")
                self.report["account_removed"]=True
        except BaseException as error:
            self.report["cleanup_errors"].append({"type":type(error).__name__,"message":str(error)})
        finally:
            try:
                after=kernel_policy();self.report["kernel_after"]=after
                need(after==self.report["kernel_before"],"global kernel policy changed")
                self.report["global_policy_unchanged"]=True
            except BaseException as error:self.report["cleanup_errors"].append({"type":type(error).__name__,"message":str(error)})
            # Keep ownership evidence even on failure. No unknown service is killed.
            publish(self.out/"OWNED_ENVIRONMENT.json",wire(self.report))
        return not self.report["cleanup_errors"]
def sys_flags():
    import sys
    return bool(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
def kernel_policy():
    rows={}
    for name,path in(("apparmor_enabled","/sys/module/apparmor/parameters/enabled"),
        ("restricted_userns","/proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
        ("memfd_noexec","/proc/sys/vm/memfd_noexec"),("boot_id","/proc/sys/kernel/random/boot_id")):
        raw=proc_bytes(path,4096);rows[name]={"text":raw.decode("ascii"),"sha256":sha(raw)}
    need(rows["apparmor_enabled"]["text"].strip()in("Y","1")and rows["restricted_userns"]["text"].strip()=="1",
        "original Ubuntu restricted-userns policy required")
    return rows
def ordinary_configuration(account,ssh,controller_state,remote_state):
    need(type(account)is dict and type(account.get("uid"))is int and account["uid"]>0,"ordinary account")
    need(ssh["user"]==account["name"]and ssh["target"]=="ssh://"+account["name"]+"@127.0.0.1:"+str(ssh["port"]),
        "ordinary exact loopback account")
    for value in(controller_state,remote_state,ssh["config"]):
        need(Path(value).is_absolute()and str(Path(value))==os.path.normpath(value),"ordinary absolute path")
    return {"state_dir":controller_state,"hosts":{"ci-original-producers":{
        "ssh_target":ssh["target"],"ssh_config_file":ssh["config"],"remote_state_dir":remote_state,
        "execution_mode":"operator","platform":"linux","allow_execute":True,"allow_pty":False,
        "allow_write":True,"allow_job_network":True,"allow_detached_fallback":False,"privileged_actions":{}}}}
