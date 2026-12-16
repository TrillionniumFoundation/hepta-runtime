#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Fixed original archive relay via existing aliases; no routing/auth changes."""
import hashlib,json,os,pwd,select,shlex,signal,stat,subprocess,sys,time,traceback
KEY="wsp-python312-full-archive-mac-relay-20261215-5177-v1"
SIZE=31012386
SHA="cd332a11067f6b347839bc5f88a350b0bc00437a1e1db7629d66e03a7d4fba56"
TASK_HOME="/Users/qianqi"
ROOT=TASK_HOME+"/wsp_python312_mac_archive_relay_20261215_5177_v1"
PROBE_ROOT=TASK_HOME+"/wsp_python312_mac_existing_ssh_aliases_20261215_5177_v1"
PROBE_SHA="844e4f8121e96db0a31898e8025f3722cd6b8e50a17db9602cb710ee7ae4ca3d"
SSH="/usr/bin/ssh"
OPTIONS=["-T","-o","BatchMode=yes","-o","ConnectTimeout=10","-o","ConnectionAttempts=1","-o","LogLevel=ERROR"]
SOURCE=globals().get("__sealed_source__",b"")
STATE={"schema":"wsp.exact_public_archive_mac_relay.v1","key":KEY,"root":ROOT,"status":"STARTING",
 "source_connect_attempts":0,"destination_connect_attempts":0,"bytes_received_from_source":0,
 "bytes_forwarded":0,"receiver_publication":"UNCONFIRMED","scientific_calls":0,
 "route_or_credential_changes":0,"retry_count":0}
PROCS=[]
SENDER="import hashlib,json,os,resource,signal,stat,sys,time,traceback\nPATH=\"/home/qian-qi/wsp_python312_full_archive_acquire_20261215_5177_v1/cpython-3.12.16+20261211-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz\"\nSIZE=31012386\nSHA=\"cd332a11067f6b347839bc5f88a350b0bc00437a1e1db7629d66e03a7d4fba56\"\nIMAGE=\"/home/qian-qi/.local/share/uv/python/cpython-3.13.12-linux-x86_64-gnu/bin/python3.13\"\nIMAGE_SHA=\"2f0d1c19c42c46668594cf96d6daab014349ddf9bce5f8bbcb153041805f5bfb\"\ndef need(x,m):\n    if not x: raise RuntimeError(m)\ndef deadline(sig,frame): raise TimeoutError(\"sender160s\")\ndef meta(s): return [str(s.st_dev),str(s.st_ino),s.st_size,str(s.st_mtime_ns),str(s.st_ctime_ns),s.st_mode]\ndef hashfd(fd):\n    before=os.fstat(fd);os.lseek(fd,0,0);h=hashlib.sha256();n=0\n    while True:\n        b=os.read(fd,1<<20)\n        if not b: break\n        n+=len(b);need(n<=SIZE,\"source overrun\");h.update(b)\n    need(meta(before)==meta(os.fstat(fd)),\"source unstable\")\n    return n,h.hexdigest(),meta(before)\nstate={\"role\":\"PINNED_ARCHIVE_SENDER\",\"bytes_streamed\":0,\"scientific_calls\":0}\nfd=None\ntry:\n    need(sys.flags.isolated and sys.dont_write_bytecode,\"-I -B\")\n    need(sys.version_info[:3]==(3,13,12) and os.path.realpath(sys.executable)==IMAGE,\"sender control image path\")\n    with open(IMAGE,\"rb\") as f:\n        need(os.fstat(f.fileno()).st_size==29294624,\"sender image size\")\n        h=hashlib.sha256()\n        for b in iter(lambda:f.read(1<<20),b\"\"):h.update(b)\n        need(h.hexdigest()==IMAGE_SHA,\"sender image SHA\")\n    resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))\n    resource.setrlimit(resource.RLIMIT_CPU,(20,21))\n    signal.signal(signal.SIGALRM,deadline);signal.alarm(160)\n    fd=os.open(PATH,os.O_RDONLY|os.O_NOFOLLOW);need(stat.S_ISREG(os.fstat(fd).st_mode),\"source regular\")\n    before=hashfd(fd);need(before[:2]==(SIZE,SHA),\"source pin\")\n    state[\"before\"]={\"bytes\":before[0],\"sha256\":before[1],\"metadata\":before[2]}\n    os.lseek(fd,0,0);h=hashlib.sha256();n=0\n    while True:\n        b=os.read(fd,1<<20)\n        if not b: break\n        n+=len(b);need(n<=SIZE,\"stream overrun\");h.update(b)\n        view=memoryview(b)\n        while view:\n            k=os.write(1,view);need(k>0,\"stdout short write\");view=view[k:]\n        state[\"bytes_streamed\"]=n\n    need(n==SIZE and h.hexdigest()==SHA,\"stream pin\")\n    after=hashfd(fd);need(after==before,\"source changed\")\n    state[\"status\"]=\"SOURCE_COMPLETE_UNCHANGED\";state[\"after\"]=state[\"before\"]\n    os.write(2,(json.dumps(state,sort_keys=True)+\"\\n\").encode());code=0\nexcept BaseException as e:\n    state[\"status\"]=\"SOURCE_READ_FAILED\";state[\"error_type\"]=type(e).__name__\n    os.write(2,(json.dumps(state,sort_keys=True)+\"\\n\").encode());code=1\nfinally:\n    signal.alarm(0)\n    if fd is not None:os.close(fd)\nsys.exit(code)\n"
RECEIVER="import hashlib,json,os,resource,signal,stat,sys,time,traceback\nTASK_HOME=\"/home/qian-qi\"\nTASK=TASK_HOME+\"/wsp_python312_full_archive_ssh_receive_20261215_5177_v1\"\nTARGET=\"wsp_python312_full_archive_transport_20261215_5177_v1.tar.gz\"\nKEY=\"wsp-python312-full-archive-mac-relay-20261215-5177-v1\"\nSIZE=31012386\nSHA=\"cd332a11067f6b347839bc5f88a350b0bc00437a1e1db7629d66e03a7d4fba56\"\nMIB=1<<20\nP=R=F=None\nstate={\"schema\":\"wsp.original_archive_ssh_receive.v1\",\"key\":KEY,\"task_root\":TASK,\"target\":TASK_HOME+\"/\"+TARGET,\n       \"status\":\"STARTING\",\"received_bytes\":0,\"publication_attempted\":False,\"published\":False,\"scientific_calls\":0}\ndef need(x,m):\n    if not x:raise RuntimeError(m)\ndef deadline(sig,frame):raise TimeoutError(\"receiver160s\")\ndef meta(s):return [str(s.st_dev),str(s.st_ino),s.st_size,str(s.st_mtime_ns),str(s.st_ctime_ns),s.st_mode]\ndef realdir(path):\n    fd=os.open(\"/\",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)\n    try:\n        for part in filter(None,path.split(\"/\")):\n            n=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd);os.close(fd);fd=n\n        return fd\n    except BaseException:os.close(fd);raise\ndef save(name,obj):\n    raw=(json.dumps(obj,sort_keys=True,indent=2)+\"\\n\").encode()\n    need(len(raw)<=65536,\"receipt cap\")\n    fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=R)\n    try:\n        with os.fdopen(fd,\"wb\",closefd=False) as f:f.write(raw);f.flush();os.fsync(fd)\n    finally:os.close(fd)\n    os.fsync(R)\n    return {\"bytes\":len(raw),\"sha256\":hashlib.sha256(raw).hexdigest()}\ndef absent():\n    try:os.stat(TARGET,dir_fd=P,follow_symlinks=False)\n    except FileNotFoundError:return True\n    return False\ndef digest(fd):\n    b=os.fstat(fd);os.lseek(fd,0,0);h=hashlib.sha256();n=0\n    while True:\n        block=os.read(fd,MIB)\n        if not block:break\n        n+=len(block);need(n<=SIZE,\"hash overrun\");h.update(block)\n    need(meta(b)==meta(os.fstat(fd)) and n==SIZE and h.hexdigest()==SHA,\"whole archive pin\")\n    return {\"bytes\":n,\"sha256\":h.hexdigest(),\"metadata\":meta(b)}\ntry:\n    need(sys.flags.isolated and sys.dont_write_bytecode and sys.version_info[:3]==(3,14,4),\"receiver control version\")\n    os.umask(0o077)\n    resource.setrlimit(resource.RLIMIT_AS,(512*MIB,512*MIB))\n    resource.setrlimit(resource.RLIMIT_CPU,(20,21))\n    resource.setrlimit(resource.RLIMIT_FSIZE,(32*MIB,32*MIB))\n    signal.signal(signal.SIGALRM,deadline);signal.alarm(160)\n    P=realdir(TASK_HOME);parent_identity=meta(os.fstat(P))[:2]\n    fs=os.fstatvfs(P);need(fs.f_bavail*fs.f_frsize>=640*MIB+SIZE+8*MIB,\"receiver disk admission\")\n    need(absent(),\"target already exists; never overwrite\")\n    os.mkdir(os.path.basename(TASK),0o700,dir_fd=P);os.fsync(P)\n    R=os.open(os.path.basename(TASK),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=P)\n    save(\"STARTED.json\",state)\n    F=os.open(\"ORIGINAL.partial.tar.gz\",os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=R)\n    print(json.dumps({\"role\":\"PINNED_ARCHIVE_RECEIVER\",\"status\":\"READY\",\"key\":KEY,\"bytes\":SIZE,\"sha256\":SHA}),flush=True)\n    h=hashlib.sha256();n=0\n    while True:\n        block=sys.stdin.buffer.read(min(MIB,SIZE-n+1))\n        if not block:break\n        n+=len(block);need(n<=SIZE,\"input overrun\");h.update(block)\n        view=memoryview(block)\n        while view:\n            k=os.write(F,view);need(k>0,\"short write\");view=view[k:]\n        state[\"received_bytes\"]=n\n    os.fsync(F)\n    need(n==SIZE and h.hexdigest()==SHA,\"received bytes/SHA\")\n    state[\"staged_archive\"]=digest(F)\n    need(absent(),\"target appeared\")\n    current=realdir(TASK_HOME)\n    try:need(meta(os.fstat(current))[:2]==parent_identity,\"parent replaced\")\n    finally:os.close(current)\n    state[\"publication_attempted\"]=True;save(\"PRE_PUBLICATION.json\",state)\n    os.link(\"ORIGINAL.partial.tar.gz\",TARGET,src_dir_fd=R,dst_dir_fd=P,follow_symlinks=False)\n    state[\"published\"]=True;os.fsync(P)\n    fd=os.open(TARGET,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=P)\n    try:state[\"target_after\"]=digest(fd)\n    finally:os.close(fd)\n    state[\"status\"]=\"EXACT_ORIGINAL_ARCHIVE_PUBLISHED\"\n    result=save(\"RESULTS.json\",state)\n    complete={\"status\":state[\"status\"],\"result\":result,\"target\":state[\"target\"],\"bytes\":SIZE,\"sha256\":SHA,\"scientific_calls\":0}\n    save(\"COMPLETE.json\",complete);print(json.dumps(complete,sort_keys=True),flush=True);code=0\nexcept BaseException as e:\n    state[\"status\"]=\"FAILED_OR_PARTIAL_TRANSFER\";state[\"error_type\"]=type(e).__name__\n    try:\n        if R is not None:save(\"FAILURE.json\",state)\n    except BaseException:pass\n    print(json.dumps(state,sort_keys=True),flush=True);code=1\nfinally:\n    signal.alarm(0)\n    for fd in (F,R,P):\n        if fd is not None:\n            try:os.close(fd)\n            except OSError:pass\nsys.exit(code)\n"
CAPTURES={}
def need(x,m):
    if not x:raise RuntimeError(m)
def save(name,obj):
    raw=obj if isinstance(obj,bytes) else (json.dumps(obj,sort_keys=True,indent=2)+"\n").encode()
    need(len(raw)<=512*1024 and "/" not in name,"receipt cap/name")
    fd=os.open(os.path.join(ROOT,name),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb",closefd=False) as f:f.write(raw);f.flush();os.fsync(fd)
    finally:os.close(fd)
    d=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(d)
    finally:os.close(d)
    return {"path":os.path.join(ROOT,name),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def pin_tool(expected):
    st=os.stat(SSH,follow_symlinks=False)
    need(stat.S_ISREG(st.st_mode) and st.st_size==expected["bytes"]<=16*(1<<20),"ssh tool type/size")
    h=hashlib.sha256()
    with open(SSH,"rb") as f:
        for b in iter(lambda:f.read(1<<20),b""):h.update(b)
    need(h.hexdigest()==expected["sha256"],"ssh tool changed")
def small(argv,label):
    p=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True);PROCS.append(p)
    fds={p.stdout.fileno():("stdout",p.stdout),p.stderr.fileno():("stderr",p.stderr)}
    out={"stdout":bytearray(),"stderr":bytearray()};end=time.monotonic()+10
    try:
        while fds:
            need(time.monotonic()<end,"local config deadline")
            ready,_,_=select.select(list(fds),[],[],.1)
            for fd in ready:
                tag,f=fds[fd];b=os.read(fd,65536)
                if not b:f.close();del fds[fd]
                else:out[tag].extend(b);need(len(out[tag])<=262144,"local config cap")
        need(p.wait(timeout=2)==0,"local config nonzero")
        return bytes(out["stdout"])
    finally:
        if p.poll() is None:os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=3)
        for f in (p.stdout,p.stderr):
            if not f.closed:f.close()
        for k,v in out.items():save(label+"."+k,bytes(v))
def remote_argv(alias,python,source):
    return [SSH,*OPTIONS,alias,shlex.join([python,"-I","-B","-u","-c",source])]

def timeout(sig,frame):raise TimeoutError("Mac relay210s acceptance deadline")
def main():
    need(sys.flags.isolated and sys.dont_write_bytecode,"-I -B")
    need(pwd.getpwuid(os.geteuid()).pw_dir==TASK_HOME,"actual Mac account home changed")
    signal.signal(signal.SIGALRM,timeout);signal.alarm(210)
    fd=os.open(PROBE_ROOT+"/RESULTS.json",os.O_RDONLY|os.O_NOFOLLOW)
    try:
        need(os.fstat(fd).st_size==4066,"probe size");raw=os.read(fd,4067)
    finally:os.close(fd)
    need(hashlib.sha256(raw).hexdigest()==PROBE_SHA,"probe SHA mismatch")
    probe=json.loads(raw)
    need(probe["status"]=="EXISTING_SSH_CONFIGURATION_OBSERVED" and set(probe["aliases"])=={"desktop-ts","rog-ts"},"probe status/aliases")
    os.umask(0o077);os.mkdir(ROOT,0o700)
    save("RELAY_ORIGINAL_ARCHIVE.py",SOURCE);save("PROBE.original.json",raw)
    pin_tool(probe["ssh_tool"])
    for alias in ("desktop-ts","rog-ts"):
        observed=small([SSH,"-G",*OPTIONS,alias],"RECHECK_"+alias)
        need(hashlib.sha256(observed).hexdigest()==probe["aliases"][alias]["complete_config_sha256"],"effective alias config changed")
    STATE["probe_sha256"]=PROBE_SHA;STATE["ssh_tool"]=probe["ssh_tool"]
    save("STARTED.json",STATE)
    recv_args=remote_argv("rog-ts","/usr/bin/python3",RECEIVER)
    send_args=remote_argv("desktop-ts","/home/qian-qi/.local/share/uv/python/cpython-3.13.12-linux-x86_64-gnu/bin/python",SENDER)
    save("EXACT_ARGV.json",{"receiver":recv_args,"sender":send_args})
    STATE["destination_connect_attempts"]=1
    receiver=subprocess.Popen(recv_args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True);PROCS.append(receiver)
    CAPTURES.update(receiver_stdout=bytearray(),receiver_stderr=bytearray(),sender_stderr=bytearray())
    ready_fds={receiver.stdout.fileno():("receiver_stdout",receiver.stdout),receiver.stderr.fileno():("receiver_stderr",receiver.stderr)}
    until=time.monotonic()+30
    while b"\n" not in CAPTURES["receiver_stdout"]:
        need(time.monotonic()<until and receiver.poll() is None,"receiver readiness failure/deadline")
        rs,_,_=select.select(list(ready_fds),[],[],.1)
        for fd in rs:
            name,f=ready_fds[fd];b=os.read(fd,65536)
            if not b:f.close();del ready_fds[fd]
            else:CAPTURES[name].extend(b);need(len(CAPTURES[name])<=65536,"readiness output cap")
    ready=json.loads(bytes(CAPTURES["receiver_stdout"]).split(b"\n",1)[0])
    need(ready=={"role":"PINNED_ARCHIVE_RECEIVER","status":"READY","key":KEY,"bytes":SIZE,"sha256":SHA},"receiver READY mismatch")
    STATE["receiver_ready"]=ready;save("RECEIVER_READY.json",ready)
    STATE["source_connect_attempts"]=1
    sender=subprocess.Popen(send_args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True);PROCS.append(sender)
    save("LAUNCHED.json",{"source_pid":sender.pid,"destination_pid":receiver.pid,"key":KEY,"same_owner_only":True})
    fds=dict(ready_fds);fds[sender.stdout.fileno()]=("data",sender.stdout);fds[sender.stderr.fileno()]=("sender_stderr",sender.stderr)
    pending=bytearray();sender_eof=False;input_closed=False;end=time.monotonic()+170
    incoming_hash=hashlib.sha256();forward_hash=hashlib.sha256()
    os.set_blocking(receiver.stdin.fileno(),False)
    while fds or pending:
        need(time.monotonic()<end,"relay deadline")
        readers=[fd for fd,(tag,_) in fds.items() if tag!="data" or len(pending)<(1<<20)]
        writers=[receiver.stdin.fileno()] if pending and not input_closed else []
        rs,ws,_=select.select(readers,writers,[],.1)
        for fd in rs:
            tag,f=fds[fd];b=os.read(fd,65536)
            if not b:
                f.close();del fds[fd]
                if tag=="data":sender_eof=True
                continue
            if tag=="data":
                STATE["bytes_received_from_source"]+=len(b);need(STATE["bytes_received_from_source"]<=SIZE,"source overrun")
                incoming_hash.update(b);pending.extend(b);need(len(pending)<=((1<<20)+65536),"relay memory cap")
            else:
                CAPTURES[tag].extend(b);need(len(CAPTURES[tag])<=65536,"diagnostic output cap")
        for fd in ws:
            n=os.write(fd,pending);need(n>0,"pipe write")
            forward_hash.update(pending[:n]);del pending[:n];STATE["bytes_forwarded"]+=n
        if sender_eof and not pending and not input_closed:
            receiver.stdin.close();input_closed=True
        if receiver.poll() is not None and receiver.returncode!=0:raise RuntimeError("receiver nonzero")
    need(input_closed and STATE["bytes_forwarded"]==SIZE,"short forwarded archive")
    sc=sender.wait(timeout=3);rc=receiver.wait(timeout=3)
    STATE["source_exit"]=sc;STATE["destination_exit"]=rc
    STATE["client_received_sha256"]=incoming_hash.hexdigest();STATE["client_forwarded_sha256"]=forward_hash.hexdigest()
    for k,v in CAPTURES.items():save(k+".txt",bytes(v))
    need(sc==0 and rc==0,"endpoint nonzero")
    need(incoming_hash.hexdigest()==SHA and forward_hash.hexdigest()==SHA,"Mac whole stream hash")
    send_result=json.loads(bytes(CAPTURES["sender_stderr"]))
    lines=bytes(CAPTURES["receiver_stdout"]).splitlines();need(len(lines)==2,"receiver protocol cardinality")
    recv_result=json.loads(lines[-1])
    need(send_result["status"]=="SOURCE_COMPLETE_UNCHANGED" and send_result["bytes_streamed"]==SIZE,"source completion")
    need(send_result["before"]["sha256"]==SHA and send_result["after"]==send_result["before"],"source final pin")
    need(recv_result["status"]=="EXACT_ORIGINAL_ARCHIVE_PUBLISHED" and recv_result["bytes"]==SIZE and recv_result["sha256"]==SHA,"destination completion")
    STATE["source_result"]=send_result;STATE["destination_result"]=recv_result
    STATE["receiver_publication"]="CONFIRMED_EXACT";STATE["status"]="EXACT_ARCHIVE_TRANSFER_COMPLETE"
    result=save("RESULTS.json",STATE);save("COMPLETE.json",{"status":STATE["status"],"result":result,"bytes":SIZE,"sha256":SHA,"scientific_calls":0})
    print(json.dumps({"status":STATE["status"],"result":result,"destination":recv_result},sort_keys=True),flush=True)

code=1
try:main();code=0
except BaseException as e:
    STATE["status"]="FAILED_OR_UNKNOWN_COPY";STATE["error_type"]=type(e).__name__
    STATE["reason"]=str(e) if isinstance(e,RuntimeError) else None
    STATE["frames"]=[{"line":f.lineno,"function":f.name} for f in traceback.extract_tb(e.__traceback__)[-10:]]
    try:
        if os.path.isdir(ROOT):
            for name,value in CAPTURES.items():save(name+".partial.txt",bytes(value))
            save("FAILURE.json",STATE)
    except BaseException as err:STATE["failure_receipt_error"]=type(err).__name__
    print(json.dumps(STATE,sort_keys=True),flush=True)
finally:
    signal.alarm(0);cleanup=[]
    for p in PROCS:
        killed=False
        if p.poll() is None:
            try:os.killpg(p.pid,signal.SIGKILL);killed=True
            except ProcessLookupError:pass
        reaped=False
        try:p.wait(timeout=3);reaped=True
        except subprocess.TimeoutExpired:code=1
        for f in (p.stdin,p.stdout,p.stderr):
            if f is not None and not f.closed:
                try:f.close()
                except OSError:pass
        cleanup.append({"local_pid":p.pid,"local_process_reaped":reaped,"returncode":p.returncode,
                        "own_local_process_group_killed":killed})
    try:
        if os.path.isdir(ROOT):save("LOCAL_CLEANUP.json",{"processes":cleanup,
          "not_a_claim_of_remote_process_quiescence":True,"all_scientific_calls":0})
    except BaseException:code=1
sys.exit(code)
