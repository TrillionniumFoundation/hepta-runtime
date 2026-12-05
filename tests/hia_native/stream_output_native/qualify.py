#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Real SCM_RIGHTS/output controls for the combined HIA stream owner.

The applications, pipes, files and native process are real. Syscall faults are
explicitly strace-injected and remain distinguished from successful executions.
A passed fault control never labels its killed/uncertain native process complete.
"""
import argparse,array,fcntl,hashlib,importlib.util,json,os,re,signal,socket,stat,struct,subprocess,sys,time,traceback
from pathlib import Path

ROOT=Path(__file__).resolve().parents[3]
spec=importlib.util.spec_from_file_location("original_receiver_qualifier",ROOT/"tests/hia_native/stream_handoff_native/qualify.py")
R=importlib.util.module_from_spec(spec);spec.loader.exec_module(R)
H=R.H
APP=r"""import os,sys,threading
start=int(sys.argv[1]);done=int(sys.argv[2]);hold=sys.argv[5]=="hold"
if os.read(start,1)!=b"G":raise SystemExit(91)
def emit(fd,path):
 data=open(path,"rb").read()
 at=0
 while at<len(data):
  n=os.write(fd,data[at:at+8191])
  if n<=0:raise RuntimeError("application made no output progress")
  at+=n
 os.close(fd)
threads=[threading.Thread(target=emit,args=(1,sys.argv[3]))]
if sys.argv[4]!="-":threads.append(threading.Thread(target=emit,args=(2,sys.argv[4])))
for t in threads:t.start()
for t in threads:t.join()
os.write(done,b"E")
if hold and os.read(start,1)!=b"X":raise SystemExit(92)
os.close(done);os.close(start)
"""

def write_record(path,value):
    R.record(path,value)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def wait_for(predicate,seconds=10):
    stop=time.monotonic()+seconds
    while time.monotonic()<stop:
        value=predicate()
        if value:return value
        time.sleep(.01)
    raise TimeoutError("original bounded observer did not see the required state")

class NativeChild:
    """Fixture-owned native PID plus its strace supervisor; no arbitrary PID API."""
    def __init__(self,pid,wrapper,expected):
        self.pid=pid;self.wrapper=wrapper;self.expected=expected;self.returncode=None
    def poll(self):
        code=self.wrapper.poll()
        if code is not None:self.returncode=code
        return code
    def _signal(self,number):
        if self.poll() is None:
            assert H.identity(self.pid)==self.expected
            os.kill(self.pid,number)
    def terminate(self):self._signal(signal.SIGTERM)
    def kill(self):self._signal(signal.SIGKILL)
    def wait(self,timeout=None):
        self.returncode=self.wrapper.wait(timeout=timeout)
        return self.returncode

class Fixture(R.Fixture):
    def __init__(self,output,name,executable,stderr=True,histories=False,hold=False,trace=False,inject=None):
        self.root=output/name;self.root.mkdir(mode=0o700)
        self.job=self.root/"job";self.sockets=self.root/"s"
        self.job.mkdir(mode=0o700);self.sockets.mkdir(mode=0o700)
        assert len(str(self.sockets).encode())<=94,"fixture requires the original Unix pathname domain"
        self.exe=executable;self.receivers=[];self.logs=[];self.extra=[];self.wrappers=[]
        self.trace=trace;self.inject=inject;self.hold=hold
        self.out_data=bytes((i*13+7)%256 for i in range(196731))
        self.err_data=bytes((i*17+11)%256 for i in range(131113)) if stderr else b""
        (self.root/"app.stdout.input").write_bytes(self.out_data)
        (self.root/"app.stderr.input").write_bytes(self.err_data)
        start_r,start_w=os.pipe2(os.O_CLOEXEC)
        done_r,done_w=os.pipe2(os.O_CLOEXEC)
        self.extra += [start_w,done_r]
        self.start=start_w;self.done=done_r
        self.app=subprocess.Popen([sys.executable,"-I","-S","-B","-c",APP,str(start_r),str(done_w),
                                   str(self.root/"app.stdout.input"),
                                   str(self.root/"app.stderr.input") if stderr else "-",
                                   "hold" if hold else "exit"],
                                  stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE if stderr else subprocess.DEVNULL,
                                  pass_fds=(start_r,done_w),close_fds=True)
        os.close(start_r);os.close(done_w)
        self.app_identity=H.identity(self.app.pid)
        self.descriptors={"stdin_writer":self.app.stdin.fileno(),"stdout_reader":self.app.stdout.fileno()}
        if stderr:self.descriptors["stderr_reader"]=self.app.stderr.fileno()
        self.prefixes={"stdout":b"","stderr":b""}
        if histories:
            for role,data in (("stdout_history",b"prior stdout\\n"),("stderr_history",b"prior stderr\\n")):
                path=self.root/role;path.write_bytes(data);path.chmod(0o600)
                fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC)
                self.extra.append(fd);self.descriptors[role]=fd
                self.prefixes[role.split("_",1)[0]]=data
        self.session="stream-"+digest(name.encode())
        self.request={"schema":"native-stream-handoff-v1","session_id":self.session,
                      "application_identities":[self.app_identity],"socket_root":str(self.sockets),
                      "created_unix_ms":int(time.time()*1000)}
        write_record(self.job/"request.json",self.request)
        self.observations={"case":name,"app_identity":self.app_identity,"session":self.session,
                           "actual_scm_rights":True,"injected_receiver_state":False,
                           "syscall_fault_injection":inject,
                           "expected_streams":{k:{"bytes":len(v),"sha256":digest(v)} for k,v in
                            (("stdout",self.prefixes["stdout"]+self.out_data),
                             ("stderr",self.prefixes["stderr"]+self.err_data))}}

    def launch(self,ready=True):
        job=os.open(self.job,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
        endpoints=os.open(self.sockets,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
        out=(self.root/"receiver.stdout").open("xb");err=(self.root/"receiver.stderr").open("xb")
        self.logs += [out,err]
        command=[sys.executable,"-I","-S","-B","-c",R.LAUNCH,str(self.exe),str(job),str(endpoints)]
        if self.trace:
            command=["/usr/bin/strace","-qq","-f","-yy","-o",str(self.root/"native.trace"),
                     "-e","trace=fsync,openat,close,renameat2,read,write,ppoll,exit_group"] + (
                     ["-e","inject="+self.inject] if self.inject else []) + ["--"]+command
        try:
            wrapper=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=out,stderr=err,
                                     pass_fds=(job,endpoints),close_fds=True)
            wrapper_identity=H.identity(wrapper.pid)
            self.wrappers.append((wrapper,wrapper_identity))
        finally:
            os.close(job);os.close(endpoints)
        wrapper.stdin.write(b"HIHHOQ01");wrapper.stdin.close()
        path=self.job/"handoff_native_ready.json"
        def observed():
            if wrapper.poll() is not None:
                raise AssertionError(("native startup failed",wrapper.returncode,(self.root/"receiver.stdout").read_bytes().hex(),
                                      (self.root/"receiver.stderr").read_text(errors="replace")))
            return path.exists()
        wait_for(observed)
        value=json.loads(path.read_text())
        expected=H.identity(value["receiver_identity"]["pid"])
        assert expected==value["receiver_identity"],value
        self.receiver=NativeChild(expected["pid"],wrapper,expected)
        self.receivers.append((self.receiver,expected))
        self.observations["receiver_identities"]=[expected]
        self.observations["ready"]=value
        self.observations["launch"]={"argv":command,"wrapper_identity":wrapper_identity,"native_identity":expected}
        return self.receiver

    def control(self,value):
        with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as conn:
            conn.settimeout(8);conn.connect(str(self.sockets/"control.sock"))
            actual=struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            assert actual[0]==self.receiver.pid and actual[1]==os.getuid()
            conn.sendall(json.dumps(value,separators=(",",":")).encode())
            return json.loads(conn.recv(128*1024))

    def release(self):
        assert os.write(self.start,b"G")==1

    def finish_hold(self):
        assert os.write(self.start,b"X")==1

    def archived(self):
        rows={}
        for name,data in (("stdout",self.prefixes["stdout"]+self.out_data),
                          ("stderr",self.prefixes["stderr"]+self.err_data)):
            p=self.job/(name+".log")
            if not data and name=="stderr" and "stderr_reader" not in self.descriptors:
                assert not p.exists() or p.read_bytes()==b""
                rows[name]={"bytes":0,"sha256":digest(b"")}
                continue
            raw=p.read_bytes();assert raw==data,(name,len(raw),len(data))
            rows[name]={"bytes":len(raw),"sha256":digest(raw),"inode":p.stat().st_ino,"device":p.stat().st_dev}
        self.observations["actual_archives"]=rows
        return rows

    def close(self):
        write_record(self.root/"OBSERVED.json",self.observations)
        errors=[]
        for child,expected in reversed(self.receivers):
            try:R.Fixture.stop(child,expected)
            except BaseException:errors.append(traceback.format_exc())
        for wrapper,expected in reversed(self.wrappers):
            try:
                if wrapper.poll() is None:
                    assert H.identity(wrapper.pid)==expected
                    wrapper.terminate()
                    try:wrapper.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        assert H.identity(wrapper.pid)==expected;wrapper.kill();wrapper.wait(timeout=3)
                assert not (Path("/proc")/str(wrapper.pid)).exists()
            except BaseException:errors.append(traceback.format_exc())
        try:R.Fixture.stop(self.app,self.app_identity)
        except BaseException:errors.append(traceback.format_exc())
        for stream in (self.app.stdin,self.app.stdout,self.app.stderr):
            if stream is not None:stream.close()
        for fd in self.extra:
            try:os.close(fd)
            except OSError:pass
        for stream in self.logs:stream.close()
        self.observations["cleanup"]={"app_exit":self.app.returncode,
            "receiver_exits":[child.returncode for child,_ in self.receivers],
            "owned_processes_absent":not errors,"errors":errors}
        if self.trace and (self.root/"native.trace").exists():
            b=(self.root/"native.trace").read_bytes()
            self.observations["trace"]={"bytes":len(b),"sha256":digest(b)}
        write_record(self.root/"OBSERVED.json",self.observations)
        if errors:raise AssertionError(errors)

def fsync_rows(f):
    text=(f.root/"native.trace").read_text(errors="strict")
    rows=[]
    for line in text.splitlines():
        m=re.search(r"fsync\((\d+)<([^>]+)>\)(.*)$",line)
        if m:rows.append({"ordinal":len(rows)+1,"fd":int(m.group(1)),"path":m.group(2),"result":m.group(3).strip(),"line":line})
    return rows

def ordinary(f,hold=False):
    f.launch();f.accepted(f.raw());f.release()
    if hold:
        wait_for(lambda: all(f.status().get(name) is True for name in ("stdout_eof","stderr_eof")))
        state=f.status()
        assert state["output_complete"] is False and state["all_applications_alive"] is True and state["owner_accepted"] is True,state
        f.observations["eof_while_app_alive"]=state
        held=f.held(("stdout_reader","stderr_reader"))
        assert all(not rows for rows in held.values()),held
        value=f.control({"op":"write","request_id":"output_fd_reuse_0001","data_base64":"YWJjZGVmZ2hp"})
        assert value["state"]=="confirmed" and value["bytes_written"]==9,value
        f.observations["write_after_output_eof"]=value
        closed=f.control({"op":"close"})
        assert closed["state"]=="input_closed",closed
        f.observations["close_after_output_eof"]=closed
        f.finish_hold()
    assert f.app.wait(timeout=10)==0
    f.receiver.wait(timeout=10)
    assert f.receiver.returncode==0,("native complete exit",f.receiver.returncode)
    assert not (f.sockets/"handoff.sock").exists() and not (f.sockets/"control.sock").exists(),"terminal socket cleanup missing"
    f.archived()
    raw=(f.job/"final.json").read_bytes();state=json.loads(raw)
    assert state["output_complete"] is True and state["stdout_eof"] is True and state["stderr_eof"] is True,state
    assert state["application_status"]==[{"identity":f.app_identity,"alive":False}],state
    assert state["stdout_available"]==len(f.prefixes["stdout"]+f.out_data)
    assert state["stderr_available"]==len(f.prefixes["stderr"]+f.err_data)
    assert state["stdin_closed"] is hold
    f.observations.update(final=state,final_sha256=digest(raw),native_outcome="COMPLETE",output_complete=True)
    if hold:
        lines=(f.root/"native.trace").read_text().splitlines()
        reused=[]
        for role in ("stdout_reader","stderr_reader"):
            row=f.observations["accepted_fd_custody"][role][0]
            marker="read("+str(row["fd"])+"<pipe:["+str(row["inode"])+"]>"
            eof=[i for i,line in enumerate(lines) if marker in line and ', "", ' in line and re.search(r"=\s+0$",line)]
            assert eof,("no actual pipe EOF in trace",role,row)
            pattern=re.compile(r"openat\(.+\)\s+=\s+"+str(row["fd"])+r"<([^>]+)>")
            for line in lines[eof[-1]+1:]:
                if pattern.search(line):
                    reused.append({"role":role,"released_fd":row["fd"],"released_pipe_inode":row["inode"],"later_open":line})
                    break
        assert reused,"the control did not actually reuse any released output fd number"
        f.observations["actual_fd_number_reuse"]=reused
    if f.trace:
        lines=(f.root/"native.trace").read_text().splitlines()
        owned=f.observations["accepted_fd_custody"]
        pipes=[str(owned[role][0]["inode"]) for role in ("stdout_reader","stderr_reader")]
        polls=[line for line in lines if "ppoll([" in line and "], 4, " in line
               and all("pipe:["+inode+"]" in line for inode in pipes)
               and "revents=" in line and re.search(r"\)\s+=\s+[1-4]\b",line)]
        assert polls,"no actual four-FD native poll returned output readiness"
        f.observations["actual_four_fd_poll_output_ready"]=polls[:3]
        rows=fsync_rows(f);f.observations["fsync_order"]=rows
        logs=[row["ordinal"] for row in rows if row["path"].endswith(("/stdout.log","/stderr.log"))]
        final=[row["ordinal"] for row in rows if row["path"].endswith("/.output-final.new")]
        assert len(logs)==2 and len(final)==1 and max(logs)<final[0],rows
        return rows

def conflicting_final(f):
    f.launch();f.accepted(f.raw())
    p=f.job/"final.json";old=b'{"foreign_final":true,"output_complete":false}\n'
    with p.open("xb") as stream:stream.write(old);stream.flush();os.fsync(stream.fileno())
    before=p.stat()
    f.release();assert f.app.wait(timeout=10)==0
    wait_for(lambda:any("renameat2(" in line and "final.json" in line and "EEXIST" in line for line in
                        (f.root/"native.trace").read_text().splitlines()))
    assert p.read_bytes()==old and p.stat().st_ino==before.st_ino and p.stat().st_dev==before.st_dev
    state=f.status();assert state["output_complete"] is False and "capture_error" in state,state
    f.archived()
    f.observations.update(final_conflict_preserved={"bytes":len(old),"sha256":digest(old),"inode":before.st_ino,"device":before.st_dev},
                          after_failure_status=state,native_outcome="UNCERTAIN_RETAINED",output_complete=False)

def foreign_socket(f):
    f.launch();f.accepted(f.raw())
    original=f.sockets/"handoff.sock";retained=f.sockets/"original-handoff.sock"
    original.rename(retained)
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as foreign:
        foreign.bind(str(original));os.chmod(original,0o600)
        expected=original.stat()
        f.release();assert f.app.wait(timeout=10)==0
        assert f.receiver.wait(timeout=10)==2
        diagnostic=(f.root/"receiver.stdout").read_bytes()
        assert len(diagnostic)==32 and diagnostic[:8]==b"HIHHOR01"
        assert struct.unpack("<4Q",diagnostic)[1:]==(2,70,0),diagnostic.hex()
        current=original.stat()
        assert (current.st_dev,current.st_ino)==(expected.st_dev,expected.st_ino)
        assert stat.S_ISSOCK(current.st_mode)
        assert retained.exists() and (f.sockets/"control.sock").exists()
        f.archived()
        final=json.loads((f.job/"final.json").read_text())
        assert final["output_complete"] is True,final
        f.observations.update(native_outcome="TERMINAL_CLEANUP_REFUSED_FOREIGN_INODE",
            output_complete=True,native_complete=False,final=final,
            preserved_foreign_socket={"device":current.st_dev,"inode":current.st_ino},
            native_diagnostic_hex=diagnostic.hex())

def fifo_archive(f):
    f.launch()
    path=f.job/"stdout.log"
    os.mkfifo(path,0o600)
    before=path.stat()
    f.accepted(f.raw())
    def guarded():
        return [line for line in (f.root/"native.trace").read_text().splitlines()
                if "openat(" in line and '"stdout.log"' in line and "O_NONBLOCK" in line and "= -1 ENXIO" in line]
    events=wait_for(guarded)
    started=time.monotonic()
    state=f.status()
    elapsed=time.monotonic()-started
    assert elapsed<5 and "error" in state and "output_complete" not in state,(elapsed,state)
    assert f.receiver.poll() is None and H.identity(f.receiver.pid)==f.receivers[-1][1]
    current=path.stat()
    assert (current.st_dev,current.st_ino,current.st_mode)==(before.st_dev,before.st_ino,before.st_mode)
    assert stat.S_ISFIFO(current.st_mode)
    held=f.held(("stdin_writer","stdout_reader","stderr_reader"))
    assert all(len(rows)==1 for rows in held.values()),held
    f.observations.update(native_outcome="UNCERTAIN_RETAINED_NONREGULAR_ARCHIVE",output_complete=False,
        fifo_open_guard=events,control_response=state,control_response_seconds=elapsed,
        fifo_preserved={"device":current.st_dev,"inode":current.st_ino,"mode":current.st_mode},
        retained_application_pipes=held,no_fixture_fifo_reader_opened=True)

def final_readback_fifo(f,ordinal):
    f.launch();f.accepted(f.raw());f.release()
    assert f.app.wait(timeout=10)==0
    final=f.job/"final.json"
    wait_for(final.is_file)
    before=final.stat();original=final.read_bytes()
    saved=f.job/"retained-final-before-fifo.json"
    final.rename(saved)
    os.mkfifo(final,0o600)
    fifo=final.lstat()
    started=time.monotonic()
    def refused():
        value=f.control({"op":"status"})
        return value if isinstance(value,dict) and value.get("capture_error") else None
    state=wait_for(refused,seconds=5)
    elapsed=time.monotonic()-started
    assert elapsed<5 and state["output_complete"] is False,state
    assert H.identity(f.receiver.pid)==f.receivers[-1][1]
    assert final.lstat().st_ino==fifo.st_ino and final.lstat().st_dev==fifo.st_dev
    assert stat.S_ISFIFO(final.lstat().st_mode)
    after=saved.stat()
    assert (after.st_dev,after.st_ino,after.st_size)==(before.st_dev,before.st_ino,before.st_size)
    assert saved.read_bytes()==original
    f.archived()
    text=(f.root/"native.trace").read_text()
    opened=[line for line in text.splitlines() if "openat(" in line and '"final.json"' in line
            and "O_RDONLY" in line and "O_NONBLOCK" in line]
    assert opened,"native final readback did not perform a nonblocking open"
    rows=fsync_rows(f)
    assert len(rows)>=ordinal and "DELAYED" in rows[ordinal-1]["result"],rows
    assert rows[ordinal-1]["path"]==str(f.job),rows[ordinal-1]
    f.observations.update(native_outcome="UNCERTAIN_RETAINED_FINAL_NAME_REPLACED_BY_FIFO",
        output_complete=False,after_failure_status=state,control_elapsed=elapsed,
        final_fifo={"device":fifo.st_dev,"inode":fifo.st_ino,"mode":fifo.st_mode},
        retained_final={"device":after.st_dev,"inode":after.st_ino,"bytes":len(original),"sha256":digest(original)},
        actual_nonblocking_final_open=opened,fsync_order=rows,
        no_fixture_fifo_writer_opened=True)

def injected(f,kind,ordinal):
    f.launch();f.accepted(f.raw());f.release()
    assert f.app.wait(timeout=10)==0
    def fired():
        return [line for line in (f.root/"native.trace").read_text().splitlines() if "(INJECTED)" in line or "SIGKILL" in line]
    lines=wait_for(fired)
    f.observations["injection_observed"]=lines
    if kind.startswith("kill"):
        f.receiver.wait(timeout=10)
        assert f.receiver.returncode!=0 and not (Path("/proc")/str(f.receiver.pid)).exists()
        assert any("SIGKILL" in s for s in lines),lines
        if kind=="kill_before_archive_sync":assert not (f.job/"final.json").exists()
        f.observations.update(native_outcome="KILLED_UNKNOWN_PUBLICATION",output_complete=False,
                              native_exit=f.receiver.returncode,final_exists=(f.job/"final.json").exists())
    else:
        assert any("= -1 EIO" in s and "(INJECTED)" in s for s in lines),lines
        state=wait_for(lambda: (v if "capture_error" in v else None) if isinstance(v:=f.status(),dict) else None)
        assert state["output_complete"] is False,state
        if kind!="directory_sync":assert not (f.job/"final.json").exists()
        f.observations.update(native_outcome="UNCERTAIN_RETAINED",output_complete=False,
                              after_failure_status=state,final_exists=(f.job/"final.json").exists())
    f.archived()
    rows=fsync_rows(f);f.observations["fsync_order"]=rows
    if kind in ("archive_sync","kill_before_archive_sync"):
        assert rows[ordinal-1]["path"].endswith("/stdout.log"),rows
    elif kind=="final_sync":
        assert rows[ordinal-1]["path"].endswith("/.output-final.new"),rows

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    p.add_argument("--case",action="append")
    args=p.parse_args();args.output.mkdir(mode=0o700)
    rows=[];baseline=None
    definitions=[("dual_stream",True,False,False,True),
                 ("history_prefix",True,True,False,False),
                 ("stdout_only",False,False,False,False),
                 ("stderr_history_only",False,True,False,False),
                 ("eof_fd_reuse",True,False,True,True),
                 ("existing_final",True,False,False,True),
                 ("foreign_socket",True,False,False,True),
                 ("fifo_archive",True,False,False,True)]
    for name,stderr,histories,hold,tracing in definitions:
        if args.case and name not in args.case and name!="dual_stream":continue
        f=Fixture(args.output,name,args.binary,stderr,histories,hold,tracing)
        row={"case":name,"scope":"actual_native_combined_stream_owner"}
        try:
            value=conflicting_final(f) if name=="existing_final" else foreign_socket(f) if name=="foreign_socket" else fifo_archive(f) if name=="fifo_archive" else ordinary(f,hold)
            if name=="dual_stream":baseline=value
            row.update(result="passed",native_outcome=f.observations.get("native_outcome"))
        except BaseException:
            row.update(result="failed",traceback=traceback.format_exc());f.observations["failure"]=row
        finally:
            try:f.close()
            except BaseException:row.update(result="failed",cleanup_error=traceback.format_exc())
        rows.append(row);print(json.dumps(row),flush=True)
    if baseline:
        archive=next(r["ordinal"] for r in baseline if r["path"].endswith("/stdout.log"))
        final=next(r["ordinal"] for r in baseline if r["path"].endswith("/.output-final.new"))
        directory=next(r["ordinal"] for r in baseline if r["ordinal"]>final and r["path"].endswith("/job"))
        fault_cases=[("archive_sync",archive,"error=EIO"),("final_sync",final,"error=EIO"),
                     ("directory_sync",directory,"error=EIO"),
                     ("kill_before_archive_sync",archive,"signal=SIGKILL"),
                     ("kill_after_final_rename",directory,"signal=SIGKILL"),
                     ("final_readback_fifo",directory,"delay_exit=600ms")]
        for name,ordinal,action in fault_cases:
            if args.case and name not in args.case:continue
            f=Fixture(args.output,name,args.binary,trace=True,inject="fsync:"+action+":when="+str(ordinal))
            row={"case":name,"scope":"actual_native_syscall_fault_injection","fault_ordinal_from_baseline":ordinal}
            try:
                (final_readback_fifo(f,ordinal) if name=="final_readback_fifo" else injected(f,name,ordinal))
                row.update(result="passed",native_outcome=f.observations["native_outcome"])
            except BaseException:
                row.update(result="failed",traceback=traceback.format_exc());f.observations["failure"]=row
            finally:
                try:f.close()
                except BaseException:row.update(result="failed",cleanup_error=traceback.format_exc())
            rows.append(row);print(json.dumps(row),flush=True)
    else:
        rows.append({"case":"fault_controls","result":"blocked","reason":"successful baseline fsync ordering unavailable"})
    result={"schema":"hepta.runtime.stream-output-native.qualification.v1",
            "result":"passed" if all(r["result"]=="passed" for r in rows) else "failed",
            "elf_sha256":R.sha(args.binary),"qualifier_sha256":R.sha(Path(__file__)),
            "original_receiver_qualifier_sha256":R.sha(ROOT/"tests/hia_native/stream_handoff_native/qualify.py"),
            "original_handoff_helper_sha256":R.sha(ROOT/"deploy/stream_handoff.py"),
            "actual_scm_rights":True,"injected_receiver_workspace":False,"whole_public_runtime_qualified":False,
            "faulted_native_outcomes_never_promoted_to_complete":True,"cases":rows}
    write_record(args.output/"RESULT.json",result);print(json.dumps(result,sort_keys=True))
    raise SystemExit(0 if result["result"]=="passed" else 1)
if __name__=="__main__":main()
