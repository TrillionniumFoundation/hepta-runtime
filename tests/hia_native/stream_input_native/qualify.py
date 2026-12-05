#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Real owned-pipe input controls for the fresh private combined HIA executable."""
from pathlib import Path
import argparse,base64,hashlib,importlib.util,json,os,signal,socket,stat,subprocess,sys,time,traceback
def pin(path):
    raw=path.read_bytes()
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def record(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")
APP=r'''
import hashlib,os,pathlib,sys,time
mode,path=sys.argv[1],pathlib.Path(sys.argv[2])
fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
os.write(1,b"READY\n");os.write(2,b"ERR\n")
if mode=="noread":
 time.sleep(120)
else:
 while True:
  data=os.read(0,4096)
  if not data:break
  os.write(fd,data);os.fsync(fd)
  if mode=="close-reader":
   os.close(0);path.with_suffix(".flag").write_text("reader-closed");time.sleep(120);break
 if mode!="close-reader":
  path.with_suffix(".flag").write_text("eof")
  os.write(1,b"DONE "+str(path.stat().st_size).encode()+b" "+hashlib.sha256(path.read_bytes()).hexdigest().encode()+b"\n")
  if mode=="wait-eof":
   for _ in range(20):
    os.write(1,b"POSTCLOSE-OUT\n");os.write(2,b"POSTCLOSE-ERR\n");time.sleep(.1)
   time.sleep(120)
os.close(fd)
'''
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source",type=Path,required=True);p.add_argument("--binary",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True);p.add_argument("--case",action="append")
    p.add_argument("--trace-helper",type=Path)
    p.add_argument("--inject")
    p.add_argument("--fault-kind",choices=("intent_sync","final_sync","kill_before_write"))
    a=p.parse_args()
    if a.fault_kind and (not a.trace_helper or not a.inject):
        raise ValueError("Fault controls require explicit original strace fixture and injection")
    original=a.source/"tests/hia_native/stream_handoff_native/qualify.py"
    spec=importlib.util.spec_from_file_location("original_handoff_fixture",original)
    F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F)
    # Real exec begins with SIG_DFL. Native code must establish its own SIGPIPE handling.
    F.LAUNCH=F.LAUNCH.replace("import os,sys","import os,sys,signal\nsignal.signal(signal.SIGPIPE,signal.SIG_DFL)")
    T=None
    trace_raw=None
    if a.trace_helper:
        from types import ModuleType
        trace_raw=a.trace_helper.read_bytes()
        T=ModuleType("output_native_trace_fixture");T.__file__=str(a.trace_helper)
        exec(compile(trace_raw,str(a.trace_helper),"exec"),T.__dict__)
        T.R.LAUNCH=T.R.LAUNCH.replace("import os,sys","import os,sys,signal\nsignal.signal(signal.SIGPIPE,signal.SIG_DFL)")
    class Fixture(F.Fixture):
        def __init__(self,name,mode="store"):
            self.root=a.output/name;self.root.mkdir(mode=0o700)
            self.job=self.root/"job";self.job.mkdir(mode=0o700)
            self.sockets=self.root/"s";self.sockets.mkdir(mode=0o700)
            self.exe=a.binary;self.receivers=[];self.logs=[];self.extra=[]
            self.trace=bool(T);self.inject=a.inject;self.wrappers=[]
            self.data=self.root/"consumed.bin"
            self.app=subprocess.Popen([sys.executable,"-I","-S","-B","-u","-c",APP,mode,str(self.data)],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,close_fds=True)
            self.app_identity=F.H.identity(self.app.pid)
            self.descriptors={"stdin_writer":self.app.stdin.fileno(),"stdout_reader":self.app.stdout.fileno(),"stderr_reader":self.app.stderr.fileno()}
            self.session="stream-"+hashlib.sha256(name.encode()).hexdigest()
            self.request={"schema":"native-stream-handoff-v1","session_id":self.session,
                "application_identities":[self.app_identity],"socket_root":str(self.sockets),"created_unix_ms":int(time.time()*1000)}
            F.record(self.job/"request.json",self.request)
            self.observations={"case":name,"app_identity":self.app_identity,"session":self.session,
                "fixture_mode":mode,"launcher_sigpipe":"SIG_DFL","native_calls":[]}
        def launch(self,ready=True):
            if T:return T.Fixture.launch(self,ready)
            return F.Fixture.launch(self,ready)
        def close(self):
            if not T:
                return F.Fixture.close(self)
            self.observations["fault_injection"]=a.inject
            T.Fixture.close(self)
            for wrapper,expected in self.wrappers:
                assert wrapper.poll() is not None and not (Path("/proc")/str(wrapper.pid)).exists()
            self.observations["fsync_order"]=T.fsync_rows(self)
            self.observations["trace"]=pin(self.root/"native.trace")
            F.record(self.root/"OBSERVED.json",self.observations)
        def adopt(self):
            self.launch();self.accepted(self.transfer())
            self.stdin_identity=self.observations["receipt"]["descriptors"][0]["identity"]
            for f in (self.app.stdin,self.app.stdout,self.app.stderr):f.close()
        def rpc(self,q):
            with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as conn:
                conn.settimeout(10);conn.connect(str(self.sockets/"control.sock"))
                conn.sendall(json.dumps(q).encode());raw=conn.recv(128*1024)
            value=json.loads(raw)
            self.observations["native_calls"].append({"op":q["op"],"request_id":q.get("request_id"),"response":value})
            return value
        def write(self,data,ident="fixture-write-0001",encoded=None):
            return self.rpc({"op":"write","request_id":ident,"data_base64":base64.b64encode(data).decode() if encoded is None else encoded})
        def consumed(self):return self.data.read_bytes() if self.data.exists() else b""
        def sigpipe(self):
            value=next(x for x in (Path("/proc")/str(self.receiver.pid)/"status").read_text().splitlines() if x.startswith("SigIgn:"))
            return bool(int(value.split()[1],16)&(1<<(signal.SIGPIPE-1)))
    def good(f,data):
        f.adopt();assert not f.sigpipe(),"launcher must not inherit Python SIG_IGN"
        first=f.write(data);assert first["state"]=="confirmed" and first["bytes_written"]==len(data) and first["reused"] is False,first
        F.until(lambda:f.consumed()==data)
        before=(f.job/"input_receipts.jsonl").read_bytes();again=f.write(data)
        assert again["state"]=="confirmed" and again["reused"] is True,again
        assert (f.job/"input_receipts.jsonl").read_bytes()==before and f.consumed()==data
        assert f.sigpipe(),"native fixed SIGPIPE action was not established"
        different=(data[:-1]+bytes([(data[-1]+1)%256])) if data else b"!"
        wrong=f.write(different);assert "different bytes" in wrong["error"],wrong
        assert f.consumed()==data
        records=[json.loads(x) for x in before.splitlines()]
        assert [x["state"] for x in records]==["intent","confirmed"]
        assert all("data_base64" not in x and "data" not in x for x in records)
        closed=f.rpc({"op":"close"});assert closed["state"]=="input_closed",closed
        f.app.wait(timeout=5)
        final=F.until(lambda:json.loads((f.job/"final.json").read_text()) if (f.job/"final.json").exists() else None)
        assert final["output_complete"] is True and final["stdin_closed"] is True and final["stdout_eof"] is True and final["stderr_eof"] is True,final
        assert final["application_status"][0]["alive"] is False
        f.observations["final"]=final
        f.observations["consumed"]=pin(f.data)
        assert f.receiver.wait(timeout=5)==0
        assert not (f.sockets/"handoff.sock").exists() and not (f.sockets/"control.sock").exists()
    def grammar(f):
        f.adopt()
        rows=[]
        for index,encoded in enumerate(["","YQ==","Zh==","AAAA","AAAA=","YQ","YQ===","====","_w==","YQ==\n","YQ==AA","é","YQ==\u0000"]):
            try:expected=base64.b64decode(encoded,validate=True);accept=True
            except (ValueError,TypeError):expected=b"";accept=False
            before=f.consumed();reply=f.write(b"",f"base64-case-{index:04d}",encoded)
            if accept:
                assert reply["state"]=="confirmed" and reply["length"]==len(expected),reply
                F.until(lambda:f.consumed()==before+expected)
            else:
                assert "error" in reply,reply
                assert f.consumed()==before
            rows.append({"encoded":encoded,"original_python_accepts":accept,"native_reply":reply})
        for ident in ["x"*7,"x"*129,"bad id!!","bad\nline"]:
            before=(f.job/"input_receipts.jsonl").read_bytes();reply=f.write(b"x",ident)
            assert "error" in reply and (f.job/"input_receipts.jsonl").read_bytes()==before
        for ident in ["x"*8,"x"*128]:
            reply=f.write(b"x",ident);assert reply["state"]=="confirmed",reply
        before=(f.job/"input_receipts.jsonl").read_bytes();reply=f.write(b"x"*65537,"oversize-0001")
        assert "error" in reply and (f.job/"input_receipts.jsonl").read_bytes()==before
        f.observations["grammar"]=rows
    def seeded(f,state):
        data=b"must-not-replay";row={"request_id":"seeded-input-0001","sha256":hashlib.sha256(data).hexdigest(),"length":len(data),"state":state}
        if state!="intent":row["bytes_written"]=len(data) if state=="confirmed" else 3
        path=f.job/"input_receipts.jsonl";path.write_text(json.dumps(row,sort_keys=True)+"\n");path.chmod(0o600);before=path.read_bytes()
        f.adopt();reply=f.write(data,row["request_id"])
        assert reply["reused"] is True and reply["state"]==state,reply
        assert path.read_bytes()==before;time.sleep(.05);assert f.consumed()==b""
        f.observations["seeded_journal_fixture"]=row
    def journal_bad(f,kind):
        path=f.job/"input_receipts.jsonl"
        if kind=="symlink":
            target=f.root/"preserved";target.write_bytes(b"KEEP\n");before=pin(target);inode=target.stat().st_ino
            path.symlink_to(target)
        else:path.write_bytes(b'{"request_id":"unfinished"')
        f.adopt();reply=f.write(b"must-not-write");assert "error" in reply,reply
        time.sleep(.05);assert f.consumed()==b""
        if kind=="symlink":assert pin(target)==before and target.stat().st_ino==inode
    def epipe(f):
        f.adopt();first=f.write(b"x","close-reader-0001");assert first["state"]=="confirmed",first
        F.until(lambda:f.data.with_suffix(".flag").exists())
        reply=f.write(b"closed reader","epipe-write-0001")
        assert reply["state"]=="partial_or_uncertain" and reply["bytes_written"]==0,reply
        assert f.receiver.poll() is None and f.sigpipe()
        before=(f.job/"input_receipts.jsonl").read_bytes();again=f.write(b"closed reader","epipe-write-0001")
        assert again["reused"] is True and again["state"]=="partial_or_uncertain"
        assert (f.job/"input_receipts.jsonl").read_bytes()==before and f.consumed()==b"x"
    def partial(f):
        import fcntl
        fd=f.app.stdin.fileno()
        before=fcntl.fcntl(fd,fcntl.F_GETPIPE_SZ)
        changed=fcntl.fcntl(fd,fcntl.F_SETPIPE_SZ,4096)
        after=fcntl.fcntl(fd,fcntl.F_GETPIPE_SZ)
        assert changed==after==4096
        f.observations["fixture_pipe_capacity"]={"before":before,"after":after,"only_fixture_empty_pipe_changed":True}
        f.adopt();data=bytes(range(256))*256;t=time.monotonic();reply=f.write(data);elapsed=time.monotonic()-t
        assert reply["state"]=="partial_or_uncertain" and 0<reply["bytes_written"]<65536,reply
        assert 4.5<=elapsed<7,elapsed
        before=(f.job/"input_receipts.jsonl").read_bytes();again=f.write(data)
        assert again["reused"] is True and again["bytes_written"]==reply["bytes_written"]
        assert (f.job/"input_receipts.jsonl").read_bytes()==before
        f.observations["write_elapsed_seconds"]=elapsed
    def close_recovery(f):
        f.adopt();conflict=f.job/".handoff-state.new";conflict.mkdir(mode=0o700)
        first=f.rpc({"op":"close"});assert "error" in first,first
        F.until(lambda:f.data.with_suffix(".flag").exists())
        rows=[r for r in f.fd_table() if all(r[k]==f.stdin_identity[k] for k in ("device","inode","access"))]
        assert rows==[],rows
        old=json.loads((f.job/"state.json").read_text());assert old["stdin_closed"] is False
        status=f.status();assert status["stdin_closed"] is True,status
        conflict.rmdir();again=f.rpc({"op":"close"});assert again["state"]=="input_closed",again
        persisted=json.loads((f.job/"state.json").read_text());assert persisted["stdin_closed"] is True,persisted
        third=f.rpc({"op":"close"});assert third["state"]=="input_closed",third
        assert "error" in f.write(b"closed writer")
        F.until(lambda:b"POSTCLOSE-OUT" in (f.job/"stdout.log").read_bytes())
        F.until(lambda:b"POSTCLOSE-ERR" in (f.job/"stderr.log").read_bytes())
        f.observations["closed_recovery"]={"first":first,"again":again,"third":third,"persisted":persisted,"closed_pipe_custody":rows}
    def changed_receipt(f):
        f.adopt();path=f.job/"handoff_receipt.json"
        raw=path.read_bytes().replace(b'"same_pipe_objects":true',b'"same_pipe_objects":null');path.write_bytes(raw)
        reply=f.write(b"must-not-write");assert "error" in reply
        time.sleep(.05);assert f.consumed()==b"" and not (f.job/"input_receipts.jsonl").exists()
    def injected_journal(f):
        f.adopt();data=b"5\n";reply=None;error=None
        try:reply=f.write(data)
        except (OSError,ValueError) as exc:error=type(exc).__name__+": "+str(exc)
        if a.fault_kind=="kill_before_write":
            assert error is not None and reply is None,(reply,error)
            assert f.receiver.wait(timeout=5)!=0
            assert not (Path("/proc")/str(f.receiver.pid)).exists()
            trace=(f.root/"native.trace").read_text()
            assert "SIGKILL" in trace
            import re
            needle=r"write\(\d+<pipe:\["+str(f.stdin_identity["inode"])+r"\]>"
            assert not re.search(needle,trace),"native pipe write occurred before the selected kill"
            assert f.consumed()==b""
            receipts=[json.loads(x) for x in (f.job/"input_receipts.jsonl").read_bytes().splitlines()]
            assert [x["state"] for x in receipts]==["intent"],receipts
            f.observations.update(native_outcome="KILLED_AFTER_INTENT_FILE_FSYNC_BEFORE_PIPE_WRITE",
                                  pipe_write_observed=False,control_response_error=error)
        else:
            assert error is None and "error" in reply,(reply,error)
            expected=b"" if a.fault_kind=="intent_sync" else data
            F.until(lambda:f.consumed()==expected)
            before=(f.job/"input_receipts.jsonl").read_bytes()
            again=f.write(data);assert "error" in again,again
            assert (f.job/"input_receipts.jsonl").read_bytes()==before and f.consumed()==expected
            rows=T.fsync_rows(f)
            failed=[row for row in rows if "EIO" in row["result"] and "INJECTED" in row["result"]]
            assert len(failed)==1 and failed[0]["path"].endswith("/input_receipts.jsonl"),failed
            f.observations.update(native_outcome="JOURNAL_UNCERTAIN_NO_REPLAY",injected_fsync=failed[0],
                                  consumed=pin(f.data),first=reply,repeated_same_id=again)
        assert not (f.job/"final.json").exists()
    cases=[("exact-idempotent",lambda f:good(f,b"5\n"),"store"),
           ("max-64k",lambda f:good(f,bytes(range(256))*256),"store"),
           ("empty",lambda f:good(f,b""),"store"),("original-grammar",grammar,"store"),
           ("prior-intent",lambda f:seeded(f,"intent"),"store"),
           ("prior-confirmed",lambda f:seeded(f,"confirmed"),"store"),
           ("prior-partial",lambda f:seeded(f,"partial_or_uncertain"),"store"),
           ("journal-truncated",lambda f:journal_bad(f,"truncated"),"store"),
           ("journal-symlink",lambda f:journal_bad(f,"symlink"),"store"),
           ("real-epipe",epipe,"close-reader"),("real-five-second-partial",partial,"noread"),
           ("close-persist-recovery",close_recovery,"wait-eof"),("changed-receipt-write",changed_receipt,"store")]
    if a.fault_kind:cases=[("injected-"+a.fault_kind,injected_journal,"store")]
    a.output.mkdir(mode=0o700);rows=[]
    if trace_raw is not None:(a.output/"TRACE_FIXTURE_SOURCE.py").write_bytes(trace_raw)
    for name,run,mode in cases:
        if a.case and name not in a.case:continue
        f=Fixture(name,mode)
        try:run(f);row={"case":name,"result":"passed"}
        except BaseException:row={"case":name,"result":"failed","traceback":traceback.format_exc()};f.observations["failure"]=row
        finally:
            try:f.close()
            except BaseException:row={"case":name,"result":"failed","cleanup_error":traceback.format_exc()}
        rows.append(row);print(json.dumps(row),flush=True)
    report={"schema":"hepta.runtime.stream-input-native.actual-qualification.v1","binary":pin(a.binary),
        "test":pin(Path(__file__)),"original_fixture":pin(original),"cases":rows,
        "result":"passed" if all(r["result"]=="passed" for r in rows) else "failed",
        "actual_owned_pipes":True,"native_sigpipe_handling_from_sig_dfl":True,
        "seeded_journal_controls_labelled":True,"fsync_fault_controls_included":bool(a.fault_kind),
        "syscall_fault_injection":a.inject,"trace_fixture":({"bytes":len(trace_raw),"sha256":hashlib.sha256(trace_raw).hexdigest()} if trace_raw is not None else None),
        "whole_runtime_replaced":False,"public_activation":False}
    record(a.output/"RESULT.json",report);raise SystemExit(0 if report["result"]=="passed" else 1)
if __name__=="__main__":main()
