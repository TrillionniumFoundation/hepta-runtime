"""Bounded one-shot stdio and pinned read-only SSH; no automatic retries."""
import os
from pathlib import Path
import selectors,shlex,signal,subprocess,time
from live_read_protocol import decode,pin,require,wire
class RPCError(RuntimeError):
    def __init__(self,response):
        super().__init__("original MCP request refused");self.response=response
def save(path,raw):
    with Path(path).open("xb") as out:
        require(out.write(raw)==len(raw),"complete evidence write required")
        out.flush();os.fsync(out.fileno())
class Session:
    def __init__(self,command,*,cwd,environment,output,deadline,initialize=True,role="runtime"):
        require(role in ("runtime","readonly-ssh","source-fixture"),"closed transport role")
        self.output=Path(output);self.output.mkdir(mode=0o700,exist_ok=False)
        self.deadline,self.counter=deadline,0
        self.child=self.selector=None;self.logs={};self.streams={}
        self.counts={k:0 for k in ("stdin","stdout","stderr")};self.eof={"stdout":False,"stderr":False}
        self.pending=bytearray();self.closed=self.write_failed=False
        self.input_limit=2<<20 if role=="readonly-ssh" else (1<<19)+4096
        self.frame_limit=24<<20 if role=="readonly-ssh" else 4<<20
        self.receipt={"schema":"hepta.native-read.live-stdio-session.v1","command":command,"cwd":cwd,
          "started_monotonic":time.monotonic(),"automatic_retry":False,"role":role,
          "runtime_process_started":False,"process_started":False,"child_reaped":False,
          "echild_confirmed":False,"cleanup_errors":[],"environment_sha256":pin(wire(environment))["sha256"],
          "environment_names":sorted(environment),"request_frame_bytes":self.input_limit,"response_frame_bytes":self.frame_limit}
        save(self.output/"REQUEST.json",wire(self.receipt,True))
        try:
            for name in self.counts:self.logs[name]=(self.output/(name+".bin")).open("xb",buffering=0)
            require(time.monotonic()<deadline,"MCP admission deadline")
            self.child=subprocess.Popen(command,cwd=cwd,env=environment,stdin=subprocess.PIPE,
              stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0,close_fds=True,start_new_session=True)
            self.receipt.update(runtime_process_started=role=="runtime",process_started=True,pid=self.child.pid)
            self.selector=selectors.DefaultSelector()
            for name in self.counts:
                stream=getattr(self.child,name);self.streams[name]=stream;os.set_blocking(stream.fileno(),False)
                if name!="stdin":self.selector.register(stream,selectors.EVENT_READ,name)
            if initialize:
                self.initialized=self.rpc("initialize",{"protocolVersion":"2025-03-26","capabilities":{},
                    "clientInfo":{"name":"hepta-native-read-live","version":"1"}})
                self.notify("notifications/initialized",{})
        except BaseException as primary:
            self.close(primary);raise
    def _log(self,name,raw):
        self.counts[name]+=len(raw);offset=0
        while offset<len(raw):
            count=self.logs[name].write(raw[offset:])
            require(type(count) is int and count>0,"complete raw stream write")
            offset+=count
        require(self.counts[name]<={"stdin":8<<20,"stdout":32<<20,"stderr":1<<20}[name],"complete raw stream limit exceeded")
    def _pump(self,deadline,writing=None):
        remaining=deadline-time.monotonic()
        if remaining<=0:raise TimeoutError("original stdio observation deadline")
        for key,_ in self.selector.select(min(remaining,0.05)):
            name=key.data
            if name=="stdin":
                if writing is None:continue
                try:count=os.write(key.fd,writing[0][writing[1]:writing[1]+65536])
                except (BlockingIOError,InterruptedError):continue
                require(count>0,"original request stalled")
                self._log("stdin",writing[0][writing[1]:writing[1]+count]);writing[1]+=count
            else:
                try:raw=os.read(key.fd,65536)
                except (BlockingIOError,InterruptedError):continue
                if raw:
                    self._log(name,raw)
                    if name=="stdout":
                        self.pending.extend(raw);require(len(self.pending)<=self.frame_limit,"original response frame limit")
                else:
                    self.eof[name]=True;self.selector.unregister(key.fileobj)
    def _send(self,message,deadline):
        require(not self.closed and not self.write_failed,"original write stream fenced")
        raw=wire(message,True);require(len(raw)<=self.input_limit,"bounded original request required")
        pending=[raw,0];stream=self.streams["stdin"]
        self.selector.register(stream,selectors.EVENT_WRITE,"stdin")
        try:
            while pending[1]<len(raw):self._pump(deadline,writing=pending)
            require(time.monotonic()<deadline,"request delivery after original deadline")
        except BaseException as primary:
            self.write_failed=True
            for name,action in (("unregister",lambda:self.selector.unregister(stream)),("close",stream.close)):
                try:action()
                except BaseException as error:primary.add_note("original write "+name+": "+repr(error))
            raise
        else:self.selector.unregister(stream)
    def _message(self,deadline):
        while True:
            require(time.monotonic()<deadline,"original response deadline")
            if b"\n" in self.pending:
                raw,_,tail=self.pending.partition(b"\n");self.pending=bytearray(tail)
                require(bool(raw),"empty original JSON frame")
                return decode(bytes(raw))
            require(not self.eof["stdout"],"stdout closed before original response")
            self._pump(deadline)
    def notify(self,method,params):
        self._send({"jsonrpc":"2.0","method":method,"params":params},min(self.deadline,time.monotonic()+20))
    def rpc(self,method,params):
        deadline=min(self.deadline,time.monotonic()+20);self.counter+=1
        request={"jsonrpc":"2.0","id":self.counter,"method":method,"params":params};stem="rpc-%03d"%self.counter
        save(self.output/(stem+".request.json"),wire(request,True))
        record={"started_monotonic":time.monotonic(),"deadline_monotonic":deadline,"completed":False,"automatic_retry":False}
        primary=None
        try:
            self._send(request,deadline)
            for _ in range(128):
                response=self._message(deadline)
                require(type(response) is dict and response.get("jsonrpc")=="2.0","original protocol differs")
                if "id" not in response:continue
                require(response["id"]==request["id"],"another request cannot complete this RPC")
                save(self.output/(stem+".response.json"),wire(response,True))
                record.update(completed=True,finished_monotonic=time.monotonic())
                require(record["finished_monotonic"]<deadline,"original response arrived late")
                if "error" in response:raise RPCError(response)
                require("result" in response,"MCP result missing")
                return response["result"]
            raise ValueError("notification bound exceeded")
        except BaseException as error:
            primary=error;record["failure"]={"type":type(error).__name__,"message":str(error)};raise
        finally:
            try:save(self.output/(stem+".receipt.json"),wire(record,True))
            except BaseException as error:
                if primary is None:raise
                primary.add_note("MCP original receipt: "+repr(error))

    def close(self,primary=None):
        if self.closed:return
        self.closed=True;errors=self.receipt["cleanup_errors"];deadline=time.monotonic()+3
        self.receipt.update(cleanup_started_monotonic=deadline-3,cleanup_deadline_monotonic=deadline)
        try:
            if self.child is not None:
                try:
                    if self.child.stdin is not None and not self.child.stdin.closed:self.child.stdin.close()
                except BaseException as error:errors.append("stdin close: "+repr(error))
                failed_reads=set();failed_logs=set();killed=False
                for name in ("stdout","stderr"):
                    try:
                        stream=getattr(self.child,name);self.streams[name]=stream
                        os.set_blocking(stream.fileno(),False)
                    except BaseException as error:
                        failed_reads.add(name);errors.append("cleanup reader setup: "+repr(error))
                while time.monotonic()<deadline:
                    exited=False
                    try:
                        found=os.waitid(os.P_PID,self.child.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)
                        exited=found is not None
                        if exited:require(found.si_pid==self.child.pid,"another original child observed")
                    except ChildProcessError as error:
                        errors.append("original owner unavailable: "+repr(error));break
                    except InterruptedError:continue
                    except BaseException as error:errors.append("original wait: "+repr(error))
                    for name in ("stdout","stderr"):
                        if self.eof[name] or name in failed_reads:continue
                        try:
                            raw=os.read(self.streams[name].fileno(),65536)
                            if not raw:self.eof[name]=True
                            elif name not in failed_logs:
                                try:self._log(name,raw)
                                except BaseException as error:
                                    errors.append("cleanup raw stream: "+repr(error));failed_logs.add(name)
                        except (BlockingIOError,InterruptedError):pass
                        except BaseException as error:
                            errors.append("cleanup read: "+repr(error));failed_reads.add(name)
                    if exited and (all(self.eof.values()) or killed):
                        try:
                            pid,status=os.waitpid(self.child.pid,os.WNOHANG)
                            require(pid==self.child.pid,"original child reap identity differs")
                            self.child.returncode=os.waitstatus_to_exitcode(status)
                            self.receipt.update(child_reaped=True,returncode=self.child.returncode)
                            try:os.waitpid(self.child.pid,os.WNOHANG)
                            except ChildProcessError:self.receipt["echild_confirmed"]=True
                            break
                        except InterruptedError:continue
                    if not killed and time.monotonic()>=deadline-1:
                        try:
                            os.killpg(self.child.pid,signal.SIGKILL)
                            self.receipt["controller_group_cleanup"]=True
                        except ProcessLookupError:pass
                        except BaseException as error:errors.append("original group cleanup: "+repr(error))
                        killed=True
                    time.sleep(min(0.005,max(0,deadline-time.monotonic())))
                require(self.receipt["child_reaped"] and self.receipt["echild_confirmed"]
                        and all(self.eof.values()),"original controller reap/EOF incomplete")
        except BaseException as error:errors.append(type(error).__name__+": "+str(error))
        finally:
            if self.selector is not None:
                try:self.selector.close()
                except BaseException as error:errors.append("selector close: "+repr(error))
            streams=list(self.streams.values())
            if self.child is not None:
                streams += [getattr(self.child,name,None) for name in ("stdin","stdout","stderr")]
            for stream in streams:
                try:
                    if stream is not None and not stream.closed:stream.close()
                except BaseException as error:errors.append("stream close: "+repr(error))
            for name,stream in self.logs.items():
                try:
                    if not stream.closed:stream.flush();os.fsync(stream.fileno())
                except BaseException as error:errors.append(name+" evidence flush: "+repr(error))
                finally:
                    try:
                        if not stream.closed:stream.close()
                    except BaseException as error:errors.append(name+" evidence close: "+repr(error))
            self.receipt.update(output_eof=dict(self.eof),stream_bytes=dict(self.counts),
                                cleanup_finished_monotonic=time.monotonic())
            try:save(self.output/"RECEIPT.json",wire(self.receipt,True))
            except BaseException as error:errors.append("session receipt: "+repr(error))
        if errors:
            detail="original stdio cleanup: "+"; ".join(errors)
            if primary is not None:primary.add_note(detail)
            else:raise RuntimeError(detail)

def readonly_ssh(target,source,request,*,cwd,environment,output,deadline):
    """One configured SSH alias, one fixed captured read-only observer, no retries."""
    import re
    require(type(target) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",target),
            "configured SSH alias required")
    require(type(source) is str and "\0" not in source,"captured observer source required")
    command=["/usr/bin/ssh","-T","-o","BatchMode=yes","-o","ConnectionAttempts=1",target,
             shlex.join(["/usr/bin/python3","-I","-S","-B","-c",source])]
    session=Session(command,cwd=cwd,environment=environment,output=output,deadline=deadline,
                    initialize=False,role="readonly-ssh")
    primary=None
    try:
        session._send(request,deadline)
        session.streams["stdin"].close()
        result=session._message(deadline)
    except BaseException as error:
        primary=error;raise
    finally:session.close(primary)
    require(session.receipt["returncode"]==0 and not session.receipt.get("controller_group_cleanup"),
            "read-only observer did not finish normally")
    raw=(Path(output)/"stdout.bin").read_bytes()
    require(raw==wire(result,True),"complete read-only response differs")
    require(result.get("schema")=="hepta.native-read.live-readonly-result.v1"
      and result.get("native_target_entries")==0 and result.get("manager_invoked") is False
      and result.get("lease_applied") is False,"read-only observation scope differs")
    return result
