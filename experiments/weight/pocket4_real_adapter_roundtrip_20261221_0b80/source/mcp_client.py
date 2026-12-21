# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One real isolated Runtime MCP patch -> strict reject -> native inverse -> byte restore."""
from pathlib import Path
from copy import deepcopy
import fcntl
import hashlib
import json
import os
import queue
import signal
import stat
import subprocess
import threading
import time
import traceback
def strict_loads(raw):
    def unique(pairs):
        d={}
        for k,v in pairs:
            if k in d: raise ValueError("duplicate JSON key")
            d[k]=v
        return d
    def invalid(value): raise ValueError("nonfinite JSON")
    return json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)

ROOT = Path(__file__).resolve().parent
def sha(raw):
    return hashlib.sha256(raw).hexdigest()
def encoded(obj):
    return (json.dumps(obj,sort_keys=True,ensure_ascii=False,allow_nan=False,separators=(",",":"))+"\n").encode()
def exclusive(path, raw):
    fd = os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        view = memoryview(raw)
        while view:
            written = os.write(fd,view)
            if written <= 0:
                raise OSError("short exclusive write")
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
def regular(path):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise RuntimeError("expected independent regular file")
    return path.read_bytes()
def journal(event, **fields):
    row = {"at_monotonic_ns":time.monotonic_ns(),"event":event,**fields}
    with (ROOT/"JOURNAL.jsonl").open("ab",buffering=0) as f:
        f.write(encoded(row))
        os.fsync(f.fileno())
def cas_replace(path, expected, raw, label):
    if sha(regular(path)) != expected:
        raise RuntimeError("staged file CAS mismatch before "+label)
    temp = ROOT/("."+label+".pending")
    exclusive(temp,raw)
    os.replace(temp,path)
    fd = os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    if regular(path) != raw:
        raise RuntimeError("staged full-file readback mismatch")
    journal(label,sha256=sha(raw),bytes=len(raw))
class Mcp:
    def __init__(self, fd, config):
        self.sequence = 0
        self.replies = queue.Queue()
        self.transcript = ROOT/"MCP_TRANSCRIPT.jsonl"
        self.stderr = (ROOT/"MCP_STDERR.log").open("xb")
        self.child = subprocess.Popen(["/proc/self/fd/"+str(fd),"mcp","--path",str(ROOT),
                                      "--runtime-config",str(config)],stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE,stderr=self.stderr,pass_fds=(fd,),cwd=ROOT)
        def reader():
            try:
                while True:
                    line = self.child.stdout.readline(2*1024*1024)
                    if not line:
                        self.replies.put(None)
                        return
                    if not line.endswith(b"\n"):
                        self.replies.put(RuntimeError("oversized MCP line"))
                        return
                    self.replies.put(line)
            except BaseException as ex:
                self.replies.put(ex)
        self.thread = threading.Thread(target=reader,daemon=True)
        self.thread.start()
    def log(self, side, value):
        with self.transcript.open("ab") as f:
            f.write(encoded({"side":side,"value":value}))
    def send(self, value):
        self.log("request",value)
        self.child.stdin.write(encoded(value))
        self.child.stdin.flush()
    def request(self, method, params):
        self.sequence += 1
        ident = self.sequence
        self.send({"jsonrpc":"2.0","id":ident,"method":method,"params":params})
        deadline = time.monotonic()+30
        for _ in range(64):
            remaining = deadline-time.monotonic()
            if remaining <= 0:
                raise TimeoutError("bounded MCP response")
            line = self.replies.get(timeout=remaining)
            if line is None:
                raise RuntimeError("MCP closed before reply")
            if isinstance(line,BaseException):
                raise line
            response = strict_loads(line)
            self.log("response",response)
            if response.get("id") != ident:
                continue
            if "error" in response:
                raise RuntimeError("MCP protocol error: "+str(response["error"]))
            return response["result"]
        raise RuntimeError("too many unrelated notifications")
    def call(self,name,args):
        result = self.request("tools/call",{"name":name,"arguments":args})
        if result.get("isError") is True:
            raise RuntimeError(name+" rejected: "+json.dumps(result))
        parts = [x["text"] for x in result.get("content",[]) if x.get("type")=="text"]
        if len(parts)!=1:
            raise RuntimeError("unexpected MCP content shape")
        return strict_loads(parts[0])
    def close(self):
        self.child.stdin.close()
        forced = None
        try:
            rc = self.child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            forced = "terminated-own-child"
            self.child.terminate()
            try:
                rc = self.child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                forced = "killed-own-child"
                self.child.kill()
                rc = self.child.wait(timeout=5)
        self.thread.join(timeout=2)
        self.stderr.close()
        return {"pid":self.child.pid,"exit_code":rc,"forced_close":forced,
                "stdout_thread_joined":not self.thread.is_alive()}
