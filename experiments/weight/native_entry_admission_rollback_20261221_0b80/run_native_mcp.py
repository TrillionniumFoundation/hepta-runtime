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
from admission import assess, strict_loads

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
def main():
    start_cpu, start_wall = time.process_time_ns(), time.monotonic_ns()
    exclusive(ROOT/"RUN_ONCE.lock",b"one authorized frozen native event\n")
    lock = os.open(ROOT/"RUN_ONCE.lock",os.O_RDWR|os.O_NOFOLLOW)
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    protocol_raw = regular(ROOT/"PROTOCOL.json")
    p = strict_loads(protocol_raw)
    for item in p["sources"]+p["frozen_inputs"]:
        path = ROOT/item["path"]
        raw = regular(path)
        if len(raw)!=item["bytes"] or sha(raw)!=item["sha256"]:
            raise RuntimeError("frozen input/source mismatch: "+item["path"])
    state = ROOT/"controller-state"
    state.mkdir(mode=0o700)
    config = {"state_dir":str(state),"controller_workspace_roots":[str(ROOT)],
              "hosts":{"unused":{"ssh_target":"unused.invalid","remote_state_dir":str(ROOT/"unused-state"),
                                 "allow_execute":False}},"weight_workers":{}}
    exclusive(ROOT/"runtime-config.json",encoded(config))
    runtime_path = Path(p["runtime"]["executable"])
    fd = os.open(runtime_path,os.O_RDONLY|os.O_NOFOLLOW)
    h = hashlib.sha256()
    while True:
        part = os.read(fd,1024*1024)
        if not part:
            break
        h.update(part)
    if h.hexdigest()!=p["runtime"]["sha256"] or os.fstat(fd).st_size!=p["runtime"]["bytes"]:
        raise RuntimeError("runtime executable identity mismatch")
    os.lseek(fd,0,os.SEEK_SET)
    parent = regular(ROOT/"FIXTURE_PARENT.safetensors")
    expected = regular(ROOT/"FIXTURE_EXPECTED.safetensors")
    source_sha, candidate_sha = sha(parent),sha(expected)
    active = ROOT/"ISOLATED_ACTIVE.safetensors"
    exclusive(active,parent)
    journal("prepared",protocol_sha256=sha(protocol_raw),parent_sha256=source_sha,
            candidate_sha256=candidate_sha,generation="0")
    result = {"schema":"hepta.wsp.native-entry-admission-result.v1","protocol_sha256":sha(protocol_raw),
              "runtime":p["runtime"],"production_admission":False,"automatic_retry":False,
              "model_Actor_calls":0,"value_DP_calls":0,"fit_steps":0,"hia_native_calls":0,
              "scope":p["scope"],"passed":False}
    server = None
    patched = None
    restored = None
    failure = None
    try:
        server = Mcp(fd,ROOT/"runtime-config.json")
        server.request("initialize",{"protocolVersion":"2026-07-28","capabilities":{},
                                     "clientInfo":{"name":"wsp-native-entry-admission-0b80","version":"1"}})
        server.send({"jsonrpc":"2.0","method":"notifications/initialized","params":{}})
        listed = server.request("tools/list",{})
        names = {x["name"] for x in listed["tools"]}
        for name in ["weight_artifact_patch","weight_artifact_restore"]:
            if name not in names:
                raise RuntimeError("real Runtime lacks required published entry: "+name)
        selected = [x for x in listed["tools"] if x["name"] in {"weight_artifact_patch","weight_artifact_restore"}]
        exclusive(ROOT/"ACTUAL_TOOL_CONTRACTS.json",encoded(selected))
        args = strict_loads(regular(ROOT/"FIXTURE_PATCH.json"))
        journal("patch_intent",request=args)
        patched = server.call("weight_artifact_patch",args)
        exclusive(ROOT/"PATCH_RECEIPT.json",encoded(patched))
        artifact_path = Path(patched["artifact_path"])
        artifact_path.resolve().relative_to(state.resolve())
        actual_candidate = regular(artifact_path)
        if actual_candidate!=expected or patched["sha256"]!=candidate_sha or patched["source_sha256"]!=source_sha:
            raise RuntimeError("native patch bytes or identity mismatch")
        if regular(ROOT/"FIXTURE_PARENT.safetensors")!=parent:
            raise RuntimeError("source changed during native patch")
        if patched.get("production_eligible") is not False or patched.get("behavior_evaluated") is not False:
            raise RuntimeError("artifact-only result incorrectly grants quality or production status")
        journal("native_patch_return",artifact_id=patched["artifact_id"],sha256=candidate_sha)
        cas_replace(active,source_sha,actual_candidate,"stage_candidate")
        slot = {"schema":"hepta.wsp.review-slot.v1","generation":"1","epoch":"isolated-f32-mcp-mechanism-v1",
                "parent_sha256":source_sha,"candidate_sha256":candidate_sha,
                "accepted_core_schemas":["native.safetensors.f32.v1"],"accepted_abis":["weight_artifact_patch.v1"]}
        # Deliberately attempt to bind the real A receipts to the unrelated fixture. The gate must reject.
        proposed = strict_loads(regular(ROOT/"A_EVIDENCE_BINDING.json"))
        proposed["generation"]="1"
        proposed["epoch"]=slot["epoch"]
        proposed["subject"]={"candidate_sha256":candidate_sha,"parent_sha256":source_sha,"kind":"tensor",
                             "core_schema":"native.safetensors.f32.v1","abi":"weight_artifact_patch.v1"}
        decision = assess(proposed,slot)
        if decision["eligible_for_review"] is not False:
            raise RuntimeError("misbound real A receipt improperly admitted")
        required = {"NUMERICAL_CANDIDATE_SHA256_MISMATCH","NUMERICAL_PARENT_SHA256_MISMATCH",
                    "SCIENCE_CANDIDATE_SHA256_MISMATCH","SCIENCE_PARENT_SHA256_MISMATCH",
                    "NDU_CANDIDATE_MISMATCH","NDU_UNPRICED"}
        if not required.issubset(decision["reasons"]):
            raise RuntimeError("missing required identity/cost rejection: "+str(decision))
        exclusive(ROOT/"FIXTURE_REJECTION.json",encoded({"scope":"deliberately misbound A receipts; not model evidence",
                                                       "slot":slot,"proposed":proposed,"decision":decision}))
        actual_A = assess(strict_loads(regular(ROOT/"A_EVIDENCE_BINDING.json")),
                          strict_loads(regular(ROOT/"A_REVIEW_SLOT.json")))
        if actual_A != strict_loads(regular(ROOT/"A_ADMISSION_DECISION.json")):
            raise RuntimeError("actual A decision differs from frozen independent preparation")
        journal("rejected",generation="1",reasons=decision["reasons"],actual_A_reasons=actual_A["reasons"])
        journal("native_restore_intent",artifact_id=patched["artifact_id"])
        restored = server.call("weight_artifact_restore",{"artifact_id":patched["artifact_id"]})
        exclusive(ROOT/"RESTORE_RECEIPT.json",encoded(restored))
        restored_path = Path(restored["artifact_path"])
        restored_path.resolve().relative_to(state.resolve())
        restored_bytes = regular(restored_path)
        if restored_bytes!=parent or restored["sha256"]!=source_sha:
            raise RuntimeError("native inverse did not restore complete parent bytes")
        cas_replace(active,candidate_sha,restored_bytes,"restore_parent")
        if regular(ROOT/"FIXTURE_PARENT.safetensors")!=parent or regular(artifact_path)!=expected:
            raise RuntimeError("immutable source or candidate artifact changed")
        result.update(passed=True,actual_A_decision=actual_A,fixture_decision=decision,
                      native_patch_artifact=patched["artifact_id"],native_restore_artifact=restored["artifact_id"],
                      parent_sha256=source_sha,candidate_sha256=candidate_sha,active_sha256=sha(regular(active)),
                      parent_bytes=len(parent),candidate_changed_bytes=sum(x!=y for x,y in zip(parent,expected)),
                      generation_before="0",generation_staged="1",generation_restored="2",
                      byte_exact_restore=True,source_unchanged=True,candidate_artifact_retained=True)
        journal("complete",generation="2",active_sha256=source_sha)
    except BaseException as exc:
        failure = {"type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc()}
        result["failure"] = failure
        journal("failure",type=type(exc).__name__,message=str(exc))
    finally:
        if active.exists() and sha(regular(active))!=source_sha:
            # Failed events remain failed; emergency recovery of our own isolated file is separately explicit.
            try:
                if sha(regular(active))!=candidate_sha:
                    raise RuntimeError("unexpected third-party bytes; refuse replacement")
                cas_replace(active,candidate_sha,parent,"emergency_host_restore")
                result["emergency_host_restore"]=True
            except BaseException as ex:
                result["emergency_host_restore_error"]=str(ex)
        if server is not None:
            result["server_cleanup"]=server.close()
        os.close(fd)
        result["cpu_ns"]=time.process_time_ns()-start_cpu
        result["wall_ns"]=time.monotonic_ns()-start_wall
        result["final_active_sha256"]=sha(regular(active))
        exclusive(ROOT/"RESULT.json",encoded(result))
        os.close(lock)
    print(json.dumps(result,sort_keys=True))
    if not result["passed"]:
        raise SystemExit(1)
if __name__=="__main__":
    def interrupted(signum,frame):
        raise InterruptedError("own qualification interrupted by signal "+str(signum))
    signal.signal(signal.SIGTERM,interrupted)
    main()

