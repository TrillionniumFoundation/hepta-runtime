# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Darwin byte-custody and bounded subprocess helpers. No Runtime/provider calls."""
import hashlib
import json
import os
from pathlib import Path
import resource
import selectors
import signal
import stat
import subprocess
import time

def need(ok, name):
    if not ok:
        raise RuntimeError(name)

def unique(items):
    result = {}
    for key, value in items:
        need(key not in result, "DUPLICATE_JSON_KEY")
        result[key] = value
    return result

def parse(raw):
    return json.loads(raw, object_pairs_hook=unique,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("NONFINITE_JSON")))

def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def signature(value):
    return (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns,
            value.st_ctime_ns, value.st_nlink, value.st_mode, value.st_uid)

def identity(path, cap, wanted=None, return_bytes=False):
    path = Path(path)
    need(path.is_absolute() and path.resolve(strict=True) == path, "REAL_ABSOLUTE_FILE")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    digest = hashlib.sha256()
    parts = [] if return_bytes else None
    count = 0
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= cap, "BOUNDED_REGULAR_FILE")
        while True:
            raw = os.read(fd, min(1048576, cap + 1 - count))
            if not raw:
                break
            count += len(raw)
            need(count <= cap, "FILE_BYTE_LIMIT")
            digest.update(raw)
            if return_bytes:
                parts.append(raw)
        need(signature(before) == signature(os.fstat(fd)) and count == before.st_size,
             "FILE_CHANGED_DURING_READ")
    finally:
        os.close(fd)
    need(signature(before) == signature(os.lstat(path)), "FILE_PATH_CHANGED")
    result = {"bytes": count, "sha256": digest.hexdigest()}
    if wanted is not None:
        need(result["sha256"] == wanted["sha256"] and
             ("bytes" not in wanted or result["bytes"] == wanted["bytes"]),
             "FILE_PIN:" + str(path))
    return (result, b"".join(parts)) if return_bytes else result

def json_file(path, cap, wanted=None):
    _, raw = identity(path, cap, wanted, True)
    return parse(raw)

def safe_relative(text):
    need(type(text) is str and text and "\x00" not in text and "\\" not in text,
         "RELATIVE_PATH_TEXT")
    path = Path(text)
    need(not path.is_absolute() and all(x not in ("", ".", "..") for x in text.split("/")),
         "RELATIVE_PATH_COMPONENT")
    return path

def syncdir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def mkdir(path):
    path = Path(path)
    need(path.parent.resolve(strict=True) == path.parent, "REAL_DIRECTORY_PARENT")
    path.mkdir(mode=0o700)
    syncdir(path.parent)
    need(path.resolve(strict=True) == path and os.lstat(path).st_uid == os.geteuid(),
         "OWNED_REAL_DIRECTORY")

def write_new(path, raw, cap=16777216, mode=0o600):
    path = Path(path)
    need(type(raw) is bytes and len(raw) <= cap and path.is_absolute(), "BOUNDED_WRITE")
    need(path.parent.resolve(strict=True) == path.parent, "REAL_WRITE_PARENT")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        view = memoryview(raw)
        while view:
            count = os.write(fd, view)
            need(count > 0, "COMPLETE_WRITE")
            view = view[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    syncdir(path.parent)
    actual = identity(path, cap, pin(raw))
    return {"path": str(path), **actual}

def inventory(root, expected):
    root = Path(root)
    need(root.resolve(strict=True) == root, "REAL_SOURCE_ROOT")
    names = set()
    count = 0
    for path in root.rglob("*"):
        count += 1
        need(count <= 30000 and not path.is_symlink(), "SOURCE_TREE_BOUND_NO_SYMLINK")
        if path.is_file():
            names.add(path.relative_to(root).as_posix())
        else:
            need(path.is_dir(), "SOURCE_TREE_SPECIAL_FILE")
    need(names == set(expected), "EXACT_SOURCE_SET")
    total = 0
    for name in sorted(expected):
        total += identity(root / safe_relative(name), 67108864, expected[name])["bytes"]
    return {"files": len(names), "bytes": total}

def lower_limit(name, soft, hard):
    current_soft, current_hard = resource.getrlimit(name)
    need(current_hard == resource.RLIM_INFINITY or current_hard >= hard, "INHERITED_HARD_LIMIT")
    resource.setrlimit(name, (soft, hard))
    need(resource.getrlimit(name) == (soft, hard), "LIMIT_NOT_APPLIED")

_MEMORY_POLICY = None

def own_limits(cpu_soft, cpu_hard, parent_rss_stop, command_rss_max, file_max):
    """Darwin AS is inherited unchanged; RSS thresholds are sampled, not hard."""
    global _MEMORY_POLICY
    inherited_as = resource.getrlimit(resource.RLIMIT_AS)
    lower_limit(resource.RLIMIT_CPU, cpu_soft, cpu_hard)
    lower_limit(resource.RLIMIT_FSIZE, file_max, file_max)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    need(resource.getrlimit(resource.RLIMIT_AS) == inherited_as, "INHERITED_AS_CHANGED")
    _MEMORY_POLICY = {"inherited_address_space": [str(x) for x in inherited_as],
        "address_space_action": "PRESERVED_UNCHANGED",
        "parent_rss_stop_bytes": parent_rss_stop, "command_rss_stop_max": command_rss_max,
        "rss_sampling_seconds": 1.0, "sample_wall_max_seconds": 2.0,
        "hard_memory_limit_applied": False, "aggregate_MemoryMax_claimed": False,
        "sampling_scope": "Parent and current command process group while commands are active; no continuous memory or escaped-session bound.",
        "cpu": list(resource.getrlimit(resource.RLIMIT_CPU)),
        "file_size": list(resource.getrlimit(resource.RLIMIT_FSIZE))}
    return dict(_MEMORY_POLICY)


def parse_rss_sample(raw, owner_pid, group_id):
    need(type(raw) is bytes and len(raw) <= 32768, "RSS_SAMPLE_CAP")
    rows = []
    seen = set()
    for line in raw.decode("ascii").splitlines():
        parts = line.split()
        need(len(parts) == 3 and all(x.isdecimal() for x in parts), "RSS_SAMPLE_FORMAT")
        pid, pgid, kib = map(int, parts)
        need(pid > 0 and pgid > 0 and pid not in seen and
             (pid == owner_pid or pgid == group_id), "RSS_SELECTED_IDENTITIES")
        seen.add(pid)
        rows.append((pid, pgid, kib * 1024))
        need(len(rows) <= 256, "RSS_PROCESS_COUNT_CAP")
    parent = [x for x in rows if x[0] == owner_pid]
    need(len(parent) == 1, "RSS_OWNER_PRESENT")
    return {"parent_bytes":parent[0][2],
            "group_bytes":sum(x[2] for x in rows if x[1] == group_id),
            "group_processes":sum(x[1] == group_id for x in rows),
            "selected_processes":len(rows)}

def error(exc):
    return {"type":type(exc).__name__, "message":str(exc)[:2000]}

def group_observation(pgid):
    try:
        os.killpg(pgid, 0)
        return {"state":"PRESENT", "error":None}
    except ProcessLookupError:
        return {"state":"ABSENT", "error":None}
    except BaseException as exc:
        return {"state":"UNKNOWN", "error":error(exc)}

def close_all(streams, descriptors):
    """Each close/fsync failure is recorded without skipping subsequent FDs."""
    errors = []
    for stream in streams:
        if stream is not None:
            try:
                stream.close()
            except BaseException as exc:
                errors.append(error(exc))
    for fd in descriptors:
        try:
            os.fsync(fd)
        except BaseException as exc:
            errors.append(error(exc))
        try:
            os.close(fd)
        except BaseException as exc:
            errors.append(error(exc))
    return errors

def reap_owned(child, cleanup_seconds=12.0, signal_group=True):
    """Only the Popen owned by this invocation, never a discovered historic PID."""
    started = time.monotonic()
    deadline = started + cleanup_seconds
    errors = []
    sent = []
    direct_reaped = False
    before = group_observation(child.pid) if signal_group else None
    try:
        alive = child.poll() is None
    except BaseException as exc:
        errors.append(error(exc))
        alive = True
    if alive or (before is not None and before["state"] == "PRESENT"):
        for sig, grace in ((signal.SIGTERM,2.0),(signal.SIGKILL,0.0)):
            try:
                if signal_group:
                    os.killpg(child.pid,sig)
                else:
                    child.send_signal(sig)
                sent.append(signal.Signals(sig).name)
            except ProcessLookupError:
                pass
            except BaseException as exc:
                errors.append(error(exc))
            until=min(deadline,time.monotonic()+grace)
            while time.monotonic()<until:
                try:
                    done=child.poll() is not None
                except BaseException as exc:
                    errors.append(error(exc));break
                observed=group_observation(child.pid) if signal_group else None
                if done and (observed is None or observed["state"]=="ABSENT"):
                    break
                time.sleep(0.02)
            observed=group_observation(child.pid) if signal_group else None
            if child.poll() is not None and (observed is None or observed["state"]=="ABSENT"):
                break
    try:
        child.wait(timeout=max(0.001,deadline-time.monotonic()))
        direct_reaped=True
    except BaseException as exc:
        errors.append(error(exc))
    final=group_observation(child.pid) if signal_group else None
    until=min(deadline,time.monotonic()+1.0)
    while final is not None and final["state"]=="PRESENT" and time.monotonic()<until:
        time.sleep(0.02);final=group_observation(child.pid)
    return {"pid":child.pid,"direct_child_reaped":direct_reaped,
            "process_group_absence_observed":final is not None and final["state"]=="ABSENT",
            "group_before":before,"group_after":final,"signals":sent,
            "cleanup_errors":errors,"wall_seconds":time.monotonic()-started,
            "scope":"Fresh owned Popen/group only. Escaped sessions and historical processes not claimed."}

class Runner:
    """Durable intent before Popen; full failure row even if any cleanup fails."""
    def __init__(self, root, deadline, env, total_cap=268435456):
        self.root=Path(root);mkdir(self.root)
        self.deadline=deadline;self.env=dict(env)
        self.total_cap=total_cap;self.total=0;self.rows=[];self.active=None
        self.cleanup_rows=[];self.query_rows=[];self.finish_errors=[]
        need(_MEMORY_POLICY is not None,"OWNER_MEMORY_POLICY")
        self.memory_policy=dict(_MEMORY_POLICY)
        self.ps_pin=identity(Path("/bin/ps").resolve(),16777216)

    def query_rss(self, group_id):
        env=dict(self.env);env.update(COMMAND_MODE="unix2003",LC_ALL="C")
        argv=["/bin/ps","-o","pid=,pgid=,rss=","-p",str(os.getpid()),"-g",str(group_id)]
        child=None;sel=selectors.DefaultSelector();blocks=[bytearray(),bytearray()]
        failure=None;cleanup=None;closed=[];eof=[False,False]
        began=time.monotonic()
        row={"argv":argv,"target_group":group_id,"status":"INTENT","pid":None}
        self.query_rows.append(row)
        try:
            child=subprocess.Popen(argv,env=env,stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,close_fds=True)
            row.update(pid=child.pid,status="STARTED")
            sel.register(child.stdout,selectors.EVENT_READ,0)
            sel.register(child.stderr,selectors.EVENT_READ,1)
            until=min(self.deadline,began+2.0)
            while sel.get_map():
                need(time.monotonic()<until,"RSS_SAMPLE_TIMEOUT")
                for k,_ in sel.select(0.05):
                    data=os.read(k.fileobj.fileno(),4096)
                    if not data:
                        eof[k.data]=True;sel.unregister(k.fileobj)
                    else:
                        blocks[k.data].extend(data)
                        need(len(blocks[k.data])<=(32768 if k.data==0 else 4096),"RSS_QUERY_CAP")
            child.wait(timeout=max(0.001,until-time.monotonic()))
            need(child.returncode==0 and not blocks[1],"RSS_QUERY_FAILED")
        except BaseException as exc:
            failure=error(exc)
        finally:
            try:sel.close()
            except BaseException as exc:closed.append(error(exc))
            if child is not None:
                try:cleanup=reap_owned(child,3.0,False)
                except BaseException as exc:closed.append(error(exc))
                closed+=close_all((child.stdout,child.stderr),())
            row.update(status="COMPLETE" if failure is None else "FAILED_OR_UNKNOWN",
                failure=failure,cleanup=cleanup,close_errors=closed,
                stdout=pin(bytes(blocks[0])),stderr=pin(bytes(blocks[1])),
                wall_seconds=time.monotonic()-began)
        need(failure is None and not closed and all(eof) and
             cleanup is not None and cleanup["direct_child_reaped"] and
             not cleanup["cleanup_errors"],"RSS_OBSERVATION_FAILED")
        return parse_rss_sample(bytes(blocks[0]),os.getpid(),group_id)

    def run(self,label,argv,cwd,wall,cpu,rss_stop_bytes,
            require_success=False,stdout_cap=33554432,stderr_cap=16777216):
        need(self.active is None and label.isidentifier() and len(argv)<=64 and
            all(type(x)is str and "\x00"not in x for x in argv),"CLOSED_COMMAND")
        need(time.monotonic()<self.deadline and Path(cwd).resolve(strict=True)==Path(cwd),
            "COMMAND_DEADLINE_OR_CWD")
        need(0<rss_stop_bytes<=self.memory_policy["command_rss_stop_max"],"RSS_THRESHOLD")
        need(not any(x["label"]==label for x in self.rows),"ONE_ATTEMPT_PER_LABEL")
        started=time.monotonic();expires=min(self.deadline,started+wall)
        row={"label":label,"argv":list(argv),"cwd":str(cwd),"status":"INTENT",
             "pid":None,"returncode":None,"failure":None,"timed_out":False,
             "cleanup":None,"close_errors":[],"outputs_complete":False}
        self.rows.append(row)
        write_new(self.root/(label+".INTENT.json"),canonical(row),65536)
        paths=[self.root/(label+".stdout"),self.root/(label+".stderr")]
        handles=[];child=None;sel=selectors.DefaultSelector()
        counts=[0,0];eof=[False,False];failure=None;cleanup=None;close_errors=[]
        memory={"samples":0,"parent_peak_bytes":0,"group_peak_bytes":0,
                "selected_processes_max":0,"rss_stop_bytes":rss_stop_bytes,
                "stop_threshold_exceeded":False,"hard_memory_bound":False}
        last_sample=0.0
        try:
            for p in paths:
                handles.append(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600))
            def prepare():
                resource.setrlimit(resource.RLIMIT_CORE,(0,0))
                lower_limit(resource.RLIMIT_CPU,cpu,cpu+1)
                need([str(x)for x in resource.getrlimit(resource.RLIMIT_AS)]==
                     self.memory_policy["inherited_address_space"],"CHILD_AS_CHANGED")
                lower_limit(resource.RLIMIT_FSIZE,536870912,536870912)
            child=subprocess.Popen(argv,cwd=str(cwd),env=self.env,stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True,
                close_fds=True,preexec_fn=prepare)
            self.active=child;row.update(status="STARTED",pid=child.pid,process_group_id=child.pid)
            write_new(self.root/(label+".STARTED.json"),canonical(row),65536)
            sel.register(child.stdout,selectors.EVENT_READ,0)
            sel.register(child.stderr,selectors.EVENT_READ,1)
            while sel.get_map() or child.poll() is None:
                now=time.monotonic()
                if now>=expires:
                    row["timed_out"]=True
                    raise TimeoutError("CHILD_WALL:"+label)
                if now-last_sample>=1.0 and child.poll() is None:
                    value=self.query_rss(child.pid);last_sample=time.monotonic()
                    memory["samples"]+=1
                    memory["parent_peak_bytes"]=max(memory["parent_peak_bytes"],value["parent_bytes"])
                    memory["group_peak_bytes"]=max(memory["group_peak_bytes"],value["group_bytes"])
                    memory["selected_processes_max"]=max(memory["selected_processes_max"],value["selected_processes"])
                    need(child.poll() is not None or value["group_processes"]>0,"LIVE_GROUP_MISSING")
                    memory["stop_threshold_exceeded"]=(value["parent_bytes"]>
                        self.memory_policy["parent_rss_stop_bytes"] or value["group_bytes"]>rss_stop_bytes)
                    need(not memory["stop_threshold_exceeded"],"SAMPLED_RSS_STOP:"+label)
                for k,_ in sel.select(min(.1,max(0.0,expires-time.monotonic()))):
                    data=os.read(k.fileobj.fileno(),65536)
                    if not data:
                        eof[k.data]=True;sel.unregister(k.fileobj);continue
                    ix=k.data;cap=stdout_cap if ix==0 else stderr_cap
                    need(counts[ix]+len(data)<=cap and self.total+len(data)<=self.total_cap,"LOG_CAP:"+label)
                    view=memoryview(data)
                    while view:
                        n=os.write(handles[ix],view);need(n>0,"LOG_WRITE");view=view[n:]
                    counts[ix]+=len(data);self.total+=len(data)
            child.wait()
        except BaseException as exc:
            failure=error(exc)
        finally:
            try:sel.close()
            except BaseException as exc:close_errors.append(error(exc))
            if child is not None:
                try:cleanup=reap_owned(child,12.0,True)
                except BaseException as exc:close_errors.append(error(exc))
                close_errors+=close_all((child.stdout,child.stderr),())
            close_errors+=close_all((),handles)
            try:syncdir(self.root)
            except BaseException as exc:close_errors.append(error(exc))
            if child is not None and cleanup is not None and cleanup["direct_child_reaped"]:
                self.active=None
            logs=[]
            for p,cap in zip(paths,(stdout_cap,stderr_cap)):
                try:logs.append({"path":str(p),**identity(p,cap)})
                except BaseException as exc:logs.append({"path":str(p),"unread":error(exc)})
            row.update(status="COMPLETE" if failure is None and all(eof) else "FAILED_OR_UNKNOWN",
                returncode=child.returncode if child is not None else None,
                failure=failure,cleanup=cleanup,close_errors=close_errors,
                stdout=logs[0],stderr=logs[1],outputs_complete=failure is None and all(eof),
                wall_seconds=time.monotonic()-started,memory_policy=self.memory_policy,sampled_rss=memory)
            if cleanup is not None:self.cleanup_rows.append(cleanup)
            try:write_new(self.root/(label+".RESULT.json"),canonical(row),262144)
            except BaseException as exc:row["receipt_write_failure"]=error(exc)
        need(failure is None and not close_errors and cleanup is not None and
            cleanup["direct_child_reaped"] and cleanup["process_group_absence_observed"] and
            not cleanup["cleanup_errors"] and row["outputs_complete"] and
            "receipt_write_failure"not in row,"COMMAND_CONTROL_FAILURE:"+label)
        if require_success:
            need(row["returncode"]==0,"COMMAND_NONZERO:"+label)
        return row

    def finish(self):
        self.finish_errors=[]
        if self.active is not None:
            try:self.cleanup_rows.append(reap_owned(self.active,12.0,True))
            except BaseException as exc:self.finish_errors.append(error(exc))
            self.active=None
        for label,fn in (
            ("PS_IMAGE",lambda:identity(Path("/bin/ps").resolve(),16777216)==self.ps_pin),
            ("OWNER_AS",lambda:[str(x)for x in resource.getrlimit(resource.RLIMIT_AS)]==
             self.memory_policy["inherited_address_space"])):
            try:need(fn(),label)
            except BaseException as exc:self.finish_errors.append(error(exc))
        queries_reaped=all(x.get("cleanup") is not None and
            x["cleanup"]["direct_child_reaped"] and not x["cleanup"]["cleanup_errors"] and
            not x.get("close_errors") for x in self.query_rows)
        return not self.finish_errors and queries_reaped and all(
            x.get("cleanup") is not None and x["cleanup"]["direct_child_reaped"] and
            x["cleanup"]["process_group_absence_observed"] and not x["cleanup"]["cleanup_errors"] and
            not x["close_errors"] and "receipt_write_failure"not in x for x in self.rows)
