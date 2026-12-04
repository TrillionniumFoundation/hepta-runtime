#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise request publication with native processes, actual ext4 and the original record reader."""
import argparse
import fcntl
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
from subprocess import PIPE, Popen
import sys
import time


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fixture = load_module("stream_prepare_fixture", Path(__file__).with_name("qualify.py"))
legacy = fixture.ROOT / "src/mcp/runtime/stream_broker.py"
broker = load_module("stream_original_broker", legacy)


class Campaign:
    def __init__(self, binary, output):
        self.binary = binary
        self.output = output
        self.active = {}
        self.rows = []

    def group(self, name):
        place = self.output / name
        place.mkdir(mode=0o700)
        state = place / "state"
        state.mkdir(mode=0o700)
        return state

    def start(self, state, label, key, pids, *, operation=b"HIHSPW01", inject=None, limit=False):
        artifacts = state.parent / label
        artifacts.mkdir(mode=0o700)
        request = artifacts / "request"
        request.write_bytes(operation + fixture.frame(key, pids)[8:])
        trace = artifacts / "SYS.txt"
        argv = ["strace", "-f", "-qq", "-yy", "-s", "140", "-o", str(trace)]
        if inject:
            argv.append("--inject=" + inject)
        if limit:
            argv.extend(["prlimit", "--fsize=64", "--"])
        argv.append(str(self.binary))
        pid = fixture.spawn(argv, str(state), str(request), str(artifacts / "stdout"), str(artifacts / "stderr"))
        job = {"pid": pid, "argv": argv, "artifacts": artifacts, "trace": trace}
        self.active[pid] = job
        return job

    def finish(self, job, expected, *, intent=None):
        pid = job["pid"]
        code = fixture.wait(pid)
        del self.active[pid]
        artifacts = job["artifacts"]
        stdout = (artifacts / "stdout").read_bytes()
        stderr = (artifacts / "stderr").read_bytes()
        trace = job["trace"].read_bytes()
        row = {"group": artifacts.parent.name, "name": artifacts.name, "pid": pid,
               "tracee_pid": int(trace.splitlines()[0].split()[0]),
               "argv": job["argv"], "exit": code, "stdout_sha256": sha256(stdout).hexdigest(),
               "trace_sha256": sha256(trace).hexdigest()}
        self.rows.append(row)
        (artifacts / "RECEIPT.json").write_text(json.dumps(row, sort_keys=True) + "\n")
        if expected is None:
            assert code in (-signal.SIGKILL, 128 + signal.SIGKILL) and not stdout, row
        else:
            status, reason, disposition = expected
            body = fixture.canonical(intent) if intent else b""
            assert code == status and not stderr, row
            assert stdout == fixture.HEADER.pack(b"HIHSPR01", status, reason, len(body), disposition) + body, row
        return trace.decode()

    def until(self, job, pattern):
        until = time.monotonic() + 6
        while time.monotonic() < until:
            if job["trace"].is_file():
                calls = job["trace"].read_text()
                if re.search(pattern, calls):
                    return calls
            time.sleep(0.003)
        raise TimeoutError(f"native trace didn't reach {pattern}: {job['trace']}")

    def kill_own_tracee(self, job, pattern):
        calls = self.until(job, pattern)
        child = int(calls.splitlines()[0].split()[0])
        proc = Path(f"/proc/{child}")
        tracer = int(re.search(r"(?m)^TracerPid:\s+(\d+)", (proc/"status").read_text())[1])
        assert tracer == job["pid"] and (proc/"exe").resolve() == self.binary
        with open(job["artifacts"]/"KILLED.json", "w") as out:
            json.dump({"pid":child,"tracer":tracer,"signal":int(signal.SIGKILL)}, out)
        os.kill(child, signal.SIGKILL)

    def close(self):
        for pid in list(self.active):
            fixture.wait(pid)


def original_intent(key, pids):
    session = "stream-" + sha256(key).hexdigest()
    socket = f"/run/user/{os.getuid()}/hepta-runtime-streams/" + sha256(session.encode()).hexdigest()[:24]
    assert all(broker.is_descendant(pid, pids[0]) for pid in pids)
    return {"schema":"native-stream-handoff-v1", "session_id":session, "socket_root":socket,
            "application_identities":[broker.identity(pid) for pid in pids]}


def request_path(state, identity):
    return state / "stream_handoffs" / identity["session_id"] / "request.json"


def record_is_original(path, intent, *, minimum_ms):
    payload = broker.load(path)
    created = payload.pop("created_unix_ms")
    assert type(created) is int and minimum_ms <= created <= time.time_ns()//1000000
    assert payload == intent
    st = path.stat()
    assert st.st_uid == os.getuid() and st.st_mode & 0o777 == 0o600 and st.st_nlink == 1
    assert path.parent.stat().st_mode & 0o777 == 0o700
    assert [p.name for p in path.parent.iterdir()] == ["request.json"]


def publish_legacy_record(path, intent):
    path.parent.mkdir(mode=0o700, parents=True)
    broker.atomic(path, {**intent, "created_unix_ms":1700000000000}, create=True)
    return fixture.observed_state(path)


NEW, REUSED = (0,0,2), (0,0,1)
OTHER, PRECOMMIT, UNCERTAIN = (2,7,0), (2,9,0), (2,10,0)
STAGED_FILE = r"\.prepare-[0-9a-f]{32}/request\.json"
STAGED_BOUND = r'newfstatat\([^\n]*\.prepare-[0-9a-f]{32}>, "request\.json"[^\n]* = 0'
FILE_SYNC = r"fsync\(\d+<[^\n]*" + STAGED_FILE + r">\)\s+= 0"
DURABLE = r"renameat2\([^\n]*RENAME_NOREPLACE\)\s+= 0"


def cases(campaign, key, main_pids, alternative_pids):
    start_ms = time.time_ns()//1000000
    intent, alternate = original_intent(key, main_pids), original_intent(key, alternative_pids)

    def call(state, label, pids, expect, body=None, **options):
        return campaign.finish(campaign.start(state, label, key, pids, **options), expect, intent=body)

    def current(state):
        return request_path(state, intent)

    state = campaign.group("new-and-recovery")
    trace = call(state, "first", main_pids, NEW, intent)
    assert re.search(DURABLE, trace) and trace.count("fsync(") == 4
    assert trace.index("pwrite64(") < trace.index("fsync(") < trace.index("renameat2(") < trace.rindex("fsync(")
    assert trace.count("execve(") == 1 and not re.search(r"\b(?:socket|connect)\(", trace)
    path = current(state)
    record_is_original(path, intent, minimum_ms=start_ms)
    before = fixture.observed_state(state)
    trace = call(state, "retry", main_pids, REUSED, intent)
    assert trace.count("fsync(") == 4 and not re.search(r"\b(?:mkdirat|pwrite64|renameat2)\(", trace)
    assert fixture.observed_state(state) == before
    call(state, "other-identities", alternative_pids, OTHER)
    assert fixture.observed_state(state) == before
    call(state, "bad-duplicate", [main_pids[0]]*2, (2,2,0))
    assert fixture.observed_state(state) == before

    state = campaign.group("old-record-and-incomplete-old-job")
    path = current(state)
    old = publish_legacy_record(path, intent)
    call(state, "current-reuses-original-record", main_pids, REUSED, intent)
    assert fixture.observed_state(path) == old
    separate = campaign.group("old-incomplete-job")
    current(separate).parent.mkdir(mode=0o700, parents=True)
    before = fixture.observed_state(separate)
    call(separate, "old-no-request-is-conflict", main_pids, OTHER)
    assert fixture.observed_state(separate) == before

    state = campaign.group("eight-native-contenders")
    first = campaign.start(state,"winner",key,main_pids,inject="renameat2:delay_enter=900ms")
    campaign.until(first,STAGED_BOUND)
    jobs = [campaign.start(state,f"other-{n}",key,main_pids) for n in range(7)]
    campaign.finish(first,NEW,intent=intent)
    attempts = [campaign.finish(job,REUSED,intent=intent) for job in jobs]
    assert any(re.search(r"flock\([^\n]*EAGAIN", trace) for trace in attempts)
    assert all(not re.search(r"\b(?:mkdirat|pwrite64|renameat2)\(", trace) for trace in attempts)
    assert [p.name for p in current(state).parent.parent.iterdir()] == [intent["session_id"]]
    record_is_original(current(state), intent, minimum_ms=start_ms)

    state = campaign.group("different-identities-race")
    first = campaign.start(state,"original",key,main_pids,inject="renameat2:delay_enter=700ms")
    campaign.until(first,STAGED_BOUND)
    other = campaign.start(state,"conflict",key,alternative_pids)
    campaign.finish(first,NEW,intent=intent)
    campaign.finish(other,OTHER)
    record_is_original(current(state), intent, minimum_ms=start_ms)

    for name, existing, original in (("legacy-wins-race-same", REUSED, intent),
                                      ("legacy-wins-race-different", OTHER, alternate)):
        state = campaign.group(name)
        losing = campaign.start(state,"native-contender",key,main_pids,inject="renameat2:delay_enter=1300ms")
        campaign.until(losing,STAGED_BOUND)
        old = publish_legacy_record(current(state), original)
        trace = campaign.finish(losing,existing,intent=intent if existing == REUSED else None)
        assert re.search(r"renameat2\([^\n]*EEXIST",trace)
        assert fixture.observed_state(current(state)) == old

    state = campaign.group("before-rename-fsync-eio")
    trace = call(state,"failed",main_pids,PRECOMMIT,inject="fsync:error=EIO:when=1")
    assert re.search(r"EIO[^\n]+INJECTED", trace) and "renameat2(" not in trace
    assert not current(state).parent.exists()
    call(state,"retry",main_pids,NEW,intent)
    record_is_original(current(state), intent, minimum_ms=start_ms)

    state = campaign.group("after-rename-fsync-eio")
    trace = call(state,"uncertain",main_pids,UNCERTAIN,inject="fsync:error=EIO:when=4")
    assert re.search(DURABLE,trace) and re.search(r"EIO[^\n]+INJECTED", trace)
    record_is_original(current(state), intent, minimum_ms=start_ms)
    old = fixture.observed_state(current(state))
    call(state,"retry-only-confirms",main_pids,REUSED,intent)
    assert fixture.observed_state(current(state)) == old

    state = campaign.group("base-moved-after-commit")
    job = campaign.start(state,"moved",key,main_pids,inject="fsync:delay_enter=1000ms:when=4")
    campaign.until(job,DURABLE)
    base = current(state).parent.parent
    moved = state/".retained-original-base"
    base.rename(moved)
    base.mkdir(mode=0o700)
    campaign.finish(job,UNCERTAIN)
    assert not current(state).exists() and list(base.iterdir()) == []
    record_is_original(moved/intent["session_id"]/"request.json",intent,minimum_ms=start_ms)

    state = campaign.group("short-pwrite-actual-rlimit")
    trace = call(state,"limited",main_pids,PRECOMMIT,limit=True)
    assert re.search(r"pwrite64\([^\n]+ = 64",trace) and "EFBIG" in trace
    assert "renameat2(" not in trace and not current(state).parent.exists()
    call(state,"retry",main_pids,NEW,intent)

    state = campaign.group("eintr-write-and-readback")
    trace = call(state,"write-eintr",main_pids,NEW,intent,inject="pwrite64:error=EINTR:when=1")
    assert re.search(r"EINTR[^\n]+INJECTED", trace) and trace.count("pwrite64(") == 2
    state = campaign.group("eintr-readback")
    trace = call(state,"readback-eintr",main_pids,NEW,intent,inject="pread64:error=EINTR:when=1")
    assert re.search(r"EINTR[^\n]+INJECTED", trace) and trace.count("pread64(") == 2

    state = campaign.group("stage-content-changed")
    job = campaign.start(state,"corrupted",key,main_pids,inject="fsync:delay_enter=1000ms:when=1")
    campaign.until(job,r"pwrite64\([^\n]*" + STAGED_FILE + r"[^\n]* = [1-9][0-9]*")
    (pending,) = current(state).parent.parent.glob(".prepare-*/request.json")
    fd = os.open(pending,os.O_WRONLY | os.O_NOFOLLOW)
    try:
        assert os.pwrite(fd,b"!",0) == 1
    finally:
        os.close(fd)
    trace = campaign.finish(job,PRECOMMIT)
    assert "pread64(" in trace and "renameat2(" not in trace
    assert pending.read_bytes().startswith(b"!") and not current(state).parent.exists()
    call(state,"new-attempt",main_pids,NEW,intent)

    state = campaign.group("application-exits-before-publish")
    with Popen([sys.executable,"-I","-S","-B","-c","import sys; sys.stdin.buffer.read()"],stdin=PIPE) as app:
        try:
            pids = [os.getpid(),app.pid]
            carried = original_intent(key,pids)
            job = campaign.start(state,"loses-process",key,pids,inject="fsync:delay_enter=1000ms:when=2")
            campaign.until(job,FILE_SYNC)
            app.stdin.close()
            status = app.wait(timeout=5)
            assert status == 0
            (state.parent/"APPLICATION-EXIT.json").write_text(json.dumps({"pid":app.pid,"exit":status})+"\n")
            trace = campaign.finish(job,(2,5,0))
            assert "renameat2(" not in trace and not request_path(state,carried).parent.exists()
        finally:
            app.stdin.close()

    state = campaign.group("base-is-symlink")
    base = state / "stream_handoffs"
    base.symlink_to(".",target_is_directory=True)
    before = fixture.observed_state(state)
    trace = call(state,"refused",main_pids,(2,6,0))
    assert fixture.observed_state(state) == before and "pwrite64(" not in trace

    state = campaign.group("locked-past-original-deadline")
    base = state/"stream_handoffs"
    base.mkdir(mode=0o700)
    fd = os.open(base,os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
        # Wait for the original monotonic deadline, not a simulated clock.
        start = time.monotonic_ns()
        trace = call(state,"deadline",main_pids,(2,8,0))
        duration = time.monotonic_ns()-start
        assert duration>=20000000000 and len(list(base.iterdir()))==0
        assert re.search(r"flock\([^\n]*EAGAIN",trace) and "renameat2(" not in trace
        (state.parent/"ACTUAL-DEADLINE.json").write_text(json.dumps({"elapsed_ns":duration})+"\n")
    finally:
        os.close(fd)

    state = campaign.group("sigkill-before-rename")
    job = campaign.start(state,"killed",key,main_pids,inject="fsync:delay_enter=1600ms:when=2")
    campaign.kill_own_tracee(job,FILE_SYNC)
    trace = campaign.finish(job,None)
    assert "renameat2(" not in trace and not current(state).parent.exists()
    assert list(current(state).parent.parent.glob(".prepare-*/request.json"))
    argv = [sys.executable,"-I","-S","-B",str(legacy)]
    with Popen(argv,stdin=PIPE,stdout=PIPE,stderr=PIPE) as listing:
        stdout,stderr = listing.communicate(json.dumps({"op":"list","state_dir":str(state)}).encode(),timeout=5)
    (state.parent/"legacy-list.stdout").write_bytes(stdout)
    (state.parent/"legacy-list.stderr").write_bytes(stderr)
    (state.parent/"legacy-list.receipt").write_text(json.dumps({"pid":listing.pid,"argv":argv,"exit":listing.returncode})+"\n")
    assert listing.returncode == 0 and not stderr and json.loads(stdout) == {"sessions":[]}
    call(state,"restart",main_pids,NEW,intent)
    record_is_original(current(state), intent, minimum_ms=start_ms)

    state = campaign.group("sigkill-after-rename-before-reply")
    job = campaign.start(state,"killed",key,main_pids,inject="write:delay_enter=1600ms:when=1")
    campaign.kill_own_tracee(job,DURABLE)
    campaign.finish(job,None)
    record_is_original(current(state), intent, minimum_ms=start_ms)
    old = fixture.observed_state(current(state))
    call(state,"restart",main_pids,REUSED,intent)
    assert fixture.observed_state(current(state)) == old


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable",type=Path)
    parser.add_argument("evidence",type=Path)
    args = parser.parse_args()
    output = args.evidence.resolve()
    output.mkdir(mode=0o700)
    campaign = Campaign(args.executable.resolve(),output)
    with Popen([sys.executable,"-I","-S","-B",str(Path(fixture.__file__)),"--fixture"],
               stdin=PIPE,stdout=PIPE) as worker:
        try:
            raw = worker.stdout.readline()
            (output/"FIXTURE.json").write_bytes(raw)
            tree = json.loads(raw)
            key = b"native-\xc3\xa9-prepare-publication"
            main_pids = [tree["leader"],tree["grandchild"]]
            alternate = [tree["leader"],tree["leaves"][-1]]
            cases(campaign,key,main_pids,alternate)
        finally:
            campaign.close()
            worker.stdin.close()
            status = worker.wait(timeout=8)
            (output/"FIXTURE-EXIT.json").write_text(json.dumps({"pid":worker.pid,"exit":status})+"\n")
            assert status == 0
    result = {"cases":len(campaign.rows),"results":campaign.rows,
              "source_original_broker_sha256":sha256(legacy.read_bytes()).hexdigest(),
              "native_elf_sha256":sha256(campaign.binary.read_bytes()).hexdigest(),
              "launch_authority":False,"provider_called":False}
    (output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(f"{len(campaign.rows)} native publication/recovery receipts passed")


if __name__ == "__main__":
    main()
