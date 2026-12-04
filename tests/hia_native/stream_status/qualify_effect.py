# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify the private native stream effect controller against real broker stdin."""
import argparse
import base64
from contextlib import ExitStack
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time

# Running this qualifier under -I makes the script directory unavailable to
# ordinary imports; load the separately tracked fixture by its exact path.
import importlib.util


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


listing = module("effect_list_fixture", Path(__file__).with_name("qualify_list.py"))
fixture = listing.fixtures


def native(binary, place, state, endpoint, frame, *, expected=(0, 0), inject=None, sends=1, alter=None):
    place.mkdir(mode=0o700)
    (place/"request").write_bytes(frame)
    argv = ["/usr/bin/strace", "--kill-on-exit", "-qq", "-yy", "-s", "104", "-e",
            "trace=execve,openat,newfstatat,readlink,connect,socket,getsockopt,sendto,recvfrom,ppoll,write",
            "-o", str(place/"syscalls")]
    for fault in inject or ():
        argv.extend(("-e", "inject="+fault))
    argv.append(str(binary))
    start = time.monotonic()
    with ExitStack() as resources:
        files = [resources.enter_context((place/name).open(mode)).fileno()
                 for name, mode in (("request","rb"), ("stdout","xb"), ("stderr","xb"))]
        for path in (state, endpoint):
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            files.append(fd)
            resources.callback(os.close, fd)
        actions = []
        for target, fd in enumerate(files):
            lent = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 20)
            resources.callback(os.close, lent)
            actions.append((os.POSIX_SPAWN_DUP2, lent, target))
        pid = os.posix_spawn(argv[0], argv, {}, file_actions=actions)
    status = None

    def ended():
        nonlocal status
        child, raw = os.waitpid(pid, os.WNOHANG)
        if child:
            status = os.waitstatus_to_exitcode(raw)
        return bool(child)

    try:
        if alter:
            trace = place/"syscalls"
            fixture.wait_for(lambda: trace.exists() and b'SO_PEERCRED' in trace.read_bytes(),
                             "candidate reached actual peer identity")
            alter()
        fixture.wait_for(ended, place.name, timeout=10)
    finally:
        if status is None:
            fixture.stop_child(pid)
    raw = (place/"stdout").read_bytes()
    trace = (place/"syscalls").read_bytes()
    receipt = {"pid":pid, "argv":argv, "exit":status, "elapsed":time.monotonic()-start,
               "stdout_sha256":sha256(raw).hexdigest(), "trace_sha256":sha256(trace).hexdigest()}
    fixture.record(place/"process.json", receipt)
    assert status == expected[0], (place.name, status, raw)
    if status == 64:
        assert not raw
        body = b""
    else:
        body = raw[32:]
        assert raw == b"HIHSSR01" + struct.pack("<3Q", *expected, len(body)) + body, (place.name, raw)
        assert bool(body) == (status == 0), (place.name, raw)
    calls = trace.splitlines()
    packets = [row for row in calls if row.startswith(b"sendto(") and b" = -" not in row]
    assert len(packets) == sends, (place.name, packets)
    for row in packets:
        assert b"MSG_NOSIGNAL" in row and (b'\\"write\\"' in row or b'\\"close\\"' in row), row
    assert sum(row.startswith(b"execve(") for row in calls) == 1
    assert not any(b"AF_INET" in row or row.startswith(b"write(") and not row.startswith(b"write(1<")
                   for row in calls)
    assert not any(row.startswith(b"openat(") and any(x in row for x in (b"O_CREAT", b"O_RDWR", b"O_WRONLY"))
                   for row in calls)
    receipt["successful_sends"] = len(packets)
    return (json.loads(body) if body else None), body, receipt


def command(session, key=None, payload=b""):
    if key is None:
        return b"HIHCLQ01" + session.encode() + b"\0"
    key = key.encode()
    return b"HIHWRQ01" + session.encode() + b"\0" + struct.pack("<2Q",len(key),len(payload)) + key + payload


def encoded_command(session, key, payload, profile):
    key = key.encode()
    return (b"HIHWEQ01" + session.encode() + b"\0" + struct.pack("<3Q",len(key),len(payload),profile)
            + key + payload)


def post_send_error_controls(binary, out):
    """Actual pipe/record failures must not turn an applied effect into refusal."""
    root = Path(__file__).resolve().parents[3]
    broker_file = root/"src/mcp/runtime/stream_broker.py"
    old = module("effect_error_broker", broker_file)
    transfer = module("effect_error_owner", root/"deploy/stream_handoff.py")
    out.mkdir(mode=0o700)
    cases = {}
    for number, kind in enumerate(("partial-write", "closed-input"), 101):
        place = out/str(number)
        place.mkdir(mode=0o700)
        state, sockets = place/"t", place/"s"
        state.mkdir(mode=0o700)
        sockets.mkdir(mode=0o700)
        if kind == "partial-write":
            app_code = """import os, time
from pathlib import Path
data = b''
while len(data) < 4096:
    data += os.read(0, 4096-len(data))
Path('consumed').write_bytes(data)
os.close(0)
while not Path('finish').is_file():
    time.sleep(.01)
"""
        else:
            app_code = """import os, time
from pathlib import Path
data = b''
while True:
    chunk = os.read(0, 4096)
    if not chunk:
        break
    data += chunk
Path('observed-eof').write_bytes(data)
while not Path('finish').is_file():
    time.sleep(.01)
"""
        with ExitStack() as resources:
            app = resources.enter_context(subprocess.Popen(
                [sys.executable,"-I","-S","-B","-c",app_code], cwd=place,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE))
            resources.callback(lambda: app.kill() if app.poll() is None else None)
            assert fcntl.fcntl(app.stdin.fileno(),fcntl.F_SETPIPE_SZ,4096) == 4096
            job, endpoint = listing.make_session(state,sockets,old,number,[old.identity(app.pid)])
            endpoint.mkdir(mode=0o700)
            assert len(os.fsencode(endpoint/"control.sock")) < 108, "use a short private output path"
            broker_argv = [sys.executable,"-I","-S","-B",str(broker_file),"--daemon",str(job)]
            broker = resources.enter_context(subprocess.Popen(
                broker_argv, cwd=place,
                stdout=resources.enter_context((place/"broker.stdout").open("xb")),
                stderr=resources.enter_context((place/"broker.stderr").open("xb"))))
            resources.callback(lambda: broker.kill() if broker.poll() is None else None)
            fixture.wait_for((job/"ready.json").is_file,"post-send error broker ready")
            accepted = transfer.transfer(endpoint/"handoff.sock",job.name,
                {"stdin_writer":app.stdin.fileno(),"stdout_reader":app.stdout.fileno(),
                 "stderr_reader":app.stderr.fileno()},[app.pid],acknowledge_quiesced_io=True)
            fixture.record(place/"transfer.json",accepted)
            for stream in (app.stdin,app.stdout,app.stderr):
                stream.close()
            if kind == "partial-write":
                payload = bytes(range(256))*256
                frame = command(job.name,"write_error_01",payload)
                _, _, sent = native(binary,place/"first",state,endpoint,frame,expected=(2,19))
                # A real application consumed a full pipe page before closing
                # its reader; write_all then raised EPIPE after that effect.
                assert (place/"consumed").read_bytes() == payload[:4096]
                journal = (job/"input_receipts.jsonl").read_bytes()
                retained, = [json.loads(row) for row in journal.splitlines()]
                assert retained["state"] == "intent" and "bytes_written" not in retained
                retry, _, recovered = native(binary,place/"same-id",state,endpoint,frame)
                assert retry == {**retained,"reused":True}
                assert (job/"input_receipts.jsonl").read_bytes() == journal
                observed = {"application_bytes":4096,"retained_state":"intent",
                            "same_id_reused_without_write":True}
            else:
                # Block the actual atomic state publication after the broker
                # closes its owned writer. No broker code or syscall is mocked.
                collision = job/("state.json.new-"+str(broker.pid))
                collision.write_text("controlled existing staging inode\n")
                frame = command(job.name)
                _, _, sent = native(binary,place/"first",state,endpoint,frame,expected=(2,19))
                fixture.wait_for((place/"observed-eof").is_file,"real application observed EOF")
                assert (place/"observed-eof").read_bytes() == b""
                assert json.loads((job/"state.json").read_bytes())["stdin_closed"] is False
                collision.unlink()
                retry, _, recovered = native(binary,place/"same-close",state,endpoint,frame)
                assert retry == {"session_id":job.name,"state":"input_closed"}
                assert json.loads((job/"state.json").read_bytes())["stdin_closed"] is True
                observed = {"application_observed_eof":True,"state_publication_failed":True,
                            "same_close_recovered":True}
            (place/"finish").touch()
            assert app.wait(timeout=5) == broker.wait(timeout=5) == 0
            cases[kind] = {"first":sent,"recovery":recovered,"observed":observed,
                           "app":{"pid":app.pid,"exit":app.returncode},
                           "broker":{"pid":broker.pid,"exit":broker.returncode,"argv":broker_argv}}
            fixture.record(place/"RESULT.json",cases[kind])
    fixture.record(out/"RESULT.json",cases)
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--legacy-mcp", type=Path, required=True)
    parser.add_argument("--legacy-sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    root = Path(__file__).resolve().parents[3]
    broker_file = root/"src/mcp/runtime/stream_broker.py"
    old = module("effect_broker",broker_file)
    transfer = module("effect_owner",root/"deploy/stream_handoff.py")
    observer = module("effect_mcp",root/"tests/hia_native/public_read_default/configured_network.py")
    out = args.output.absolute()
    out.mkdir(mode=0o700)
    state, sockets, mcp = (out/name for name in ("t","s","mcp"))
    for path in (state,sockets,mcp):
        path.mkdir(mode=0o700)
    binary = args.package.resolve(strict=True)/"hia-stream-final-status"
    binding = json.loads((binary.parent/"PACKAGE.json").read_bytes())
    digest = sha256(binary.read_bytes()).hexdigest()
    assert digest == binding["elf_sha256"] and binding["private_stream_effect"]
    rust = args.legacy_mcp.resolve(strict=True)
    assert sha256(rust.read_bytes()).hexdigest() == args.legacy_sha256
    config = mcp/"runtime.json"
    fixture.record(config, {"state_dir":str(state),"controller_workspace_roots":[str(out)],
                            "hosts":{"fixture":{"ssh_target":"unused.invalid","remote_state_dir":"/untouched"}}})
    app_code = """from pathlib import Path
import sys, time
while not Path('prefix-size').is_file():
    time.sleep(.01)
n = int(Path('prefix-size').read_text())
Path('drained-prefix').write_bytes(sys.stdin.buffer.read(n))
while not Path('drain').is_file():
    time.sleep(.01)
Path('received').write_bytes(sys.stdin.buffer.read())
print('real EOF', flush=True)
while not Path('exit-now').is_file():
    time.sleep(.01)
"""
    app_argv = [sys.executable,"-I","-S","-B","-c",app_code]
    cases, public, mcp_run = {}, {}, {}
    with ExitStack() as resources:
        app = resources.enter_context(subprocess.Popen(app_argv,cwd=out,stdin=subprocess.PIPE,
                                                       stdout=subprocess.PIPE,stderr=subprocess.PIPE))
        resources.callback(lambda:app.kill() if app.poll() is None else None)
        assert fcntl.fcntl(app.stdin.fileno(),fcntl.F_SETPIPE_SZ,4096) == 4096
        job, endpoint = listing.make_session(state,sockets,old,93,[old.identity(app.pid)])
        endpoint.mkdir(mode=0o700)
        assert len(os.fsencode(endpoint/"control.sock")) < 108, "use a short private output path"
        journal = job/"input_receipts.jsonl"
        # A retained intent has no trustworthy byte count. Neither transport
        # may turn it into a new write, even with the exact original bytes.
        intent_data = b"must remain uncertain"
        fixture.record(journal, {"request_id":"prior_01","state":"intent","length":len(intent_data),
                                 "sha256":sha256(intent_data).hexdigest()})
        retained = journal.read_bytes()
        broker_argv = [sys.executable,"-I","-S","-B",str(broker_file),"--daemon",str(job)]
        broker = resources.enter_context(subprocess.Popen(broker_argv,cwd=out,
                       stdout=resources.enter_context((out/"broker.stdout").open("xb")),
                       stderr=resources.enter_context((out/"broker.stderr").open("xb"))))
        resources.callback(lambda:broker.kill() if broker.poll() is None else None)
        ready = job/"ready.json"
        fixture.wait_for(ready.is_file,"real broker ready")
        mcp_argv = observer.traced(mcp,"runtime",[str(rust),"mcp","--runtime-config",str(config)])
        exchange = resources.enter_context(observer.session(mcp_argv,mcp,mcp_run))
        _, hello = exchange("initialize",1,{"protocolVersion":"2025-06-18","capabilities":{},
                                            "clientInfo":{"name":"native-stream-control","version":"1"}})
        assert hello["result"]["protocolVersion"] == "2025-06-18"
        exchange("notifications/initialized")

        def apply(label, key=None, data=b"", *, frame=None, socket_dir=endpoint, **options):
            if frame is None:
                frame = command(job.name,key,data)
            value, raw, receipt = native(binary,out/label,state,socket_dir,frame,**options)
            cases[label] = receipt
            return value, raw

        def encoded(label, key, data, policy, **options):
            return apply(label, frame=encoded_command(job.name,key,data,policy), **options)

        def original(label, tool, key=None, data=b"", error=None):
            params = {"session_id":job.name}
            if key:
                params.update(request_id=key,data_base64=base64.b64encode(data).decode())
            raw, reply = exchange("tools/call",2+len(public),{"name":"stream_handoff_"+tool,"arguments":params})
            result = reply["result"]
            content, = result["content"]
            (mcp/(label+".json")).write_bytes(raw+b"\n")
            public[label] = sha256(raw).hexdigest()
            if error:
                assert result.get("isError") is True and error in content["text"], reply
                return None
            assert not result.get("isError"), reply
            return content["text"].encode()

        broker_error = (2,19)
        apply("before-owner","preowner_1",b"unchanged",expected=broker_error)
        original("before-owner","write","preowner_1",b"unchanged",error="closed or not accepted")
        assert journal.read_bytes() == retained
        apply("invalid-id","q invalid",expected=(2,18),sends=0)
        apply("short-id","short",expected=(2,18),sends=0)
        apply("truncated",frame=command(job.name,"truncated",b"abc")[:-1],expected=(64,0),sends=0)
        apply("trailing",frame=command(job.name)+b"x",expected=(64,0),sends=0)
        apply("exceeds-64k","too-large",bytes(65537),expected=(64,0),sends=0)
        encoded("exceeds-90k-envelope","wirebound",b"A"*(90*1024+1),9,expected=(64,0),sends=0)
        encoded("exceeds-decoded-64k","bodybound",base64.b64encode(bytes(65537)),9,expected=(2,18),sends=0)
        encoded("strict-surplus","strict_01",b"AAAA=",9,expected=(2,18),sends=0)
        encoded("desktop-partial-surplus","desktop_1",b"AA===",8,expected=(2,18),sends=0)
        encoded("invalid-alphabet","base64_01",b"Zm8_",9,expected=(2,18),sends=0)
        encoded("invalid-policy","policy_01",b"",10,expected=(2,18),sends=0)
        apply("wrong-dir","unbound_1",b"x",socket_dir=sockets,expected=(2,10),sends=0)
        ready_raw = ready.read_bytes()
        wrong = json.loads(ready_raw)
        wrong["pid"] = app.pid
        old.atomic(ready,wrong)
        apply("wrong-kernel-pid","wrong_pid",b"x",expected=(2,11),sends=0)
        ready.write_bytes(ready_raw)
        apply("ready-changed","race_ready",b"x",expected=(2,10),sends=0,
              inject=["getsockopt:delay_exit=550ms:when=1"],alter=lambda: old.atomic(ready,json.loads(ready_raw)))
        assert journal.read_bytes() == retained
        handles = {"stdin_writer":app.stdin.fileno(),"stdout_reader":app.stdout.fileno(),"stderr_reader":app.stderr.fileno()}
        accepted = transfer.transfer(endpoint/"handoff.sock",job.name,handles,[app.pid],acknowledge_quiesced_io=True)
        fixture.record(out/"real-transfer.json",accepted)
        for stream in (app.stdin,app.stdout,app.stderr):
            stream.close()
        previous, raw = apply("retained-intent","prior_01",intent_data)
        assert previous["state"] == "intent" and previous["reused"] and "bytes_written" not in previous
        assert raw == original("retained-intent","write","prior_01",intent_data)
        assert journal.read_bytes() == retained
        empty, _ = apply("empty","empty_01")
        assert empty["bytes_written"] == 0 and empty["state"] == "confirmed" and not empty["reused"]
        assert encoded("empty-reuse","empty_01",b"",9)[1] == original("empty-reuse","write","empty_01")
        host_bytes = b"\x00\x00\x00"
        one, _ = encoded("desktop-compatible-surplus","linux_01",b"AAAA=",8)
        assert one["bytes_written"] == 3 and one["sha256"] == sha256(host_bytes).hexdigest()
        assert apply("desktop-reuse-as-raw","linux_01",host_bytes)[1] == original("desktop-reuse","write","linux_01",host_bytes)
        pad, _ = encoded("strict-noncanonical-pad","padbits1",b"Zh==",9)
        assert pad["bytes_written"] == 1 and pad["sha256"] == sha256(b"f").hexdigest()
        assert encoded("strict-reuse-canonical","padbits1",b"Zg==",9)[1] == original("strict-reuse","write","padbits1",b"f")
        encoded_prefix = host_bytes + b"f"
        mixed = b"native\0stdin\xff\n"
        receipt, _ = apply("native-confirmed","real_001",mixed,inject=["sendto:error=EINTR:when=1"])
        assert receipt["bytes_written"] == len(mixed) and receipt["sha256"] == sha256(mixed).hexdigest()
        before = journal.read_bytes()
        assert apply("native-reuse","real_001",mixed)[1] == original("native-reuse","write","real_001",mixed)
        apply("reused-different","real_001",b"other",expected=broker_error)
        assert journal.read_bytes() == before
        lost = b"committed once despite lost reply"
        apply("lost-reply","lost_001",lost,expected=(2,19),inject=["recvfrom:error=EIO:when=1"])
        fixture.wait_for(lambda: b'"request_id": "lost_001"' in journal.read_bytes().splitlines()[-1]
                         and b'"state": "confirmed"' in journal.read_bytes().splitlines()[-1],
                         "actual original broker completed lost acknowledgement")
        before = journal.read_bytes()
        applied, raw = apply("lost-reply-reuse","lost_001",lost)
        assert applied["reused"] is True and raw == original("lost-reply-reuse","write","lost_001",lost)
        assert journal.read_bytes() == before
        large = bytes(range(256))*256
        # Leave a clean 4096-byte slot so this test also observes a nonzero partial write.
        consumed = encoded_prefix + mixed + lost
        (out/"prefix-pending").write_text(str(len(consumed)))
        (out/"prefix-pending").rename(out/"prefix-size")
        prefix = out/"drained-prefix"
        fixture.wait_for(lambda:prefix.is_file() and prefix.stat().st_size==len(consumed),"real app drained prefix")
        assert prefix.read_bytes() == consumed
        part, _ = encoded("partial-64k","partial_1",base64.b64encode(large),9)
        assert part["state"] == "partial_or_uncertain" and part["bytes_written"] == 4096
        assert 4.9 < cases["partial-64k"]["elapsed"] < 8.0
        before = journal.read_bytes()
        assert apply("partial-reuse","partial_1",large)[1] == original("partial-reuse","write","partial_1",large)
        assert journal.read_bytes() == before
        apply("close-lost-reply", expected=(2,19), inject=["recvfrom:error=EIO:when=1"])
        fixture.wait_for(lambda:json.loads((job/"state.json").read_bytes())["stdin_closed"],
                         "broker closed input after lost response")
        assert apply("close-live")[1] == original("close-live","close")
        after = json.loads(original("after-close","status"))
        assert after["state"] == "accepted" and after["stdin_closed"] and after["all_applications_alive"]
        apply("write-after-close","closed_1",expected=broker_error)
        assert journal.read_bytes() == before
        (out/"drain").touch(exist_ok=False)
        received = out/"received"
        fixture.wait_for(lambda:received.is_file() and received.stat().st_size == 4096,"actual application EOF")
        assert received.read_bytes() == large[:4096]
        (out/"exit-now").touch(exist_ok=False)
        assert app.wait(timeout=6) == broker.wait(timeout=6) == 0
        assert (job/"stdout.log").read_bytes() == b"real EOF\n"
        assert apply("close-final",sends=0)[1] == original("close-final","close")
        apply("write-final","closed_2",expected=(2,20),sends=0)
        for member in ("input_receipts.jsonl","handoff_receipt.json","final.json","stdout.log"):
            (out/("retained-"+member)).write_bytes((job/member).read_bytes())
        process = {"app":{"pid":app.pid,"exit":app.returncode,"argv":app_argv},
                   "broker":{"pid":broker.pid,"exit":broker.returncode,"argv":broker_argv}}
    errors = post_send_error_controls(binary,out/"errors")
    fixture.record(out/"RESULT.json",{"elf_sha256":digest,"cases":cases,"post_send_errors":errors,"legacy_public":public,
                   "mcp":mcp_run,"actual_processes":process,"provider_calls":0,
                   "scope":"private HIA effects, original live broker journal and independent original MCP"})
    print(json.dumps({"cases":len(cases),"post_send_errors":len(errors),
                      "legacy_public":len(public),"elf_sha256":digest}))


if __name__ == "__main__":
    main()
