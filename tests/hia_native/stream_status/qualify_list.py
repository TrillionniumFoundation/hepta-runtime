# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare the native stream list with the actual legacy broker and its archives."""
import argparse
from contextlib import ExitStack
import fcntl
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

def helper_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fixtures = helper_module("stream_archive_fixture", Path(__file__).with_name("qualify_archive.py"))


def native_list(elf, place, state, socket_root, limit, expected=(0, 0), reference=None,
                *, inject=None, change=None):
    place.mkdir(mode=0o700)
    (place/"stdin").write_bytes(b"HIHLIQ01" + struct.pack("<Q", limit))
    argv = ["/usr/bin/strace", "--kill-on-exit", "-qq", "-yy", "-s", "105", "-e",
            "trace=execve,openat,fstat,newfstatat,readlink,getdents64,lseek,close,dup3,fcntl,socket,"
            "connect,sendto,recvfrom,write", "-o", str(place/"syscalls")]
    if inject:
        argv += ["-e", "inject=" + inject]
    argv.append(str(elf))
    with ExitStack() as files:
        streams = [files.enter_context((place/name).open(mode)).fileno()
                   for name, mode in (("stdin","rb"), ("stdout","xb"), ("stderr","xb"))]
        for path in (state, socket_root):
            if path is None:
                continue
            directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
            files.callback(os.close, directory)
            streams.append(directory)
        actions = []
        if socket_root is None:
            actions.append((os.POSIX_SPAWN_CLOSE, 4))
        for target, source in enumerate(streams):
            lent = fcntl.fcntl(source, fcntl.F_DUPFD_CLOEXEC, 20)
            files.callback(os.close, lent)
            actions.append((os.POSIX_SPAWN_DUP2, lent, target))
        pid = os.posix_spawn(argv[0], argv, {}, file_actions=actions)
    exit_code = None

    def done():
        nonlocal exit_code
        ended, status = os.waitpid(pid, os.WNOHANG)
        if ended:
            exit_code = os.waitstatus_to_exitcode(status)
        return bool(ended)

    try:
        trace = place/"syscalls"
        if change:
            fixtures.wait_for(lambda: trace.exists() and "getdents64(" in trace.read_text(),
                              "list observed the directory")
            change()
        fixtures.wait_for(done, str(place), timeout=24)
    finally:
        if exit_code is None:
            fixtures.stop_child(pid)
    raw = (place/"stdout").read_bytes()
    trace = (place/"syscalls").read_bytes()
    record = {"argv": argv, "pid": pid, "exit": exit_code, "raw_sha256": sha256(raw).hexdigest(),
              "trace_sha256": sha256(trace).hexdigest()}
    fixtures.record(place/"process.json", record)
    assert exit_code == expected[0], (place.name, record, raw[:120])
    body = b"" if reference is None else fixtures.canonical(reference)
    assert raw == b"HIHSSR01" + struct.pack("<3Q", *expected, len(body)) + body, (place.name, raw[:120])
    if reference is not None:
        (place/"expected.json").write_bytes(body)
    calls = trace.splitlines()
    assert sum(row.startswith(b"execve(") for row in calls) == 1
    assert not any(b"AF_INET" in row or row.startswith(b"write(") and not row.startswith(b"write(1<")
                   for row in calls)
    assert not any(row.startswith(b"openat(") and any(x in row for x in (b"O_CREAT", b"O_RDWR", b"O_WRONLY"))
                   for row in calls)
    for row in calls:
        if row.startswith(b"connect("):
            assert b'/proc/self/fd/4/control.sock' in row and b"AF_UNIX" in row
        if row.startswith(b"sendto("):
            assert b"status" in row and b"MSG_NOSIGNAL" in row
    record["connects"] = sum(row.startswith(b"connect(") for row in calls)
    record["sends"] = sum(row.startswith(b"sendto(") for row in calls)
    return record


def original(broker_path, place, state, limit, expected_exit=0):
    argv = [sys.executable, "-I", "-S", "-B", str(broker_path)]
    raw = fixtures.canonical({"op":"list", "state_dir":str(state), "limit":max(1, min(128,limit))})
    place.mkdir(mode=0o700)
    with subprocess.Popen(argv, cwd=place, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        result, errors = proc.communicate(raw, timeout=21)
    for name, value in (("stdin",raw), ("stdout",result), ("stderr",errors)):
        (place/name).write_bytes(value)
    fixtures.record(place/"process.json", {"argv":argv, "pid":proc.pid, "exit":proc.returncode})
    assert proc.returncode == expected_exit, (place, errors)
    return json.loads(result) if proc.returncode == 0 else errors


def session_number(n):
    return "stream-" + format(n,"064x")


def make_session(state, sockets, broker, n, app_ids, *, final=False):
    name = session_number(n)
    folder = state/"stream_handoffs"/name
    folder.mkdir(mode=0o700, parents=True)
    socket_path = sockets/sha256(name.encode()).hexdigest()[:24]
    request = {"schema":"native-stream-handoff-v1","session_id":name,"socket_root":str(socket_path),
               "application_identities":app_ids,"created_unix_ms":1}
    broker.atomic(folder/"request.json",request,True)
    if final:
        broker.atomic(folder/"final.json",
                      {"session_id":name,"state":"exited","application_identities":app_ids,
                       "stdout_eof":True,"stderr_eof":True,"output_complete":True},True)
    return folder, socket_path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--legacy-mcp", type=Path, help="optionally compare with an independently pinned Rust MCP")
    parser.add_argument("--legacy-sha256", help="SHA-256 of the independently built Rust oracle")
    args = parser.parse_args()
    if bool(args.legacy_mcp) != bool(args.legacy_sha256):
        parser.error("--legacy-mcp and --legacy-sha256 are required together")
    os.umask(0o077)
    out = args.output.absolute()
    out.mkdir(mode=0o700)
    binary = args.package.resolve(strict=True)/"hia-stream-final-status"
    package = json.loads((binary.parent/"PACKAGE.json").read_bytes())
    digest = sha256(binary.read_bytes()).hexdigest()
    assert package["elf_sha256"] == digest
    repo = Path(__file__).resolve().parents[3]
    broker_path = repo/"src/mcp/runtime/stream_broker.py"
    broker = helper_module("original_list_broker",broker_path)
    transfer = helper_module("original_owner_transfer",repo/"deploy/stream_handoff.py")
    cases = {}
    public_cases = {}

    def compare(label, state, limit, *, sockets=None, public=None, **options):
        ref = original(broker_path,out/("old-"+label),state,limit)
        cases[label] = native_list(binary,out/label,state,sockets,limit,reference=ref,**options)
        if public:
            arguments = {} if limit==64 else {"limit":limit}
            _, response = public("tools/call",2+len(public_cases),
                                 {"name":"stream_handoff_list","arguments":arguments})
            result = response["result"]
            assert not result.get("isError",False), response
            content, = result["content"]
            text = content["text"].encode()
            assert text == (out/label/"stdout").read_bytes()[32:]
            public_cases[label] = sha256(text).hexdigest()
        return ref

    st = out/"t"
    st.mkdir(mode=0o700)
    assert compare("absent-root",st,64) == {"sessions":[]}
    base = st/"stream_handoffs"
    base.mkdir(mode=0o700)
    assert compare("empty-root",st,64) == {"sessions":[]}

    sockets = out/"s"
    sockets.mkdir(mode=0o700)
    app_argv = [sys.executable,"-I","-S","-B","-c",
                "import sys; assert sys.stdin.buffer.read() == b''; sys.stdout.write('real-list-application')"]
    with ExitStack() as resources:
        public = None
        public_receipt = {}
        if args.legacy_mcp:
            rust = args.legacy_mcp.resolve(strict=True)
            assert sha256(rust.read_bytes()).hexdigest() == args.legacy_sha256
            observer = helper_module("legacy_observer",repo/"tests/hia_native/public_read_default/configured_network.py")
            observer_out = out/"legacy-mcp"
            observer_out.mkdir(mode=0o700)
            config = observer_out/"runtime.json"
            fixtures.record(config, {"state_dir":str(st), "controller_workspace_roots":[str(out)],
                "hosts":{"fixture":{"ssh_target":"unused.invalid","remote_state_dir":"/untouched"}}})
            argv = observer.traced(observer_out,"runtime",[str(rust),"mcp","--runtime-config",str(config)],False)
            public = resources.enter_context(observer.session(argv,observer_out,public_receipt))
            _, hello = public("initialize",1,{"protocolVersion":"2025-06-18","capabilities":{},
                                              "clientInfo":{"name":"stream-list-oracle","version":"1"}})
            assert hello["result"]["protocolVersion"]=="2025-06-18"
            public("notifications/initialized")
        app = resources.enter_context(subprocess.Popen(app_argv, cwd=out, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE))
        resources.callback(lambda: app.kill() if app.poll() is None else None)
        ids = [broker.identity(app.pid)]
        first, first_socket = make_session(st,sockets,broker,7,ids)
        second, second_socket = make_session(st,sockets,broker,9,ids)
        assert len(os.fsencode(first_socket/"control.sock")) < 108, "use a shorter output path"
        daemons = []
        for folder, endpoint in ((first,first_socket),(second,second_socket)):
            endpoint.mkdir(mode=0o700)
            argv = [sys.executable,"-I","-S","-B",str(broker_path),"--daemon",str(folder)]
            daemon = resources.enter_context(subprocess.Popen(argv, cwd=out,
                stdout=resources.enter_context((out/(endpoint.name+".stdout")).open("xb")),
                stderr=resources.enter_context((out/(endpoint.name+".stderr")).open("xb"))))
            resources.callback(lambda child=daemon: child.kill() if child.poll() is None else None)
            daemons.append((argv,daemon))
            fixtures.wait_for((folder/"ready.json").is_file, "original broker ready")
        first_read = compare("two-real-waiting",st,64,sockets=sockets,public=public)
        assert [v["status"]["state"] for v in first_read["sessions"]] == ["waiting_for_owner"]*2
        assert cases["two-real-waiting"]["connects"] == 2 and cases["two-real-waiting"]["sends"] == 2
        handles = {"stdin_writer":app.stdin.fileno(), "stdout_reader":app.stdout.fileno(),
                   "stderr_reader":app.stderr.fileno()}
        ack = transfer.transfer(first_socket/"handoff.sock",first.name,handles,[app.pid],
                                acknowledge_quiesced_io=True)
        fixtures.record(out/"real-transfer.json",ack)
        assert ack["receipt_sha256"] == sha256((first/"handoff_receipt.json").read_bytes()).hexdigest()
        for pipe in (app.stdin,app.stdout,app.stderr):
            pipe.close()
        accepted = compare("real-accepted-waiting",st,64,sockets=sockets,public=public)
        assert [v["status"]["state"] for v in accepted["sessions"]] == ["accepted","waiting_for_owner"]
        assert compare("explicit-zero-limit",st,0,sockets=sockets,public=public)["sessions"][0]["session_id"]==first.name
        refused = native_list(binary,out/"no-socket-root",st,None,64,expected=(2,10))
        assert refused["connects"] == refused["sends"] == 0
        cases["no-socket-root"] = refused
        wrong = out/"w"
        wrong.mkdir(mode=0o700)
        (wrong/first_socket.name).mkdir(mode=0o700)
        refused = native_list(binary,out/"wrong-socket-root",st,wrong,64,expected=(2,10))
        assert refused["connects"] == refused["sends"] == 0
        cases["wrong-socket-root"] = refused
        assert fixtures.original(out,broker_path,st,first.name,"close-real-owner","close")["state"]=="input_closed"
        assert app.wait(timeout=6) == daemons[0][1].wait(timeout=6) == 0
        mixed = compare("real-final-waiting",st,64,sockets=sockets,public=public)
        assert [v["status"]["state"] for v in mixed["sessions"]] == ["exited","waiting_for_owner"]
        assert cases["real-final-waiting"]["connects"] == 1
        assert (first/"stdout.log").read_bytes() == b"real-list-application"
        daemons[1][1].terminate()
        assert daemons[1][1].wait(timeout=6) == -15
        fixtures.record(out/"actual-processes.json", {"app":{"argv":app_argv,"pid":app.pid,"exit":app.returncode},
            "first_broker":{"argv":daemons[0][0],"pid":daemons[0][1].pid,"exit":daemons[0][1].returncode},
            "waiting_broker":{"argv":daemons[1][0],"pid":daemons[1][1].pid,"exit":-15,"controlled_stop":True}})

    bounded = out/"bounded"
    bounded.mkdir(mode=0o700)
    for number in reversed(range(200,333)):
        make_session(bounded,sockets,broker,number,ids,final=True)
    ordered = bounded/"stream_handoffs"
    for number in reversed(range(1,151)):
        orphan = ordered/session_number(number)
        orphan.mkdir(mode=0o700)
        if number % 17 == 0:
            (orphan/"request.json").write_bytes(b"{}\n")
    (ordered/session_number(0)).write_bytes(b"not a session directory")
    (ordered/"ordinary-directory").mkdir()
    values = compare("default-64",bounded,64)
    assert [v["session_id"] for v in values["sessions"]] == [session_number(n) for n in range(200,264)]
    values = compare("max-128-after-orphans",bounded,(1<<64)-1)
    assert [v["session_id"] for v in values["sessions"]] == [session_number(n) for n in range(200,328)]
    compare("getdents-eintr",bounded,1,inject="getdents64:error=EINTR:when=1")
    cases["malformed-getdents"] = native_list(binary,out/"malformed-getdents",bounded,None,1,
        expected=(2,17),inject="getdents64:retval=1:when=1")
    cases["directory-race"] = native_list(binary,out/"directory-race",bounded,None,1,
        expected=(2,7),inject="getdents64:delay_exit=450ms:when=1",
        change=lambda:(ordered/session_number(180)).mkdir(mode=0o700))

    bad = ordered/session_number(201)/"request.json"
    bad.write_bytes(b'{"truncated":')
    compare("later-error-not-read-past-limit",bounded,1)
    error = original(broker_path,out/"old-malformed-selected",bounded,2,expected_exit=1)
    assert b"JSONDecodeError" in error
    cases["malformed-selected"] = native_list(binary,out/"malformed-selected",bounded,None,2,expected=(2,8))

    wide = out/"wide"
    wide.mkdir(mode=0o700)
    for number in (1,2):
        job, _ = make_session(wide,sockets,broker,number,ids,final=True)
        final = json.loads((job/"final.json").read_bytes())
        final["retained_note"] = "é" * 24000
        fixtures.record(job/"final.json",final)
    decoded = original(broker_path,out/"old-large-ascii-wire",wide,2)
    assert len((out/"old-large-ascii-wire/stdout").read_bytes()) > 256*1024
    assert len(fixtures.canonical(decoded)) < 256*1024
    cases["legacy-ascii-wire-bound"] = native_list(binary,out/"legacy-ascii-wire-bound",wide,None,2,
                                                   expected=(2,6))

    fixtures.record(out/"RESULT.json", {"scope":"real broker list, native private ABI; no current MCP dispatch",
        "elf_sha256":digest,"cases":cases,"legacy_mcp":public_receipt,"legacy_public_exact":public_cases,
        "application":json.loads((out/"actual-processes.json").read_bytes())})
    print(json.dumps({"cases":len(cases),"elf_sha256":digest}))


if __name__ == "__main__":
    main()
