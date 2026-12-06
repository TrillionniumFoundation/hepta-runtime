#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Real Unix agent exchange against the complete original Rust lookup."""
import argparse
import ctypes
import hashlib
import json
import mmap
import os
from pathlib import Path
import select
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from types import ModuleType

SUPPORT = "834e3281953b48e3002a3bcc976c6f1173189610782afde09dbec8ca3a828a60"
INVALID, WAIT = 0xffffffff, 0xffffffdf
U64 = lambda raw, at=0: struct.unpack_from("<Q", raw, at)[0]
Q = lambda *values: struct.pack("<" + "Q" * len(values), *values)
ENCODE = lambda value: json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()

def admit(path, expected, guard, support):
    raw = guard.capture(path)
    assert support.pin(raw)["sha256"] == expected
    report = json.loads(raw)
    assert report["status"] == "PASS" and report["all_inputs_terminal_reread"] is True
    for name, identity in report["inputs"].items():
        target = Path(name)
        guard.capture(target, {key: identity[key] for key in ("bytes", "sha256")})
        assert guard.files[target] == identity, name
    return report

def frozen_tree(root):
    result = {}
    for path in [root, *sorted(root.rglob("*"))]:
        before = path.lstat()
        row = {name: getattr(before, name) for name in
            ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")}
        if stat.S_ISREG(before.st_mode):
            raw = path.read_bytes(); row.update(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        elif stat.S_ISLNK(before.st_mode): row["target"] = os.readlink(path)
        else: assert stat.S_ISDIR(before.st_mode) or stat.S_ISSOCK(before.st_mode), path
        after = path.lstat()
        assert all(getattr(after, name) == value for name, value in row.items() if name.startswith("st_")), path
        result[str(path.relative_to(root))] = row
    return result

class Original:
    def __init__(self, folder, binary, guard, support, environment=None):
        self.root, self.guard, self.support = folder, guard, support
        folder.mkdir()
        self.err = (folder / "stderr.bin").open("xb")
        env = {name:os.environ[name] for name in ("PATH","HOME","TMPDIR","LANG","LC_ALL") if name in os.environ}
        if environment is not None:env.update(environment)
        self.process = subprocess.Popen([str(binary)], cwd=folder, env=env,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.err)
        self.pending = bytearray(); self.ordinal = 0
        support.write(folder / "COMMAND.json", dict(argv=[str(binary)], cwd=str(folder), environment=env,
            exchange_seconds=60, cleanup_seconds=30, pid=self.process.pid))
        guard.capture(folder / "COMMAND.json")

    def call(self, value):
        self.ordinal += 1
        raw = ENCODE(value) + b"\n"
        path = self.root / (str(self.ordinal) + ".request.jsonl")
        path.write_bytes(raw); self.guard.capture(path)
        self.process.stdin.write(raw); self.process.stdin.flush()
        deadline = time.monotonic() + 60
        while b"\n" not in self.pending:
            left = deadline - time.monotonic()
            assert left > 0 and select.select([self.process.stdout], [], [], left)[0], "original exchange expired"
            part = os.read(self.process.stdout.fileno(), 65536)
            assert part, ("original exit", self.process.poll())
            self.pending.extend(part)
        line, tail = bytes(self.pending).split(b"\n", 1); self.pending[:] = tail
        path = self.root / (str(self.ordinal) + ".response.jsonl")
        path.write_bytes(line + b"\n"); self.guard.capture(path)
        result = json.loads(line)
        assert type(result["ok"]) is bool and type(result["typed_deadline"]) is bool and type(result["errno"]) is int
        return result

    def close(self, failed):
        if failed:
            if self.process.poll() is None: self.process.kill()
            self.process.wait(timeout=30)
        else:
            self.process.stdin.close()
            assert self.process.wait(timeout=30) == 0
            assert not self.process.stdout.read() and not self.pending
        for stream in (self.process.stdin, self.process.stdout, self.err):
            if not stream.closed: stream.close()
        self.support.write(self.root / "TERMINATION.json", dict(returncode=self.process.returncode, failed_cleanup=failed))
        self.guard.tree(self.root)

class Executable:
    def __init__(self, raw):
        self.raw = raw
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
        self.libc.mmap.restype = ctypes.c_void_p
        self.libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        self.libc.mprotect.restype = ctypes.c_int
        self.libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        self.libc.munmap.restype = ctypes.c_int
        self.usable = (len(raw) + 4095) & ~4095; self.total = self.usable + 8192
        self.base = self.libc.mmap(None, self.total, 0, 0x22, -1, 0)
        assert self.base != ctypes.c_void_p(-1).value
        self.address = self.base + 4096
        assert self.libc.mprotect(self.address, self.usable, 3) == 0
        ctypes.memmove(self.address, raw, len(raw))
        assert self.libc.mprotect(self.address, self.usable, 5) == 0

    def entry(self, symbol, signature, symbols):
        offset = symbols[symbol]
        assert type(offset) is int and 0 <= offset < len(self.raw)
        return ctypes.CFUNCTYPE(ctypes.c_uint64, *signature)(self.address + offset)

    def recheck(self):
        assert ctypes.string_at(self.address, len(self.raw)) == self.raw

    def close(self):
        self.recheck(); assert self.libc.munmap(self.base, self.total) == 0

class Images(ctypes.Structure):
    _fields_ = [(name, ctypes.c_void_p) for name in ("agent", "directory", "policy", "sha_stream", "error_text", "metadata")]

CALLBACK = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64)
IMAGE = ctypes.CFUNCTYPE(ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64)

def packet(path, deadline):
    raw = os.fsencode(path)
    return b"HPOASQ01" + Q(deadline & ((1 << 64)-1), deadline >> 64, len(raw), 0, 0, 0, 0) + raw

def decode(raw):
    assert len(raw) >= 192 and raw[:8] == b"HPOASR01"
    kind, error, count = (U64(raw, i) for i in (8, 16, 24))
    assert kind in (0, 1, 2) and error <= 4095 and len(raw) == 192 + count
    assert U64(raw, 56) == U64(raw, 176) == U64(raw, 184) == 0
    if kind:
        assert count and not any(raw[32:192]) and (kind != 2 or error == 0)
        text = raw[192:].decode()
        return dict(ok=False, error=text, display="observation SSH agent deadline" if kind == 2 else text,
            typed_deadline=kind == 2, errno=error)
    assert len(raw) == 192 and error == count == 0
    pid = struct.unpack_from("<q", raw, 32)[0]
    assert -(1 << 31) <= pid < (1 << 31) and U64(raw, 40) < 1 << 32 and U64(raw, 48) < 1 << 32
    return dict(ok=True, value=dict(stamp=list(struct.unpack_from("<10Q", raw, 64)),
        peer=[pid, U64(raw, 40), U64(raw, 48)], keys=list(raw[144:176])), typed_deadline=False, errno=0)

class Native:
    def __init__(self, mode, row, images, anchor, guard, support):
        self.mode, self.row, self.images, self.anchor = mode, row, images, anchor
        raw = guard.capture(Path(row["text"]), row["text_identity"])
        guard.capture(Path(row["elf"]), row["elf_identity"])
        self.code = Executable(raw); s = row["symbols"]
        ptr, size = ctypes.c_void_p, ctypes.c_uint64
        self.new = self.code.entry("runtime_pool_agent_snapshot_new_native", [ptr, ptr, ptr, size, ctypes.POINTER(ptr)], s)
        self.poll = self.code.entry("runtime_pool_agent_snapshot_poll_native", [ptr], s)
        self.result = self.code.entry("runtime_pool_agent_snapshot_result_native", [ptr, ctypes.POINTER(ptr), ctypes.POINTER(size)], s)
        self.free = self.code.entry("runtime_pool_agent_snapshot_free_native", [ptr], s)
        self.init = self.code.entry("hia_runtime_statx_native_init", [ptr], s)
        assert self.init(ctypes.byref(anchor)) == 0
        if mode == "observed":
            self.observed_new = self.code.entry("runtime_pool_agent_snapshot_new_observed_native",
                [ptr, ptr, ptr, size, ctypes.POINTER(ptr), CALLBACK, ptr], s)

    def begin(self, wire, callback=None, image_override=None):
        value = ctypes.create_string_buffer(wire, len(wire)); request = ctypes.c_void_p()
        table = self.images if image_override is None else image_override
        if callback is None: rc = self.new(ctypes.byref(table), ctypes.byref(self.anchor), value, len(wire), ctypes.byref(request))
        else: rc = self.observed_new(ctypes.byref(table), ctypes.byref(self.anchor), value, len(wire), ctypes.byref(request), callback, None)
        assert value.raw == wire
        return rc, request

    def call(self, wire, callback=None):
        rc, request = self.begin(wire, callback)
        assert rc == 0 and request.value
        waits = 0; started = time.monotonic()
        try:
            p = ctypes.c_void_p(1); n = ctypes.c_uint64(1)
            assert self.result(request, ctypes.byref(p), ctypes.byref(n)) == INVALID and not p.value and n.value == 0
            while True:
                rc = self.poll(request)
                if rc != WAIT: break
                waits += 1
                assert time.monotonic() - started < 60, "native exchange exceeded original 60s transport"
                time.sleep(0.0002)
            assert 192 <= rc <= 4288, (self.mode, hex(rc), waits)
            assert self.result(request, ctypes.byref(p), ctypes.byref(n)) == rc == n.value and p.value
            raw = ctypes.string_at(p, n.value)
            assert self.poll(request) == rc
            p2 = ctypes.c_void_p(); n2 = ctypes.c_uint64()
            assert self.result(request, ctypes.byref(p2), ctypes.byref(n2)) == rc and p2.value == p.value and n2.value == n.value
            assert ctypes.string_at(p2, n2.value) == raw
            return decode(raw), dict(return_value=rc, output=raw.hex(), waits=waits, elapsed_seconds=time.monotonic()-started)
        finally:
            assert self.free(request) == 0

class AgentServer:
    def __init__(self, path, body, *, declared=None, chunks=(), delay=0.0, linger=0.0, close_after=None, mode=0o775, mutation=None):
        self.path, self.body = path, body
        self.frame = struct.pack(">I", len(body) if declared is None else declared) + body
        if close_after is not None: self.frame = self.frame[:close_after]
        self.chunks, self.delay, self.linger, self.mutation = chunks, delay, linger, mutation
        self.rows, self.errors = [], []
        self.stop = threading.Event()
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.listener.bind(str(path)); os.chmod(path, mode)
        self.listener.listen(16); self.listener.settimeout(0.05)
        self.thread = threading.Thread(target=self.run)
        self.thread.start()

    def run(self):
        while not self.stop.is_set():
            try: connection, _ = self.listener.accept()
            except socket.timeout: continue
            except OSError as error:
                if not self.stop.is_set(): self.errors.append(repr(error))
                break
            row = dict(request="", sent=0, chunks=[], peer=None, mutation=None)
            try:
                connection.settimeout(5)
                row["peer"] = list(struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)))
                request = bytearray()
                while len(request) < 5:
                    part = connection.recv(5-len(request))
                    if not part: break
                    request.extend(part)
                row["request"] = bytes(request).hex()
                if request:
                    assert bytes(request) == bytes((0,0,0,1,11)), bytes(request).hex()
                if self.mutation:
                    self.mutation(self.path); row["mutation"] = "performed"
                if self.linger: self.stop.wait(self.linger)
                at = 0; ordinal = 0
                while at < len(self.frame) and not self.stop.is_set():
                    if self.delay: self.stop.wait(self.delay)
                    count = self.chunks[ordinal % len(self.chunks)] if self.chunks else len(self.frame)-at
                    part = self.frame[at:at+count]
                    connection.sendall(part); row["chunks"].append(len(part)); at += len(part); ordinal += 1
                row["sent"] = at
            except (BrokenPipeError, ConnectionResetError, socket.timeout) as error:
                row["transport_end"] = type(error).__name__
            except BaseException:
                self.errors.append(traceback.format_exc())
            finally:
                connection.close(); self.rows.append(row)

    def close(self):
        self.stop.set(); self.listener.close(); self.thread.join(timeout=30)
        assert not self.thread.is_alive() and not self.errors, self.errors

def identity_body(pairs):
    raw = b"\x0c" + struct.pack(">I", len(pairs))
    for left, right in pairs:
        raw += struct.pack(">I", len(left)) + left + struct.pack(">I", len(right)) + right
    return raw

def frame_cases():
    small = identity_body([(b"key", b"comment")])
    cases = [("one", small, {}), ("empty-strings", identity_body([(b"", b"")]), {}),
        ("two", identity_body([(bytes(range(256)), b"comment\0tail"), (b"\xff\0", b"unicode-\xe9\x9b\xaa")]), {}),
        ("sixty-four", identity_body([(bytes([i]), b"label"+bytes([i])) for i in range(64)]), {}),
        ("maximum-body", identity_body([(b"k"*65523, b"")]), {}),
        ("maximum-chunks", identity_body([(b"k"*65523, b"")]), dict(chunks=(17,1024,4096))),
        ("bytewise", small, dict(chunks=(1,), delay=0.001)),
        ("mixed-partials", identity_body([(b"k"*300, b"c"*127)]), dict(chunks=(1,2,3,7), delay=0.0005))]
    for mode in (0o600, 0o700, 0o770, 0o775, 0o777): cases.append(("socket-mode-"+oct(mode), small, dict(mode=mode)))
    for first in (0,1,5,11,13,255): cases.append(("response-type-"+str(first), bytes([first])+small[1:], {}))
    for count in (0,65,0xffffffff): cases.append(("identity-count-"+str(count), b"\x0c"+struct.pack(">I",count)+small[5:], {}))
    for n in (0,1,4,65537,0xffffffff): cases.append(("frame-length-"+str(n), b"", dict(declared=n)))
    for n in (0,1,2,3,4,5,8,9,10,12,len(small)+3): cases.append(("eof-"+str(n), small, dict(close_after=n)))
    cases += [("truncated-length", b"\x0c\0\0\0\x01\0\0\0", {}),
        ("truncated-identity", b"\x0c\0\0\0\x01\0\0\0\x05ab", {}),
        ("oversize-string", b"\x0c\0\0\0\x01\xff\xff\xff\xffab", {}),
        ("missing-comment", b"\x0c\0\0\0\x01\0\0\0\0", {}),
        ("extra-byte", small+b"x", {}),
        ("count-mismatch", b"\x0c\0\0\0\x02"+small[5:], {}),
        ("delayed-deadline", small, dict(linger=0.15)),
        ("high-deadline", small, {})]
    return cases

def compare_rows(a, support, guard, original, natives, fixture_root):
    rows, trees = [], {}
    cases = frame_cases()
    for ordinal, (name, body, options) in enumerate(cases):
        folder = fixture_root / ("f" + str(ordinal)); folder.mkdir(mode=0o700)
        path = folder / "agent"
        server = AgentServer(path, body, **options)
        row = dict(name=name, body=body.hex(), options=options, comparisons=[])
        try:
            expected = None
            for domain in ("original", "production", "observed"):
                deadline = time.monotonic_ns() + (40_000_000 if name == "delayed-deadline" else 5_000_000_000)
                if name == "high-deadline": deadline += 1 << 64
                request = dict(operation="lookup", path=str(path), deadline_low=deadline&((1<<64)-1), deadline_high=deadline>>64)
                if domain == "original":
                    value = original.call(request); transport = None; expected = value
                else:
                    value, transport = natives[domain].call(packet(path, deadline))
                    assert value == expected, (name, domain, expected, value)
                row["comparisons"].append(dict(domain=domain, request=request, result=value, transport=transport))
                # Give the deliberately slow peer time to retire this completed
                # connection before starting the next independent lookup.
                if name == "delayed-deadline": time.sleep(0.18)
        finally:
            server.close()
            row["server"] = server.rows
            target = a.output / "cases" / (str(ordinal) + ".json")
            support.write(target, row); guard.capture(target)
            trees[str(folder)] = frozen_tree(folder)
        rows.append(dict(name=name, report=str(target), identity=support.pin(guard.capture(target))))
    # Failures before entering timeout: no socket, wrong file, parent mode,
    # symlink, special socket bits, and a real long pathname socket.
    for index, name in enumerate(("missing", "regular", "symlink", "parent-mode", "special-mode", "long-path")):
        folder = fixture_root / ("b" + str(index)); folder.mkdir(mode=0o700)
        path = folder / "agent"; held = None
        if name == "regular": path.write_bytes(b"not a socket")
        elif name == "symlink": (folder/"target").write_bytes(b"x"); path.symlink_to(folder/"target")
        elif name in ("parent-mode", "special-mode"):
            held=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);held.bind(str(path))
            os.chmod(folder if name == "parent-mode" else path, 0o755 if name == "parent-mode" else 0o1700)
        elif name == "long-path":
            # Linux bind with a short cwd-relative pathname creates a physical
            # socket whose caller-visible absolute path exceeds SUN_LEN.
            sub=folder/("x"*90);sub.mkdir(mode=0o700);path=sub/"agent"
            held=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
            directory=os.open(sub,os.O_RDONLY|os.O_DIRECTORY)
            try: held.bind("/proc/self/fd/"+str(directory)+"/agent")
            finally: os.close(directory)
        row=dict(name=name, comparisons=[])
        try:
            expected=original.call(dict(operation="lookup",path=str(path),deadline_low=0,deadline_high=0))
            assert not expected["ok"] and not expected["typed_deadline"], (name,expected)
            row["comparisons"].append(dict(domain="original",result=expected))
            for domain,native in natives.items():
                value,transport=native.call(packet(path,0));assert value==expected,(name,domain,expected,value)
                row["comparisons"].append(dict(domain=domain,result=value,transport=transport))
        finally:
            if held:held.close()
            target=a.output/"cases"/("before-"+str(index)+".json")
            support.write(target,row);guard.capture(target);trees[str(folder)]=frozen_tree(folder)
        rows.append(dict(name=name,report=str(target),identity=support.pin(guard.capture(target))))
    return rows, trees

def malformed_carrier_controls(native, actual_images):
    rows=[]
    def invoke(final, high=0, wait_bad=False):
        final=bytes(final)
        @IMAGE
        def image(s,n,o,cap,w,wcap):
            if wcap<196608:
                ctypes.memmove(o,b"HGRWS002"+Q(1,196608,0),32);return 0xffffffd0
            if wait_bad:return WAIT
            if cap<len(final):
                ctypes.memmove(o,b"HGRWS002"+Q(2,len(final),0),32);return 0xffffffd0
            ctypes.memmove(o,final,len(final));return len(final)|high
        table=Images(*(getattr(actual_images,key) for key,_ in Images._fields_));table.agent=ctypes.cast(image,ctypes.c_void_p).value
        wire=packet("/unexecuted-private-control",0)
        rc,p=native.begin(wire,image_override=table);assert rc==0 and p.value
        try:code=native.poll(p)
        finally:assert native.free(p)==0
        return code
    base=bytearray(192);base[:8]=b"HPOASR01"
    for name,at,value in (("pid-high",32,0x100000001),("pid-positive-overflow",32,0x80000000),
        ("pid-negative-not-extended",32,0xffffffff),("uid-high",40,1<<32),("gid-high",48,1<<32),
        ("stamp-uid-high",80,1<<32),("stamp-mode-high",88,1<<32),("reserved-56",56,1),("reserved-176",176,1),("reserved-184",184,1),("status",8,3),
        ("success-errno",16,1),("extent",24,1)):
        value_raw=bytearray(base);struct.pack_into("<Q",value_raw,at,value)
        code=invoke(value_raw);assert code==INVALID,(name,code);rows.append(dict(name=name,return_value=code))
    for pid in (0,1,0x7fffffff,0xffffffff80000000,0xffffffffffffffff):
        value_raw=bytearray(base);struct.pack_into("<Q",value_raw,32,pid)
        code=invoke(value_raw);assert code==192;rows.append(dict(name="valid-pid-"+str(pid),return_value=code))
    for name,code in (("full-u64",invoke(base,1<<32)),("wait-without-retained-socket",invoke(base,wait_bad=True))):
        assert code==INVALID;rows.append(dict(name=name,return_value=code))
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","cold","support","build","original-build","extra","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--build-sha256",required=True);parser.add_argument("--original-sha256",required=True)
    a=parser.parse_args()
    for name in ("runtime","hepta","cold","support","build","original_build","extra"):
        setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.absolute();a.output.mkdir(mode=0o700);os.umask(0o022)
    (a.output/"cases").mkdir();temporary=a.output/"tmp";temporary.mkdir(mode=0o700);os.environ["TMPDIR"]=str(temporary)
    raw=a.support.read_bytes();assert hashlib.sha256(raw).hexdigest()==SUPPORT
    support=ModuleType("pool_agent_qualification_custody");support.__file__=str(a.support)
    exec(compile(raw,str(a.support),"exec",dont_inherit=True),support.__dict__)
    guard=support.Guard();started=time.monotonic();original=None;natives={};compiler=None
    result=dict(schema="hepta.runtime.pool-agent-snapshot-qualified.v1",status="FAIL",public_pool_qualified=False,
        core_dispatcher_qualified=False,agent_queue_or_owner_freeze_qualified=False)
    unraisable=[];prior_unraisable=sys.unraisablehook
    sys.unraisablehook=lambda info:unraisable.append(repr(info.exc_value))
    failed=True
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
        guard.capture(Path(__file__));guard.capture(a.support);guard.capture(Path(sys.executable).resolve(strict=True))
        built=admit(a.build/"RESULT.json",a.build_sha256,guard,support)
        prior=admit(a.original_build/"RESULT.json",a.original_sha256,guard,support)
        assert set(built["components"])=={"agent","directory","policy","sha_stream","error_text","metadata"}
        module_path=a.runtime/"scripts/public_hia_service_compiler.py"
        cm=support.module("pool_agent_normal_admission",module_path,guard.capture(module_path))
        compiler=cm.CurrentServiceCompiler(a.runtime,a.hepta,a.cold,a.output)
        producer_admission_raw=guard.capture(a.build/"COMPILER_ADMISSION.json",built["compiler_admission"])
        producer_admission=json.loads(producer_admission_raw)
        fresh_admission=compiler.authority
        assert set(producer_admission)==set(fresh_admission)
        for key in producer_admission:
            if key!="loaded_compiler_sources":assert producer_admission[key]==fresh_admission[key],key
        closures={}
        for domain,proof in (("producer",producer_admission),("consumer",fresh_admission)):
            closure=proof["loaded_compiler_sources"]
            for name,row in closure.items():
                assert compiler.sources[name]==row,(domain,name)
                guard.capture(a.hepta/name,{k:row[k] for k in ("bytes","sha256")})
            closures[domain]=closure
        producer_identity=dict(commit=producer_admission["source_identity"]["commit"],
            tree=producer_admission["source_identity"]["tree"],admission=support.pin(producer_admission_raw),
            native_cold_source_count=producer_admission["cold_limits"]["source_count"])
        support.write(a.output/"ADMISSION_RELATION.json",dict(
            producer=support.pin(producer_admission_raw),consumer=support.pin(guard.capture(a.output/"COMPILER_ADMISSION.json")),
            only_difference_allowed="loaded_compiler_sources",both_actual_loaded_closures=closures,
            both_closures_equal_admitted_complete_source_bytes=True))
        guard.capture(a.output/"ADMISSION_RELATION.json")
        components={}
        for name,row in built["components"].items():
            manifest=Path(row["manifest"]);metadata=json.loads(guard.capture(manifest,row["manifest_identity"]))
            assert guard.capture(Path(row["source"]),row["source_identity"])==guard.capture(manifest.parent/metadata["source"])
            guard.capture(Path(row["image"]),row["image_identity"])
            assert json.loads(guard.capture(manifest.parent/"build.json"))["compiler_dependency"]==producer_identity
            components[name]=dict(manifest=str(manifest),manifest_identity=row["manifest_identity"],
                source=row["source_identity"],image_identity=row["image_identity"])
        construction=dict(status="PASS",public_route_qualified=False,components=components,
            compiler_admission=support.pin(guard.capture(a.output/"COMPILER_ADMISSION.json")))
        support.write(a.output/"CONSTRUCTION.json",construction);guard.capture(a.output/"CONSTRUCTION.json")
        reader,loader=support.loader(a.runtime,guard)
        guard.capture(a.runtime/"scripts/hia_native_loader.py")
        images=reader.load_images(a.runtime,a.output)
        original_images={name:ctypes.string_at(image._address,image._size) for name,image in images.items()}
        assert all(support.pin(raw)==components[name]["image_identity"] for name,raw in original_images.items())
        table=Images(*(ctypes.cast(images[name]._entry,ctypes.c_void_p).value for name,_ in Images._fields_))
        anchor=(ctypes.c_uint64*4)()
        natives={name:Native(name,row,table,anchor,guard,support) for name,row in built["carriers"].items()}
        assert set(natives)=={"production","observed"}
        binary=Path(prior["binary"]["path"]);guard.capture(binary,{k:prior["binary"][k] for k in ("bytes","sha256")})
        original=Original(a.output/"original",binary,guard,support)
        fixture_root=Path(tempfile.mkdtemp(prefix="hpa-2c241863-",dir="/tmp"));os.chmod(fixture_root,0o700)
        rows,trees=compare_rows(a,support,guard,original,natives,fixture_root)
        controls=malformed_carrier_controls(natives["production"],table)
        extra=support.module("pool_agent_extra_controls",a.extra,guard.capture(a.extra),
            dict(Original=Original,AgentServer=AgentServer,identity_body=identity_body,packet=packet,decode=decode,
                CALLBACK=CALLBACK,INVALID=INVALID,WAIT=WAIT,Images=Images,frozen_tree=frozen_tree))
        additional=extra.run(a,support,guard,original,natives,table,fixture_root)
        assert not unraisable,unraisable
        support.write(a.output/"CONTROLS.json",controls);guard.capture(a.output/"CONTROLS.json")
        for path,before in trees.items():assert frozen_tree(Path(path))==before,path
        support.write(a.output/"FIXTURE_TREES.json",trees);guard.capture(a.output/"FIXTURE_TREES.json")
        for name,image in images.items():assert ctypes.string_at(image._address,image._size)==original_images[name]
        for native in natives.values():native.code.recheck()
        original.close(False);original=None
        compiler._recheck()
        for module in tuple(sys.modules.values()):
            filename=getattr(module,"__file__",None)
            if filename and Path(filename).is_file():
                p=Path(filename).resolve(strict=True)
                if p.is_relative_to(a.runtime) or p.is_relative_to(a.hepta):guard.capture(p)
        for path,before in trees.items():assert frozen_tree(Path(path))==before,path
        for path,before in json.loads(guard.capture(a.output/"EXTRA_FIXTURE_TREES.json")).items():
            assert frozen_tree(Path(path))==before,path
        guard.recheck()
        result.update(status="PASS",cases=len(rows),comparisons=2*len(rows),controls=len(controls),rows=rows,additional=additional,
            fixture_root=str(fixture_root),loader=loader,original_build=support.pin(guard.capture(a.original_build/"RESULT.json")),
            native_build=support.pin(guard.capture(a.build/"RESULT.json")),all_inputs_terminal_reread=True,
            complete_original_profile_unchanged=True,actual_unix_agent_exchanges=True,inputs=guard.identities())
        failed=False
    except BaseException:
        result["traceback"]=traceback.format_exc();raise
    finally:
        sys.unraisablehook=prior_unraisable
        if original is not None:original.close(True)
        for native in natives.values():native.code.close()
        result["elapsed_seconds"]=time.monotonic()-started
        support.write(a.output/"RESULT.json",result)
        print(json.dumps(dict(status=result["status"],cases=result.get("cases"),comparisons=result.get("comparisons"),
            controls=result.get("controls"),elapsed_seconds=result["elapsed_seconds"])),flush=True)

if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
