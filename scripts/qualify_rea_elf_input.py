# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Pure ELF input component: real owned Value + number continuation + original Rust results.
No filesystem/network/process policy is exercised by the HIA component.
The independent paused Btree gate is not imported, called, or resumed.
"""
from pathlib import Path
import ctypes, hashlib, json, mmap, os, platform, stat, struct, sys, time, traceback

SHA = lambda b: hashlib.sha256(b).hexdigest()
INPUT_SOURCE_SHA = "df433afaa06ef88d1e4a6a4cc329bd3c6b55f1e334f176dbd0508afc707924e6"
CASE_SHA = "2f3b97fb69f0fdd82cc627715969fe8fe59a2dfd511ada0cbc64a4860f650ceb"
CAPTURE_SHA = "df7690907406dd68c79416adbe4da708c9fadb968963ef1a935b1295e683040b"
JS_SOURCE_SHA = "a5aacbce6e941acdfc2b34ebafaca2e75889e4d18368e166458c43b358d7fdb4"
JS_IMAGE_SHA = "1fc6d2108f1a25007ef5ad2eef0d05ab83ed93b8e864cb2f401d2f04012c7142"
NUMBER_SOURCE_SHA = "eb7bf96e7944d8d69fa0ee441ecbf3fc2a79daaa233a3f9706f0fc324eb39f7d"
GUARD = b"\x91" * 64
INVALID, CAPACITY = 0xffffffff, 0xfffffffe
ARENA_MIN = 77824

def identity(s):
    return [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns]

class FrozenFiles:
    """All executed images and imported helper code consume the captured bytes."""
    def __init__(self):
        self.raw = {}
        self.records = {}
    def read(self, path):
        path = str(Path(path).absolute())
        if path in self.raw:
            return self.raw[path]
        before = os.lstat(path)
        assert stat.S_ISREG(before.st_mode), path
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            opened = os.fstat(fd)
            assert identity(opened) == identity(before), path
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read()
            assert identity(os.fstat(fd)) == identity(opened), path
        finally:
            os.close(fd)
        assert identity(os.lstat(path)) == identity(before), path
        assert len(data) == before.st_size, path
        self.raw[path] = data
        self.records[path] = {"bytes": len(data), "sha256": SHA(data),
                              "identity": identity(before), "mode": stat.S_IMODE(before.st_mode)}
        return data
    def verify(self):
        for path, original in self.raw.items():
            before = os.lstat(path)
            assert identity(before) == self.records[path]["identity"], path
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                assert identity(os.fstat(fd)) == identity(before), path
                with os.fdopen(fd, "rb", closefd=False) as stream:
                    current = stream.read()
                assert current == original, path
                assert identity(os.fstat(fd)) == identity(before), path
            finally:
                os.close(fd)
            assert identity(os.lstat(path)) == identity(before), path
    def folder(self, path):
        return FrozenFolder(self, Path(path))

class FrozenFolder:
    def __init__(self, owner, path):
        self.owner, self.path = owner, path
    def __truediv__(self, name):
        return FrozenFolder(self.owner, self.path / name)
    def read_bytes(self):
        return self.owner.read(self.path)

class TimedNative:
    def __init__(self, fn, name):
        self.fn, self.name = fn, name
        self.calls = self.nanoseconds = 0
    def __call__(self, *args):
        before = time.perf_counter_ns()
        try:
            return self.fn(*args)
        finally:
            self.calls += 1
            self.nanoseconds += time.perf_counter_ns() - before

def emit_json(stream, value):
    stream.write((json.dumps(value, ensure_ascii=False, sort_keys=True,
                             separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8"))
    stream.flush()

_buffer_pool = {}
def _observed_buffer(role, data_length):
    key = (role, data_length)
    if key not in _buffer_pool:
        _buffer_pool[key] = ctypes.create_string_buffer(data_length + 129)
    buffer = _buffer_pool[key]
    address = ctypes.addressof(buffer)
    ctypes.memmove(address, GUARD, 64)
    ctypes.memmove(address + 64 + data_length, GUARD, 64)
    return address, buffer

def invoke(fn, wire, work, cap, tag):
    """Same complete arguments/guards, with mandatory full preimage readback."""
    global calls, numeric_calls
    assert isinstance(wire, bytes) and isinstance(work, bytes)
    ia, ib = _observed_buffer(0, len(wire))
    oa, ob = _observed_buffer(1, cap)
    wa, wb = _observed_buffer(2, len(work))
    ctypes.memmove(ia + 64, wire, len(wire))
    ctypes.memset(oa + 64, 0xa5, cap)
    ctypes.memmove(wa + 64, work, len(work))
    returned = fn(ia + 64, len(wire), oa + 64, cap, wa + 64, len(work))
    output = ctypes.string_at(oa + 64, cap)
    after = ctypes.string_at(wa + 64, len(work))
    # Save even a returned call whose following guard check fails.
    metadata = json.dumps({"number": calls, "tag": tag, "result": returned},
                          sort_keys=True).encode()
    log.write(struct.pack("<6Q", len(metadata), len(wire), len(output),
                          len(work), len(after), 0))
    for data in (metadata, wire, output, work, after):
        log.write(data)
    calls += 1
    numeric_calls += int(tag.startswith("number:"))
    assert libc.memcmp(ia + 64, ctypes.c_char_p(wire), len(wire)) == 0, ("read-only input", tag)
    for address, size in ((ia, len(wire)), (oa, cap), (wa, len(work))):
        assert ctypes.string_at(address, 64) == ctypes.string_at(address + 64 + size, 64) == GUARD, ("guard", tag)
    return returned, output, after

# BEGIN exact mechanically reused functions from the whole captured root qualifiers.
def image(folder,source):
 r=json.loads((folder/'compiler-observation.json').read_bytes());full=(folder/'compiler-output.full.bin').read_bytes()
 assert len(full)==1048576 and SHA(full)==r['output_sha256'] and r['source_sha256']==source and not r['forbidden_compiler_modules_loaded']
 raw=full[:r['return']];assert raw
 m=mmap.mmap(-1,len(raw),prot=mmap.PROT_READ|mmap.PROT_WRITE);m.write(raw);a=ctypes.addressof(ctypes.c_ubyte.from_buffer(m))
 assert libc.mprotect(a,len(raw),mmap.PROT_READ|mmap.PROT_EXEC)==0
 maps.append(m);images.append((a,raw));return CF(a)

def successor_image(folder):
 manifest_raw=(folder/'manifest.json').read_bytes()
 assert SHA(manifest_raw)=='60049d9401d4ce0b9ff6b78e30808f03437eb2244a274fe48c98d6f395a507c7'
 meta=json.loads(manifest_raw)
 assert meta['schema']=='hepta.runtime.native-module.v1' and meta['abi']=='hepta.runtime.borrowed-bytes.linux-x86_64.v1'
 assert meta['source']=='decode.hepta' and meta['image']=='module.image.bin'
 assert meta['compiler_commit']=='d3e2c90173cf733e42b299d0c4274df4b593a12f'
 assert meta['compiler_sha256']=='bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0'
 assert meta['lowering']['product_is_direct_B3_output'] is False
 assert meta['source_sha256']==SHA((folder/'decode.hepta').read_bytes())=='7149d4eec320169e985a17f6e9c78f09832a401b178a1afee0df256cd28400e9'
 raw=(folder/'module.image.bin').read_bytes()
 assert len(raw)==168851 and SHA(raw)==meta['image_sha256']=='e53c8e0bc12f4d4e788f4b71f3cb3896abc8db7438e8d1facab06643d3fcbc0d'
 m=mmap.mmap(-1,len(raw),prot=mmap.PROT_READ|mmap.PROT_WRITE);m.write(raw);a=ctypes.addressof(ctypes.c_ubyte.from_buffer(m))
 assert libc.mprotect(a,len(raw),mmap.PROT_READ|mmap.PROT_EXEC)==0
 maps.append(m);images.append((a,raw));return CF(a)

def finish_successor_image(folder):
 manifest_raw=(folder/'manifest.json').read_bytes()
 assert SHA(manifest_raw)=='0cb9f905f465929383bf4e76ea7c8beae6af9245d93fbb6e1604066fd43ec12a'
 meta=json.loads(manifest_raw)
 assert meta['schema']=='hepta.runtime.native-module.v1' and meta['abi']=='hepta.runtime.borrowed-bytes.linux-x86_64.v1'
 assert meta['source']=='finish.hepta' and meta['image']=='module.image.bin'
 assert meta['compiler_commit']=='d3e2c90173cf733e42b299d0c4274df4b593a12f'
 assert meta['compiler_sha256']=='bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0'
 assert meta['lowering']['product_is_direct_b3_output'] is False
 assert meta['source_sha256']==SHA((folder/'finish.hepta').read_bytes())=='683ef5bb4a4db08292106778056446a82d33797a5b65ffec890d4a849622c0dd'
 raw=(folder/'module.image.bin').read_bytes()
 assert len(raw)==92410 and SHA(raw)==meta['image_sha256']=='d8f70b54f55a0a0e6f0a96beb461774b0432d75d1499be7522b7c14fcc3fc6ca'
 m=mmap.mmap(-1,len(raw),prot=mmap.PROT_READ|mmap.PROT_WRITE);m.write(raw);a=ctypes.addressof(ctypes.c_ubyte.from_buffer(m))
 assert libc.mprotect(a,len(raw),mmap.PROT_READ|mmap.PROT_EXEC)==0
 maps.append(m);images.append((a,raw));return CF(a)

def numeric(raw,label):
 work=bytes(65536);cap=256;wire=struct.pack('<8sQQ',b'HJSVS002',1,len(raw))+raw
 for i in range(64):
  r,o,work=invoke(value,wire,work,cap,'number:'+label)
  assert r==32
  magic,status,n,needed=struct.unpack('<8sQQQ',o[:32]);assert magic==b'HJSVR002'
  if status in (0,1):return o[32:32+n] if status==0 else None
  assert status in (2,3),(status,label)
  if status==2:
   assert needed>len(work);work+=bytes(max(needed,len(work)*2)-len(work))
  else:
   assert needed>cap;cap=max(needed,cap*2)
 raise AssertionError('numeric grow budget')

def decode_borrow(raw,label,chunk,sort_budget=65536,out_size=65536):
 work=bytes(262144);seq=1;pos=0;outer=0;steps=0
 wire=struct.pack('<8s7Q',b'HRAVDQ01',1,seq,0,3288334336,0,0,0)
 while True:
  r,o,after=invoke(dec,wire,work,128,'decode:'+label);steps+=1
  assert r==128,(r,label,seq)
  head=struct.unpack('<8s15Q',o);assert head[0]==b'HRAVDR01'
  status=head[1]
  if status==5:
   assert after==work and head[8]>len(work)
   work+=bytes(max(head[8],len(work)*2)-len(work));continue
  work=after;seq+=1;outer=head[12]
  if status==2:return None,steps
  if status==1:break
  if status==3:
   start,n=head[6],head[7];assert head[5]==1 and start+n<=len(work)
   canonical=numeric(work[start:start+n],label)
   valid=canonical is not None;canonical=b'' if canonical is None else canonical
   assert not valid or 0<len(canonical)<=32
   wire=struct.pack('<8s7Q',b'HRAVDQ01',4,seq,outer,int(valid),len(canonical) if valid else 13,0,0)+canonical
  elif status==4:wire=struct.pack('<8s7Q',b'HRAVDQ01',5,seq,outer,0,0,0,0)
  elif status==0:
   if pos<len(raw):
    part=raw[pos:pos+chunk];pos+=len(part)
    wire=struct.pack('<8s7Q',b'HRAVDQ01',2,seq,outer,len(part),0,0,0)+part
   else:wire=struct.pack('<8s7Q',b'HRAVDQ01',3,seq,outer,0,0,0,0)
  else:raise AssertionError(('decode status',head))
  assert steps<100000,('decode progress',label,steps,head)
 assert pos==len(raw) and outer==len(raw)
 seq=1;wire=struct.pack('<8s3Q',b'HRAVFQ01',1,seq,0);parts=[];loops=0
 while True:
  r,o,work=invoke(fin,wire,work,64+out_size,'finish:'+label);loops+=1
  assert 64<=r<=64+out_size,(r,label)
  h=struct.unpack('<8s7Q',o[:64]);assert h[0]==b'HRAVFR01' and h[2]==r-64
  assert o[r:]==b'\xa5'*(len(o)-r)
  parts.append(o[64:r]);seq+=1
  if h[1]==2:return work,steps+loops
  if h[1]==3:break
  assert h[1]in(1,2),('finish status',h,label)
  wire=struct.pack('<8s3Q',b'HRAVFQ01',2 if h[1]==1 else 3,seq,sort_budget if h[1]==1 else out_size)
  assert loops<100000,('finish progress',label)
 result=b''.join(parts);assert h[4]==len(result)
 return result,steps+loops

def request(op,seq,payload):return struct.pack('<8s3Q',b'HRJSCQ01',op,seq,len(payload))+payload

def child(payload,label,parse):
 assert payload[:8]==b'HSJVAL01'
 assert struct.unpack_from('<Q',payload,8)[0]==(2 if parse else 3)
 assert struct.unpack_from('<Q',payload,16)[0]==len(payload)-24
 r,o,after=invoke(value,payload,bytes(8192),256,'number:'+label)
 assert 0<r<=32 and o[r:]==b'\xa5'*(256-r)
 if parse:assert r==16 and struct.unpack_from('<Q',o,0)[0]==5
 return o[:r]

# END exact mechanically reused functions.

def word(data, at):
    assert 0 <= at <= len(data) - 8, ("word", at, len(data))
    return struct.unpack_from("<Q", data, at)[0]

def putword(data, at, value):
    struct.pack_into("<Q", data, at, value)

def resolved(arena, node):
    used = word(arena, 312)
    for unused in range(used // 96 + 1):
        assert node >= ARENA_MIN and not node % 8 and node + 96 <= used, ("node", node, used)
        if word(arena, node) != 8:
            return node
        node = word(arena, node + 24)
    raise AssertionError("owned alias does not terminate")

def scalar(arena, node, expected_kind=4):
    node = resolved(arena, node)
    assert word(arena, node) == expected_kind
    offset, size = word(arena, node + 56), word(arena, node + 64)
    assert offset <= word(arena, 312) and size <= word(arena, 312) - offset
    return arena[offset:offset + size]

def object_member(arena, parent, name):
    parent = resolved(arena, parent)
    assert word(arena, parent) == 6
    node = word(arena, parent + 24)
    seen = set()
    while node:
        assert node not in seen
        seen.add(node)
        assert node >= ARENA_MIN and not node % 8 and node + 96 <= word(arena, 312)
        offset, size = word(arena, node + 40), word(arena, node + 48)
        assert offset <= word(arena, 312) and size <= word(arena, 312) - offset
        if arena[offset:offset + size] == name:
            return resolved(arena, node)
        node = word(arena, node + 16)
    return 0

def private_descriptor(arena, operation):
    assert arena[:8] == b"HRAVDW01" and word(arena, 40) == 4 and word(arena, 416) == 0
    root, used = word(arena, 336), word(arena, 312)
    raw = object_member(arena, root, b"raw")
    assert raw
    mode, order = (1 if operation == "input" else 2), 0
    assert operation in ("input", "mcp_input")
    if operation == "mcp_input":
        candidate = object_member(arena, root, b"argument_keys")
        if candidate and word(arena, candidate) == 5:
            mode, order = 3, candidate
    return mode, root, raw, used, order

def input_request(state, descriptor, op, sequence, ack=None):
    assert len(state) >= 2048
    request_state = bytearray(state)
    request_state[:256] = bytes(256)
    struct.pack_into("<8s7Q", request_state, 0, b"HREINQ01", op, sequence, *descriptor)
    if ack is not None:
        assert len(ack) == 128
        request_state[64:192] = ack
    return bytes(request_state)

def js_step(wire, state, label):
    r, out, after = invoke(helper, wire, state, 256, "js:" + label)
    assert r == 128 and out[128:] == b"\xa5" * 128
    header = struct.unpack("<8s7Q", out[:64])
    assert header[0] == b"HRJSCR01" and header[1] in (0, 1, 2)
    assert 0 <= header[3] <= 64 and header[5:] == (0, 0, 0)
    assert out[64 + header[3]:128] == bytes(64 - header[3])
    return header, out[:128], after

def number_reply(payload, label):
    # This payload is the actual pending HIA request, not a reconstructed numeric value.
    assert payload[:8] == b"HRJSCQ01" and word(payload, 8) == word(payload, 16) == 1
    assert 0 < word(payload, 24) <= 32 and len(payload) == 32 + word(payload, 24)
    h, reply, state = js_step(payload, bytes(512), label + ":init")
    assert h[1] == 1 and h[2] == 1 and h[4] == 0
    parsed = child(reply[64:64 + h[3]], label + ":parse", True)
    parsed_bits = word(parsed, 8)
    h, reply, state = js_step(request(2, 2, parsed), state, label + ":parse-ack")
    assert h[2] == 2 and h[4] == parsed_bits
    if h[1] == 2:
        formatted = child(reply[64:64 + h[3]], label + ":format", False)
        h, reply, state = js_step(request(3, 3, formatted), state, label + ":format-ack")
        assert h[2] == 3 and h[4] == parsed_bits
    assert h[1] == 0 and 0 < h[3] <= 32
    assert h[2] == (2 if parsed_bits & 0x7fffffffffffffff == 0 else 3)
    return reply

def strict_equal(actual, expected, location="$"):
    assert type(actual) is type(expected), (location, type(actual).__name__, type(expected).__name__)
    if isinstance(actual, dict):
        assert set(actual) == set(expected), (location, sorted(actual), sorted(expected))
        for key in actual:
            strict_equal(actual[key], expected[key], location + "." + key)
    elif isinstance(actual, list):
        assert len(actual) == len(expected), (location, len(actual), len(expected))
        for index, (a, e) in enumerate(zip(actual, expected)):
            strict_equal(a, e, location + "[" + str(index) + "]")
    else:
        assert actual == expected, (location, actual, expected)

def run_input(arena, descriptor, label, output_capacity=65664, collect_samples=False):
    state = bytes(2048)
    op, sequence, ack = 1, 1, None
    chunks, total = [], 0
    events = {"grow": 0, "number": 0, "more": 0}
    for iteration in range(100000):
        request_state = input_request(state, descriptor, op, sequence, ack)
        r, out, after = invoke(input_fn, arena, request_state, output_capacity, "input:" + label)
        assert 128 <= r <= output_capacity, (label, r, op, sequence)
        h = struct.unpack("<8s15Q", out[:128])
        assert h[0] == b"HREINR01" and h[1] in (0, 1, 2, 3), (label, h)
        assert h[2] == sequence and h[3] == descriptor[0]
        assert h[14:] == (descriptor[1], descriptor[3])
        assert h[5] == r - 128 and out[r:] == b"\xa5" * (output_capacity - r)
        assert after[:256] == request_state[:256]
        phase, payload = h[1], out[128:r]
        if phase == 2:
            assert not payload and h[6] > len(after)
            events["grow"] += 1
            if collect_samples:
                samples.setdefault("growth", (arena, descriptor, after, h, None))
            state = after + bytes(h[6] - len(after))
            op, sequence, ack = 2, sequence + 1, None
            continue
        if phase == 1:
            assert h[12] and h[13] in (1, 2, 3)
            token = scalar(arena, h[12], 3)
            assert payload == request(1, 1, token)
            response = number_reply(payload, label + ":" + str(sequence))
            events["number"] += 1
            if collect_samples:
                samples.setdefault("pending", (arena, descriptor, after, h, response))
                if word(response, 32) & 0x7fffffffffffffff == 0:
                    samples.setdefault("pending-zero", (arena, descriptor, after, h, response))
                else:
                    samples.setdefault("pending-nonzero", (arena, descriptor, after, h, response))
            state, op, sequence, ack = after, 3, sequence + 1, response
            continue
        assert h[11] == total
        chunks.append(payload)
        total += len(payload)
        if phase == 3:
            assert h[4] in (1, 2) and payload
            events["more"] += 1
            if collect_samples:
                samples.setdefault("stream", (arena, descriptor, after, h, None))
            state, op, sequence, ack = after, 2, sequence + 1, None
            continue
        assert phase == 0 and h[4] in (0, 1, 2)
        encoded = b"".join(chunks)
        if h[4] == 0:
            assert not encoded and h[7] == 0
            if descriptor[0] == 1:
                actual = {"ok": {"path": scalar(arena, h[8]).decode("utf-8", errors="strict"),
                                  "max_file_bytes": h[9], "max_entries": h[10]}}
            else:
                actual = {"ok": True}
        else:
            error = json.loads(encoded)
            assert isinstance(error, (dict, str))
            assert (h[4] == 2) == isinstance(error, str)
            actual = {"error": error}
        if collect_samples:
            samples.setdefault("terminal", (arena, descriptor, after, h, None))
        return actual, encoded, events
    raise AssertionError(("input did not finish", label))

def check_case(case, expected, chunk=65536, out_cap=65664, sort_budget=65536, suffix="primary"):
    start_call = calls
    raw = case["request_json"].encode("utf-8")
    operation = json.loads(raw)["op"]  # Mechanical observer routing only.
    label = str(case["ordinal"]) + ":" + suffix
    arena, decode_steps = decode_borrow(raw, label, chunk, sort_budget)
    assert isinstance(arena, bytes)
    descriptor = private_descriptor(arena, operation)
    # The actual complete decoder workspace remains the entire input buffer;
    # its unused capacity is not dropped from the observation log.
    actual, payload, events = run_input(arena, descriptor, label, out_cap, collect_samples=True)
    wanted = {"ok": expected["ok"]} if "ok" in expected else {"error": expected["error"]}
    strict_equal(actual, wanted)
    row = {"ordinal": case["ordinal"], "label": case["label"], "lane": suffix,
           "chunk": chunk, "sort_budget": sort_budget, "output_capacity": out_cap,
           "actual": actual, "original": expected, "passed": True,
           "calls": [start_call, calls], "decode_finish_steps": decode_steps,
           "arena_bytes": len(arena), "arena_used": descriptor[3],
           "failure_bytes": len(payload), "events": events}
    emit_json(rows_stream, row)
    rows.append({"ordinal": case["ordinal"], "lane": suffix, "passed": True, "calls": [start_call, calls]})
    if operation == "input" and expected.get("ok", {}).get("path") == "/x":
        samples.setdefault("initial", (arena, descriptor))
    if descriptor[0] == 3:
        samples.setdefault("ordered", (arena, descriptor))
    return arena, descriptor

def rejected(label, arena, state, expected=INVALID, capacity=256, atomic=True):
    r, out, after = invoke(input_fn, arena, state, capacity, "frame-control:" + label)
    assert r == expected and out == b"\xa5" * capacity, (label, r, expected)
    if atomic:
        assert after == state, ("state changed on rejected frame", label)
    row = {"label": label, "result": r, "atomic_state_required": atomic, "passed": True}
    controls.append(row)
    emit_json(controls_stream, row)

def changed_word(data, offset, replacement):
    changed = bytearray(data)
    putword(changed, offset, replacement)
    return bytes(changed)

def frame_controls():
    arena, descriptor = samples["initial"]
    initial = input_request(bytes(2048), descriptor, 1, 1)
    for name, raw, state, cap in (
        ("short-arena", arena[:77823], initial, 256),
        ("short-work", arena, initial[:2047], 256),
        ("short-output", arena, initial, 255),
        ("empty-output", arena, initial, 0),
    ):
        rejected(name, raw, state, CAPACITY, cap)
    for name, offset, replacement in (
        ("magic", 0, 0), ("operation-zero", 8, 0), ("operation-four", 8, 4),
        ("start-sequence-zero", 16, 0), ("start-sequence-two", 16, 2),
        ("mode-zero", 24, 0), ("mode-four", 24, 4),
        ("root-descriptor-mismatch", 32, 0), ("used-descriptor-mismatch", 48, descriptor[3] + 1),
        ("order-in-application", 56, descriptor[2]), ("ack-in-start", 64, 1),
        ("reserved", 192, 1), ("active-start", 256, 1),
    ):
        rejected(name, arena, changed_word(initial, offset, replacement))
    for name, offset, replacement in (
        ("arena-magic", 0, 0), ("arena-not-finished", 40, 3),
        ("arena-pending-raw", 416, 1), ("arena-used-mismatch", 312, descriptor[3] + 1),
    ):
        rejected(name, changed_word(arena, offset, replacement), initial)
    for name, raw_node in (("raw-zero", 0), ("raw-misaligned", descriptor[2] + 1),
                           ("raw-beyond-used", descriptor[3])):
        rejected(name, arena, changed_word(initial, 40, raw_node), atomic=False)
    wrong_order = (3, descriptor[1], descriptor[2], descriptor[3], descriptor[2])
    rejected("order-not-string-array", arena, input_request(bytes(2048), wrong_order, 1, 1), atomic=False)
    for bound_used in (77919, len(arena) + 1):
        changed_arena = changed_word(arena, 312, bound_used)
        changed_request = changed_word(initial, 48, bound_used)
        rejected("used-bounds-" + str(bound_used), changed_arena, changed_request)
    grown_arena, grown_descriptor, growth_state, growth_header, unused_ack = samples["growth"]
    rejected("growth-stale-sequence", grown_arena,
             input_request(growth_state, grown_descriptor, 2, growth_header[2]))
    rejected("growth-number-ack", grown_arena,
             input_request(growth_state, grown_descriptor, 3, growth_header[2] + 1, bytes(128)))
    # A growth response consumes its sequence even if the next caller still has too little work.
    repeated = input_request(growth_state, grown_descriptor, 2, growth_header[2] + 1)
    r, out, after = invoke(input_fn, grown_arena, repeated, 256, "frame-control:repeat-growth")
    h = struct.unpack("<8s15Q", out[:128])
    assert r == 128 and h[1] == 2 and h[2] == growth_header[2] + 1 and h[6] > len(after)
    assert out[128:] == b"\xa5" * 128 and after[:256] == repeated[:256]
    controls.append({"label": "repeat-growth-consumes-sequence", "passed": True})
    emit_json(controls_stream, controls[-1])
    for sample_name in ("pending-nonzero", "pending-zero"):
        pending_arena, pending_descriptor, pending_state, pending_header, ack = samples[sample_name]
        correct = input_request(pending_state, pending_descriptor, 3, pending_header[2] + 1, ack)
        rejected(sample_name + ":continue-instead-of-ack", pending_arena,
                 input_request(pending_state, pending_descriptor, 2, pending_header[2] + 1))
        for name, offset, replacement in (
            ("sequence-stale", 16, pending_header[2]), ("sequence-skip", 16, pending_header[2] + 2),
            ("mode-change", 24, 2 if pending_descriptor[0] == 1 else 1),
            ("root-change", 32, 0), ("raw-change", 40, pending_descriptor[1]),
            ("used-change", 48, pending_descriptor[3] - 1), ("order-change", 56, pending_descriptor[2]),
            ("ack-magic", 64, 0), ("ack-not-terminal", 72, 1), ("ack-sequence", 80, 0),
            ("ack-empty", 88, 0), ("ack-long", 88, 33), ("ack-infinity", 96, 0x7ff0000000000000),
            ("ack-nan", 96, 0x7ff8000000000000), ("ack-reserved0", 104, 1),
            ("ack-reserved1", 112, 1), ("ack-reserved2", 120, 1),
            ("request-reserved", 192, 1), ("context-magic", 256, 0),
            ("sequence-overflow", 264, 0xffffffffffffffff),
            ("sticky-invalid", 328, 1),
        ):
            rejected(sample_name + ":" + name, pending_arena, changed_word(correct, offset, replacement))
        padded = bytearray(correct)
        padded[128 + word(ack, 24)] = 1
        rejected(sample_name + ":ack-tail", pending_arena, bytes(padded))
        if sample_name == "pending-zero":
            malformed_zero = bytearray(correct)
            malformed_zero[128] = ord("1")
            rejected("zero-ack-wrong-text", pending_arena, bytes(malformed_zero))
        # A real retained ACK remains usable after all rejects; then its old sequence cannot replay.
        r, out, after = invoke(input_fn, pending_arena, correct, 4096, "frame-control:" + sample_name + ":valid-ack")
        assert 128 <= r <= 4096 and out[r:] == b"\xa5" * (4096 - r)
        assert word(out, 16) == pending_header[2] + 1
        replay = input_request(after, pending_descriptor, 3, pending_header[2] + 1, ack)
        rejected(sample_name + ":replayed-consumed-ack", pending_arena, replay)
        controls.append({"label": sample_name + ":real-ack-after-rejects", "passed": True})
        emit_json(controls_stream, controls[-1])
    ended_arena, ended_descriptor, ended_state, ended_header, unused_ack = samples["terminal"]
    rejected("continue-terminal", ended_arena,
             input_request(ended_state, ended_descriptor, 2, ended_header[2] + 1))
    rejected("restart-terminal", ended_arena, input_request(ended_state, ended_descriptor, 1, 1))
    stream_arena, stream_descriptor, stream_state, stream_header, unused_ack = samples["stream"]
    continuation = input_request(stream_state, stream_descriptor, 2, stream_header[2] + 1)
    rejected("stream-stale-sequence", stream_arena, changed_word(continuation, 16, stream_header[2]))
    rejected("stream-raw-change", stream_arena, changed_word(continuation, 40, stream_descriptor[1]))
    rejected("stream-unexpected-ack", stream_arena, changed_word(continuation, 64, 1))
    r, out, after = invoke(input_fn, stream_arena, continuation, 256, "frame-control:stream-minimum-capacity")
    h = struct.unpack("<8s15Q", out[:128])
    assert 128 < r <= 256 and h[1] in (0, 3) and h[5] == r - 128
    assert h[11] == word(stream_state, 424)
    assert out[r:] == b"\xa5" * (256 - r)
    controls.append({"label": "stream-minimum-capacity-progress", "passed": True})
    emit_json(controls_stream, controls[-1])

def frozen_compile_image(folder, source_sha):
    # Use the exact root loader with immutable byte providers, then pin the actual loaded bytes.
    captured_folder = frozen.folder(folder)
    observation = json.loads((captured_folder / "compiler-observation.json").read_bytes())
    assert observation["source_unchanged"] is True
    assert observation["source_sha256"] == source_sha
    return image(captured_folder, source_sha)

def main():
    global P, O, frozen, libc, CF, maps, images, calls, numeric_calls, dec, fin, value
    global helper, input_fn, log, rows, controls, samples, rows_stream, controls_stream
    assert platform.system() == "Linux" and platform.machine() == "x86_64"
    assert len(sys.argv) == 3
    P, O = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    O.mkdir(mode=0o700, exist_ok=False)
    frozen = FrozenFiles()
    plan = json.loads(frozen.read(P / "plan.json"))
    assert plan["schema"] == "hepta.runtime.rea-elf-input-native-plan.v1"
    assert plan["cases"] == 902 and plan["paused_btree_v3_included"] is False
    assert SHA(frozen.read(P / "cases.jsonl")) == CASE_SHA
    capture_bytes = frozen.read(P / "hia_full_frame_capture.py")
    assert SHA(capture_bytes) == CAPTURE_SHA
    capture_globals = {"__name__": "_pure_input_captured_frame_writer",
                       "__file__": str(P / "hia_full_frame_capture.py")}
    exec(compile(capture_bytes, capture_globals["__file__"], "exec"), capture_globals)
    cases = [json.loads(line) for line in frozen.read(P / "cases.jsonl").split(b"\n") if line]
    expected_lines = [line for line in frozen.read(P / "original.stdout").split(b"\n") if line]
    expected = [json.loads(line) for line in expected_lines]
    assert len(cases) == len(expected) == 902
    oracle = json.loads(frozen.read(P / "original-receipt.json"))
    assert oracle["exit"] == 0 and oracle["cases"] == 902
    assert oracle["binary_sha256"] == "92eec862a620fa5acc907545bc8a33f26a1b8babce41c2e998f1a2404d4b9c9f"
    assert oracle["source_files"] == 5502 and oracle["source_unchanged"] is True
    assert oracle["stdout_sha256"] == SHA(frozen.read(P / "original.stdout"))
    assert oracle["stdin_sha256"] == SHA(frozen.read(P / "original.stdin"))
    assert frozen.read(P / "original.stdin") == b"".join(case["request_json"].encode("utf-8") + b"\n" for case in cases)
    for ordinal, (case, expected_item) in enumerate(zip(cases, expected)):
        assert case["ordinal"] == ordinal
        assert set(expected_item) in ({"ok"}, {"error", "wire"}), (ordinal, expected_item)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    libc.memcmp.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    libc.memcmp.restype = ctypes.c_int
    CF = ctypes.CFUNCTYPE(ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint64,
                         ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64)
    maps, images, rows, controls, samples = [], [], [], [], {}
    calls = numeric_calls = 0
    dec = TimedNative(successor_image(frozen.folder(P / "dependencies/decode")), "decode")
    fin = TimedNative(finish_successor_image(frozen.folder(P / "dependencies/finish")), "finish")
    value = TimedNative(frozen_compile_image(P / "dependencies/number", NUMBER_SOURCE_SHA), "numeric")
    assert SHA(images[-1][1]) == "6d86d4d2184b415ae7284dcebab9261ded1886a1e7fe71b9f11aeb426184edbd"
    helper = TimedNative(frozen_compile_image(P / "dependencies/js-number", JS_SOURCE_SHA), "js-number")
    assert len(images[-1][1]) == 52673 and SHA(images[-1][1]) == JS_IMAGE_SHA
    input_fn = TimedNative(frozen_compile_image(P / "build-1", INPUT_SOURCE_SHA), "input")
    assert frozen.read(P / "build-1/image.bin") == images[-1][1]
    assert frozen.read(P / "build-2/image.bin") == images[-1][1]
    assert SHA(frozen.read(P / "rea_elf_input.hepta")) == INPUT_SOURCE_SHA
    native_functions = (dec, fin, value, helper, input_fn)
    rawlog = (O / "full-frame-preimages.bin").open("xb")
    log = capture_globals["FrameCaptureWriter"](rawlog)
    rows_stream = (O / "observations.jsonl").open("xb", buffering=0)
    controls_stream = (O / "controls.jsonl").open("xb", buffering=0)
    failures, result = [], {}
    started = time.monotonic()
    try:
        for ordinal, (case, expected_item) in enumerate(zip(cases, expected)):
            try:
                check_case(case, expected_item)
            except Exception as error:
                failure = {"ordinal": ordinal, "label": case["label"], "lane": "primary",
                           "passed": False, "traceback": traceback.format_exc()}
                failures.append(failure)
                emit_json(rows_stream, failure)
            if ordinal % 64 == 0:
                print(json.dumps({"completed": ordinal + 1, "calls": calls,
                                  "failures": len(failures), "elapsed": time.monotonic() - started}), flush=True)
        for lane in plan["extra_lanes"]:
            ordinal = lane["ordinal"]
            case = cases[ordinal]
            assert case["label"] == lane["label"]
            try:
                check_case(case, expected[ordinal], lane["chunk"], lane["output_capacity"],
                           lane["sort_budget"], lane["lane"])
            except Exception:
                failure = {"ordinal": ordinal, "label": case["label"], "lane": lane["lane"],
                           "passed": False, "traceback": traceback.format_exc()}
                failures.append(failure)
                emit_json(rows_stream, failure)
        frame_controls()
        assert len(controls) == 87, len(controls)
        for address, original_image in images:
            assert ctypes.string_at(address, len(original_image)) == original_image
        frozen.verify()
        assert not failures, ("semantic/lifecycle mismatches", len(failures))
        assert len(rows) == 902 + len(plan["extra_lanes"])
        result = {"state": "PASS_OBSERVATIONS_PENDING_COMPLETE_READBACK",
                  "cases": 902, "observations": len(rows), "controls": len(controls),
                  "calls": calls, "numeric_calls": numeric_calls,
                  "elapsed": time.monotonic() - started,
                  "failures": [], "all_readonly_and_canary_guards": True,
                  "native_hia_qualified": False, "public_worker_qualified": False,
                  "whole_runtime_qualified": False, "original_wire_projection_qualified": False,
                  "source_code_scope": "pure input/mcp_input only"}
    except BaseException:
        result = {"state": "FAIL", "cases": 902, "observations": len(rows),
                  "controls": len(controls), "calls": calls, "numeric_calls": numeric_calls,
                  "elapsed": time.monotonic() - started, "traceback": traceback.format_exc(),
                  "native_hia_qualified": False, "public_worker_qualified": False,
                  "whole_runtime_qualified": False, "original_wire_projection_qualified": False}
        raise
    finally:
        log.close()
        rawlog.close()
        rows_stream.close()
        controls_stream.close()
        result["frame_capture"] = log.receipt()
        result["native_timing"] = {fn.name: {"calls": fn.calls, "seconds": fn.nanoseconds / 1e9}
                                   for fn in native_functions}
        result["failures"] = failures
        try:
            frozen.verify()
            result["all_frozen_inputs_unchanged"] = True
        except BaseException:
            result["state"] = "FAIL"
            result["all_frozen_inputs_unchanged"] = False
            result["final_input_error"] = traceback.format_exc()
        (O / "loaded-inputs.json").write_text(json.dumps(frozen.records, sort_keys=True, indent=2) + "\n")
        (O / "terminal.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
        print(json.dumps(result), flush=True)
        if result["state"] == "FAIL":
            raise RuntimeError("pure input qualification failed; full originals retained")

if __name__ == "__main__":
    main()
