# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
from hashlib import sha256
from pathlib import Path
import json
import os
import sys

HERE = Path(__file__).resolve().parent
TOOLS = {
    "wide":"e1778d34c5d9d32263d1ef36dd0396b0fd7edffbbae8e765ef552715cca81825",
    "move":"b670af71079043cee548a1a69c80814f9dc06702894092e905d9eff975f4b058",
}
OBJECTS = {
    "base":"d1c884b8d4158167101052eff24d8d4049a493f8f7f066d1376ddc2ef9166b2e",
    "word":"773a260e5c8186e6e1bcfd8cae5657153546440dacac954f8d1a7a47388e8c20",
    "hybrid":"a8ed0cba3db5f6d826117205a422da0a5fafb6c3ef46792fec33a21275c01746",
    "move":"720a125be00e54932369e4b61d0c21886829544eee4d7ed6ed9880b888af868b",
    "wide":"730eb72bed5d9fd7d40b0516da0b470fe0982c80c9c1950283f507efb5835f7c",
}
BENCH = {
    "driver.cpp":"54a39c0d8a218f9648abf0b7ae73f7c405437c5ef735969cbe2963fc2d88e90b",
    "native.rs":"6001cc2b42b90ed1e2c69d389d3092dc7c7633ba35425c6a9038b024d6d4314a",
    "native.cpp":"8fed53a163fd301b334495051a06aea58801bdafab90f65ffb054d056e34e742",
    "build.py":"02ff60dcea82a74e2faaa9fc204e49414a7aa9cfc09d4457dbd4dee625f88ad8",
}
PEERS = {
    "peer.cpp":"d2c24ea154624f7ec9a66d93bbb19ac802fbe4d7acb4c308f09dc107c58c8f4e",
    "peer.rs":"e49386e17130231718d3f27ae0411eff1f0140233be532d6e1df58a9260bcf39",
}
RUST = ("rust_wire","rvec","rmem")
CPP = ("cpp_wire","cvec","cmem")
KINDS = tuple(OBJECTS)+RUST+CPP
FEATURES = {"avx","avx512f","avx512bw","bmi2","popcnt","xsave"}
LIMIT = 0xfffffffd
SMALL = 0xfffffffe


def cpu():
    require(sys.platform=="linux" and os.uname().machine=="x86_64","Linux x86_64 only")
    allowed = os.sched_getaffinity(0)
    models = []
    for entry in Path("/proc/cpuinfo").read_text().strip().split("\n\n"):
        record = {k.strip():v.strip() for line in entry.splitlines() for k,sep,v in [line.partition(":")] if sep}
        if int(record["processor"]) in allowed:
            require(FEATURES<=set(record["flags"].split()),"AVX-512BW/F, BMI2 and POPCNT required")
            models.append(record["model name"])
    require(len(models)==len(allowed) and len(set(models))==1,"CPU affinity")
    return models[0]


def require(ok,message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def pin(path,expected):
    raw = path.read_bytes()
    require(digest(raw)==expected,"identity "+path.name)
    return raw


def dump(path,value):
    path.write_text(json.dumps(value,indent=2,sort_keys=True)+"\n")


def expected(data,cap):
    if len(data)>65536:
        return LIMIT,b""
    payload = bytearray()
    for c in data:
        if c in (34,92) or c<32:
            payload.extend(json.dumps(chr(c))[1:-1].encode())
        else:
            payload.append(c)
    out = b'{"resultType":"complete","content":[{"type":"text","text":"'+payload+b'"}],"isError":false}'
    if len(out)>65536:
        return LIMIT,b""
    if len(out)>cap:
        return SMALL,b""
    return len(out),out


def cases():
    for n in range(193):
        data = bytes(32+(i*7)%191 for i in range(n)).replace(b'"',b"Q").replace(b"\\",b"L")
        yield "clean"+str(n),data,n+79
        if n:
            data = data[:-1]+b"\x02"
            yield "tail"+str(n),data,n+84
            yield "short"+str(n),data,n+83
    for i in range(256):
        data = bytes((i+11*j)&255 for j in range(64))
        yield "lane"+str(i),data,500
    for i in range(64):
        data = b"x"*i+b"\""+b"a"*(63-i)
        yield "onehot"+str(i),data,144
    for name,data,cap in (
        ("empty",b"",78),("limit",b"x"*65457,65536),("over",b"x"*65458,1),
        ("input",b"x"*65537,65536),("room",b"x"*65457,65535),
        ("short_at_end",b"a"*65455+b"\t",65536),("long_at_end",b"a"*65451+b"\x01",65536),
        ("mixed_over",b"a"*65452+b"\0",65536),("max",b"\x0b"*10909+b"abc",65536),
        ("next",b"\x0b"*10910,65536),("range",bytes(range(256))*63,65536),
        ("all",bytes(range(256))*256,8)):
        yield name,data,cap
