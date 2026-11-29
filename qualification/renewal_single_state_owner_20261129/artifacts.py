"""Fixed one-state artifact closure; reads only after confirmed inner cleanup."""
import hashlib
import json
import os
from pathlib import Path
import stat
import zipfile

CAP=32 << 20
MEMBERS=("CONFIG.json","NUMERIC_ENTRY.json","attempt/CLAIM_BEFORE_WORK.json",
    "attempt/PYTHON_TRACE.json","attempt/RESULT.json","attempt/native/REQUEST.json",
    "attempt/native/CLAIM_BEFORE_FORK.json","attempt/native/NATIVE.json",
    "attempt/native/PROCESS.json","attempt/native/STDERR.log")
digest=lambda raw:hashlib.sha256(raw).hexdigest()
canonical=lambda value:(json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()


def read(path,expected=None,cap=CAP):
    path=Path(path)
    if path.is_symlink() or not path.is_file():raise ValueError("owned regular file")
    with path.open("rb") as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):raise ValueError("regular source extent")
        raw=stream.read(cap+1)
    if len(raw)>cap or (expected is not None and digest(raw)!=expected):
        raise ValueError("complete file identity")
    return raw


def save(path,raw):
    if len(raw)>CAP:raise ValueError("bounded output")
    with Path(path).open("xb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    fd=os.open(Path(path).parent,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)
    return dict(bytes=len(raw),sha256=digest(raw))


def source_files(root,budget):
    root=Path(root)
    attempt=root/"attempt"
    if root.is_symlink() or attempt.is_symlink() or (attempt/"native").is_symlink():
        raise ValueError("owned artifact directory")
    expected={x.removeprefix("attempt/") for x in MEMBERS if x.startswith("attempt/")}
    actual=set()
    for path in attempt.rglob("*"):
        if path.is_symlink():raise ValueError("artifact symlink")
        if path.is_file():actual.add(str(path.relative_to(attempt)))
        elif path.is_dir() and path!=attempt/"native":raise ValueError("unexpected artifact directory")
    if actual!=expected:raise ValueError("complete fixed one-state artifact set")
    data,total={},0
    for name in MEMBERS:
        raw=read(root/name);total+=len(raw)
        if total>CAP:raise ValueError("combined artifact input cap")
        data[name]=raw
        budget()
    return data


def verify(root,summary,budget):
    raw=read(Path(root)/"DELIVERY.zip",summary["archive"]["sha256"])
    if len(raw)!=summary["archive"]["bytes"]:raise ValueError("archive extent")
    from io import BytesIO
    expected=source_files(root,budget)
    with zipfile.ZipFile(BytesIO(raw)) as archive:
        rows=archive.infolist()
        if len(rows)!=len(MEMBERS) or {r.filename for r in rows}!=set(MEMBERS):
            raise ValueError("complete ZIP membership")
        for row in rows:
            if row.is_dir() or row.flag_bits&1 or row.file_size!=len(expected[row.filename]):
                raise ValueError("ZIP member extent/encoding")
            value=archive.read(row)
            pin=dict(bytes=len(value),sha256=digest(value))
            if value!=expected[row.filename] or pin!=summary["members"][row.filename]:
                raise ValueError("ZIP/disk/member binding")
            budget()
    return dict(complete=True,member_count=len(MEMBERS),archive=summary["archive"],
        complete_uncompressed_bytes=sum(map(len,expected.values())))


def package(root,result,protocol_sha,budget):
    if result.get("cleanup_certain") is not True or result.get("complete") is not True:
        raise ValueError("incomplete/unknown writer must not be archived")
    if result.get("schema")!="hepta.renewal.fixed-state-localization.v1" or result["protocol_sha256"]!=protocol_sha:
        raise ValueError("fixed scientific schema")
    root=Path(root)
    data=source_files(root,budget)
    if data["attempt/RESULT.json"]!=canonical(result):raise ValueError("returned result/disk bytes")
    from io import BytesIO
    buffer=BytesIO()
    with zipfile.ZipFile(buffer,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as archive:
        for name in MEMBERS:
            archive.writestr(name,data[name])
            if buffer.tell()>CAP:raise ValueError("archive cap while writing")
            budget()
    raw=buffer.getvalue()
    archive_pin=save(root/"DELIVERY.zip",raw)
    summary=dict(schema="hepta.renewal.one-state-delivery.v1",protocol_sha256=protocol_sha,
        archive=archive_pin,members={name:dict(bytes=len(raw),sha256=digest(raw)) for name,raw in data.items()},
        complete_diagnostic=True,causal_chain_confirmed_for_this_state=
            result.get("report",{}).get("causal_chain_confirmed_for_this_state") is True,
        original_five_parent_gate="UNCHANGED_0_OF_5",private_model_derived_bytes=True)
    verify(root,summary,budget)
    save(root/"SUMMARY.json",canonical(summary))
    budget()
    return summary
