import base64, hashlib, io, json, pathlib, resource, sys, tarfile, time
root=pathlib.Path(sys.argv[1])
role=sys.argv[2]
resource.setrlimit(resource.RLIMIT_AS,(384*1024*1024,384*1024*1024))
resource.setrlimit(resource.RLIMIT_CPU,(15,15))
started=time.monotonic()
spec=json.loads((root/(role+"_TRANSPORT.json")).read_text())
expected=json.loads((root/"EXPECTED_ORIGINALS_V2.json").read_text())
out=root/(role+"_RESTORED_V2")
out.mkdir(exist_ok=False)
chunks=sorted(spec["chunks"],key=lambda c:c["offset"])
position=0
payload=bytearray()
seen_version=set()
for c in chunks:
    b=base64.b64decode(c["data_base64"],validate=True)
    assert c["offset"]==position
    assert len(b)==c["next_offset"]-c["offset"]
    assert hashlib.sha256(b).hexdigest()==c["chunk_sha256"]
    assert c["size"]==spec["archive"]["bytes"]
    seen_version.add(c["version"])
    payload.extend(b)
    position=c["next_offset"]
assert len(seen_version)==1 and chunks[-1]["eof"] is True
blob=bytes(payload)
assert len(blob)==spec["archive"]["bytes"]
assert hashlib.sha256(blob).hexdigest()==spec["archive"]["sha256"]
archive_path=out/(role+"_ORIGINALS.tar.xz")
with archive_path.open("xb") as f:
    f.write(blob)
files=[]
with tarfile.open(fileobj=io.BytesIO(blob),mode="r:xz") as tar:
    members=tar.getmembers()
    assert len(members)==spec["archive"]["members"]
    names=set()
    for m in members:
        assert m.isfile() and not m.name.startswith("/")
        p=pathlib.PurePosixPath(m.name)
        assert ".." not in p.parts and m.name not in names
        names.add(m.name)
        data=tar.extractfile(m).read()
        assert len(data)==m.size
        # Keep archive members as bytes; no numerical payload decoding.
        key=m.name
        if key not in expected and "/" in key:
            prefix,remaining=key.split("/",1)
            if remaining in expected: key=remaining
        assert key in expected, ("unbound member",m.name)
        identity={"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest()}
        assert identity==expected[key], ("identity",m.name,identity,expected[key])
        files.append({"name":m.name,**identity})
assert sum(f["bytes"] for f in files)==spec["archive"]["original_bytes"]
record={"schema":"fixed-lp-pg-original-archive-root-byte-recovery-v2","role":role,
 "archive":{**spec["archive"],"local_path":str(archive_path),
 "git_blob_sha":hashlib.sha1(b"blob "+str(len(blob)).encode()+b"\0"+blob).hexdigest()},
 "chunks":len(chunks),"version":next(iter(seen_version)),"members":files,
 "model":0,"numeric_array_decode":0,"solver":0,"dp":0,"native":0,
 "wall_seconds":time.monotonic()-started,"status":"PASS_WHOLE_ARCHIVE_AND_ORIGINAL_MEMBER_BYTES"}
(out/"ROOT_BYTE_RECOVERY.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
print(json.dumps({k:v for k,v in record.items() if k!="members"},sort_keys=True))
