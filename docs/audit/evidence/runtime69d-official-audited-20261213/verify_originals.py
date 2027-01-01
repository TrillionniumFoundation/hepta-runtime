#!/usr/bin/env python3
"""Verify a lossless evidence archive without extracting or executing it."""
from pathlib import Path
import base64,hashlib,io,json,tarfile
root=Path(__file__).resolve().parent
index=json.loads((root/"ARCHIVE.json").read_bytes())
def digest(data):return hashlib.sha256(data).hexdigest()
raw=[]
for part in index["parts"]:
    encoded=(root/part["file"]).read_bytes()
    assert len(encoded)==part["bytes"] and digest(encoded)==part["sha256"]
    data=base64.b64decode(encoded.strip(),validate=True)
    assert len(data)==part["decoded_bytes"] and digest(data)==part["decoded_sha256"]
    raw.append(data)
archive=b"".join(raw)
assert len(archive)==index["archive"]["bytes"] and digest(archive)==index["archive"]["sha256"]
manifest=(root/"ORIGINALS.json").read_bytes()
assert len(manifest)==index["members_file"]["bytes"] and digest(manifest)==index["members_file"]["sha256"]
expected=json.loads(manifest)["members"]
actual=[]
with tarfile.open(fileobj=io.BytesIO(archive),mode="r:xz") as bundle:
    for member in bundle:
        assert member.isfile() and member.name not in {x["path"] for x in actual}
        content=bundle.extractfile(member).read()
        actual.append({"path":member.name,"bytes":len(content),"mode":member.mode,"sha256":digest(content)})
assert actual==[{key:row[key] for key in ("path","bytes","mode","sha256")} for row in expected]
print(json.dumps({"status":"PASS","members":len(actual),"original_bytes":sum(row["bytes"] for row in actual),"archive_sha256":digest(archive),"native_execution":False},sort_keys=True))
