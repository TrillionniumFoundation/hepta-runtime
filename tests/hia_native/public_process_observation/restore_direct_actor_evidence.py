#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Restore the exact original actor archive without interpreting its contents."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import stat
import tarfile
import zipfile

def sha(raw):return hashlib.sha256(raw).hexdigest()
def restore(source,output):
    raw=source.read_bytes()
    assert len(raw)==3286818 and sha(raw)=="24d82e2650c13490e149d1d51cd623444e04699a379578406ae7677178aaf31e"
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        assert set(archive.namelist())=={"FILES.json","ARCHIVE.json","evidence.tar.gz"}
        files=archive.read("FILES.json");receipt=archive.read("ARCHIVE.json");compressed=archive.read("evidence.tar.gz")
    assert len(files)==29376 and sha(files)=="086bc9bd71e6a8257505e4ad828ab0ae6fe3a336166771b7e8b264bdee142eb8"
    assert len(receipt)==215 and sha(receipt)=="56faa7a2bf435ba3956d2d7ac02011d219430a15f74419da0a4c17dac886af80"
    expected=json.loads(files);meta=json.loads(receipt)
    assert dict(bytes=len(compressed),sha256=sha(compressed))==meta["archive"]
    data=gzip.decompress(compressed)
    assert len(data)==17838080 and sha(data)=="39df761bc5abaa96531daaa74bb75a68e20ea14f374b4e24af757f15751e860c"
    known={row["path"]:row for row in expected["files"]}
    dirs={row["path"]:row for row in expected["directories"]}
    assert len(known)==128 and len(dirs)==16
    output.mkdir();(output/"FILES.json").write_bytes(files);(output/"ARCHIVE.json").write_bytes(receipt)
    destination=output/"archive";destination.mkdir()
    seen=set()
    with tarfile.open(fileobj=io.BytesIO(data),mode="r:") as archive:
        for item in archive:
            path=Path(item.name)
            assert str(path)==item.name and not path.is_absolute() and ".." not in path.parts
            assert item.name not in seen;seen.add(item.name)
            target=destination/path
            if item.isdir():
                assert item.name in dirs
                target.mkdir(parents=True,exist_ok=True)
            else:
                assert item.isfile() and item.name in known and not item.linkname
                body=archive.extractfile(item).read();row=known[item.name]
                assert dict(bytes=len(body),sha256=sha(body))=={k:row[k] for k in ("bytes","sha256")}
                target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(body)
                target.chmod(row["mode"])
    assert seen==set(known)|set(dirs)
    for name,row in dirs.items():(destination/name).chmod(row["mode"])
    result={"status":"PASS","files":128,"directories":16,"archive_sha256":sha(raw),
            "executed_artifact_applications":0}
    (output/"RESTORE.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result),flush=True)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--archive",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();restore(a.archive,a.output)
