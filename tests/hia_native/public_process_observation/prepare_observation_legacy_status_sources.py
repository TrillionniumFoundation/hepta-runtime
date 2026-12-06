#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Prepare exact flat source bundles for the unchanged component entry points.

This copies source data only. It does not build, execute or qualify a component.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

LAYOUT_SHA="ff5038e781ff110bce6ccda8edfcd3e93f4e89d41bc7c798fa342a1b53c9df88"

def pin(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def identity(info):
    return [getattr(info,"st_"+name) for name in
        ("dev","ino","size","mtime_ns","ctime_ns","mode","uid","gid","nlink")]

def capture(path):
    assert path.is_absolute() and path.resolve(strict=True)==path
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
    try:
        before=os.fstat(fd)
        assert stat.S_ISREG(before.st_mode) and 0<=before.st_size<=2**20
        assert before.st_uid==os.geteuid() and not before.st_mode&0o022
        with os.fdopen(os.dup(fd),"rb") as stream:raw=stream.read()
        assert len(raw)==before.st_size
        assert identity(os.fstat(fd))==identity(before)==identity(path.stat(follow_symlinks=False))
        return raw,dict(path=str(path),identity=identity(before),**pin(raw))
    finally:
        os.close(fd)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    a=parser.parse_args()
    assert sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize
    repo=a.repo.resolve(strict=True);out=a.output.absolute()
    assert out.parent.resolve(strict=True)==out.parent and not os.path.lexists(out)
    assert not out.is_relative_to(repo)
    script=Path(__file__).resolve(strict=True);layout=script.with_name("legacy_status_source_layout.json")
    script_raw,script_row=capture(script);layout_raw,layout_row=capture(layout)
    assert pin(layout_raw)["sha256"]==LAYOUT_SHA
    description=json.loads(layout_raw)
    assert description["schema"]=="hepta.runtime.legacy-status-source-layout.v1"
    assert description["source_preparation_only"] is True and description["behavior_qualified"] is False
    bound={str(script):(script_raw,script_row),str(layout):(layout_raw,layout_row)}
    for group,members in description["groups"].items():
        assert group and group.replace("_","").isalnum()
        assert len({row["name"] for row in members})==len(members)
        for row in members:
            relative=Path(row["repo"])
            assert not relative.is_absolute() and ".." not in relative.parts
            assert relative.name==row["name"] and len(Path(row["name"]).parts)==1
            path=repo/relative;raw,before=capture(path)
            assert pin(raw)=={key:row[key] for key in ("bytes","sha256")}
            previous=bound.setdefault(str(path),(raw,before));assert previous==(raw,before)
    out.mkdir(mode=0o700)
    products={}
    for group,members in description["groups"].items():
        root=out/group;root.mkdir(mode=0o700)
        for row in members:
            raw=bound[str(repo/row["repo"])][0];path=root/row["name"]
            with path.open("xb") as stream:stream.write(raw)
            path.chmod(0o644);after,record=capture(path)
            assert after==raw and record["identity"][-1]==1
            products[str(path)]=record
    for path,(raw,before) in bound.items():assert capture(Path(path))==(raw,before)
    for path,before in products.items():assert capture(Path(path))[1]==before
    result=dict(schema="hepta.runtime.legacy-status-source-preparation.v1",status="PASS",
        groups={name:str(out/name) for name in description["groups"]},
        sources={path:row for path,(_,row) in bound.items()},products=products,
        all_source_bytes_and_metadata_terminal_reread=True,independent_source_copies=True,
        component_built=False,component_executed=False,behavior_qualified=False)
    raw=(json.dumps(result,sort_keys=True,indent=2)+"\n").encode()
    (out/"RESULT.json").write_bytes(raw)
    print(json.dumps(dict(status="PASS",source_files=len(bound),copied_files=len(products),
        result=dict(path=str(out/"RESULT.json"),**pin(raw)),behavior_qualified=False),sort_keys=True),flush=True)

if __name__=="__main__":
    sys.dont_write_bytecode=True
    main()
