#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Seal complete owned-master effects and all original qualification evidence."""
import argparse,hashlib,json,os,stat,tarfile,io
from pathlib import Path
def pin(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def raw(path):
    before=path.lstat();assert stat.S_ISREG(before.st_mode) and before.st_nlink==1
    b=path.read_bytes();after=path.lstat()
    assert (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
    return b
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--source",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();a.source=a.source.resolve(strict=True);a.output=a.output.absolute()
    assert not a.output.exists();a.output.mkdir()
    qualification=raw(a.source/"EFFECTS_QUALIFICATION.json");root=raw(a.source/"QUALIFICATION.json")
    worker=raw(a.source/"WORKER_QUALIFICATION.json");parent=raw(a.source/"PARENT_QUALIFICATION.json")
    result=json.loads(qualification);assert result["status"]=="CURRENT_OWNED_MASTER_EFFECTS_NATIVE_PASS"
    assert result["qualification_author"]["commit"]=="4c244c836031e6dea05617a4703502fbbd17edcc"
    assert result["complete_original_parent_qualification"]==pin(parent)
    assert json.loads(parent)["complete_original_worker_qualification"]==pin(worker)
    assert json.loads(worker)["original_root_qualification"]==pin(root)
    assert result["actual_fresh_current_images"]==5 and len(result["original_twelve_actual_cases"])==12
    assert len(result["readback"]["cases"])==9 and len(result["readback"]["mutations"])==9
    assert result["readback"]["accepted"]==result["readback"]["delivered"]==2405
    assert result["readback"]["native_calls"]==2670
    assert result["retained_root_error_custody_qualified"] is False
    pairs={}
    def visit(value):
        if isinstance(value,dict):
            if isinstance(value.get("journal"),dict) and isinstance(value.get("gzip"),dict):
                k=value["gzip"]["sha256"]; pair=(value["gzip"],value["journal"])
                assert k not in pairs or pairs[k]==pair;pairs[k]=pair
            for v in value.values():visit(v)
        elif isinstance(value,list):
            for v in value:visit(v)
    visit(result);visit(json.loads(root));visit(json.loads(worker));visit(json.loads(parent))
    paths=[]
    for d,dirs,names in os.walk(a.source):
        dirs[:]=sorted(n for n in dirs if n!="__pycache__")
        for n in sorted(names):
            if n.endswith(".pyc"):continue
            path=Path(d)/n;assert not path.is_symlink() and path.is_file()
            paths.append(path)
    present={p.relative_to(a.source).as_posix():p for p in paths}
    stored,restored={},{}
    for name,path in sorted(present.items()):
        if name+".gz" in present:
            compressed=raw(present[name+".gz"]);pair=pairs.get(pin(compressed)["sha256"])
            assert pair is not None and pair[0]==pin(compressed),"unbound preexisting compressed evidence: "+name
            assert path.stat().st_size==pair[1]["bytes"]
            restored[name]=dict(**pair[1],mode=stat.S_IMODE(path.stat().st_mode),encoding="gzip",
                stored_path=name+".gz",stored=pair[0],
                raw_pin_from_complete_qualification=True,original_raw_reread=False)
        else:
            b=raw(path);stored[name]=dict(**pin(b),mode=stat.S_IMODE(path.stat().st_mode))
    assert stored and restored and all(v["stored_path"] in stored for v in restored.values())
    manifest=dict(schema="hepta.runtime.owned-master-effects-lossless-storage.v1",
        qualification=pin(qualification),root_qualification=pin(root),parent_qualification=pin(parent),worker_qualification=pin(worker),runtime=result["runtime"],
        compiler=result["compiler"],author=result["qualification_author"],stored=stored,reconstruct=restored,
        storage_files_complete=True,source_native_reexecuted=False,
        original_large_raw_rehashed=False,gzip_reconstruction_rerun=False,
        excluded_interpreter_cache_not_evidence=True,retained_root_error_custody_qualified=False,
        complete_master_async_integrated=False,public_hub_integrated=False,production_activated=False)
    m=(json.dumps(manifest,sort_keys=True,indent=2)+"\n").encode()
    (a.output/"MANIFEST.json").write_bytes(m)
    with tarfile.open(a.output/"evidence.tar","x",format=tarfile.PAX_FORMAT) as out:
        def add(name,b,mode):
            item=tarfile.TarInfo(name);item.size=len(b);item.mode=mode;item.mtime=0
            out.addfile(item,io.BytesIO(b))
        add("MANIFEST.json",m,0o644)
        for name,expected in stored.items():
            b=raw(present[name]);assert pin(b)=={k:expected[k] for k in ("bytes","sha256")}
            add("data/"+name,b,expected["mode"])
    checked=set()
    with tarfile.open(a.output/"evidence.tar","r:") as archive:
        for member in archive:
            assert member.isfile() and member.name not in checked;checked.add(member.name)
            b=archive.extractfile(member).read()
            if member.name=="MANIFEST.json":assert b==m
            else:
                expected=stored[member.name.removeprefix("data/")]
                assert pin(b)=={k:expected[k] for k in ("bytes","sha256")} and member.mode==expected["mode"]
    assert checked=={"MANIFEST.json"}|{"data/"+n for n in stored}
    receipt=dict(schema="hepta.runtime.owned-master-effects-evidence-storage.v1",status="STORED_BYTES_VERIFIED",
        archive=pin(raw(a.output/"evidence.tar")),manifest=pin(m),stored_files=len(stored),
        lossless_gzip_raw_members=len(restored),all_archive_bytes_and_modes_reread=True,
        original_large_raw_rehashed=False,gzip_reconstruction_rerun=False,
        qualifier_replayed_native_bytes=True,public_hub_integrated=False,production_activated=False)
    (a.output/"STORAGE.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
    print(json.dumps(receipt))
if __name__=="__main__":
    os.umask(0o022);main()
