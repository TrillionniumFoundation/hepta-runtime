#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Preserve all four actual owned-master attempts and their exact source inputs."""
import argparse,gzip,hashlib,io,json,os,stat,subprocess,tarfile,time
from pathlib import Path
AUTHOR="4c244c836031e6dea05617a4703502fbbd17edcc"
TREE="f2f7a523b55a17166fc2f34de175300ff81aaace"
RUNTIME="24fce0a6e61b6938a4df1382cef9011a7f010cec"
AUTHORS=("25e8162f","c3ae2282","865893f3","4c244c83")
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def encoded(value):return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
def run(root,*argv):
    p=subprocess.run(["git","--no-replace-objects","-C",str(root),*argv],capture_output=True,check=True)
    assert not p.stderr,p.stderr
    return p.stdout
def stamp(s):return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def file_pin(path):
    s=path.lstat();assert stat.S_ISREG(s.st_mode) and s.st_nlink==1,str(path)
    h=hashlib.sha256();n=0
    with path.open("rb") as f:
        assert stamp(os.fstat(f.fileno()))==stamp(s)
        while raw:=f.read(1<<20):h.update(raw);n+=len(raw)
        assert stamp(os.fstat(f.fileno()))==stamp(s)
    assert stamp(path.lstat())==stamp(s) and n==s.st_size
    return dict(bytes=n,sha256=h.hexdigest())
class Reader:
    def __init__(self,f):self.f=f;self.h=hashlib.sha256();self.n=0
    def read(self,n=-1):
        raw=self.f.read(n);self.h.update(raw);self.n+=len(raw);return raw
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("base","author","runtime","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();a.base=a.base.resolve(strict=True);a.author=a.author.resolve(strict=True)
    a.runtime=a.runtime.resolve(strict=True);a.output=a.output.absolute()
    assert not a.output.exists();a.output.mkdir(parents=True)
    assert run(a.author,"rev-parse","HEAD").strip().decode()==AUTHOR
    assert run(a.author,"rev-parse","HEAD^{tree}").strip().decode()==TREE
    assert not run(a.author,"status","--porcelain=v1","--untracked-files=all")
    assert run(a.runtime,"rev-parse","HEAD").strip().decode()==RUNTIME
    source_entries={};sources={}
    def add_file(label,path,expected=None):
        assert label not in source_entries and not label.startswith("/") and ".." not in Path(label).parts
        s=path.lstat();assert stat.S_ISREG(s.st_mode) and s.st_nlink==1,(label,stat.filemode(s.st_mode))
        source_entries[label]=(path,stamp(s),expected)
    def add_tree(label,path):
        for folder,dirs,names in os.walk(path):
            dirs[:]=sorted(n for n in dirs if n!="__pycache__")
            for d in dirs:assert not (Path(folder)/d).is_symlink()
            for n in sorted(names):
                if n.endswith(".pyc"):continue
                f=Path(folder)/n;add_file(label+"/"+f.relative_to(path).as_posix(),f)
    reports={}
    for version,prefix in enumerate(AUTHORS,1):
        q=a.base/("master-effects-qualification-v"+str(version))
        root=json.loads((q/"QUALIFICATION.json").read_bytes())
        report=json.loads((q/"EFFECTS_QUALIFICATION.json").read_bytes())
        assert root["status"]=="CURRENT_ROOT_CONTINUATION_NATIVE_PASS"
        assert report["runtime"]["commit"]==RUNTIME
        assert report["qualification_author"]["commit"].startswith(prefix)
        assert report["status"]==("CURRENT_OWNED_MASTER_EFFECTS_NATIVE_PASS" if version==4 else "INCOMPLETE")
        reports[str(version)]=dict(status=report["status"],author=report["qualification_author"],
            root_qualification=file_pin(q/"QUALIFICATION.json"),effects_qualification=file_pin(q/"EFFECTS_QUALIFICATION.json"))
        add_tree("attempt-v"+str(version),q)
        author=a.base/("master-effects-author-"+prefix+"-v1")
        commit=run(author,"rev-parse","HEAD").strip().decode()
        assert commit==report["qualification_author"]["commit"]
        assert not run(author,"status","--porcelain=v1","--untracked-files=all")
        entries=run(author,"ls-tree","-rz","--full-tree",commit).split(b"\0")
        identity={}
        for entry in entries:
            if not entry:continue
            meta,name=entry.split(b"\t",1);mode,kind,blob=meta.split()
            assert kind==b"blob" and mode in (b"100644",b"100755")
            name=name.decode();raw=run(author,"cat-file","blob",blob.decode())
            expected=dict(**pin(raw),mode=mode.decode(),git_blob=blob.decode())
            assert file_pin(author/name)==pin(raw)
            assert stat.S_IMODE((author/name).stat().st_mode)==int(mode,8)&0o777
            add_file("authors/"+prefix+"/"+name,author/name,expected)
            identity[name]=expected
        sources[prefix]=dict(commit=commit,tree=run(author,"rev-parse","HEAD^{tree}").strip().decode(),files=identity)
    final=json.loads((a.base/"master-effects-qualification-v4/EFFECTS_QUALIFICATION.json").read_bytes())
    assert final["actual_fresh_current_images"]==5
    assert len(final["original_twelve_actual_cases"])==12 and len(final["readback"]["cases"])==9
    assert len(final["readback"]["mutations"])==9
    assert final["readback"]["accepted"]==final["readback"]["delivered"]==2405
    assert final["readback"]["native_calls"]==2670
    assert not final["retained_root_error_custody_qualified"]
    root=json.loads((a.base/"master-effects-qualification-v4/QUALIFICATION.json").read_bytes())
    inputs=dict(root["original_inputs"])
    build=json.loads((a.base/"master-effects-qualification-v4/effects-build/BUILD.json").read_bytes())
    for name,value in build["additional_runtime_inputs"].items():
        assert name not in inputs or inputs[name]==value
        inputs[name]=value
    assert len(inputs)==107
    for name,expected in inputs.items():
        raw=run(a.runtime,"cat-file","blob",expected["git_blob"])
        assert pin(raw)=={k:expected[k] for k in ("bytes","sha256")}
        assert file_pin(a.runtime/name)==pin(raw)
        assert stat.S_IMODE((a.runtime/name).stat().st_mode)==int(expected["mode"],8)&0o777
        add_file("runtime-inputs/"+name,a.runtime/name,expected)
    additional=("master-effects-static-v1","master-effects-static-v2","master-effects-static-v3",
        "master-effects-static-v4","master-effects-v1-fallthrough-diagnostic",
        "master-effects-fd-lease-source-controls-v1","master-effects-fd-lease-source-controls-v2",
        "master-effects-parser-source-controls-v3")
    for name in additional:add_tree("controls-and-diagnostics/"+name,a.base/name)
    for version in range(1,6):
        name="master-effects-source-checkpoint-v"+str(version)+".json"
        add_file("checkpoints/"+name,a.base/name)
    add_file("processes/H_PROCESS.json",a.base/"master-effects-resumed-H_PROCESS-v1.json")
    for name in ("master-effects-seal-failed-v1.py","master-effects-seal-failed-v1-H_PROCESS.json"):
        add_file("controls-and-diagnostics/"+name,a.base/name)
    process=json.loads((a.base/"master-effects-resumed-H_PROCESS-v1.json").read_bytes())
    assert len(process["cases"])==4
    for row in process["cases"]:
        term=row["terminal"];logs=row["logs"]
        assert term["exit_code"]==(0 if row["version"]==4 else 1)
        assert term["output_durable"] and term["output_complete"] and term["terminal_publication_confirmed"]
        assert not term["timed_out"] and not term["cancelled"]
        for stream in ("stdout","stderr"):
            data=logs[stream]
            assert data["offset"]==0 and data["eof"]
            raw=bytes.fromhex(data["bytes_hex"])
            assert raw.decode()==data["text"]
            assert len(raw)==term["log_bytes"][stream]["stored"]==term["log_bytes"][stream]["seen"]
    archive_path=a.output/"complete-evidence.tar.gz"
    stored={};started=time.monotonic_ns()
    with archive_path.open("xb") as physical:
        with gzip.GzipFile(filename="",mode="wb",fileobj=physical,compresslevel=1,mtime=0) as compressed:
            with tarfile.open(fileobj=compressed,mode="w|",format=tarfile.PAX_FORMAT) as archive:
                for label,(path,identity,expected) in sorted(source_entries.items()):
                    assert stamp(path.lstat())==identity,label
                    info=tarfile.TarInfo(label);info.size=identity[4];info.mode=stat.S_IMODE(identity[2])
                    info.mtime=0
                    with path.open("rb") as f:
                        assert stamp(os.fstat(f.fileno()))==identity,label
                        reader=Reader(f);archive.addfile(info,reader)
                        assert reader.n==info.size and stamp(os.fstat(f.fileno()))==identity,label
                    assert stamp(path.lstat())==identity,label
                    record=dict(bytes=reader.n,sha256=reader.h.hexdigest(),mode=info.mode)
                    if expected is not None:
                        assert {k:record[k] for k in ("bytes","sha256")}=={k:expected[k] for k in ("bytes","sha256")}
                    stored[label]=record
                manifest=dict(schema="hepta.runtime.master-effects-complete-history.v1",
                    author=dict(commit=AUTHOR,tree=TREE),runtime=final["runtime"],compiler=final["compiler"],
                    attempts=reports,authors=sources,runtime_inputs=inputs,files=stored,
                    final_qualification=pin((a.base/"master-effects-qualification-v4/EFFECTS_QUALIFICATION.json").read_bytes()),
                    all_four_attempts_preserved=True,all_raw_journal_bytes_stored=True,
                    raw_and_compressed_original_files_both_stored=True,
                    excluded_interpreter_cache_not_evidence=True,
                    retained_root_error_custody_qualified=False,public_hub_integrated=False,production_activated=False)
                manifest_raw=encoded(manifest)
                info=tarfile.TarInfo("MANIFEST.json");info.size=len(manifest_raw);info.mode=0o644;info.mtime=0
                archive.addfile(info,io.BytesIO(manifest_raw))
    (a.output/"MANIFEST.json").write_bytes(manifest_raw)
    seen=set()
    with tarfile.open(archive_path,"r|gz") as archive:
        for member in archive:
            assert member.isfile() and member.name not in seen
            seen.add(member.name);f=archive.extractfile(member);reader=Reader(f)
            while reader.read(1<<20):pass
            expected=pin(manifest_raw) if member.name=="MANIFEST.json" else stored[member.name]
            assert reader.n==expected["bytes"] and reader.h.hexdigest()==expected["sha256"],member.name
            assert member.mode==(0o644 if member.name=="MANIFEST.json" else expected["mode"])
    assert seen==set(stored)|{"MANIFEST.json"}
    for label,(path,identity,_) in source_entries.items():
        assert stamp(path.lstat())==identity,label
        assert file_pin(path)=={k:stored[label][k] for k in ("bytes","sha256")},label
    receipt=dict(schema="hepta.runtime.master-effects-complete-history-storage.v1",
        status="ALL_RAW_BYTES_STORED_AND_REREAD",archive=file_pin(archive_path),
        manifest=pin(manifest_raw),files=len(stored),logical_bytes=sum(v["bytes"] for v in stored.values()),
        all_archive_members_bytes_and_modes_reread=True,all_source_bytes_terminal_reread=True,
        actual_qualification_reexecuted=False,elapsed_ns=time.monotonic_ns()-started,
        failed_attempts_preserved=3,passed_attempts_preserved=1,original_twelve_cases=12,owned_thread_cases=9,
        retained_root_error_custody_qualified=False,public_hub_integrated=False,production_activated=False)
    (a.output/"STORAGE.json").write_bytes(encoded(receipt))
    for name in ("EFFECTS_QUALIFICATION.json","QUALIFICATION.json","WORKER_QUALIFICATION.json","PARENT_QUALIFICATION.json"):
        (a.output/name).write_bytes((a.base/"master-effects-qualification-v4"/name).read_bytes())
    (a.output/"H_PROCESS.json").write_bytes((a.base/"master-effects-resumed-H_PROCESS-v1.json").read_bytes())
    print(json.dumps(receipt),flush=True)
if __name__=="__main__":
    os.umask(0o022);main()
