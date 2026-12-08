#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Preserve the complete actual retained-root custody gate and source history."""
import argparse,gzip,hashlib,io,json,os,stat,subprocess,tarfile,time
from pathlib import Path
AUTHOR="2d461c69af819f2c3f94628bfa27d6ec0065409e"
TREE="0d9a364e30f8f9491bc9ea6a82e0737c58385cee"
RUNTIME="73cf99bfacde058b9044e9cd540471a0714519ba"
RUNTIME_TREE="bb331b763b2581510410cda5b63ca47d8b6859ec"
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
    for source,commit,tree in ((a.author,AUTHOR,TREE),(a.runtime,RUNTIME,RUNTIME_TREE)):
        assert run(source,"rev-parse","HEAD").strip().decode()==commit
        assert run(source,"rev-parse","HEAD^{tree}").strip().decode()==tree
        assert not run(source,"status","--porcelain=v1","--untracked-files=all")
    source_entries={}
    def add_file(label,path,expected=None):
        assert label not in source_entries and not label.startswith("/") and ".." not in Path(label).parts
        s=path.lstat();assert stat.S_ISREG(s.st_mode) and s.st_nlink==1,(label,stat.filemode(s.st_mode))
        source_entries[label]=(path,stamp(s),expected)
    def add_tree(label,path):
        assert path.is_dir(),path
        for folder,dirs,names in os.walk(path):
            dirs[:]=sorted(n for n in dirs if n!="__pycache__")
            for d in dirs:assert not (Path(folder)/d).is_symlink()
            for n in sorted(names):
                if n.endswith(".pyc"):continue
                f=Path(folder)/n;add_file(label+"/"+f.relative_to(path).as_posix(),f)
    q=a.base/"custody-qualification-v1"
    final=json.loads((q/"CUSTODY_QUALIFICATION.json").read_bytes())
    original=json.loads((q/"QUALIFICATION.json").read_bytes())
    effects=json.loads((q/"EFFECTS_QUALIFICATION.json").read_bytes())
    assert final["status"]=="CURRENT_RETAINED_ROOT_CUSTODY_NATIVE_PASS"
    assert original["status"]=="CURRENT_ROOT_CONTINUATION_NATIVE_PASS"
    assert effects["status"]=="CURRENT_OWNED_MASTER_EFFECTS_NATIVE_PASS"
    assert final["runtime"]==dict(commit=RUNTIME,tree=RUNTIME_TREE)
    assert final["qualification_author"]["commit"]==AUTHOR and final["qualification_author"]["tree"]==TREE
    assert final["actual_fresh_current_images"]==6 and effects["actual_fresh_current_images"]==5
    assert final["retained_root_error_custody_qualified"] and final["complete_prior_native_domains_preserved"]
    r=final["readback"]
    assert len(r["cases"])==12 and r["actual_current_ssh_execs"]==12
    assert r["native_calls"]==3253 and r["accepted"]==r["delivered"]==2848
    assert r["retained_root_cases"]==3 and len(r["hia_guard_controls"])==44
    assert len(r["observational_mutations"])==12 and r["whole_buffers_native_replayed"]
    retained={"root-unknown-entry","root-mode-changed","deadline-plus-root-error"}
    for case in r["cases"]:
        if case["name"] in retained:
            custody=case["custody"]
            assert custody["calls"]==3 and custody["original_root_owner"]==2
            assert custody["original_cleanup_attempt"]==1 and custody["original_work_and_result_unchanged"]
            assert custody["recipient_remains_live_after_clear_tid_join"]
        else:assert case["custody"]["calls"]==0
    assert not final["public_hub_integrated"] and not final["production_activated"]
    add_tree("actual-native-gate",q)
    author_inputs=final["qualification_author"]["sources"]
    runtime_inputs=dict(original["original_inputs"])
    for group in (json.loads((q/"effects-build/BUILD.json").read_bytes())["additional_runtime_inputs"],
                  final["new_runtime_inputs"]):
        for name,value in group.items():
            assert name not in runtime_inputs or runtime_inputs[name]==value
            runtime_inputs[name]=value
    changed=json.loads((a.base/"custody-runtime-source-v1.json").read_bytes())["files"]
    for name,expected in changed.items():
        value=dict(expected,mode="100"+expected["mode"][2:])
        assert name not in runtime_inputs or runtime_inputs[name]==value
        runtime_inputs[name]=value
    def source_inputs(label,source,identity):
        for name,expected in identity.items():
            raw=run(source,"cat-file","blob",expected["git_blob"])
            assert pin(raw)=={k:expected[k] for k in ("bytes","sha256")}
            assert file_pin(source/name)==pin(raw)
            assert stat.S_IMODE((source/name).stat().st_mode)==int(expected["mode"],8)&0o777
            add_file(label+"/"+name,source/name,expected)
    source_inputs("author-inputs",a.author,author_inputs)
    source_inputs("runtime-inputs",a.runtime,runtime_inputs)
    diagnostics=("custody-hia-generated-v1","custody-hia-generated-v2","custody-static-v1",
        "custody-static-v2","custody-fixture-static-v1","custody-source-controls-v1","custody-source-controls-v2")
    for name in diagnostics:add_tree("source-controls-and-failures/"+name,a.base/name)
    for name in ("custody-runtime-admission-v1.json","custody-runtime-source-v1.json",
                 "custody-source-checkpoint-v1.json","custody-source-controls-v1.py","custody-source-controls-v2.py"):
        add_file("source-controls-and-failures/"+name,a.base/name)
    process=json.loads((a.base/"custody-complete-H_PROCESS-v1.json").read_bytes())
    assert len(process["cases"])==11
    for row in process["cases"]:
        term=row["terminal"];logs=row["logs"]
        assert term["exit_code"]==(1 if "failed" in row["name"] else 0),row["name"]
        assert term["output_durable"] and term["output_complete"] and term["terminal_publication_confirmed"]
        assert not term["timed_out"] and not term["cancelled"]
        for stream in ("stdout","stderr"):
            data=logs[stream]
            assert data["offset"]==0 and data["eof"]
            raw=bytes.fromhex(data["bytes_hex"])
            assert raw.decode()==data["text"]
            assert len(raw)==term["log_bytes"][stream]["stored"]==term["log_bytes"][stream]["seen"]
    add_file("processes/H_PROCESS.json",a.base/"custody-complete-H_PROCESS-v1.json")
    prior_path="tests/hia_native/ssh_master_async/evidence/effects-4c244c83-d5-complete/complete-evidence.tar.gz"
    prior_archive=file_pin(a.author/prior_path)
    assert prior_archive==dict(bytes=50024975,sha256="af1ad28f06fb0b23f6f9899caef9e12b7cfbde3cef389256e088af5a5f820f54")
    prior=dict(delivery_commit="3e80438e99d8fae9b031c11cbce913f9d948b5e0",path=prior_path,
               archive=prior_archive,already_retained_in_same_git_history=True,
               failed_native_attempts=3,passed_native_attempts=1)
    archive_path=a.output/"complete-evidence.tar.gz"
    stored={};started=time.monotonic_ns()
    with archive_path.open("xb") as physical:
        with gzip.GzipFile(filename="",mode="wb",fileobj=physical,compresslevel=1,mtime=0) as compressed:
            with tarfile.open(fileobj=compressed,mode="w|",format=tarfile.PAX_FORMAT) as archive:
                for label,(path,identity,expected) in sorted(source_entries.items()):
                    assert stamp(path.lstat())==identity,label
                    info=tarfile.TarInfo(label);info.size=identity[4];info.mode=stat.S_IMODE(identity[2]);info.mtime=0
                    with path.open("rb") as f:
                        assert stamp(os.fstat(f.fileno()))==identity,label
                        reader=Reader(f);archive.addfile(info,reader)
                        assert reader.n==info.size and stamp(os.fstat(f.fileno()))==identity,label
                    assert stamp(path.lstat())==identity,label
                    record=dict(bytes=reader.n,sha256=reader.h.hexdigest(),mode=info.mode)
                    if expected is not None:
                        assert {k:record[k] for k in ("bytes","sha256")}=={k:expected[k] for k in ("bytes","sha256")}
                    stored[label]=record
                manifest=dict(schema="hepta.runtime.root-custody-complete-history.v1",
                    author=dict(commit=AUTHOR,tree=TREE),runtime=final["runtime"],compiler=final["compiler"],
                    runtime_inputs=runtime_inputs,author_inputs=author_inputs,files=stored,prior_effects_history=prior,
                    final_qualification=file_pin(q/"CUSTODY_QUALIFICATION.json"),
                    all_raw_journal_bytes_stored=True,raw_and_compressed_original_files_both_stored=True,
                    excluded_interpreter_cache_not_evidence=True,retained_root_error_custody_qualified=True,
                    complete_master_async_integrated=False,prequeue_cancellation_qualified=False,
                    public_hub_integrated=False,production_activated=False)
                manifest_raw=encoded(manifest)
                info=tarfile.TarInfo("MANIFEST.json");info.size=len(manifest_raw);info.mode=0o644;info.mtime=0
                archive.addfile(info,io.BytesIO(manifest_raw))
    (a.output/"MANIFEST.json").write_bytes(manifest_raw)
    seen=set()
    with tarfile.open(archive_path,"r|gz") as archive:
        for member in archive:
            assert member.isfile() and member.name not in seen
            seen.add(member.name);reader=Reader(archive.extractfile(member))
            while reader.read(1<<20):pass
            expected=pin(manifest_raw) if member.name=="MANIFEST.json" else stored[member.name]
            assert reader.n==expected["bytes"] and reader.h.hexdigest()==expected["sha256"],member.name
            assert member.mode==(0o644 if member.name=="MANIFEST.json" else expected["mode"])
    assert seen==set(stored)|{"MANIFEST.json"}
    for label,(path,identity,_) in source_entries.items():
        assert stamp(path.lstat())==identity,label
        assert file_pin(path)=={k:stored[label][k] for k in ("bytes","sha256")},label
    receipt=dict(schema="hepta.runtime.root-custody-complete-history-storage.v1",
        status="ALL_RAW_BYTES_STORED_AND_REREAD",archive=file_pin(archive_path),manifest=pin(manifest_raw),
        files=len(stored),logical_bytes=sum(v["bytes"] for v in stored.values()),
        all_archive_members_bytes_and_modes_reread=True,all_source_bytes_terminal_reread=True,
        actual_qualification_reexecuted=False,elapsed_ns=time.monotonic_ns()-started,
        failed_source_attempts_preserved=3,passed_native_attempts_preserved=1,
        owned_thread_cases=12,retained_root_cases=3,hia_guard_controls=44,observational_mutations=12,
        retained_root_error_custody_qualified=True,prequeue_cancellation_qualified=False,
        complete_master_async_integrated=False,public_hub_integrated=False,production_activated=False)
    (a.output/"STORAGE.json").write_bytes(encoded(receipt))
    for name in ("CUSTODY_QUALIFICATION.json","EFFECTS_QUALIFICATION.json","QUALIFICATION.json",
                 "WORKER_QUALIFICATION.json","PARENT_QUALIFICATION.json"):
        (a.output/name).write_bytes((q/name).read_bytes())
    (a.output/"H_PROCESS.json").write_bytes((a.base/"custody-complete-H_PROCESS-v1.json").read_bytes())
    print(json.dumps(receipt),flush=True)
if __name__=="__main__":
    os.umask(0o022);main()
