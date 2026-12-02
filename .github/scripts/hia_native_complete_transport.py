#!/usr/bin/env python3
"""Transport one original native seal without changing its independent readers."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import time

HERE=Path(__file__).resolve().parent
SPEC=importlib.util.spec_from_file_location("complete_tree",HERE/"hia_native_complete_tree.py")
tree=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tree)
SEAL="complete-transport-seal.json"
SHA=re.compile(r"[0-9a-f]{64}\Z")

def unique_json(raw):
    def pairs(items):
        result={}
        for name,value in items:
            tree.require(name not in result,"duplicate transport JSON field")
            result[name]=value
        return result
    return json.loads(raw,object_pairs_hook=pairs)

def pin(path):
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC
    before=path.lstat()
    tree.require(path.resolve(strict=True)==path and not path.is_symlink()
                 and __import__("stat").S_ISREG(before.st_mode),"ordinary transport input required")
    digest=hashlib.sha256(); count=0
    with os.fdopen(os.open(path,flags),"rb") as stream:
        tree.require(tree.fingerprint(os.fstat(stream.fileno()))==tree.fingerprint(before),"transport input was replaced")
        while block:=stream.read(1024*1024):
            count+=len(block);digest.update(block)
        tree.require(count==before.st_size
                     and tree.fingerprint(os.fstat(stream.fileno()))==tree.fingerprint(before),"transport input changed")
    tree.require(tree.fingerprint(path.lstat())==tree.fingerprint(before),"transport input changed at readback")
    return {"bytes":count,"sha256":digest.hexdigest()}

def runtime_identity(repository):
    repository=repository.absolute()
    tree.require(repository.resolve(strict=True)==repository,"ordinary runtime checkout required")
    def git(*args):
        return subprocess.check_output(["git","--no-replace-objects","-C",str(repository),*args],text=True).strip()
    tree.require(not git("status","--porcelain=v1","--untracked-files=no"),"runtime tracked source differs")
    tools={}
    for name in ("hia_native_complete_transport.py","hia_native_complete_tree.py"):
        path=repository/".github/scripts"/name
        tree.require(path.read_bytes()==(HERE/name).read_bytes(),"executing transport differs from current source")
        tools[".github/scripts/"+name]=pin(path)
    return {"head":git("rev-parse","HEAD"),"tree":git("rev-parse","HEAD^{tree}"),"tools":tools}

def context(args):
    tree.require(type(args.invocation) is str and re.fullmatch(r"[0-9]+-[0-9]+",args.invocation),
                 "original invocation identity required")
    tree.require(type(args.native_sha256) is str and SHA.fullmatch(args.native_sha256),
                 "original native admission digest required")
    return {"invocation":args.invocation,"native_sha256":args.native_sha256,
            "runtime":runtime_identity(args.repository)}

def validate_members(rows,root):
    tree.require(type(rows) is dict and rows and root in rows,"complete member inventory missing")
    for name,row in rows.items():
        tree.relative(name)
        tree.require(name==root or name.startswith(root+"/"),"transport has a foreign root")
        tree.require(type(row) is dict and type(row.get("mode")) is int
                     and 0<=row["mode"]<=0o777,"ordinary member mode required")
        if row.get("kind")=="directory":
            tree.require(set(row)=={"kind","mode"},"directory identity differs")
        else:
            tree.require(row.get("kind")=="file" and set(row)=={"kind","mode","bytes","sha256"}
                         and type(row["bytes"]) is int and row["bytes"]>=0
                         and type(row["sha256"]) is str and SHA.fullmatch(row["sha256"]),
                         "complete ordinary file identity required")
        if name!=root:
            parent=name.rsplit("/",1)[0]
            tree.require(parent in rows and rows[parent].get("kind")=="directory","declared parent directory is missing")
    tree.require(rows[root]["kind"]=="directory","native root is not a directory")

def pack_worker(args):
    source=args.source.absolute();output=args.artifact.absolute()
    binding=context(args)
    tree.require(pin(source/"original-native.json")["sha256"]==args.native_sha256,
                 "original native seal differs before transport")
    report=tree.pack(source.parent,output,(source.name,))
    tree.require(report["present_roots"]==[source.name] and not report["missing_roots"],
                 "original native root was not completely retained")
    tree.require(pin(source/"original-native.json")["sha256"]==args.native_sha256
                 and context(args)==binding,"original native binding changed during transport")
    tree.write_json(output/"binding.json",binding)
    return 0

def pack(args):
    output=args.artifact.absolute()
    tree.require(output.parent.resolve(strict=True)==output.parent,"ordinary artifact parent required")
    output.mkdir(mode=0o700)
    command=[sys.executable,"-I","-B",str(Path(__file__).resolve()),"pack","--worker",
             "--repository",str(args.repository.absolute()),"--source",str(args.source.absolute()),
             "--artifact",str(output),"--native-sha256",args.native_sha256,"--invocation",args.invocation]
    owner=tree.own(command,output)
    tree.require(owner["complete"],"complete native transport owner failed")
    report=unique_json((output/"transport.json").read_bytes())
    tree.require(report["complete"] is True and report["qualification_granted"] is False,
                 "complete transport report missing")
    binding=context(args)
    tree.require(unique_json((output/"binding.json").read_bytes())==binding,"transport source binding differs")
    record={"schema":"hepta.runtime.original-native-transport-seal.v1","context":binding,
            "report":pin(output/"transport.json"),"owner":pin(output/"archive-owner.json"),
            "qualification_granted":False,"original_admission_unchanged":True}
    tree.write_json(output/SEAL,record)
    digest=pin(output/SEAL)["sha256"]
    if args.github_output:
        with args.github_output.open("a",encoding="utf-8") as stream:
            stream.write("native_transport_sha256="+digest+"\n")
    print(json.dumps({"status":"COMPLETE_NATIVE_BYTES_TRANSPORTED","native_transport_sha256":digest,
                      "native_sha256":args.native_sha256,"invocation":args.invocation,
                      "archive":report["archive"],"readback":report["readback"],
                      "qualification_granted":False},sort_keys=True),flush=True)
    return 0

def restore_worker(args):
    artifact=args.artifact.absolute();output=args.output.absolute()
    tree.require(artifact.resolve(strict=True)==artifact and output.parent.resolve(strict=True)==output.parent,
                 "ordinary independent artifact and output required")
    tree.require(not output.exists() and not output.is_symlink()
                 and not artifact.is_relative_to(output) and not output.is_relative_to(artifact),
                 "fresh independent native destination required")
    tree.require(type(args.expected_sha256) is str and SHA.fullmatch(args.expected_sha256)
                 and pin(artifact/SEAL)["sha256"]==args.expected_sha256,
                 "transport seal differs from workflow output")
    seal=unique_json((artifact/SEAL).read_bytes())
    binding=context(args)
    tree.require(set(seal)=={"schema","context","report","owner","qualification_granted","original_admission_unchanged"}
                 and seal["schema"]=="hepta.runtime.original-native-transport-seal.v1"
                 and seal["context"]==binding and seal["qualification_granted"] is False
                 and seal["original_admission_unchanged"] is True,"native transport source or scope differs")
    tree.require(pin(artifact/"transport.json")==seal["report"]
                 and pin(artifact/"archive-owner.json")==seal["owner"],"transport producer receipts differ")
    owner=unique_json((artifact/"archive-owner.json").read_bytes())
    tree.require(owner["complete"] is True and owner["timed_out"] is False
                 and type(owner["child_exit"]) is int and owner["child_exit"]==0
                 and owner["owner_error"] is None and owner["work_budget_seconds"]==tree.SECONDS
                 and owner["cleanup_budget_seconds"]==tree.CLEANUP_SECONDS,
                 "original complete transport owner did not pass")
    report=unique_json((artifact/"transport.json").read_bytes())
    tree.require(report["schema"]=="hepta.runtime.complete-evidence-tree.v1"
                 and report["complete"] is True and report["qualification_granted"] is False
                 and report["production_authority_changed"] is False
                 and report["present_roots"]==report["requested_roots"]==[output.name]
                 and report["missing_roots"]==[]
                 and report["archive"]["path"]=="native-complete-evidence.tar.zst",
                 "complete native transport domain differs")
    tree.require(pin(artifact/"original-members.json")==report["members"],"complete member manifest differs")
    rows=unique_json((artifact/"original-members.json").read_bytes())
    root=output.name
    validate_members(rows,root)
    native=rows.get(root+"/original-native.json",{})
    tree.require(native.get("kind")=="file" and native.get("sha256")==args.native_sha256,
                 "member inventory does not bind the original native seal")
    archive=artifact/report["archive"]["path"]
    original_pin={key:report["archive"][key] for key in ("bytes","sha256")}
    tree.require(pin(archive)==original_pin,"complete original archive bytes differ")
    readback=tree.read_archive(archive,rows,artifact/"restore-preflight.stderr")
    tree.require(readback==report["readback"],"original complete readback domain differs")
    started=time.monotonic()
    output.mkdir(mode=0o700)
    for name,row in sorted(rows.items(),key=lambda item:(item[0].count("/"),item[0])):
        if name!=root and row["kind"]=="directory":
            (output/name[len(root)+1:]).mkdir(mode=0o700)
    observed=set()
    with (artifact/"restore-decoder.stderr").open("xb") as stderr:
        process=subprocess.Popen(["/usr/bin/zstd","-d","-q","-c",str(archive)],
                                 stdout=subprocess.PIPE,stderr=stderr)
        try:
            with tarfile.open(fileobj=process.stdout,mode="r|") as stream:
                for member in stream:
                    name=member.name.rstrip("/") if member.isdir() else member.name
                    tree.require(name in rows and name not in observed,"restored archive domain changed")
                    row=rows[name];observed.add(name)
                    tree.require(member.mode==row["mode"],"restored mode changed")
                    if row["kind"]=="directory":
                        tree.require(member.isdir(),"restored directory kind changed")
                        continue
                    tree.require(member.isfile() and not member.islnk()
                                 and member.size==row["bytes"],"restored file kind or size changed")
                    target=output/name[len(root)+1:]
                    count=0;digest=hashlib.sha256()
                    flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC
                    with os.fdopen(os.open(target,flags,0o600),"wb") as destination:
                        original=stream.extractfile(member)
                        while block:=original.read(1024*1024):
                            count+=len(block)
                            tree.require(count<=row["bytes"],"restored file exceeds complete extent")
                            digest.update(block);destination.write(block)
                    tree.require(count==row["bytes"] and digest.hexdigest()==row["sha256"],
                                 "restored original file bytes differ")
                    target.chmod(row["mode"])
            while process.stdout.read(1024*1024):pass
            tree.require(process.wait(timeout=tree.CLEANUP_SECONDS)==0,"restored archive decoder failed")
        finally:
            if process.poll() is None:
                process.kill();process.wait(timeout=tree.CLEANUP_SECONDS)
            process.stdout.close()
    tree.require(observed==set(rows) and pin(archive)==original_pin,
                 "complete archive changed while restoring")
    for name,row in sorted(rows.items(),key=lambda item:-item[0].count("/")):
        if row["kind"]=="directory":
            (output if name==root else output/name[len(root)+1:]).chmod(row["mode"])
    tree.require(pin(output/"original-native.json")["sha256"]==args.native_sha256
                 and context(args)==binding,"restored native binding differs")
    receipt={"schema":"hepta.runtime.original-native-transport-restored.v1","complete":True,
             "context":binding,"native_transport_sha256":args.expected_sha256,
             "readback":readback,"restore_seconds":time.monotonic()-started,
             "original_admission_required":True,"qualification_granted":False}
    tree.write_json(artifact/"restore.json",receipt)
    print(json.dumps(receipt,sort_keys=True),flush=True)
    return 0


def restore(args):
    artifact=args.artifact.absolute()
    tree.require(artifact.resolve(strict=True)==artifact,"ordinary received artifact required")
    capture=artifact/"restore-owner"
    capture.mkdir(mode=0o700)
    command=[sys.executable,"-I","-B",str(Path(__file__).resolve()),"restore","--worker",
             "--repository",str(args.repository.absolute()),"--artifact",str(artifact),
             "--output",str(args.output.absolute()),"--native-sha256",args.native_sha256,
             "--invocation",args.invocation,"--expected-sha256",args.expected_sha256]
    owner=tree.own(command,capture)
    tree.require(owner["complete"],"complete native restoration owner failed")
    receipt=unique_json((artifact/"restore.json").read_bytes())
    tree.require(receipt["complete"] is True and receipt["qualification_granted"] is False,
                 "complete restoration receipt missing")
    print(json.dumps(receipt,sort_keys=True),flush=True)
    return 0

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("pack","restore"))
    parser.add_argument("--repository",type=Path,required=True)
    parser.add_argument("--source",type=Path)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--artifact",type=Path,required=True)
    parser.add_argument("--native-sha256",required=True)
    parser.add_argument("--invocation",required=True)
    parser.add_argument("--expected-sha256")
    parser.add_argument("--github-output",type=Path)
    parser.add_argument("--worker",action="store_true")
    args=parser.parse_args()
    if args.action=="pack":
        tree.require(args.source is not None and args.output is None and args.expected_sha256 is None,
                     "pack requires only an original native source and new artifact")
        return pack_worker(args) if args.worker else pack(args)
    tree.require(args.source is None and args.output is not None
                 and args.github_output is None and type(args.expected_sha256) is str,
                 "restore requires an independent fresh output and fixed transport digest")
    return restore_worker(args) if args.worker else restore(args)

if __name__=="__main__":raise SystemExit(main())
