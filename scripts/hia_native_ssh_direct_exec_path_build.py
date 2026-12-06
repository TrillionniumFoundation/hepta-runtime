#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""CI-only, separately identified same-child exec-search SSH actor derivation."""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import time

FILES_PIN={"bytes":29376,"sha256":"086bc9bd71e6a8257505e4ad828ab0ae6fe3a336166771b7e8b264bdee142eb8"}
ARCHIVE_PIN={"bytes":215,"sha256":"56faa7a2bf435ba3956d2d7ac02011d219430a15f74419da0a4c17dac886af80"}
BUILD_PIN={"bytes":8243,"sha256":"6e923cf05659512099f7219f069bf5764e2f295c6b1b60d3d338e5c449061c97"}
OBJECT_PIN={"bytes":565456,"sha256":"137d7d004e6dc0ffaaf9f29528d9d7ffb5879b4a4df2dd085fb0fdddbd324695"}
INSPECTION_PIN={"bytes":571920,"sha256":"0fd61a340a62c398cf0f8f00c8d7cf1696fe45a33b69f9bbb46b76375c3cb341"}
LAYOUT=(("ssh_original_child","child"),("ssh_request_admission","admission"),
        ("ssh_shared_owner","core"),("ssh_capture_io","io"),("ssh_capture_future","future"))
PARTS=("core.S","api.S","spawn.S","ownership.S","io.S","owner.S","future.S")
ANCHOR="""    mov rdi, QWORD PTR [r13+R_COMMAND]
    add rdi, 64
    mov rsi, QWORD PTR [r13+R_ARGV]
    mov rdx, QWORD PTR [r13+R_ENVP]
    mov eax, 59
    syscall
"""
REPLACEMENT="""    mov rdi, r13
    call ssh_exec_path
"""

def need(value,message):
    if not value:raise ValueError(message)
def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def read(path):
    path=Path(path);before=path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and path.resolve()==path,
         "ordinary single-link canonical file required: "+str(path))
    raw=path.read_bytes();after=path.lstat()
    keys=("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns")
    need(all(getattr(before,k)==getattr(after,k) for k in keys),"input changed: "+str(path))
    return raw
def record(path,value):
    with Path(path).open("x") as stream:
        json.dump(value,stream,sort_keys=True,indent=2,allow_nan=False);stream.write("\n")
def admit_original(root,evidence):
    need(identity(read(evidence/"FILES.json"))==FILES_PIN,"original full file index differs")
    need(identity(read(evidence/"ARCHIVE.json"))==ARCHIVE_PIN,"original full archive receipt differs")
    files=json.loads(read(evidence/"FILES.json"));archive=evidence/"archive"
    need(len(files["files"])==128,"original archive file count differs")
    expected=set()
    for row in files["files"]:
        rel=Path(row["path"])
        need(not rel.is_absolute() and ".." not in rel.parts and str(rel)==row["path"],
             "invalid archive member")
        expected.add(str(rel));raw=read(archive/rel)
        need(identity(raw)=={k:row[k] for k in ("bytes","sha256")},"original archive member changed: "+str(rel))
    actual=set()
    for path in archive.rglob("*"):
        info=path.lstat()
        need(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode),"archive contains link or device")
        if stat.S_ISREG(info.st_mode):actual.add(str(path.relative_to(archive)))
    need(actual==expected,"original archive has additional or missing files")
    need(identity(read(archive/"capture/BUILD.json"))==BUILD_PIN,"original builder receipt differs")
    build=json.loads(read(archive/"capture/BUILD.json"))
    need(build["status"]=="FINAL_SSH_NATIVE_LIBRARY_BUILD_PASS","original library did not build")
    source=build["source"]
    need(len(source["files"])==21,"original production source count differs")
    need(identity(read(root/"native/ssh_direct_sources.json"))==source["manifest"],
         "original production manifest changed")
    for row in source["files"]:
        raw=read(root/row["path"])
        need(raw==read(archive/"recipe-source"/row["path"]) and
             identity(raw)=={k:row[k] for k in ("bytes","sha256")} and
             hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==row["git_blob"],
             "original production source changed: "+row["path"])
    need(identity(read(archive/"capture/native/ssh-direct-owner.o"))==OBJECT_PIN and
         identity(read(archive/"capture/native/ssh-direct-owner.elf"))==INSPECTION_PIN,
         "original object or inspection identity differs")
    images={}
    for name,label in LAYOUT:
        folder=archive/"capture/build/modules"/name.replace("_","-")
        manifest=json.loads(read(folder/"manifest.json"));path=folder/manifest["image"]
        composition=json.loads(read(root/("native/"+name+"_composition.json")))
        need(identity(read(path))==composition["qualified_image"]==build["members"][name]["image"],
             "original native image differs: "+name)
        need(manifest["source_sha256"]==identity(read(root/("native/"+name+".hepta")))["sha256"],
             "original image source binding differs")
        images[name]=path
    return {"files":128,"sources":source,"images":{n:identity(read(p)) for n,p in images.items()},
        "original_artifact_id":14389864062,"original_run_id":44221030467,
        "original_build":BUILD_PIN,"object":OBJECT_PIN,"inspection":INSPECTION_PIN},images
def tool(argv,folder,label):
    start=time.monotonic_ns();row={"argv":list(map(str,argv)),"timeout_seconds":180,"applications":0}
    with (folder/(label+".stdout")).open("xb") as out,(folder/(label+".stderr")).open("xb") as err:
        try:
            result=subprocess.run(row["argv"],cwd=folder,stdin=subprocess.DEVNULL,stdout=out,stderr=err,
                                  timeout=180,check=False)
            row.update(exit_code=result.returncode,timed_out=False)
        except subprocess.TimeoutExpired:row.update(exit_code=None,timed_out=True)
    row.update(elapsed_ns=time.monotonic_ns()-start,stdout=identity(read(folder/(label+".stdout"))),
               stderr=identity(read(folder/(label+".stderr"))))
    record(folder/(label+".json"),row)
    need(row["exit_code"]==0 and not row["timed_out"],"build tool failed: "+label)
    return row
def derived_source_paths(root,author):
    author_path=root/"authoring/public_process_v1/author_exec_path.py"
    source=author_path.parent/"staged/public_process_exec_path_v1.hepta"
    companion=source.with_name(source.stem+"_composition.json")
    admission_source=author_path.parent/"staged/public_process_exec_path_admission_v1.hepta"
    admission_companion=admission_source.with_name(admission_source.stem+"_composition.json")
    return [author_path,author_path.parent/"author_exec_admission.py",admission_source,admission_companion,
        author_path.parent/"exec_path.pseudo",author_path.parent/"exec_path_bridge.S",
        source,companion,Path(__file__).resolve(),root/"scripts/public_hia_service_compiler.py",
        root/"native/public_hia_service_compiler.json",
        root/".github/workflows/hia-observation-direct-v1.yml",
        root/"tests/hia_native/public_process_observation/qualify_exec_path.py",
        root/"tests/hia_native/public_process_observation/restore_direct_actor_evidence.py",
        author_path.parent/"author_observation_preflight.py"] + [root/name for name in author.REFERENCES]

def derived_assembly(root):
    chunks=[];changes=[]
    for name in PARTS:
        before=read(root/"asm/ssh_direct"/name).decode()
        after=before
        edits=[]
        if name=="spawn.S":
            edits=[(ANCHOR,REPLACEMENT),
                ("    cmp r14, 4095\n    ja .Lspawn_handshake_uncertain\n",
                 "    cmp r14, 4096\n    ja .Lspawn_handshake_uncertain\n")]
        if name=="ownership.S":
            edits=[(".Lbegin_spawn_failed:\n    neg rax\n    mov r14, rax\n",
                ".Lbegin_spawn_failed:\n    neg rax\n    cmp rax, 4096\n"
                "    jne .Lbegin_exec_errno_decoded\n    xor eax, eax\n"
                ".Lbegin_exec_errno_decoded:\n    mov r14, rax\n")]
        for removed,inserted in edits:
            need(after.count(removed)==1,"source insertion point is not unique: "+name)
            old=after;after=after.replace(removed,inserted)
            need(after.replace(inserted,removed)==old,"source replacement is not reversible: "+name)
            changes.append({"path":"asm/ssh_direct/"+name,"before":identity(old.encode()),
                "after":identity(after.encode()),"removed":removed,"inserted":inserted,"replacements":1})
        chunks.append(after)
    chunks.append(read(root/"authoring/public_process_v1/exec_path_bridge.S").decode())
    chunks.append('.section .note.GNU-stack,"",@progbits\n')
    return "\n".join(chunks),changes


def ci_identity(root):
    need(os.environ.get("GITHUB_ACTIONS")=="true","derived actor application remains CI-only")
    repository=os.environ.get("GITHUB_REPOSITORY","")
    commit=os.environ.get("GITHUB_SHA","")
    run=os.environ.get("GITHUB_RUN_ID","");attempt=os.environ.get("GITHUB_RUN_ATTEMPT","")
    need(repository=="TrillionniumFoundation/hepta-runtime" and
         len(commit)==40 and all(c in "0123456789abcdef" for c in commit) and
         run.isdigit() and int(run)>0 and attempt.isdigit() and int(attempt)>0,
         "complete actual GitHub Actions invocation required")
    actual=subprocess.check_output(["git","rev-parse","HEAD"],cwd=root,text=True).strip()
    tree=subprocess.check_output(["git","rev-parse","HEAD^{tree}"],cwd=root,text=True).strip()
    need(actual==commit,"CI Runtime checkout is not this invocation's exact head")
    need(not subprocess.check_output(["git","status","--porcelain=v1","--untracked-files=no"],cwd=root),
         "CI Runtime tracked source differs from its head")
    return dict(repository=repository,commit=commit,tree=tree,run_id=run,run_attempt=attempt)

def admit_derived_tuple(root,output,evidence,policy_manifest,admission_manifest,compiler_admission,receipt,ci):
    """Read-only tuple validation; the application entry requires ci_identity first."""
    need(receipt["schema"]=="hepta.runtime.ssh-exec-search-derived-build.v1" and
         receipt["status"]=="PASS" and receipt["ci"]==ci,"derived construction/invocation mismatch")
    sys.path.insert(0,str(root/"authoring/public_process_v1"))
    import author_exec_path,author_exec_admission
    expected_paths=derived_source_paths(root,author_exec_path)
    expected={str(path.relative_to(root)):identity(read(path)) for path in expected_paths}
    need(receipt["sources"]==expected,"derived construction/current source tuple differs")
    need(all(read(output/"source"/name)==read(root/name) for name in expected),
         "derived retained source bytes differ")
    original,old_images=admit_original(root,evidence)
    need(receipt["original"]==original,"derived original archive/source tuple differs")
    need(receipt["compiler_admission"]==identity(read(compiler_admission)) and
         compiler_admission==output/"exec-compiler/COMPILER_ADMISSION.json",
         "derived full compiler admission differs")
    profile=json.loads(read(root/"native/public_hia_service_compiler.json"))
    proof=json.loads(read(compiler_admission))
    need(proof["original_complete_admission_executed"] is True and
         proof["profile"]==identity(read(root/"native/public_hia_service_compiler.json")) and
         proof["compiler"]==profile["compiler"] and
         proof["source_identity"]["commit"]==profile["source_commit"] and
         proof["source_identity"]["tree"]==profile["source_tree"] and
         len(proof["original_physical_phase_readback"])==profile["native_cold"]["phase_count"],
         "derived compiler profile and complete cold tuple differ")
    path_source=root/"authoring/public_process_v1/staged/public_process_exec_path_v1.hepta"
    admission_source=root/"authoring/public_process_v1/staged/public_process_exec_path_admission_v1.hepta"
    raw,composition=author_exec_admission.derive(root)
    need(read(admission_source)==raw and
         receipt["new_admission_source_delta"]==json.loads(composition),
         "derived admission source delta differs")
    images=dict(old_images)
    for manifest,source,key,name,relative in (
        (policy_manifest,path_source,"new_exec_manifest","ssh_exec_path",
         "exec-compiler/modules-build/direct-exec-path/manifest.json"),
        (admission_manifest,admission_source,"new_admission_manifest","ssh_request_admission",
         "exec-compiler/modules-build/direct-exec-path-admission/manifest.json")):
        need(receipt[key]==relative and manifest==output/relative and
             receipt[key+"_identity"]==identity(read(manifest)),"derived image manifest tuple differs")
        metadata=json.loads(read(manifest));image=manifest.parent/metadata["image"]
        need(metadata["compiler_commit"]==profile["source_commit"] and
             metadata["compiler_sha256"]==profile["compiler"]["sha256"] and
             metadata["source_sha256"]==identity(read(source))["sha256"] and
             metadata["image_sha256"]==identity(read(image))["sha256"],
             "derived image/compiler/source binding differs")
        images[name]=image
    source,changes=derived_assembly(root)
    native=output/"native"
    need(read(native/"owner.S")==source.encode() and receipt["source_edits"]==changes,
         "derived mechanical assembly or exact source delta differs")
    embedded=['.intel_syntax noprefix','.section .text']
    for name,label in (*LAYOUT,("ssh_exec_path","exec_path")):
        copied=native/(name+".bin")
        need(read(copied)==read(images[name]),"derived embedded image differs: "+name)
        embedded += [".balign 16",".global ssh_hia_"+label,"ssh_hia_"+label+":",'.incbin "'+copied.name+'"']
    embedded += ['.section .note.GNU-stack,"",@progbits']
    need(read(native/"images.S")==("\n".join(embedded)+"\n").encode(),
         "derived image assembly differs")
    need(receipt["object_path"]=="native/ssh-direct-exec-path.o" and
         receipt["object"]==identity(read(native/"ssh-direct-exec-path.o")) and
         receipt["inspection"]==identity(read(native/"ssh-direct-exec-path.elf")),
         "derived object/inspection bytes differ")
    labels=("assemble-owner","assemble-images","link-relocatable","link-inspection","readelf")
    need(len(receipt["build_tools"])==len(labels),"derived build tool inventory differs")
    for label,row in zip(labels,receipt["build_tools"],strict=True):
        need(row==json.loads(read(native/(label+".json"))) and row["exit_code"]==0 and
             row["timed_out"] is False and row["applications"]==0 and
             row["timeout_seconds"]==180 and
             row["stdout"]==identity(read(native/(label+".stdout"))) and
             row["stderr"]==identity(read(native/(label+".stderr"))),
             "derived original tool result differs: "+label)
    elf=read(native/"readelf.stdout")
    need(b"INTERP" not in elf and b"NEEDED" not in elf,"derived runtime dependency differs")
    need(receipt["original_four_image_bytes_unchanged"] is True and
         receipt["zero_errno_handshake_tag"]==4096 and
         receipt["applications_executed"]==0 and receipt["same_original_object"] is False and
         receipt["original_lifecycle_domain_reused_as_new_qualification"] is False and
         receipt["new_caller_qualified"] is False and receipt["public_route_qualified"] is False,
         "derived qualification scope differs")
    return receipt

def admit_derived(root,output,evidence,policy_manifest,admission_manifest,compiler_admission):
    """Full real CI source/invocation custody before any actor application."""
    ci=ci_identity(root)
    receipt=json.loads(read(output/"CONSTRUCTION.json"))
    return admit_derived_tuple(root,output,evidence,policy_manifest,admission_manifest,
                               compiler_admission,receipt,ci)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("source","hepta","cold","original-evidence","output"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    need(os.environ.get("GITHUB_ACTIONS")=="true","derived SSH actor compilation remains CI-only")
    root=a.source.resolve(strict=True);hepta=a.hepta.resolve(strict=True)
    evidence=a.original_evidence.resolve(strict=True);output=a.output.absolute()
    ci=ci_identity(root)
    need(not output.exists(),"fresh derived actor output required");output.mkdir()
    original,images=admit_original(root,evidence)
    author_path=root/"authoring/public_process_v1/author_exec_path.py"
    sys.path.insert(0,str(author_path.parent))
    spec=importlib.util.spec_from_file_location("derived_exec_search_author",author_path)
    author=importlib.util.module_from_spec(spec);spec.loader.exec_module(author)
    raw,composition=author.derive(root,hepta)
    source=author_path.parent/"staged/public_process_exec_path_v1.hepta"
    companion=source.with_name(source.stem+"_composition.json")
    need(read(source)==raw and read(companion)==composition,"exact exec policy author regeneration differs")
    import author_exec_admission
    admission_raw,admission_composition=author_exec_admission.derive(root)
    admission_source=author_path.parent/"staged/public_process_exec_path_admission_v1.hepta"
    admission_companion=admission_source.with_name(admission_source.stem+"_composition.json")
    need(read(admission_source)==admission_raw and read(admission_companion)==admission_composition,
         "exact failed-spawn admission derivation differs")
    new_paths=derived_source_paths(root,author)
    bindings={str(path.relative_to(root)):identity(read(path)) for path in new_paths}
    sys.path.insert(0,str(root/"scripts"))
    from public_hia_service_compiler import CurrentServiceCompiler
    area=output/"exec-compiler";area.mkdir()
    compiler=CurrentServiceCompiler(root,hepta,a.cold,area)
    manifest=compiler.compile("direct-exec-path",source)
    meta=json.loads(read(manifest));images["ssh_exec_path"]=manifest.parent/meta["image"]
    need(identity(read(source))==bindings[str(source.relative_to(root))] and
         meta["source_sha256"]==hashlib.sha256(raw).hexdigest() and
         identity(read(images["ssh_exec_path"]))["sha256"]==meta["image_sha256"],
         "fresh exec policy image binding differs")
    admission_manifest=compiler.compile("direct-exec-path-admission",admission_source)
    admission_meta=json.loads(read(admission_manifest))
    images["ssh_request_admission"]=admission_manifest.parent/admission_meta["image"]
    need(admission_meta["source_sha256"]==hashlib.sha256(admission_raw).hexdigest(),
         "fresh admission source binding differs")
    native=output/"native";native.mkdir()
    owner_source,changes=derived_assembly(root)
    (native/"owner.S").write_text(owner_source)
    embedded=['.intel_syntax noprefix','.section .text']
    for name,label in (*LAYOUT,("ssh_exec_path","exec_path")):
        copied=native/(name+".bin");copied.write_bytes(read(images[name]))
        embedded += [".balign 16",".global ssh_hia_"+label,"ssh_hia_"+label+":",'.incbin "'+copied.name+'"']
    embedded += ['.section .note.GNU-stack,"",@progbits']
    (native/"images.S").write_text("\n".join(embedded)+"\n")
    tools=[tool(["as","--64","-o","owner.o","owner.S"],native,"assemble-owner"),
           tool(["as","--64","-o","images.o","images.S"],native,"assemble-images"),
           tool(["ld","-r","-o","ssh-direct-exec-path.o","owner.o","images.o"],native,"link-relocatable"),
           tool(["ld","-nostdlib","-z","noexecstack","-e","ssh_direct_start","-o",
                 "ssh-direct-exec-path.elf","ssh-direct-exec-path.o"],native,"link-inspection"),
           tool(["readelf","--all","ssh-direct-exec-path.elf"],native,"readelf")]
    elf=read(native/"readelf.stdout").decode()
    need("INTERP" not in elf and "NEEDED" not in elf,"new actor has a dynamic runtime dependency")
    compiler._recheck()
    need(admit_original(root,evidence)[0]==original,"original archive or source changed during derivation")
    need(all(identity(read(root/name))==pin for name,pin in bindings.items()),"derived source changed during build")
    source_export=output/"source";source_export.mkdir()
    for name in bindings:
        dest=source_export/name;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(read(root/name))
    result={"schema":"hepta.runtime.ssh-exec-search-derived-build.v1","status":"PASS","ci":ci,
        "original":original,"sources":bindings,"source_edits":changes,
        "new_exec_manifest":str(manifest.relative_to(output)),"new_exec_manifest_identity":identity(read(manifest)),
        "compiler_admission":identity(read(area/"COMPILER_ADMISSION.json")),
        "object":identity(read(native/"ssh-direct-exec-path.o")),
        "object_path":"native/ssh-direct-exec-path.o",
        "inspection":identity(read(native/"ssh-direct-exec-path.elf")),
        "build_tools":tools,"original_four_image_bytes_unchanged":True,
        "new_admission_manifest":str(admission_manifest.relative_to(output)),
        "new_admission_manifest_identity":identity(read(admission_manifest)),
        "new_admission_source_delta":json.loads(admission_composition),
        "zero_errno_handshake_tag":4096,
        "applications_executed":0,"same_original_object":False,
        "original_lifecycle_domain_reused_as_new_qualification":False,
        "new_caller_qualified":False,"public_route_qualified":False}
    need(result["object"]!=OBJECT_PIN,"derived actor must have its own identity")
    record(output/"CONSTRUCTION.json",result)
    print(json.dumps({"status":"PASS","object":result["object"],"applications_executed":0}),flush=True)
if __name__=="__main__":main()
