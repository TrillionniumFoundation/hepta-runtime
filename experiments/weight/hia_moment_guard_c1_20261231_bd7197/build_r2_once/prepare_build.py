# Copyright 2027 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded source validation/object linkage only. Never loads or calls the ELF."""
import argparse
import hashlib
import importlib.abc
import importlib.util
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import subprocess
import sys
import time
import traceback

COMMIT="f33d8da316de8fdf27b504371f1a5310997ff548"
HERE=Path(__file__).resolve().parent


def digest(raw): return hashlib.sha256(raw).hexdigest()


def describe(path):
    raw=path.read_bytes()
    return dict(bytes=len(raw),sha256=digest(raw))


def durable(path, raw):
    with path.open("xb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    fd=os.open(str(path.parent),os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)


def main():
    started=time.monotonic()
    deadline=started+80.0
    report=dict(schema="hepta.moment-guard-c1.build-preparation.v1",
        revision="r2",status="running",toolchain_commit=COMMIT,toolchain_root=None,
        source_validation_only=True,scientific_execution_admitted=False,
        model_calls=0,reference_calls=0,head_calls=0,native_calls=0,
        target_elf_load_attempts=0,target_elf_loads_completed=0,
        ctypes_dlopen_events=[],compiler_source_reads=[],commands=[],
        total_wall_budget_seconds=80,wall_budget_origin="main entry before admission and metadata",
        linker_cleanup_contract="Frozen f33 clang_capture.run_bounded finally; owned waitid(WNOWAIT), group SIGKILL before direct-child reap, no reused numeric group")
    out=None
    def alarm(signum,frame):raise TimeoutError("Build-only absolute wall deadline")
    signal.signal(signal.SIGALRM,alarm);signal.signal(signal.SIGTERM,alarm)
    signal.setitimer(signal.ITIMER_REAL,max(0.001,deadline-time.monotonic()))
    resource.setrlimit(resource.RLIMIT_CPU,(60,60))
    resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,512*1024**2))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    def remaining():
        left=deadline-time.monotonic()
        if left<=0:raise TimeoutError("Build-only absolute wall deadline")
        return left
    try:
        parser=argparse.ArgumentParser(allow_abbrev=False)
        parser.add_argument("--toolchain",type=Path,required=True)
        parser.add_argument("--output-dir",type=Path,required=True)
        parser.add_argument("--prepare-admission",type=Path,required=True)
        parser.add_argument("--prepare-admission-sha256",required=True)
        args=parser.parse_args()
        admission_raw=args.prepare_admission.read_bytes()
        if digest(admission_raw)!=args.prepare_admission_sha256:raise ValueError("Preparation admission hash")
        admission=json.loads(admission_raw)
        freeze_path=HERE.parent/"SOURCE_FREEZE.json"
        freeze_raw=freeze_path.read_bytes()
        if (admission["schema"]!="hepta.moment-guard-c1.prepare-admission.v1"
            or admission["prepare_admitted"] is not True
            or admission["source_freeze_sha256"]!=digest(freeze_raw)
            or admission["target_elf_loads_allowed"]!=0):raise ValueError("Preparation is not admitted")
        def fixed_input(desc):
            rel=Path(desc["path"])
            if rel.is_absolute() or ".." in rel.parts:raise ValueError("Frozen relative input")
            path=HERE.parent/rel
            if not path.is_file() or path.is_symlink():raise ValueError("Frozen regular input")
            data=path.read_bytes()
            if len(data)!=desc["bytes"] or digest(data)!=desc["sha256"]:raise ValueError("Frozen input changed")
            return data
        frozen=json.loads(freeze_raw)
        if frozen["schema"]!="hepta.moment-guard-c1.draft-source-freeze.v1":raise ValueError("Source freeze schema")
        if len({d["path"] for d in frozen["files"]})!=len(frozen["files"]):raise ValueError("Duplicate frozen paths")
        for desc in frozen["files"]:fixed_input(desc)
        review=json.loads(fixed_input(admission["independent_source_review"]))
        if (review["schema"]!="hepta.moment-guard-c1.draft-source-review.v1"
            or review["review_pass"] is not True or review["source_freeze_sha256"]!=digest(freeze_raw)):
            raise ValueError("New independent source review required")
        tc=args.toolchain.resolve(strict=True)
        report["toolchain_root"]=str(tc)
        pending=args.output_dir.absolute()
        pending.mkdir(exist_ok=False)
        out=pending
        report["elapsed_before_toolchain_metadata_seconds"]=time.monotonic()-started
        selected=[key for key in os.environ if key.startswith("HEPTA_")]
        if selected:raise RuntimeError("Selected Hepta environment requires an explicit new preparation contract")
        report["hepta_environment_selectors_present"]=False
        head=subprocess.check_output(["git","-C",str(tc),"rev-parse","HEAD"],text=True,timeout=min(5,remaining())).strip()
        if head!=COMMIT:raise ValueError("Different toolchain commit")
        if subprocess.check_output(["git","-C",str(tc),"status","--porcelain","--untracked-files=no"],timeout=min(5,remaining())):
            raise ValueError("Tracked toolchain changes")
        names=subprocess.check_output(["git","-C",str(tc),"ls-files","-z","hepta","docs"],timeout=min(5,remaining())).decode().split("\0")
        inventory={name:describe(tc/name) for name in names if name and (tc/name).is_file()}
        report["compiler_tracked_input_inventory"]=inventory
        source=HERE/"moment_guard_c1.core.json"
        if admission["generated_core"]["path"]!="source/moment_guard_c1.core.json":
            raise ValueError("Generated Core path")
        core_raw=fixed_input(admission["generated_core"])
        core_review=json.loads(fixed_input(admission["derived_core_review"]))
        if (core_review["schema"]!="hepta.moment-guard-c1.derived-core-review.v1"
            or core_review["review_pass"] is not True
            or core_review["source_freeze_sha256"]!=digest(freeze_raw)
            or core_review["generated_core_sha256"]!=digest(core_raw)):
            raise ValueError("Derived Core independent review")
        # Copy explicitly frozen sources and the separately admitted Core only.
        for desc in sorted(frozen["files"],key=lambda d:d["path"]):
            rel=Path(desc["path"])
            if rel.parent==Path("source"):durable(out/rel.name,fixed_input(desc))
        durable(out/source.name,core_raw)
        report["source_input"]=dict(path=str(source),**describe(source))
        if report["source_input"]["bytes"]>2*1024**2:raise ValueError("Core input exceeds 2 MiB")
        consumed={}
        class SourceOnly(importlib.abc.SourceLoader):
            def __init__(self,fullname,path):self.fullname,self.path=fullname,path
            def get_filename(self,fullname):return str(self.path)
            def get_data(self,path):return Path(path).read_bytes()
            def get_code(self,fullname):
                rel=str(self.path.relative_to(tc))
                raw=self.path.read_bytes()
                if dict(bytes=len(raw),sha256=digest(raw))!=inventory.get(rel):raise ImportError("Unbound or changed compiler source")
                consumed[rel]=inventory[rel]
                return compile(raw,str(self.path),"exec",dont_inherit=True)
        class Finder(importlib.abc.MetaPathFinder):
            def find_spec(self,fullname,path=None,target=None):
                if fullname!="hepta" and not fullname.startswith("hepta."):return None
                stem=tc.joinpath(*fullname.split("."))
                candidate=stem/"__init__.py" if stem.is_dir() else stem.with_suffix(".py")
                if not candidate.is_file() or candidate.is_symlink():raise ImportError("Missing fixed compiler source: "+fullname)
                loader=SourceOnly(fullname,candidate)
                return importlib.util.spec_from_file_location(fullname,candidate,loader=loader,
                    submodule_search_locations=[str(stem)] if stem.is_dir() else None)
        def audit(event,arguments):
            if event=="ctypes.dlopen":
                requested=arguments[0] if arguments else None
                report["ctypes_dlopen_events"].append(dict(requested=requested,allowed=requested is None))
                if requested is not None:
                    report["target_elf_load_attempts"]+=1
                    raise PermissionError("No new ELF library loading in source/build preparation")
        sys.addaudithook(audit)
        sys.dont_write_bytecode=True
        sys.meta_path.insert(0,Finder())
        from hepta.hia_program import verify_program
        from hepta.hia_program_native import emit_program_machine,compile_program_machine
        if source.read_bytes()!=core_raw:raise ValueError("Generated Core changed")
        program=verify_program(core_raw)
        report["core_admission_pass"]=True
        report["canonical_core_sha256"]=program.sha256
        image=emit_program_machine(program,foreign_buffer_exports=(("moment_guard_c1",224),))
        report["direct_emit_pass"]=True
        durable(out/"moment_guard_c1.o",image.object_bytes)
        durable(out/"moment_guard_c1.canonical.json",program.canonical_bytes)
        report["build"]=compile_program_machine(image,program=program,
            output=out/"moment_guard_c1.so",kind="shared",linker="ld",
            command_log=report["commands"],timeout_seconds=min(30,remaining()))
        report["linker_cleanup_confirmed_on_normal_return"]=True
        for name,expected in inventory.items():
            if describe(tc/name)!=expected:raise ValueError("Compiler input changed during preparation")
        report["compiler_source_reads"]=[dict(path=path,**desc) for path,desc in sorted(consumed.items())]
        report["compiler_source_only_loader"]=True
        report["compiler_input_final_identity_pass"]=True
        report["artifact"]=describe(out/"moment_guard_c1.so")
        if report["artifact"]["bytes"]>1024**2:raise ValueError("ELF exceeds 1 MiB")
        for desc in frozen["files"]:fixed_input(desc)
        if source.read_bytes()!=core_raw:raise ValueError("Generated Core changed after build")
        if freeze_path.read_bytes()!=freeze_raw:raise ValueError("Freeze manifest changed")
        if args.prepare_admission.read_bytes()!=admission_raw:raise ValueError("Preparation admission changed")
        fixed_input(admission["independent_source_review"])
        fixed_input(admission["derived_core_review"])
        if report["target_elf_load_attempts"] or report["target_elf_loads_completed"]:
            raise ValueError("No-load preparation violated")
        remaining()
        report["source_freeze_before_after_identity_pass"]=True
        report["source_freeze_sha256"]=digest(freeze_raw)
        report["prepare_admission_sha256"]=args.prepare_admission_sha256
        report["status"]="built_not_executed"
    except BaseException as exc:
        report.update(status="failed",error_type=type(exc).__name__,error=str(exc),traceback=traceback.format_exc())
        raise
    finally:
        report["elapsed_seconds_before_receipt_fsync"]=time.monotonic()-started
        report["receipt_requires_external_exit_zero"]=True
        report["within_wall_before_receipt_fsync"]=time.monotonic()<deadline
        if not report["within_wall_before_receipt_fsync"]:
            report["status"]="failed"
            report["deadline_failure"]=True
        if out is not None:
            durable(out/"BUILD_PREPARATION.json",(json.dumps(report,indent=2,sort_keys=True)+"\n").encode())
        # Keep the alarm armed through fsync; the external exit must also be zero.
    remaining()
    report["elapsed_seconds_including_receipt_fsync"]=time.monotonic()-started
    signal.setitimer(signal.ITIMER_REAL,0)
    print(json.dumps(dict(status=report["status"],head_calls=0,native_calls=0,
        artifact=report["artifact"],elapsed_seconds_including_receipt_fsync=report["elapsed_seconds_including_receipt_fsync"])))


if __name__=="__main__":main()
