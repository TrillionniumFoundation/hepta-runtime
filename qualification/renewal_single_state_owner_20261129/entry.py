"""Exactly two scientific execute arguments; original numeric API and lower limits."""
import importlib.util
import json
import os
from pathlib import Path
import resource
import runpy
import sys
import time

START=time.monotonic()


def load(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    resource.setrlimit(resource.RLIMIT_CPU,(60,65))
    request_path,request_sha,owner_sha=sys.argv[1:]
    root=Path(__file__).resolve().parent
    # Entry is itself pinned by the parent. No research import precedes its
    # complete small artifact-helper pin, duplicated in the parent protocol.
    import hashlib
    raw=(root/"OWNER_PROTOCOL.json").read_bytes()
    if len(raw)>65536 or hashlib.sha256(raw).hexdigest()!=owner_sha:
        raise ValueError("owner protocol identity")
    protocol=json.loads(raw)
    helper=root/"artifacts.py"
    if hashlib.sha256(helper.read_bytes()).hexdigest()!=protocol["local_sources"]["artifacts.py"]:
        raise ValueError("artifact helper identity before import")
    archive=load(helper,"_one_state_artifacts_child")
    request=json.loads(archive.read(request_path,request_sha,65536))
    def budget():
        own=resource.getrusage(resource.RUSAGE_SELF)
        child=resource.getrusage(resource.RUSAGE_CHILDREN)
        if own.ru_utime+own.ru_stime+child.ru_utime+child.ru_stime>60 or time.monotonic()-START>90:
            raise TimeoutError("whole one-state child budget including archive")

    numeric=root/"reference/fresh_io.py"
    archive.read(numeric,protocol["local_sources"]["reference/fresh_io.py"])
    numeric_module=load(numeric,"_one_state_original_numeric")
    reader=Path(request["data"])/"numeric/mxcsr.so"
    actual=numeric_module.runtime_record(reader,protocol["numeric_reader_sha256"])
    profile=json.loads(archive.read(request["profile"]["path"],protocol["profile_sha256"]))
    normalized=lambda row:{key:value for key,value in row.items() if key!="mxcsr_hex"}
    if normalized(actual)!=normalized(profile["numeric_capsule"]):
        raise ValueError("qualified current capsule changed")
    archive.save(Path(request["owned_root"])/"NUMERIC_ENTRY.json",archive.canonical(actual))
    program=request["program"]
    archive.read(program["path"],protocol["program_sha256"])
    archive.read(Path(program["path"]).parent/"PROTOCOL.json",protocol["scientific_protocol_sha256"])
    archive.read(request["native"]["path"],protocol["native_elf_sha256"])
    archive.read(request["old_native"]["path"],protocol["old_native_sha256"],4<<20)
    config=dict(data=request["data"],native=request["native"]["path"],
        old_native=request["old_native"]["path"],output=str(Path(request["owned_root"])/"attempt"))
    archive.save(Path(request["owned_root"])/"CONFIG.json",archive.canonical(config))
    namespace=runpy.run_path(program["path"],run_name="_one_state_science")
    budget()
    result=namespace["execute"](config,protocol["scientific_protocol_sha256"])
    budget()
    archive.package(request["owned_root"],result,protocol["scientific_protocol_sha256"],budget)
    budget()
    if not result.get("complete") or not result.get("cleanup_certain"):
        raise SystemExit(1)


if __name__=="__main__":
    main()
