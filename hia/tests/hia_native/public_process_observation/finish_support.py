#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Physical input custody shared by the observation completion qualification."""
import hashlib
import json
from pathlib import Path
from types import ModuleType

PREFIX="authoring/public_process_v1/"
TESTS="tests/hia_native/public_process_observation/"
AUDIT_READER=TESTS+"qualify_observation_audit_worker.py"
AUDIT_READER_SHA="42b0e0ca3aed69a7a6948bbb9ccd2bc0e6da9990fa01a222ac644a92970ca37c"
ROLES={"worker","prepare","mkdir","append","metadata","canonical","sha","namespace","errno","completion"}

def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def write(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+"\n")

class Guard:
    def __init__(self):self.raw={}
    def capture(self,path,expected=None):
        path=Path(path).absolute();raw=path.read_bytes()
        if expected is not None:assert pin(raw)==expected,(str(path),pin(raw),expected)
        if path in self.raw:assert self.raw[path]==raw,("input changed",str(path))
        self.raw[path]=raw;return raw
    def recheck(self):
        assert all(path.read_bytes()==raw for path,raw in self.raw.items()),"completion qualification input changed"
    def identities(self):return {str(path):pin(raw) for path,raw in self.raw.items()}

def member(root,name):
    assert isinstance(name,str) and not Path(name).is_absolute()
    path=(root/name).resolve(strict=True);path.relative_to(root)
    return path

def source_paths():
    paths={PREFIX+name for name in ("author_observation_finish.py","observation_finish.pseudo",
        "observation_finish_carrier.c","observation_finish_carrier.h",
        "observation_preflight_carrier.h","borrowed_bytes_carrier.h",
        "author_observation_completion.py","observation_completion.pseudo")}
    paths.update(("authoring/public_publication_v1/source_support.py",
        "native/extract_body_adapter.hepta","native/extract_body_adapter_composition.json",
        "native/public_service_pretty.hepta","native/public_service_pretty_composition.json",
        "src/mcp/runtime/jobs.rs","scripts/public_hia_service_compiler.py",
        "native/public_hia_service_compiler.json","scripts/hia_native_loader.py",AUDIT_READER,
        TESTS+"finish_support.py",TESTS+"build_observation_finish.py"))
    for name in ("observation_finish","observation_completion"):
        stem=PREFIX+"staged/public_process_"+name+"_v1"
        paths.update((stem+".hepta",stem+"_composition.json"))
    return paths

def audit_preread(runtime,native,guard):
    """Freeze every consumed audit input before loading its original reader."""
    receipt=json.loads(guard.capture(native/"CONSTRUCTION.json"))
    assert receipt["schema"]=="hepta.runtime.observation-audit-worker-build.v2"
    assert receipt["status"]=="PASS" and receipt["public_route_qualified"] is False
    assert receipt["availability_translation_units"]==1
    assert receipt["actual_shared_statx_cell"] is True and receipt["append_metadata_uses_hia"] is True
    assert set(receipt["components"])==ROLES
    for name,row in receipt["sources"].items():guard.capture(member(runtime,name),row)
    for field in ("library","common_library","assembly","original_assembly"):
        guard.capture(member(native,receipt[field]),receipt[field+"_identity"])
    guard.capture(native/"COMPILER_ADMISSION.json",receipt["compiler_admission"])
    for role,row in receipt["components"].items():
        assert row["source_path"] in receipt["sources"]
        assert row["source"]==receipt["sources"][row["source_path"]]
        path=member(native,row["manifest"])
        metadata=json.loads(guard.capture(path,row["manifest_identity"]))
        assert metadata["source_sha256"]==row["source"]["sha256"]
        assert metadata["image_sha256"]==row["image_identity"]["sha256"]
        guard.capture(member(path.parent,metadata["source"]),row["source"])
        guard.capture(member(path.parent,metadata["image"]),row["image_identity"])
        dependency=json.loads(guard.capture(path.parent/"build.json"))["compiler_dependency"]
        assert dependency["admission"]==receipt["compiler_admission"]
    reader=guard.capture(runtime/AUDIT_READER)
    assert pin(reader)["sha256"]==AUDIT_READER_SHA
    guard.recheck()
    return receipt,reader

def admit_audit(runtime,hepta,cold,native,output,guard):
    receipt,raw=audit_preread(runtime,native,guard)
    module=ModuleType("observation_finish_original_audit_reader")
    module.__file__=str(runtime/AUDIT_READER)
    exec(compile(raw,module.__file__,"exec"),module.__dict__)
    compiler,checked,images,captured,retained=module.admission(runtime,hepta,cold,native,output)
    assert checked==receipt
    for name,data in captured.items():assert guard.capture(runtime/name)==data
    for path,data in retained.items():assert guard.capture(path)==data
    guard.recheck()
    return compiler,receipt,images,module
