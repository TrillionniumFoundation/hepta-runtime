#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Retain and run the three original observation audit ownership tests."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tomllib

CASES=(
    "observation_audit_releases_the_executor_but_waits_for_the_real_sync_barrier",
    "observation_audits_exceed_old_eight_worker_limit_and_survive_cancellation",
    "observation_audit_append_sync_and_panic_preserve_results_and_redact_errors",
)
PINS={
    "src/mcp/runtime/jobs.rs":"821a8be6322d641021955f6bf12511c53f7c3a9bd2941012a9e3dd36a5a43204",
    "src/mcp/runtime/jobs_tests.rs":"487186d70aab0f29e448816ee12d275456976a0a172ac41bc630480a67bcf359",
    "src/mcp/runtime/namespace_version.rs":"7dd63c53bc1a85995a353bedc9643e7e4eb864cc7a5603dc331f0b4dd12576db",
}
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def exact(text,start,end="\n}"):
    if text.count(start)!=1:raise ValueError("Original audit authority anchor differs: "+start)
    position=text.index(start)
    return text[position:text.index(end,position)+len(end)]
def materialize(runtime,output):
    raw={name:(runtime/name).read_bytes() for name in PINS}
    for name,value in raw.items():
        if pin(value)["sha256"]!=PINS[name]:raise ValueError("Original audit source differs: "+name)
    jobs=raw["src/mcp/runtime/jobs.rs"].decode()
    tests=raw["src/mcp/runtime/jobs_tests.rs"].decode()
    namespace=raw["src/mcp/runtime/namespace_version.rs"].decode()
    begin=jobs.index("struct PreparedAudit {")
    last=exact(jobs,"fn append_audit(prepared:")
    end=jobs.index(last)+len(last)
    owners=jobs[begin:end]
    unused=exact(jobs,"fn prepare_audit(\n")
    if owners.count(unused)!=1:raise ValueError("Unexpected installed-config coupling in oracle")
    owners=owners.replace(unused,"")
    owners+="\n\n"+exact(jobs,"fn now_ms()")
    owners+="\n\n"+exact(jobs,"fn observation_audit_unavailable()")
    owners+="\n\n"+exact(jobs,"async fn run_observation_audit(")
    owners+="\n\n"+exact(jobs,"fn retain_observation_after_audit(")
    begin=tests.index("fn observation_audit_fixture(")
    last=exact(tests,"async fn "+CASES[-1]+"(")
    selected=tests[begin:tests.index(last)+len(last)]
    for name in CASES:
        if selected.count("async fn "+name+"(")!=1:raise ValueError("Original ownership test lost")
    production_namespace=namespace[:namespace.index("#[cfg(all(test, unix))]")]
    package=output/"oracle";(package/"src").mkdir(parents=True)
    imports="""#![allow(dead_code,unused_imports)]
use anyhow::{bail,Context,Result};
use serde_json::{json,Value};
use std::fs::{File,OpenOptions};
use std::io::{Read,Write};
use std::path::{Path,PathBuf};
use std::sync::{Arc,Mutex,OnceLock};
use std::sync::atomic::Ordering;
use std::time::{Duration,SystemTime,UNIX_EPOCH};
static AUDIT_LOCK: OnceLock<Mutex<Option<AuditReadiness>>> = OnceLock::new();
"""
    (package/"src/namespace_version.rs").write_text(production_namespace)
    (package/"src/jobs.rs").write_text(imports+owners+"\n#[cfg(test)] mod tests {\nuse super::*;\n"+selected+"\n}\n")
    (package/"src/lib.rs").write_text("mod namespace_version;\nmod jobs;\n")
    original_lock=(runtime/"Cargo.lock").read_bytes()
    packages=tomllib.loads(original_lock.decode())["package"]
    pinned={(p["name"],p["version"],p.get("checksum")) for p in packages}
    versions={}
    for name in ("anyhow","serde_json","tokio","libc","sha2","tempfile"):
        choices=[p["version"] for p in packages if p["name"]==name]
        if len(choices)!=1:raise ValueError("Original dependency identity ambiguous: "+name)
        versions[name]=choices[0]
    serde=tomllib.loads((runtime/"Cargo.toml").read_text())["dependencies"]["serde_json"]
    if set(serde["features"])!={"float_roundtrip","raw_value"}:raise ValueError("Original Serde profile differs")
    manifest='[package]\nname="original-retained-observation-audit"\nversion="0.0.0"\nedition="2024"\n[dependencies]\n'
    for name,version in versions.items():
        features=',features=["float_roundtrip","raw_value"]' if name=="serde_json" else ',features=["full"]' if name=="tokio" else ""
        manifest+=f'{name}={{version="={version}"{features}}}\n'
    (package/"Cargo.toml").write_text(manifest)
    (package/"Cargo.lock").write_bytes(original_lock)
    return package,pinned,raw
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runtime",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    p.add_argument("--source-only",action="store_true",help="materialize exact reference sources without compilation/execution")
    p.add_argument("--fetch-original-dependencies",action="store_true",
        help="normally fetch the retained dependency versions before the original offline/locked build")
    a=p.parse_args();runtime=a.runtime.resolve(strict=True);output=a.output.absolute();output.mkdir()
    if a.source_only and a.fetch_original_dependencies:
        raise ValueError("Source-only mode does not fetch or compile")
    package,pinned,raw=materialize(runtime,output)
    report={"schema":"hepta.runtime.observation-audit-original-tests.v1",
        "source_identities":{name:pin(value) for name,value in raw.items()},
        "case_names":list(CASES),"source_only":a.source_only,
        "original_owners_and_tests_unchanged":True,"compiler_and_tests_executed":False}
    if not a.source_only:
        with (output/"build.log").open("xb") as log:
            if a.fetch_original_dependencies:
                subprocess.run(["cargo","+1.95.0","metadata","--format-version","1"],
                    cwd=package,check=True,stdout=subprocess.DEVNULL,stderr=log)
                current=tomllib.loads((package/"Cargo.lock").read_text())["package"]
                if not all((x["name"],x["version"],x.get("checksum")) in pinned for x in current if "source" in x):
                    raise ValueError("Normally fetched dependency left the retained lock")
                subprocess.run(["cargo","+1.95.0","fetch","--locked"],cwd=package,
                    check=True,stdout=log,stderr=subprocess.STDOUT)
            subprocess.run(["cargo","+1.95.0","metadata","--offline","--format-version","1"],
                cwd=package,check=True,stdout=subprocess.DEVNULL,stderr=log)
            current=tomllib.loads((package/"Cargo.lock").read_text())["package"]
            if not all((x["name"],x["version"],x.get("checksum")) in pinned for x in current if "source" in x):
                raise ValueError("Resolved original dependency left the retained lock")
            built=subprocess.run(["cargo","+1.95.0","test","--locked","--offline","--no-run","--message-format=json"],
                cwd=package,check=True,stdout=subprocess.PIPE,stderr=log)
        (output/"cargo-artifacts.jsonl").write_bytes(built.stdout)
        candidates=[json.loads(line) for line in built.stdout.splitlines()]
        binaries=[Path(row["executable"]) for row in candidates if row.get("reason")=="compiler-artifact"
            and row.get("profile",{}).get("test") and row.get("executable")]
        if len(binaries)!=1:raise ValueError("Original audit test binary is ambiguous")
        outcomes=[]
        for i,name in enumerate(CASES):
            with (output/f"case-{i}.stdout").open("xb") as stdout,(output/f"case-{i}.stderr").open("xb") as stderr:
                result=subprocess.run([str(binaries[0]),"--exact","jobs::tests::"+name,"--nocapture","--test-threads=1"],
                    cwd=package,stdout=stdout,stderr=stderr,timeout=60)
            if result.returncode:raise ValueError("Original observation audit test failed: "+name)
            outcomes.append({"name":name,"exit":result.returncode})
        if any((runtime/name).read_bytes()!=value for name,value in raw.items()):
            raise ValueError("Original audit authority changed after execution")
        report.update(status="PASS",compiler_and_tests_executed=True,cases=outcomes,
            executable=pin(binaries[0].read_bytes()),lock=pin((package/"Cargo.lock").read_bytes()))
    else:report["status"]="SOURCE_ONLY"
    (output/"RESULT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"status":report["status"],"cases":len(CASES),
        "compiler_and_tests_executed":report["compiler_and_tests_executed"]}),flush=True)
if __name__=="__main__":main()

