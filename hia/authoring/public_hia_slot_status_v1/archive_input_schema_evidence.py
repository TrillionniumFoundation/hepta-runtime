#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Freeze complete native input evidence and its actual source/compiler owners."""
from pathlib import Path
import argparse, hashlib, io, json, os, stat, subprocess, tarfile, time

EXPECTED_REPORT="5ddb1b37009b3f94274a1027b3382cc4328739dda8fe028e030d764f76117e62"
COMMIT="98d25ffbcb6f4368ceca0cd8552689b5f22b92cf"
def digest(path):
    h=hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda:f.read(1<<20),b""):h.update(block)
    return h.hexdigest()
def require(ok,message):
    if not ok:raise ValueError(message)
def stable(path):
    s=path.lstat();require(stat.S_ISREG(s.st_mode),"archive source is not a regular file: "+str(path))
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--root",type=Path,required=True);ap.add_argument("--output",type=Path,required=True)
    a=ap.parse_args();root=a.root.resolve(strict=True);out=a.output.resolve();out.mkdir(mode=0o700,exist_ok=False)
    report=root/"input-schema-native-v4/REPORT.json"
    require(digest(report)==EXPECTED_REPORT,"actual complete target report differs")
    value=json.loads(report.read_bytes())
    require(value["status"]=="PASS" and value["completed_native_calls"]==173
        and value["accepted_contract_cases"]==46 and value["rejected_contract_cases"]==105
        and value["malformed_refusals"]==12 and value["preflight_no_partial_write_cases"]==10
        and value["cold_qualified"] is False,"target gate scope differs")
    compiler=root/"input-schema-compiler-custody-v1"
    head=subprocess.check_output(["git","-C",str(compiler),"rev-parse","HEAD"],text=True).strip()
    dirty=subprocess.check_output(["git","-C",str(compiler),"status","--porcelain","--untracked-files=all"],text=True)
    require(head==COMMIT and not dirty,"frozen compiler source tree differs")
    source_archive=out/"Hepta_Source_98d25ff.tar.gz"
    subprocess.run(["git","-C",str(compiler),"archive","--format=tar.gz","--output",str(source_archive),COMMIT],
                   check=True,timeout=180)
    mappings={
        "input-target":root/"input-schema-native-v4",
        "input-complete-projection-v3":root/"word64-projection-source-v3/input_schema",
        "input-complete-projection-v4":root/"word64-projection-source-v4/input_schema",
        "input-complete-projection-v5":root/"word64-projection-source-v5/input_schema",
        "input-native-compiler":Path("/dev/shm/hia-workspace-a205/bool-input-schema-r3"),
        "bool-source-owners":Path("/dev/shm/hia-workspace-a205/bool-owners-r2"),
        "HIA-source-packer":Path("/dev/shm/hia-workspace-a205/source-slot-packer-r1"),
        "HIA-input-ABI-bridge":Path("/dev/shm/hia-workspace-a205/source-bool-input-bridge-r1"),
        "complete-G1-G2-G3":Path("/home/qian-qi/hia-workspace-a205/modular-owners-native-r3"),
        "development-fixed-point":root/"bootstrap",
        "original-rust-oracle":root/"input-schema-oracle-admitted-v1",
        "oracle-build-source":root/"input-schema-oracle-source-v2",
        "actual-input-qualification-source":root/"input-schema-target-source-v5",
        "runtime-authoring":root/"runtime/hia/authoring/public_hia_slot_status_v1",
    }
    files={}
    for label,folder in mappings.items():
        require(folder.is_dir(),"complete evidence directory absent: "+str(folder))
        for path in sorted(folder.rglob("*")):
            if path.is_dir():continue
            require(not path.is_symlink(),"evidence symlink refused")
            if "__pycache__" in path.parts:continue
            files[label+"/"+path.relative_to(folder).as_posix()]=path
    extras={
        "compiler-source/Hepta_Source_98d25ff.tar.gz":source_archive,
        "original-rust/hia_contract.rs":root/"runtime/src/mcp/hia_contract.rs",
        "original-rust/Cargo.lock":root/"runtime/Cargo.lock",
        "original-rust/Cargo.toml":root/"runtime/Cargo.toml",
        "original-catalog/HIA_AGENT_NATIVE_TOOL_CATALOG.json":root/"Hepta/docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
        "original-build/REPORT.json":root/"input-schema-rust-oracle-v2/REPORT.json",
        "original-build/build.stdout":root/"input-schema-rust-oracle-v2/build.stdout",
        "original-build/build.stderr":root/"input-schema-rust-oracle-v2/build.stderr",
        "original-build/Cargo.toml":root/"input-schema-rust-oracle-v2/Cargo.toml",
        "business-source-equality/HEPTA_SOURCE_COMPATIBILITY.json":root/"input-schema-target-source-v1/HEPTA_SOURCE_COMPATIBILITY.json",
        "archive_source.py":Path(__file__).resolve(),
    }
    files.update(extras)
    rows=[];snapshots={}
    for name,path in sorted(files.items()):
        before=stable(path);sha=digest(path);require(stable(path)==before,"source changed during archive inventory")
        snapshots[name]=before;rows.append({"path":name,"bytes":before[2],"sha256":sha})
    scope={
        "schema":"hepta.runtime.complete-input-native-173-evidence.v1","status":"PASS",
        "target_report_sha256":EXPECTED_REPORT,"target_native_entries":173,
        "accepted":46,"entire_original_Rust_error_JSON_matches":105,"malformed_refusals":12,
        "no_partial_write_preflights":10,"compiler_source_commit":COMMIT,
        "original_v9_functions":70,"complete_projected_v8_functions":72,"actual_lowered_operations":8238,
        "G3_bool_owners_complete":True,"source_HIA_packer_complete":True,
        "original_target_CPU_alarm_wall_cleanup_seconds":[2,3,5,3],
        "original_producer_wall_CPU_cleanup_seconds":[20,10,3],
        "cold_qualified":False,"current_1d5a2811_cold_qualification_inherited":False,
        "direct_v9_machine_frontend":False,"ordinary_public_service_qualified":False,
        "Library_saved":False,"linux_x86_64_and_external_Python_3_14_toolchain_required":True,
        "reproduction_note":"Original receipts and filesystem identities are preserved as evidence. Different custody must regenerate native producer receipts and explicitly select those new reports; do not rewrite original receipts.",
        "prior_native_scope":"The previous input V1 Python import failure and V2 multiply-linked Rust oracle refusal occurred before target entry. V3 remote launch remains unknown and was not replayed. V4 is confirmed succeeded with 173 entries.",
        "archive_files":len(rows),"raw_file_bytes":sum(r["bytes"] for r in rows),
        "scope":"Complete input target and its complete source/producer chain; SDK, full service transaction composition, current-source cold and production deployment remain separate gates."}
    manifest=(json.dumps({"schema":"hepta.runtime.complete-input-native-file-manifest.v1","files":rows},sort_keys=True,indent=2)+"\n").encode()
    scope_raw=(json.dumps(scope,sort_keys=True,indent=2)+"\n").encode()
    (out/"MANIFEST.json").write_bytes(manifest);(out/"SCOPE.json").write_bytes(scope_raw)
    archive=out.parent/"HIA_Complete_Input_Schema_Native173_Reproduction_V1_20261217.tar.gz"
    require(not archive.exists(),"archive already exists")
    started=time.monotonic()
    with tarfile.open(archive,"w:gz",compresslevel=6) as tar:
        for name,path in sorted(files.items()):
            require(stable(path)==snapshots[name],"source metadata changed before archive")
            tar.add(path,arcname=name,recursive=False)
        for name,raw in (("MANIFEST.json",manifest),("SCOPE.json",scope_raw)):
            info=tarfile.TarInfo(name);info.size=len(raw);info.mode=0o600
            tar.addfile(info,io.BytesIO(raw))
    observed={}
    with tarfile.open(archive,"r:gz") as tar:
        for member in tar:
            require(member.isfile(),"non-file archive entry")
            raw=tar.extractfile(member).read();observed[member.name]=(len(raw),hashlib.sha256(raw).hexdigest())
    require(len(observed)==len(rows)+2,"archive file count differs")
    for row in rows:
        require(observed[row["path"]]==(row["bytes"],row["sha256"]),"archive bytes differ")
        require(stable(files[row["path"]])==snapshots[row["path"]]
            and digest(files[row["path"]])==row["sha256"],"evidence changed during freeze")
    meta={"schema":"hepta.runtime.complete-input-native-archive.v1","path":str(archive),
        "bytes":archive.stat().st_size,"sha256":digest(archive),"files":len(observed),
        "manifest":{"bytes":len(manifest),"sha256":hashlib.sha256(manifest).hexdigest()},
        "scope":scope,"archive_elapsed_seconds":time.monotonic()-started,"Library_saved":False}
    (out/"ARCHIVE.json").write_text(json.dumps(meta,sort_keys=True,indent=2)+"\n")
    print(json.dumps(meta,sort_keys=True),flush=True)
if __name__=="__main__":main()

