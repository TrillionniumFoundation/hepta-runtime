#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Seal complete indexed report observations and portable reproduction inputs."""
import argparse,gzip,hashlib,json,shutil,struct,tarfile
from pathlib import Path
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def require(ok,message):
    if not ok:raise AssertionError(message)
def identity(path):
    h=hashlib.sha256();n=0
    with path.open("rb") as f:
        for raw in iter(lambda:f.read(1<<20),b""):h.update(raw);n+=len(raw)
    return {"bytes":n,"sha256":h.hexdigest()}
def checked(path,expected):
    require(identity(path)==expected,"retained artifact differs: "+str(path))
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();root=a.root.resolve(strict=True);out=a.output.resolve()
    gate_raw=(root/"qualification-v1/RESULT.json").read_bytes()
    require(PIN(gate_raw)=={"bytes":176716,"sha256":"5a26b203ee8ba60d572ce9c5f2c21baa8d865fc62007b0c4e077f0d0baefaa17"},"final gate differs")
    gate=json.loads(gate_raw)
    require(gate["status"]=="PASS" and (gate["native_calls"],gate["native_vm_complete_buffers"],
        gate["original_reference_cases"],gate["private_boundary_controls"])==(214,206,40,174),"gate scope differs")
    fixture_root=root/"fixtures-v1";fixture_raw=(fixture_root/"RESULT.json").read_bytes()
    require(PIN(fixture_raw)=={"bytes":118130,"sha256":"85d857149e6cd409f397b1890e2def0300aee2e8a3f188ed6db216aaf3bfd99b"},"native fixture manifest differs")
    fixture=json.loads(fixture_raw)
    require(fixture["status"]=="PASS" and len(fixture["fixtures"])==40 and len(fixture["native_calls"])==109
        and fixture["kind"]==1 and fixture["mapping_rows_copied_from_native_smix"],"fixture scope differs")
    require(fixture["oracle_evidence"]["original_tests_passed"]==23 and
        fixture["oracle_evidence"]["exact_original_dependencies"]==110,"original oracle evidence differs")
    terminal=json.loads((root/"full-process-status.json").read_bytes())
    require(terminal["job_id"]=="1a275205306-10ced-19bd4" and terminal["state"]=="succeeded"
        and terminal["exit_code"]==0 and terminal["terminal_publication_confirmed"],"terminal process receipt differs")
    for key in ("public_route_registered","production_qualified","whole_runtime_replaced","old_stack_removal_qualified"):
        require(gate[key] is False and fixture[key] is False,"scope flag drift")
    for i,row in enumerate(gate["rows"]):
        d=root/"qualification-v1"/("%04d"%i)
        for name,key in (("input.bin","input"),("output.bin","output"),("workspace.bin","workspace"),("stdout.log","native_receipt")):
            checked(d/name,row[key])
        require((d/"stderr.log").read_bytes()==b"","native observer stderr not empty")
        request=json.loads((d/"request.json").read_bytes());receipt=json.loads((d/"stdout.log").read_bytes())
        require(receipt["result_u64"]==row["code"] and receipt["core_u32"]==row["code"]
            and receipt["source_unchanged"] and receipt["readonly_source"] and receipt["sealed_read_execute_image"]
            and receipt["inaccessible_buffer_boundary_pages"] and not receipt["compiler_qualification_granted"]
            and not receipt["production_loader_admitted"],"native report receipt differs")
        require(request["image_sha256"]==gate["image"]["sha256"] and
            request["source_sha256"]==row["input"]["sha256"],"native request identity differs")
        if row["code"]!=0:
            raw=(d/"output.bin").read_bytes()
            require(raw==bytes([0xa5])*len(raw),"refusal changed output")
    for row in fixture["native_calls"]:
        d=(fixture_root/row["directory"]).resolve(strict=True)
        require(d.is_relative_to(fixture_root),"component evidence escapes fixture directory")
        for name,key in (("input.bin","input"),("output.bin","output"),("workspace.bin","workspace"),("stdout.log","native_receipt")):
            checked(d/name,row[key])
        receipt=json.loads((d/"stdout.log").read_bytes())
        require(receipt["result_u64"]==row["result"] and receipt["source_unchanged"] and
            receipt["artifact_sha256"]==fixture["images"][row["component"]]["sha256"],"component receipt differs")
    for row in fixture["fixtures"]:
        d=fixture_root/row["label"]
        checked(d/"report-input.bin",row["input"])
        checked(d/"original-request.jsonl",row["original_request"])
        checked(d/"original.stdout",row["original_stdout"])
        require((d/"original.stderr").read_bytes()==b"","original Rust stderr differs")
        original=(d/"original.stdout").read_bytes();observed=json.loads(original)
        if row["report_error_code"]==0:
            checked(d/"original-report.json",row["original_report"])
            prefix=b'{"ok":true,"report":';raw=original.rstrip(b"\r\n")
            require(raw.startswith(prefix) and raw.endswith(b"}") and
                raw[len(prefix):-1]==(d/"original-report.json").read_bytes(),"original JSON bytes were transformed")
        else:require(observed["ok"] is False,"original refusal became success")
    out.mkdir(parents=True,exist_ok=False)
    copies={
        "report.pseudo":"report.pseudo","author_report.py":"author_report.py","build_report.py":"build_report.py",
        "HEPTA_INPUTS.json":"HEPTA_INPUTS.json","application_probe.py":"application_probe.py",
        "component_probe.py":"component_probe.py","prepare_fixtures.py":"prepare_fixtures.py",
        "report_vectors.py":"report_vectors.py","qualify_report.py":"qualify_report.py",
        "private_report_controls.py":"private_report_controls.py","reproduce_report.py":"reproduce_report.py",
        "freeze_report.py":"freeze_report.py","README.md":"README.md",
        "generated-v1/source_map_report_indexed_v1.hepta":"source_map_report_indexed_v1.hepta",
        "generated-v1/COMPOSITION.json":"COMPOSITION.json","generated-v1/composed-report.pseudo":"composed-report.pseudo",
        "native-v1/source-map-report-indexed.image.bin":"native/source-map-report-indexed.image.bin",
        "native-v1/BUILD.json":"native/BUILD.json",
        "qualification-v1/RESULT.json":"evidence/qualification.json",
        "fixtures-v1/RESULT.json":"evidence/fixtures.json",
        "full-process-status.json":"evidence/process-status.json",
        "full-0.stdout":"evidence/prepare.stdout","full-0.stderr":"evidence/prepare.stderr",
        "full-1.stdout":"evidence/qualification.stdout","full-1.stderr":"evidence/qualification.stderr",
        "build-0.stdout":"evidence/author.stdout","build-0.stderr":"evidence/author.stderr",
        "build-1.stdout":"evidence/build.stdout","build-1.stderr":"evidence/build.stderr",
        "invalid-first-fixture.original.stdout":"evidence/historical-invalid-fixture.original.stdout"
    }
    for src,dst in copies.items():
        path=out/dst;path.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(root/src,path)
    oracle_root=Path("/home/qq/hia-source-map-cf09-indexed/oracle-v2/build")
    for src,dst in {
        "BUILD.json":"evidence/original-oracle-build.json",
        "receipts/test-original-source-map.stdout":"evidence/original-23-tests.stdout",
        "receipts/test-original-source-map.stderr":"evidence/original-23-tests.stderr",
        "receipts/test-original-source-map.json":"evidence/original-23-tests.receipt.json",
        "receipts/dependency-lock-subset.json":"evidence/original-lock-subset.json"}.items():
        shutil.copyfile(oracle_root/src,out/dst)
    (out/"evidence/oracle-contract.json").write_text(json.dumps(fixture["oracle_evidence"],sort_keys=True,indent=2)+"\n")
    checked(out/"source_map_report_indexed_v1.hepta",gate["source"])
    checked(out/"native/source-map-report-indexed.image.bin",gate["image"])
    composition=json.loads((out/"COMPOSITION.json").read_bytes())
    require((composition["functions"],composition["blocks"],composition["operations"])==(38,599,3771),"compiler budget receipt differs")
    archives={}
    seal_work=root/"seal-work-v1";seal_work.mkdir(exist_ok=False)
    for name,directory in (("fixtures",fixture_root),("native-cases",root/"qualification-v1")):
        paths=sorted(x for x in directory.rglob("*") if x.is_file())
        require(all(not x.is_symlink() for x in paths),"archive contains symlink")
        compressed=seal_work/(name+".tar.gz");total=0
        with compressed.open("xb") as raw:
            with gzip.GzipFile(filename="",mode="wb",fileobj=raw,mtime=0,compresslevel=9) as gz:
                with tarfile.open(fileobj=gz,mode="w|",format=tarfile.PAX_FORMAT) as archive:
                    for path in paths:
                        info=tarfile.TarInfo(path.relative_to(directory).as_posix())
                        info.size=path.stat().st_size;info.mode=0o644;info.mtime=0
                        total+=info.size
                        with path.open("rb") as content:archive.addfile(info,content)
        parts=[]
        with compressed.open("rb") as stream:
            while True:
                raw=stream.read(1048576)
                if not raw:break
                part="evidence/"+name+".tar.gz.part-%03d"%len(parts)
                (out/part).write_bytes(raw);parts.append(part)
        archives[name]={"compressed":identity(compressed),"parts":parts,"members":len(paths),"uncompressed_bytes":total}
    files={p.relative_to(out).as_posix():identity(p) for p in sorted(out.rglob("*")) if p.is_file()}
    manifest={"schema":"hepta.runtime.source-map-report-indexed.publication.v1","status":"SEALED",
        "hepta_commit":"09b54a915d22d268cb8912600b91783923da9c87",
        "original_runtime_commit":"8da8ca25a59c186c155d9456ae17bd3836e53dd5",
        "source":gate["source"],"image":gate["image"],"files":files,"archives":archives,
        "qualification":{"native_calls":214,"native_vm_complete_buffers":206,"original_reference_cases":40,
            "calibration_original_calls":1,"private_boundary_controls":174,"upstream_native_calls":109},
        "kind":1,"kind0_accepted":False,"all_original_report_bytes_retained":True,
        "public_route_registered":False,"production_qualified":False,"whole_runtime_replaced":False,"old_stack_removal_qualified":False}
    (out/"MANIFEST.json").write_text(json.dumps(manifest,sort_keys=True,indent=2)+"\n")
    inventory=[]
    for path in sorted(out.rglob("*")):
        if not path.is_file():continue
        value=identity(path);git=hashlib.sha1(("blob %d\0"%value["bytes"]).encode())
        with path.open("rb") as stream:
            for raw in iter(lambda:stream.read(1<<20),b""):git.update(raw)
        inventory.append({"path":path.relative_to(out).as_posix(),**value,"git_blob_sha1":git.hexdigest()})
    (root/"publication-inventory.json").write_text(json.dumps(inventory,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"status":"SEALED","files":len(inventory),"bytes":sum(x["bytes"] for x in inventory),
        "manifest":identity(out/"MANIFEST.json"),"archives":archives},sort_keys=True),flush=True)
if __name__=="__main__":main()
