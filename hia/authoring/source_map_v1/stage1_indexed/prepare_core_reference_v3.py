#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind indexed-stage inputs to the original archived native and Rust observations."""
import argparse,gzip,hashlib,json,struct,tarfile
from pathlib import Path,PurePosixPath
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
Q=lambda *v:struct.pack("<"+"Q"*len(v),*v)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--indexed-package",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();a.indexed_package=a.indexed_package.resolve(strict=True);a.output=a.output.resolve()
    a.output.mkdir(parents=True,exist_ok=False);captured={}
    def read(name,pin=None):
        path=(a.indexed_package/name).resolve(strict=True);assert path.is_relative_to(a.indexed_package)
        raw=path.read_bytes()
        if pin is not None:assert PIN(raw)==pin,name
        captured[path]=PIN(raw);return raw
    manifest_raw=read("publication-manifest.json",dict(bytes=6644,sha256="194211b6ad9fe6d2d813f8415bfbdcc959bb413e33313dd335dbe0bfd469caf6"))
    manifest=json.loads(manifest_raw)
    for n,pin in manifest["files"].items():read(n,pin)
    qualified_raw=read("evidence/qualification.json");qualified=json.loads(qualified_raw)
    assert qualified["status"]=="PASS" and qualified["fixtures"]==438
    selected=[r for r in qualified["observations"] if r.get("original_request") is not None]
    assert len(selected)==438
    wanted={};rows=[]
    for i,row in enumerate(selected):
        label=row["case"];path=PurePosixPath(label);assert len(path.parts)==1 and label not in (".","..")
        directory="%04d"%i;(a.output/directory).mkdir()
        for name,key in (("input.bin","input"),("output.bin","output"),("native.stdout","native_receipt")):
            wanted[label+"/"+name]=(directory,"component-"+name,row[key])
        rows.append(dict(label=label,path=directory,original_request=row["original_request"],
            original_error=row["original_error"],original_stage=row["original_stage"],original_ok=row["original_ok"],
            original_native_code=row["native_code"],original_native_stage=row["native_stage"],
            original_component_extent=row["core_u32"],old_vm_comparison_requested=row["vm_complete_buffers_compared"],
            files={"component-input.bin":row["input"],"component-output.bin":row["output"],"component-native.stdout":row["native_receipt"]}))
    archive=a.indexed_package/"evidence/cases.tar.gz";found={};count=0;expanded=0;seen=set()
    with tarfile.open(archive,"r|gz") as tf:
        for item in tf:
            count+=1;expanded+=item.size;rel=PurePosixPath(item.name)
            assert not rel.is_absolute() and ".." not in rel.parts and item.name not in seen
            assert item.isfile() and count<=10000 and 0<=item.size<=134217728 and expanded<=8<<30
            seen.add(item.name)
            if item.name not in wanted:continue
            directory,name,pin=wanted[item.name];raw=tf.extractfile(item).read()
            assert PIN(raw)==pin,item.name
            with (a.output/directory/name).open("xb") as f:f.write(raw)
            found[item.name]=pin
    assert set(found)==set(wanted)
    for row in rows:
        d=a.output/row["path"];raw=(d/"component-input.bin").read_bytes();n=len(raw)-64
        assert raw[:8]==b"SMIXIN01" and struct.unpack_from("<7Q",raw,8)==(1,n,0,0,0,0,0)
        raw[64:].decode("utf-8")
        incoming=b"HSRQ0001"+Q(1,1,n,0,0,64,0,0,0,0,0,0,0,0,0)+raw[64:]
        with (d/"input.bin").open("xb") as f:f.write(incoming)
        row["input"]=PIN(incoming);row["request_size_preempts_decoder"]=n>8388608
    for name,raw in (("ORIGINAL_MANIFEST.json",manifest_raw),("ORIGINAL_QUALIFICATION.json",qualified_raw),
                     ("original-rust.jsonl.gz",read("evidence/original-rust.jsonl.gz"))):
        with (a.output/name).open("xb") as f:f.write(raw)
    for path,pin in captured.items():assert PIN(path.read_bytes())==pin
    result=dict(schema="hepta.runtime.source-map-stage1-indexed.core-reference.v1",fixture_count=len(rows),
        source_manifest=PIN(manifest_raw),source_inputs={str(p.relative_to(a.indexed_package)):v for p,v in captured.items()},
        archive_members=count,archive_expanded_bytes=expanded,archived_reference_files=found,
        original_rust_trace=PIN((a.output/"original-rust.jsonl.gz").read_bytes()),
        original_native_observation_references=len(rows),new_native_calls=0,new_rust_calls=0,
        host_generated_semantic_rows_or_hashes=False,rows=rows)
    (a.output/"MANIFEST.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"status":"PASS","fixtures":len(rows),"archive_members":count,
        "expanded":expanded,"selected_files":len(found),"manifest":PIN((a.output/"MANIFEST.json").read_bytes())}),flush=True)
if __name__=="__main__":main()
