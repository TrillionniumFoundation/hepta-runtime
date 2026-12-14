#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare all one-million native content-index rows with actual original Rust offsets."""
import argparse,gzip,hashlib,importlib.util,json,struct,subprocess,sys,tarfile
from pathlib import Path
def require(ok,message):
    if not ok: raise AssertionError(message)
def pin(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def q(*xs):
    return struct.pack("<"+"Q"*len(xs),*xs)
def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"isolated Python without -O required")
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("image","oracle","probe","output","oracle-validator"):p.add_argument("--"+x,type=Path,required=True)
    p.add_argument("--oracle-build-manifest",type=Path)
    p.add_argument("--oracle-package",type=Path)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);a.output=a.output.resolve()
    frozen={}
    for name,expected in {
        "image":"899d917a929b5629fe82010cab0ca36d538416fcd5c6dd9a4334c22bac21c088",
        "probe":"816058f0d05f81b82ff8fec3c547831efad8789f2f5d7a2601b6c232ed7003f8"}.items():
        path=getattr(a,name).resolve(strict=True);setattr(a,name,path)
        raw=path.read_bytes();require(pin(raw)["sha256"]==expected,name+" differs");frozen[name]=raw
    captured={}
    def read(path):
        raw=path.read_bytes()
        require(path not in captured or captured[path]==raw,"oracle input changed")
        captured[path]=raw
        return raw
    a.oracle=a.oracle.resolve(strict=True)
    frozen["oracle"]=read(a.oracle)
    a.oracle_validator=a.oracle_validator.resolve(strict=True)
    validator=read(a.oracle_validator)
    require(pin(validator)["sha256"]=="bbe2c95f7306ba6f47d176a40901be87b153bb73fee99e066c84e638cef2cb22",
            "shared original-oracle validator differs")
    spec=importlib.util.spec_from_file_location("source_map_original_oracle_validator",a.oracle_validator)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    oracle_evidence=module.verify_oracle(a,read,pin(frozen["oracle"]))
    count=1_000_000;text="a\n"*(count-1)+"a";raw_text=text.encode()
    frame=b"HSMC0001"+q(1,len(raw_text),0,0,0,0,0)+raw_text
    (a.output/"input.bin").write_bytes(frame)
    request_path=a.output/"original-request.jsonl"
    with request_path.open("wb") as f:
        f.write(b'{"op":"content","text":'+json.dumps(text,separators=(",",":")).encode()+b',"used":0,"positions":[')
        first=True
        for begin in range(0,count,1000):
            points=[]
            for i in range(begin,min(begin+1000,count)):points.extend(("[%d,0]"%i,"[%d,1]"%i))
            if not first:f.write(b",")
            f.write(",".join(points).encode());first=False
        f.write(b"]}\n")
    response_path=a.output/"original-response.jsonl"
    with request_path.open("rb") as incoming,response_path.open("wb") as outgoing:
        original=subprocess.run([str(a.oracle)],stdin=incoming,stdout=outgoing,stderr=subprocess.PIPE,timeout=90)
    (a.output/"original.stderr").write_bytes(original.stderr)
    require(original.returncode==0 and not original.stderr,("original Rust",original.returncode,original.stderr))
    reference=json.loads(response_path.read_bytes())
    require(reference["ok"] and reference["line_count"]==count and reference["used_lines"]==count
            and len(reference["offsets"])==2*count,"original million-line response differs")
    extent=64+16*reference["line_count"];capacity=extent+37
    native_request=dict(format="flat-x86-64-application-v1",source=str(a.output/"input.bin"),
        source_sha256=pin(frame)["sha256"],image=str(a.image),image_sha256=pin(frozen["image"])["sha256"],
        capacity=capacity,workspace_size=64,output=str(a.output/"output.bin"),workspace=str(a.output/"workspace.bin"))
    (a.output/"request.json").write_text(json.dumps(native_request,sort_keys=True,indent=2)+"\n")
    child=subprocess.run([sys.executable,"-I","-B",str(a.probe),str(a.output/"request.json")],
                         capture_output=True,timeout=30)
    (a.output/"native.stdout").write_bytes(child.stdout);(a.output/"native.stderr").write_bytes(child.stderr)
    require(child.returncode==0 and not child.stderr,("native child",child.returncode,child.stderr))
    receipt=json.loads(child.stdout);output=(a.output/"output.bin").read_bytes()
    workspace=(a.output/"workspace.bin").read_bytes()
    header=b"HSMI0001"+q(1,reference["line_count"],reference["utf16_units"],reference["used_lines"],0,0,2**64-1)
    require(receipt["result_u64"]==0 and receipt["core_u32"]==0 and output[:64]==header,"native header differs")
    require(output[extent:]==bytes([0xa5])*37,"output tail changed")
    offsets=reference["offsets"]
    for i in range(count):
        start,end=offsets[2*i:2*i+2];require(isinstance(start,int) and isinstance(end,int),"original offset missing")
        got=struct.unpack_from("<QQ",output,64+16*i)
        require(got==(start,end-start),("full native row differs",i,got,start,end))
    require(receipt["source_unchanged"] and receipt["readonly_source"] and receipt["sealed_read_execute_image"]
            and receipt["inaccessible_buffer_boundary_pages"],"native guards differ")
    require(receipt["profile"]["cpu_seconds"]==10 and receipt["profile"]["address_bytes"]==256<<20
            and not receipt["compiler_qualification_granted"] and not receipt["production_loader_admitted"],
            "native budget or qualification differs")
    reference_files={}
    for path in (request_path,response_path):
        raw=path.read_bytes();compressed=gzip.compress(raw,compresslevel=6,mtime=0)
        require(gzip.decompress(compressed)==raw,"reference compression changed bytes")
        path.with_suffix(path.suffix+".gz").write_bytes(compressed)
        reference_files[path.name]={"original":pin(raw),"compressed":pin(compressed)};path.unlink()
    for name,raw in frozen.items():require(getattr(a,name).read_bytes()==raw,"terminal input drift: "+name)
    for path,raw in captured.items():require(path.read_bytes()==raw,"terminal oracle input drift: "+str(path))
    archive=a.output/"native-million-line-case.tar.gz"
    with tarfile.open(archive,"w:gz",compresslevel=6) as t:
        for path in sorted(a.output.iterdir()):
            if path.is_file() and path!=archive:t.add(path,arcname=path.name)
    report=dict(schema="hepta.runtime.source-map-content.million-line-materialization.v1",
        status="PASS",native_calls=1,new_original_rust_calls=1,original_offset_queries=2*count,
        complete_line_rows_compared=count,independent_vm_calls=0,
        image=pin(frozen["image"]),oracle=pin(frozen["oracle"]),observer=pin(frozen["probe"]),
        oracle_evidence=oracle_evidence,shared_oracle_validator=pin(validator),
        input=pin(frame),output=pin(output),workspace=pin(workspace),native_receipt=pin(child.stdout),
        native_elapsed_ns=receipt["native_elapsed_ns"],references=reference_files,cases_archive=pin(archive.read_bytes()),
        terminal_inputs_rechecked=True,full_native_table_matches_original_offsets=True,
        source_map_semantic_quotas_changed=False,compiler_guards_changed=False,
        public_route_registered=False,production_qualified=False,whole_runtime_replaced=False,
        old_stack_removal_qualified=False)
    (a.output/"RESULT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps(report,sort_keys=True),flush=True)
if __name__=="__main__":main()
