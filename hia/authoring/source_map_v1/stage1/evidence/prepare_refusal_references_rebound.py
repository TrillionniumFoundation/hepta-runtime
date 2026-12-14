#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Retain original component observations for stage1 refusal forwarding."""
from pathlib import Path
import gzip,hashlib,json,struct,tarfile
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
Q=lambda *x:struct.pack("<"+"Q"*len(x),*x)
U=lambda b,i:struct.unpack_from("<Q",b,i*8)[0]
ROOT=Path("/home/qq/hia-source-map-cf09-stage1")
OUT=ROOT/"reference-negatives-rebound-v1"
OUT.mkdir(exist_ok=False)
inputs={};rows=[]
def read(p,expected):
    raw=p.read_bytes();assert PIN(raw)==expected,(str(p),PIN(raw),expected)
    inputs[str(p)]=expected
    return raw
def frame(text):
    return b"HSRQ0001"+Q(1,1,len(text),0,0,64,0,0,0,0,0,0,0,0,0)+text
def save(kind,label,data,metadata,retained):
    name="%03d-%s"%(len(rows),label);dest=OUT/name;dest.mkdir()
    (dest/"input.bin").write_bytes(data);files={}
    for n,b in retained.items():
        (dest/n).write_bytes(b);files[n]=PIN(b)
    rows.append(dict(kind=kind,label=label,path=name,input=PIN(data),metadata=metadata,files=files))
reqroot=Path("/home/qq/hia-source-map-cf09-request/publication-v1/qualification")
req=json.loads(read(reqroot/"RESULT.json",dict(bytes=253115,sha256="2d5f55857928934b9aea6d3e057a4de9b7bdc0f7fa9f6f56bc30345e800541eb")))
read(reqroot/"native-cases.tar.gz",dict(bytes=219410,sha256="b1f4fee895cdda04a3f964ea71dbe02d789b4b0f1f6be151b200477aa3dc694b"))
original=read(reqroot/"original-results.json",dict(bytes=40556,sha256="69175b9fe02003a4f9a1cfeafaeb676e94fae4806901eea794423a2dd499d8b2"))
(OUT/"request-original-results.json").write_bytes(original);original=json.loads(original)
with tarfile.open(reqroot/"native-cases.tar.gz","r:gz") as t:
    for index in (3,7,103,190,116,192,193,194,195,196,271,272):
        row=req["rows"][index];prefix="%04d/"%index
        raw=t.extractfile(prefix+"input.bin").read();assert PIN(raw)==row["input"] and U(raw,2)==1
        receipt=t.extractfile(prefix+"stdout.log").read();assert PIN(receipt)==row["native_receipt"]
        got=json.loads(receipt);assert got["core_u32"]==row["code"] and 16<=row["code"]<=22
        old=original[row["original_reference_index"]];assert old["ok"] is False
        save("request",row["label"],raw,dict(original_reference_index=row["original_reference_index"],
            original_error=old["error"],original_request_index=index),{"component-receipt.json":receipt})

adroot=Path("/home/qq/hia-source-map-cf09-admission-v4/publication/evidence")
ad=json.loads(read(adroot/"qualification.json",dict(bytes=459628,sha256="545636d6056e094c1edf5ae76d4697ae47b23fdd553c5401fe18d544c33f2e0a")))
read(adroot/"cases.tar.gz",dict(bytes=951421,sha256="ad3374824f058869e4e579d9318080329aed7994c1769861db4d69da6642fee3"))
read(adroot/"original-rust.jsonl.gz",dict(bytes=256057,sha256="729ab332dc26b67e19b9513a23d20502c8145cb9e915aec3854d1fbc8ae56b8d"))
selected=[];seen=set()
with tarfile.open(adroot/"cases.tar.gz","r:gz") as t:
    for row in ad["observations"]:
        if row["component"]!="admission" or row.get("native_stage") not in (1,2,3):continue
        if row.get("original_request") is None or row["input"]["bytes"]>4096:continue
        label=row["case"];raw=t.extractfile(label+"/input.bin").read()
        if any(U(raw,i) for i in range(3,8)):continue
        key=(row["native_stage"],row["native_code"])
        if key in seen and not any(s in label for s in ("trailing","incomplete","duplicate-null")):continue
        seen.add(key);assert PIN(raw)==row["input"] and U(raw,2)==len(raw)-64
        output=t.extractfile(label+"/output.bin").read();assert PIN(output)==row["output"]
        assert U(output,1)==row["native_stage"] and U(output,2)==row["native_code"]
        selected.append((row,raw,output))
assert len(selected)==33
wanted={r["original_request"] for r,_,_ in selected};traces={}
with gzip.open(adroot/"original-rust.jsonl.gz","rb") as f:
    for i,line in enumerate(f):
        if i in wanted:traces[i]=line
        if i>=max(wanted):break
assert set(traces)==wanted
for row,raw,output in selected:
    trace=traces[row["original_request"]]
    save("admission",row["case"],frame(raw[64:]),
        dict(original_request_index=row["original_request"],original_error=row["original_error"],
             original_stage=row["original_stage"],scope_handoff=row["native_stage"]==3),
        {"component-input.bin":raw,"component-output.bin":output,"original-trace.jsonl":trace})
mroot=Path("/home/qq/hia-source-map-cf09-core/qualification-rebuilt-v1")
m=json.loads(read(mroot/"RESULT.json",dict(bytes=430501,sha256="0a19fc15268665a20e8af23d153e501a87a52dd93d36650e75ec50804a73699f")))
read(mroot/"native-cases.tar.gz",dict(bytes=173867,sha256="ff7ca4e17c5d1af904e7507936c94b951042fd6cffec21d80434c7d6b24639e9"))
read(mroot/"original-rust.jsonl.gz",dict(bytes=94956,sha256="ff575a781762ae140434ddf4554054f1e5f3e38f45665f28a92428a7266b2f3b"))
traces={}
with gzip.open(mroot/"original-rust.jsonl.gz","rb") as f:
    for i,line in enumerate(f):
        if i in (16,20,22,34):traces[i]=line
        if i==34:break
observations={r["case"]:r for r in m["observations"]}
with tarfile.open(mroot/"native-cases.tar.gz","r:gz") as t:
    for i in (16,20,22,34):
        label="original-and-vlq-"+str(i)+"-mode-0";row=observations[label]
        raw=t.extractfile(label+"/input.bin").read();output=t.extractfile(label+"/output.bin").read()
        assert PIN(raw)==row["input"] and PIN(output)==row["output"] and U(output,1)>0
        trace=json.loads(traces[i]);request=json.loads(trace["request"]);response=json.loads(trace["response"])
        assert not response["ok"] and response["error"]==row["original_error"]
        text=json.dumps(request["map"],ensure_ascii=False,separators=(",",":")).encode()
        save("mappings",label,frame(text),dict(original_request_index=i,original_error=row["original_error"]),
             {"component-input.bin":raw,"component-output.bin":output,"original-trace.jsonl":traces[i]})
assert len(rows)==49
manifest=dict(schema="hepta.runtime.source-map-stage1.refusal-fixtures.v1",source_archives=inputs,
    fixture_count=len(rows),rows=rows,host_generated_semantic_rows_or_hashes=False,new_native_calls=0,new_rust_calls=0)
(OUT/"MANIFEST.json").write_text(json.dumps(manifest,sort_keys=True,indent=2)+"\n")
print(json.dumps({"status":"PASS","fixtures":len(rows),"manifest":PIN((OUT/"MANIFEST.json").read_bytes())}),flush=True)
