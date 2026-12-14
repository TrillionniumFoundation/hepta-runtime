#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build extended report fixtures by transporting actual native component outputs.

The Python carrier only frames calls and copies bytes. JSON admission, VLQ
decoding, stable ordering, content indexing, query selection and both digests
are produced by the pinned HIA images. Original Rust report bytes are retained
separately for differential qualification of the HIA report encoder.
"""
import argparse, hashlib, json, struct, subprocess, sys
from pathlib import Path

NONE = 2**64 - 1
COLLECTIONS = ("summary", "sources", "names", "mappings")
IMAGES = {
 "request": ("/home/qq/hia-source-map-cf09-request/native-v2/source-map-request.image.bin",
             "849528ea757d0b161d6776c48ba10d8adb0bec571ad11ffcef58928c3da56c01"),
 "admission": ("/home/qq/hia-source-map-cf09-admission/native-v3/source-map-admission.image.bin",
             "10b429ecf8c695d0d2b2959fc6c1ee456f4f15af90e51604061ac4932bd3fb0e"),
 "mappings": ("/home/qq/hia-source-map-cf09-core/official09-rebuild-v3/native-mappings/source-map-mappings.image.bin",
             "d4a71029516d08371c2833ede5c3b3208c7f4b3b6b94116b9948c0d662989604"),
 "content": ("/home/qq/hia-source-map-cf09-core/official09-rebuild-v3/native-content/source-map-content.image.bin",
             "899d917a929b5629fe82010cab0ca36d538416fcd5c6dd9a4334c22bac21c088"),
 "query": ("/home/qq/hia-source-map-cf09-core/official09-rebuild-v3/native-query/source-map-query.image.bin",
             "4d390c43fea7df998db1060ce5e9998cf8d1a0e41ecf5f783bbf64ee26cf87c8")
}
def require(ok, message):
    if not ok: raise AssertionError(message)
def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
def q(*xs):
    return struct.pack("<"+"Q"*len(xs), *xs)
def u(raw, offset):
    return struct.unpack_from("<Q", raw, offset)[0]
def request_frame(text, collection="summary", offset=0, limit=256, position=None, expected=None):
    digest = b"" if expected is None else expected
    return b"HSRQ0001"+q(1, 1, len(text), COLLECTIONS.index(collection), offset, limit,
        int(expected is not None), len(digest), int(position is not None),
        position["line"] if position else 0, position["column"] if position else 0,
        0, 0, 0, 0)+digest+text

def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode, "isolated Python required")
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--probe",type=Path,default=Path("/home/qq/hia-source-map-cf09-admission/application_probe.py"))
    p.add_argument("--oracle",type=Path,default=Path("/home/qq/hia-source-map-cf09-oracle/frozen-v1/hia-source-map-oracle"))
    a=p.parse_args()
    a.output.mkdir(parents=True,exist_ok=False)
    a.output=a.output.resolve()
    probe_raw=a.probe.read_bytes()
    require(pin(probe_raw)["sha256"]=="816058f0d05f81b82ff8fec3c547831efad8789f2f5d7a2601b6c232ed7003f8",
            "original expanded guarded observer differs")
    image_inputs={}
    for component,(path,sha) in IMAGES.items():
        raw=Path(path).read_bytes()
        require(pin(raw)["sha256"]==sha,("image differs",component))
        image_inputs[component]=raw
    oracle_raw=a.oracle.read_bytes()
    require(pin(oracle_raw)["sha256"]=="e45865979897d2b05e8586a29d14f592b03633ba12d5fac66e67ef11395e304e",
            "frozen original Rust oracle differs")
    native_calls=[]
    def call(case_dir,label,component,frame,capacity,workspace,zero_status=False,known_extent=None):
        d=case_dir/label
        d.mkdir()
        (d/"input.bin").write_bytes(frame)
        request=dict(format="flat-x86-64-application-v1",source=str(d/"input.bin"),
            source_sha256=pin(frame)["sha256"],image=IMAGES[component][0],
            image_sha256=IMAGES[component][1],capacity=capacity,workspace_size=workspace,
            output=str(d/"output.bin"),workspace=str(d/"workspace.bin"))
        (d/"request.json").write_text(json.dumps(request,sort_keys=True,indent=2)+"\n")
        child=subprocess.run([sys.executable,"-I","-B",str(a.probe),str(d/"request.json")],
                             capture_output=True,timeout=30)
        (d/"stdout.log").write_bytes(child.stdout)
        (d/"stderr.log").write_bytes(child.stderr)
        require(child.returncode==0,("native child",label,child.returncode,child.stderr.decode(errors="replace")))
        receipt=json.loads(child.stdout)
        require(receipt["source_unchanged"] and receipt["readonly_source"] and
            receipt["sealed_read_execute_image"] and receipt["inaccessible_buffer_boundary_pages"],
            ("native guard",label))
        require(not receipt["compiler_qualification_granted"] and not receipt["production_loader_admitted"],
            "component qualification scope differs")
        code=receipt["result_u64"]
        require(code==receipt["core_u32"],"u32 result differs")
        out=(d/"output.bin").read_bytes()
        work=(d/"workspace.bin").read_bytes()
        if zero_status:
            require(code==0,("native zero status",label,code))
            extent=known_extent if known_extent is not None else 64+16*u(out,16)
        else:
            require(32<=code<=capacity,("native extent",label,code,capacity))
            extent=code
        require(out[extent:]==bytes([0xa5])*(capacity-extent),("native tail changed",label))
        native_calls.append(dict(case=case_dir.name,label=label,component=component,result=code,
            input=pin(frame),output=pin(out),workspace=pin(work),extent=extent,
            native_receipt=pin(child.stdout),native_elapsed_ns=receipt["native_elapsed_ns"]))
        return out[:extent]
    import importlib.util
    vector_path=Path(__file__).resolve().parent/"extended_report_vectors.py"
    spec=importlib.util.spec_from_file_location("extended_report_vectors",vector_path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    fixtures=module.vectors(a.oracle,a.output)
    reports=[]
    for label,text,collection,offset,limit,position in fixtures:
        d=a.output/label
        d.mkdir()
        (d/"map.json").write_bytes(text)
        expected=None
        if offset:
            initial=call(d,"identity-for-continuation","request",request_frame(text),192,2048,True,192)
            expected=initial[128:192]
        hsro=call(d,"request","request",
            request_frame(text,collection,offset,limit,position,expected),192,2048,True,192)
        adm=call(d,"admission","admission",
            b"SMADIN01"+q(1,len(text),0,0,0,0,0)+text,
            192+len(text)*3+16384*88,1327744+len(text)*2)
        require(adm[:8]==b"SMADOUT1" and u(adm,8)==0,"native admission semantic error")
        source_count,name_count=u(adm,48),u(adm,56)
        mapping=adm[u(adm,112):u(adm,112)+u(adm,120)]
        def mapping_frame(mode):
            return b"SMAPIN01"+q(1,mode,source_count,name_count,0,0,0,0,0,len(mapping),0)+mapping
        counted=call(d,"mappings-count","mappings",mapping_frame(0),32,256)
        require(counted[:8]==b"SMAPOUT1" and u(counted,8)==0,"native VLQ semantic error")
        mapping_count=u(counted,16)
        mapped_rows=call(d,"mappings-sort","mappings",mapping_frame(2),
                         32+48*mapping_count,256+48*mapping_count)
        require(mapped_rows[:8]==b"SMAPOUT1" and u(mapped_rows,8)==0,"native sorting semantic error")
        query=None
        if position:
            query=call(d,"query","query",b"SMQIN001"+q(1,mapping_count,source_count,name_count,
                position["line"],position["column"],0)+mapped_rows[32:],
                64+48*min(mapping_count,256),64)
            require(query[:8]==b"SMQOUT01" and u(query,8) in (0,2),"native query semantic error")
        content_payloads=[]
        for i in range(source_count):
            row=192+64*i
            content_at,content_bytes=u(adm,row+16),u(adm,row+24)
            if content_at==NONE:
                content_payloads.append(None)
                continue
            content=adm[content_at:content_at+content_bytes]
            content_lines=u(adm,row+32)
            index=call(d,"content-index-%04d"%i,"content",
                b"HSMC0001"+q(1,len(content),0,0,0,0,0)+content,
                64+16*content_lines,64,True)
            require(index[:8]==b"HSMI0001" and u(index,16)==content_lines,"native content extent differs")
            identity=call(d,"content-identity-%04d"%i,"request",request_frame(content),192,2048,True,192)
            content_payloads.append((index,identity))
        packet=bytearray(256+32*source_count)
        shared={}
        def append(raw,share=False):
            if share and raw in shared: return shared[raw]
            while len(packet)%8: packet.append(0)
            at=len(packet)
            packet.extend(raw)
            if share: shared[raw]=(at,len(raw))
            return at,len(raw)
        hsro_at,hsro_len=append(hsro)
        adm_at,adm_len=append(adm)
        map_at,map_len=append(mapped_rows)
        query_at,query_len=append(query) if query is not None else (0,0)
        for i,payload in enumerate(content_payloads):
            if payload:
                index,identity=payload
                ia,il=append(index,True);ha,hl=append(identity,True)
                packet[256+32*i:256+32*(i+1)]=q(ia,il,ha,hl)
        packet[:256]=b"HSRP0001"+q(1,len(packet),0,int(position is not None),
            position["line"] if position else 0,position["column"] if position else 0,0,
            hsro_at,hsro_len,adm_at,adm_len,map_at,map_len,query_at,query_len,
            256 if source_count else 0,source_count,*([0]*14))
        (d/"report-input.bin").write_bytes(packet)
        original_request={"op":"report","request":{"text":text.decode(),
            "expected_analysis_sha256":None if expected is None else expected.decode(),
            "collection":collection,"offset":offset,"limit":limit,"generated_position":position}}
        raw_request=json.dumps(original_request,ensure_ascii=False,separators=(",",":")).encode()+b"\n"
        (d/"original-request.jsonl").write_bytes(raw_request)
        original=subprocess.run([str(a.oracle)],input=raw_request,capture_output=True,timeout=30)
        (d/"original.stdout").write_bytes(original.stdout)
        (d/"original.stderr").write_bytes(original.stderr)
        require(original.returncode==0,("original Rust",label,original.returncode))
        reference=json.loads(original.stdout)
        report_error_code=0
        if not reference["ok"]:
            errors={"source-map offset exceeds selected collection":16,
                "source-map query has more than 256 coincident mappings":17,
                "source-map response exceeds 1 MiB; reduce the selected page":18}
            require(reference["error"] in errors,("unexpected original error",label,reference))
            report_error_code=errors[reference["error"]]
        raw_report=original.stdout.rstrip(b"\r\n")
        prefix=b'{"ok":true,"report":'
        if report_error_code==0:
            require(raw_report.startswith(prefix) and raw_report.endswith(b"}"),"original envelope byte shape differs")
            raw_report=raw_report[len(prefix):-1]
            require(json.loads(raw_report)==reference["report"],"raw original report slice differs")
            (d/"original-report.json").write_bytes(raw_report)
            if label in ("response-quota-minus-one","response-quota-exact"):
                require(len(raw_report)==1048576-(label=="response-quota-minus-one"),"exact response quota fixture differs")
        else:
            raw_report=b""
        row=dict(label=label,input=pin(packet),original_report=pin(raw_report),report_error_code=report_error_code,
            original_stdout=pin(original.stdout),
            original_request=pin(raw_request),source_count=source_count,name_count=name_count,
            mapping_count=mapping_count,component_calls=sum(x["case"]==label for x in native_calls))
        reports.append(row)
        print(json.dumps(row,sort_keys=True),flush=True)
    for component,(path,_) in IMAGES.items():
        require(Path(path).read_bytes()==image_inputs[component],"terminal image drift")
    require(a.probe.read_bytes()==probe_raw and a.oracle.read_bytes()==oracle_raw,"terminal observer/oracle drift")
    result=dict(schema="hepta.runtime.source-map-report.native-input-fixtures.v1",status="PASS",
        images={k:pin(v) for k,v in image_inputs.items()},observer=pin(probe_raw),oracle=pin(oracle_raw),
        native_calls=native_calls,original_report_calls=len(reports),fixtures=reports,
        semantic_outputs_all_native=True,host_carrier_production_runtime=False,
        carrier_source=pin(Path(__file__).read_bytes()),vectors_source=pin(vector_path.read_bytes()),
        oracle_calibration_calls=1,
        report_encoder_not_yet_qualified=True,public_route_registered=False,
        production_qualified=False,whole_runtime_replaced=False,old_stack_removal_qualified=False)
    (a.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"status":"PASS","native_calls":len(native_calls),"original_report_calls":len(reports)}),flush=True)
if __name__=="__main__":
    main()
