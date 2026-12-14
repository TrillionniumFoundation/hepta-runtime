#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Frame stage-2 observations from actual native SMIX/request/content/query bytes.
This test carrier does not implement production stage-1 orchestration. It copies
the SMIX sorted mapping table into a standard SMAP frame without changing rows.
Expected JSON is retained directly from the original Rust report envelope.
"""
import argparse,hashlib,importlib.util,json,struct,subprocess,sys
from pathlib import Path
NONE=(1<<64)-1
COLLECTIONS=("summary","sources","names","mappings")
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
Q=lambda *x:struct.pack("<"+"Q"*len(x),*x)
U=lambda b,a:struct.unpack_from("<Q",b,a)[0]
IMAGES={
 "request":("/home/qq/hia-source-map-cf09-request/native-v2/source-map-request.image.bin","849528ea757d0b161d6776c48ba10d8adb0bec571ad11ffcef58928c3da56c01"),
 "indexed":("/home/qq/hia-source-map-cf09-indexed/native-v2/source-map-indexed.image.bin","a36af52afb92c3d07d10aabd3405dff4156d7b7f2663f76f37f3af94127fcab7"),
 "content":("/home/qq/hia-source-map-cf09-core/official09-rebuild-v3/native-content/source-map-content.image.bin","899d917a929b5629fe82010cab0ca36d538416fcd5c6dd9a4334c22bac21c088"),
 "query":("/home/qq/hia-source-map-cf09-core/official09-rebuild-v3/native-query/source-map-query.image.bin","4d390c43fea7df998db1060ce5e9998cf8d1a0e41ecf5f783bbf64ee26cf87c8")}
def require(ok,message):
    if not ok:raise AssertionError(message)
def module(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
def request_frame(text,collection="summary",offset=0,limit=256,position=None,expected=None):
    digest=b"" if expected is None else expected
    return b"HSRQ0001"+Q(1,1,len(text),COLLECTIONS.index(collection),offset,limit,
        int(expected is not None),len(digest),int(position is not None),
        position["line"] if position else 0,position["column"] if position else 0,0,0,0,0)+digest+text
def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"run -I -B without optimization")
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--oracle-build-manifest",type=Path,default=Path("/home/qq/hia-source-map-cf09-indexed/oracle-v2/build/BUILD.json"))
    p.add_argument("--oracle-base",type=Path,default=Path("/home/qq/hia-source-map-cf09-oracle/publication"))
    p.add_argument("--indexed-package",type=Path,default=Path("/home/qq/hia-source-map-cf09-indexed/publication"))
    for name,(path,_) in IMAGES.items():p.add_argument("--"+name+"-image",type=Path,default=Path(path))
    p.add_argument("--smoke",action="store_true")
    a=p.parse_args();here=Path(__file__).resolve().parent
    a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=False)
    captured={}
    def read(path):
        path=path.resolve(strict=True);raw=path.read_bytes()
        require(path not in captured or captured[path]==raw,"input drift")
        captured[path]=raw;return raw
    read(Path(__file__).resolve());vectors_path=here/"report_vectors.py"
    vector_module=module(vectors_path,"report_vectors");read(vectors_path)
    verifier_path=a.indexed_package/"verify_indexed_oracle.py"
    require(PIN(read(verifier_path))["sha256"]=="4b3f17d20688c0c7bc5d4a139f3d55a40cfd407eb88857a53c46578879f4ea44","indexed oracle verifier differs")
    oracle,oracle_inputs,oracle_evidence=module(verifier_path,"indexed_oracle_contract").verify(a.oracle_build_manifest,a.oracle_base)
    captured.update(oracle_inputs)
    probe=here/"component_probe.py";probe_raw=read(probe)
    require(PIN(probe_raw)["sha256"]=="231e19c045c899d6b11de8f8a81ff4770dadaf9af09f7d3010265e8cbed2d835","component observer differs")
    images={}
    for name,(_,sha) in IMAGES.items():
        path=getattr(a,name+"_image").resolve(strict=True);raw=read(path)
        require(PIN(raw)["sha256"]==sha,"component image differs: "+name)
        images[name]=(path,PIN(raw))
    native_calls=[]
    def call(directory,label,component,frame,capacity,workspace,zero=False,extent=None):
        d=directory/label;d.mkdir()
        (d/"input.bin").write_bytes(frame)
        path,identity=images[component]
        request={"format":"flat-x86-64-application-v1","source":str(d/"input.bin"),
            "source_sha256":PIN(frame)["sha256"],"image":str(path),"image_sha256":identity["sha256"],
            "capacity":capacity,"workspace_size":workspace,"output":str(d/"output.bin"),"workspace":str(d/"workspace.bin")}
        (d/"request.json").write_text(json.dumps(request,sort_keys=True,indent=2)+"\n")
        child=subprocess.run([sys.executable,"-I","-B",str(probe),str(d/"request.json")],
            capture_output=True,timeout=30)
        (d/"stdout.log").write_bytes(child.stdout);(d/"stderr.log").write_bytes(child.stderr)
        require(child.returncode==0,("component child",label,child.returncode,child.stderr.decode(errors="replace")))
        receipt=json.loads(child.stdout)
        require(receipt["source_unchanged"] and receipt["readonly_source"] and receipt["sealed_read_execute_image"]
            and receipt["inaccessible_buffer_boundary_pages"] and not receipt["compiler_qualification_granted"]
            and not receipt["production_loader_admitted"],("component guards",label))
        require(receipt["runner_sha256"]==PIN(probe_raw)["sha256"] and receipt["artifact_sha256"]==identity["sha256"],
            ("component provenance",label))
        code=receipt["result_u64"];require(code==receipt["core_u32"],"component return width")
        out=(d/"output.bin").read_bytes();work=(d/"workspace.bin").read_bytes()
        if zero:
            require(code==0,("component status",label,code))
            if extent is None:extent=64+16*U(out,16)
        else:
            require(32<=code<=capacity,("component extent",label,code,capacity))
            extent=code
        require(out[extent:]==bytes([0xa5])*(capacity-extent),("component tail",label))
        require(receipt["output_sha256"]==PIN(out)["sha256"] and receipt["workspace_sha256"]==PIN(work)["sha256"],
            ("component buffer receipt",label))
        record={"directory":str(d.relative_to(a.output)),"label":label,"component":component,
            "result":code,"input":PIN(frame),"output":PIN(out),"workspace":PIN(work),"extent":extent,
            "native_receipt":PIN(child.stdout),"native_elapsed_ns":receipt["native_elapsed_ns"]}
        native_calls.append(record)
        return out[:extent]
    vectors=vector_module.vectors(oracle,a.output)
    if a.smoke:
        selected={"minimal","root-regular-named","complex-mappings","complex-sources","complex-names",
            "max-generated-line-column","depth-eight","query-257","offset-before-query-257"}
        vectors=[v for v in vectors if v[0] in selected]
    cache={};reports=[];content_cache={}
    for label,text,collection,offset,limit,position in vectors:
        d=a.output/label;d.mkdir();(d/"map.json").write_bytes(text)
        key=hashlib.sha256(text).digest()
        if key in cache:
            adm,mapped_rows,content_payloads,admission_case=cache[key]
        else:
            n=len(text);dc=min(n,16384);mc=min(n,200000)
            adm=call(d,"indexed","indexed",b"SMIXIN01"+Q(1,n,0,0,0,0,0)+text,
                256+160*dc+64*mc+n+32768,1327744+3*n+73728+160*dc+128*mc+32768)
            require(adm[:8]==b"SMIXOUT1" and U(adm,8)==0,("indexed semantic refusal",label,adm[:48]))
            count=U(adm,64);start=U(adm,112)
            mapped_rows=b"SMAPOUT1"+Q(0,count,0)+adm[start:start+48*count]
            (d/"mapping-frame.bin").write_bytes(mapped_rows)
            content_payloads=[]
            for i in range(U(adm,48)):
                row=256+112*i;at,size=U(adm,row+16),U(adm,row+24)
                if at==NONE:content_payloads.append(None);continue
                content=adm[at:at+size]
                content_key=hashlib.sha256(content).digest()
                if content_key not in content_cache:
                    index=call(d,"content-index-%05d"%i,"content",b"HSMC0001"+Q(1,len(content),0,0,0,0,0)+content,
                        64+16*U(adm,row+32),64,True)
                    identity=call(d,"content-identity-%05d"%i,"request",request_frame(content),192,2048,True,192)
                    require(index[:8]==b"HSMI0001" and U(index,16)==U(adm,row+32),"content index differs")
                    content_cache[content_key]=(index,identity)
                content_payloads.append(content_cache[content_key])
            admission_case=label;cache[key]=(adm,mapped_rows,content_payloads,admission_case)
        source_count,name_count,count=U(adm,48),U(adm,56),U(adm,64)
        expected=None
        if offset:
            first=call(d,"identity-for-continuation","request",request_frame(text),192,2048,True,192)
            expected=first[128:192]
        hsro=call(d,"request","request",request_frame(text,collection,offset,limit,position,expected),192,2048,True,192)
        query=None
        if position:
            query=call(d,"query","query",b"SMQIN001"+Q(1,count,source_count,name_count,
                position["line"],position["column"],0)+mapped_rows[32:],64+48*min(count,256),64)
            require(query[:8]==b"SMQOUT01" and U(query,8) in (0,2),"query semantic status differs")
        packet=bytearray(256+32*source_count)
        def append(raw):
            packet.extend(bytes((-len(packet))&7))
            at=len(packet);packet.extend(raw);return at,len(raw)
        hsro_at,hsro_size=append(hsro);adm_at,adm_size=append(adm);map_at,map_size=append(mapped_rows)
        query_at,query_size=append(query) if query is not None else (0,0)
        shared={}
        for i,payload in enumerate(content_payloads):
            if payload is None:continue
            if payload not in shared:
                ia,il=append(payload[0]);ha,hl=append(payload[1]);shared[payload]=(ia,il,ha,hl)
            packet[256+32*i:288+32*i]=Q(*shared[payload])
        packet[:256]=b"HSRP0001"+Q(1,len(packet),1,int(position is not None),
            position["line"] if position else 0,position["column"] if position else 0,0,
            hsro_at,hsro_size,adm_at,adm_size,map_at,map_size,query_at,query_size,
            256 if source_count else 0,source_count,*([0]*14))
        require(len(packet)<=64<<20,"stage-2 carrier profile exceeded")
        (d/"report-input.bin").write_bytes(packet)
        request={"op":"report","request":{"text":text.decode(),"expected_analysis_sha256":None if expected is None else expected.decode(),
            "collection":collection,"offset":offset,"limit":limit,"generated_position":position}}
        raw_request=json.dumps(request,ensure_ascii=False,separators=(",",":")).encode()+b"\n"
        (d/"original-request.jsonl").write_bytes(raw_request)
        child=subprocess.run([str(oracle)],input=raw_request,capture_output=True,timeout=30)
        (d/"original.stdout").write_bytes(child.stdout);(d/"original.stderr").write_bytes(child.stderr)
        require(child.returncode==0,("original Rust",label,child.returncode,child.stderr.decode(errors="replace")))
        observed=json.loads(child.stdout)
        code=0;reference=b""
        if observed["ok"]:
            raw=child.stdout.rstrip(b"\r\n");prefix=b'{"ok":true,"report":'
            require(raw.startswith(prefix) and raw.endswith(b"}"),"original envelope changed")
            reference=raw[len(prefix):-1]
            require(json.loads(reference)==observed["report"],"original byte slice differs")
            (d/"original-report.json").write_bytes(reference)
        else:
            errors={16:"source-map offset exceeds selected collection",
                17:"source-map query has more than 256 coincident mappings",
                18:"source-map response exceeds 1 MiB; reduce the selected page"}
            found=[c for c,e in errors.items() if observed["error"]==e]
            require(len(found)==1,("unexpected original refusal",label,observed));code=found[0]
        row={"label":label,"input":PIN(packet),"original_report":PIN(reference),
            "report_error_code":code,"original_request":PIN(raw_request),"original_stdout":PIN(child.stdout),
            "source_count":source_count,"name_count":name_count,"mapping_count":count,
            "native_indexed_case":admission_case,"component_calls":sum(x["directory"].split("/")[0]==label for x in native_calls)}
        reports.append(row);print(json.dumps(row,sort_keys=True),flush=True)
    for path,raw in captured.items():require(path.read_bytes()==raw,"terminal input drift: "+str(path))
    result={"schema":"hepta.runtime.source-map-report-indexed.native-input-fixtures.v1","status":"PASS",
        "images":{k:v[1] for k,v in images.items()},"observer":PIN(probe_raw),"oracle":oracle_evidence["binary"],
        "oracle_evidence":oracle_evidence,"original_report_calls":len(reports),"calibration_original_calls":1,
        "native_calls":native_calls,"fixtures":reports,"semantic_outputs_all_native":True,
        "mapping_rows_copied_from_native_smix":True,"kind":1,
        "host_carrier_production_runtime":False,"report_encoder_not_yet_qualified":True,
        "public_route_registered":False,"production_qualified":False,"whole_runtime_replaced":False,
        "old_stack_removal_qualified":False}
    (a.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"status":"PASS","native_component_calls":len(native_calls),"original_report_calls":len(reports),"calibration_original_calls":1}),flush=True)
if __name__=="__main__":main()
