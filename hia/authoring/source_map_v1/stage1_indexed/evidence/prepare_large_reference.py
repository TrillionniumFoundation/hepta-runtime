#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Prepare one >16 MiB HSIX reference using actual native HIA components."""
import sys,json,hashlib,struct,subprocess,importlib.util
from pathlib import Path
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
Q=lambda *x:struct.pack("<"+"Q"*len(x),*x)
U=lambda b,n:struct.unpack_from("<Q",b,n)[0]
def need(ok,message):
    if not ok:raise AssertionError(message)
def main():
    need(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"run -I -B")
    root=Path(__file__).resolve().parent;out=root/"fixture-v1";out.mkdir()
    captured={}
    def read(p):
        p=p.resolve(strict=True);b=p.read_bytes();need(p not in captured or captured[p]==b,"input drift");captured[p]=b;return b
    script_identity=PIN(read(Path(__file__).resolve()))
    observer=Path("/home/qq/hia-source-map-cf09-report-indexed/component_probe.py")
    need(PIN(read(observer))["sha256"]=="231e19c045c899d6b11de8f8a81ff4770dadaf9af09f7d3010265e8cbed2d835","observer pin")
    verifier=Path("/home/qq/hia-source-map-cf09-indexed/publication/verify_indexed_oracle.py")
    need(PIN(read(verifier))["sha256"]=="4b3f17d20688c0c7bc5d4a139f3d55a40cfd407eb88857a53c46578879f4ea44","oracle verifier")
    spec=importlib.util.spec_from_file_location("oracle_contract",verifier);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
    oracle,inputs,evidence=mod.verify(Path("/home/qq/hia-source-map-cf09-indexed/oracle-v2/build/BUILD.json"),
        Path("/home/qq/hia-source-map-cf09-oracle/publication"));captured.update(inputs)
    text=json.dumps({"version":3,"sections":[{"offset":{"line":0,"column":0},"map":{
        "version":3,"sources":["big.js"],"sourcesContent":["a"*(6<<20)],"names":[],"mappings":",".join(["A"]*200000)}}]},
        ensure_ascii=False,separators=(",",":")).encode()
    need(len(text)<=8<<20,"raw input quota")
    (out/"map.json").write_bytes(text)
    frame=b"HSRQ0001"+Q(1,1,len(text),0,0,256,0,0,0,0,0,0,0,0,0)+text
    original_request={"op":"report","request":{"text":text.decode(),"expected_analysis_sha256":None,
        "collection":"summary","offset":0,"limit":256,"generated_position":None}}
    original=(json.dumps(original_request,ensure_ascii=False,separators=(",",":"))+"\n").encode()
    (out/"original-request.jsonl").write_bytes(original)
    child=subprocess.run([str(oracle)],input=original,capture_output=True,timeout=120)
    (out/"original.stdout").write_bytes(child.stdout);(out/"original.stderr").write_bytes(child.stderr)
    envelope=child.stdout.rstrip(b"\r\n");prefix=b'{"ok":true,"report":'
    need(child.returncode==0 and envelope.startswith(prefix) and envelope.endswith(b"}"),"original report refusal")
    reference=envelope[len(prefix):-1];need(json.loads(child.stdout)["report"]==json.loads(reference),"original report byte slice")
    (out/"original-report.json").write_bytes(reference)
    images={
        "request":(Path("/home/qq/hia-source-map-cf09-request/native-v2/source-map-request.image.bin"),"849528ea757d0b161d6776c48ba10d8adb0bec571ad11ffcef58928c3da56c01"),
        "indexed":(Path("/home/qq/hia-source-map-cf09-indexed/native-v2/source-map-indexed.image.bin"),"a36af52afb92c3d07d10aabd3405dff4156d7b7f2663f76f37f3af94127fcab7")}
    calls=[]
    def native(name,source,capacity,workspace):
        image,sha=images[name];need(PIN(read(image))["sha256"]==sha,"image pin")
        d=out/name;d.mkdir();(d/"input.bin").write_bytes(source)
        request={"format":"flat-x86-64-application-v1","source":str(d/"input.bin"),"source_sha256":PIN(source)["sha256"],
            "image":str(image),"image_sha256":sha,"capacity":capacity,"workspace_size":workspace,
            "output":str(d/"output.bin"),"workspace":str(d/"workspace.bin")}
        (d/"request.json").write_text(json.dumps(request,sort_keys=True,indent=2)+"\n")
        child=subprocess.run([sys.executable,"-I","-B",str(observer),str(d/"request.json")],capture_output=True,timeout=60)
        (d/"stdout.log").write_bytes(child.stdout);(d/"stderr.log").write_bytes(child.stderr)
        need(child.returncode==0,("native observer",name,child.returncode,child.stderr.decode(errors="replace")))
        r=json.loads(child.stdout);output=(d/"output.bin").read_bytes();work=(d/"workspace.bin").read_bytes()
        need(r["artifact_sha256"]==sha and r["output_sha256"]==PIN(output)["sha256"] and r["workspace_sha256"]==PIN(work)["sha256"]
            and r["input_sha256"]==PIN(source)["sha256"] and r["source_unchanged"] and r["readonly_source"],"native identity")
        need(r["abi_status"]==0 and r["core_u32"]==r["result_u64"],"native return")
        calls.append({"component":name,"input":PIN(source),"output":PIN(output),"workspace":PIN(work),
            "receipt":PIN(child.stdout),"result":r["result_u64"],"native_elapsed_ns":r["native_elapsed_ns"]})
        return r["result_u64"],output
    code,hsro=native("request",frame,192,2048);need(code==0 and hsro[:8]==b"HSRO0001","request rejected")
    n=len(text);d=min(n,16384);m=min(n,200000)
    capacity=256+160*d+64*m+n+32768
    workspace=1327744+3*n+73728+160*d+128*m+32768
    code,full=native("indexed",b"SMIXIN01"+Q(1,n,0,0,0,0,0)+text,capacity,workspace)
    need(256<=code<=len(full) and full[:8]==b"SMIXOUT1" and U(full,8)==0,"indexed rejected")
    smix=full[:code]
    need([U(smix,k) for k in (48,56,64,72,80,88,160)]==[1,0,200000,1,1,1,1],"actual native counts")
    hsix=b"HSIX0001"+Q(1,448+len(smix),1,0,0,0,0,256,192,448,len(smix),*([0]*20))+hsro+smix
    need(16<<20<len(hsix)<=32<<20,"actual intermediate boundary")
    (out/"HSIX.bin").write_bytes(hsix)
    for path,b in captured.items():need(path.read_bytes()==b,"terminal input drift")
    result={"schema":"hepta.runtime.large-hsix-reference.v1","status":"PASS","observer":script_identity,"raw_json":PIN(text),"hsrq":PIN(frame),
        "hsro":PIN(hsro),"smix":PIN(smix),"hsix":PIN(hsix),"source_content_bytes":6<<20,"mappings":200000,
        "actual_native_counts":{"sources":1,"names":0,"mappings":200000,"sections":1,"leaf_maps":1,"embedded_lines":1},
        "original_request":PIN(original),"original_stdout":PIN(child.stdout),"original_report":PIN(reference),
        "oracle_evidence":evidence,"native_calls":calls,"original_rust_calls":1,"new_native_component_calls":2,
        "complete_native_smix_and_hsro_payloads":True,"host_semantic_rows_hashes_or_report":False,
        "host_diagnostic_hsix_framing":True,"owned_pipeline_not_executed_yet":True,
        "private_intermediate_exceeds_16_mib":True,"raw_json_within_8_mib":True,
        "public_route_registered":False,"production_qualified":False,"whole_runtime_replaced":False,"old_stack_removal_qualified":False}
    # The subprocess named child above is the original Rust process in this scope.
    (out/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("status","raw_json","hsrq","hsix","original_report","new_native_component_calls","original_rust_calls")}),flush=True)
if __name__=="__main__":main()
