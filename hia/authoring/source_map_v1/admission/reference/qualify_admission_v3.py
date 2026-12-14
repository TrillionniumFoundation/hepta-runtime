#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare original Rust admission with native HIA and official Hepta Core VM."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tomllib

HERE=Path(__file__).resolve().parent
NONE=(1<<64)-1
INVALID,SHORT,GROW=4294967295,4294967294,4294967248
POOL_BASE=1327744
PIN=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
Q=lambda *v:struct.pack("<"+"Q"*len(v),*v)
U=lambda raw,at:struct.unpack_from("<Q",raw,at)[0]
def require(ok,message):
    if not ok:raise ValueError(message)
def wire(raw,source_start=0,name_start=0,prior=0):
    if isinstance(raw,str):raw=raw.encode()
    return b"SMADIN01"+Q(1,len(raw),source_start,name_start,prior,0,0)+raw
def numeric_rows(rows):
    return b"".join(Q(*(NONE if v is None else v for v in row)) for row in rows)

def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"use python3 -I -B without optimization")
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("hepta","official-inputs","oracle-build-manifest","base-oracle-recipe","mappings-root","content-root","query-root","output"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--smoke",action="store_true")
    a=p.parse_args()
    sys.path.insert(0,str(HERE))
    from admission_vectors import fixtures
    from verify_admission_oracle import verify
    binary,pins,oracle_proof=verify(a.oracle_build_manifest,a.base_oracle_recipe)
    def read(path):
        path=path.resolve(strict=True);raw=path.read_bytes()
        if path in pins:require(pins[path]==raw,"input changed: "+str(path))
        pins[path]=raw
        return raw
    for name in ("qualify_admission.py","admission_vectors.py","verify_admission_oracle.py","application_probe.py",
                 "admission.pseudo","author_admission.py","build_admission.py"):
        read(HERE/name)
    manifest=json.loads(read(a.official_inputs))
    require(manifest["commit"]=="09b54a915d22d268cb8912600b91783923da9c87","official Hepta commit differs")
    hepta=a.hepta.resolve(strict=True)
    sys.path.insert(0,str(hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View
    sources={};images={};programs={};builds={}
    component_specs={
        "admission":(HERE/"generated-v3/source_map_admission_v1.hepta",HERE/"native-v3/source-map-admission.image.bin",HERE/"native-v3/BUILD.json"),
        "mappings":(a.mappings_root/"generated-v1/source_map_mappings_v1.hepta",a.mappings_root/"native-v1/source-map-mappings.image.bin",a.mappings_root/"native-v1/RESULT.json"),
        "content":(a.content_root/"generated-v1/source_map_content_v1.hepta",a.content_root/"native-v1/source-map-content.image.bin",a.content_root/"native-v1/BUILD.json"),
        "query":(a.query_root/"generated-v1/source_map_query_v1.hepta",a.query_root/"native-v1/source-map-query.image.bin",a.query_root/"native-v1/BUILD.json")}
    expected_images={"mappings":"d4a71029516d08371c2833ede5c3b3208c7f4b3b6b94116b9948c0d662989604",
                     "content":"899d917a929b5629fe82010cab0ca36d538416fcd5c6dd9a4334c22bac21c088",
                     "query":"4d390c43fea7df998db1060ce5e9998cf8d1a0e41ecf5f783bbf64ee26cf87c8"}
    for name,(source_path,image_path,build_path) in component_specs.items():
        raw=read(source_path);image=read(image_path)
        sources[name]=raw;images[name]=(image_path,image);programs[name]=assemble_program(raw)
        builds[name]=json.loads(read(build_path))
        if name in expected_images:require(PIN(image)["sha256"]==expected_images[name],"upstream image differs: "+name)
    build=builds["admission"]
    require(build["status"]=="PASS" and build["source"]==PIN(sources["admission"]) and build["image"]==PIN(images["admission"][1]),"admission build pins differ")
    require(build["compiler"]["sha256"]=="6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3","development compiler differs")
    composition=json.loads(read(HERE/"generated-v3/source_map_admission_v1_composition.json"))
    require(composition["pseudo"]==PIN(read(HERE/"admission.pseudo")) and composition["author"]==PIN(read(HERE/"author_admission.py")),"author inputs drift")
    for name,identity in {**composition["hepta_inputs"],**build["hepta_loaded_inputs"]}.items():
        require(name in manifest["files"] and identity==manifest["files"][name]["identity"]==PIN(read(hepta/name)),"author/build used an unofficial Hepta input: "+name)
    vm_inputs={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(hepta) and path.is_file():
                name=str(path.relative_to(hepta));identity=PIN(read(path))
                require(name in manifest["files"] and identity==manifest["files"][name]["identity"],"Core VM input is not official09: "+name)
                vm_inputs[name]=identity
    original_cargo=tomllib.loads(read(a.oracle_build_manifest.parent/"original/Cargo.toml").decode())
    adapter_cargo=tomllib.loads(read(a.oracle_build_manifest.parent/"project/Cargo.toml").decode())
    require(set(original_cargo["dependencies"]["serde_json"]["features"])>= {"float_roundtrip","raw_value"}
            and set(adapter_cargo["dependencies"]["serde_json"]["features"])>= {"float_roundtrip","raw_value"},"original numeric features differ")
    a.output.mkdir(parents=True,exist_ok=False)
    original=subprocess.Popen([str(binary)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    trace_path=a.output/"original-rust.jsonl.gz";trace=gzip.open(trace_path,"wb")
    observations=[];counts={"native_admission_calls":0,"native_downstream_calls":0,"vm_complete_buffer_comparisons":0,
                           "original_requests":0,"admitted_maps":0,"json_refusals":0,"semantic_error_matches":0,
                           "indexed_deferrals":0,"source_rows_compared":0,"name_rows_compared":0,"private_controls":0,
                           "pipeline_maps":0,"pipeline_content_calls":0,"pipeline_query_calls":0}
    json_diagnostics=[];native_stages=set();semantic_codes=set()
    def oracle(request):
        raw=json.dumps(request,ensure_ascii=False,separators=(",",":")).encode()+b"\n"
        original.stdin.write(raw);original.stdin.flush()
        response=original.stdout.readline()
        require(bool(response),"original Rust oracle closed stdout")
        n=counts["original_requests"];counts["original_requests"]+=1
        trace.write(json.dumps({"index":n,"request":raw.decode(),"response":response.decode()},ensure_ascii=False,separators=(",",":")).encode()+b"\n")
        return json.loads(response),n

    def execute(label,incoming,capacity,work_size,compare_vm=True,component="admission"):
        directory=a.output/label;directory.mkdir()
        (directory/"input.bin").write_bytes(incoming)
        selected_image,selected_bytes=images[component]
        request={"format":"flat-x86-64-application-v1","source":str(directory/"input.bin"),
                 "source_sha256":PIN(incoming)["sha256"],"image":str(selected_image),
                 "image_sha256":PIN(selected_bytes)["sha256"],"capacity":capacity,
                 "workspace_size":work_size,"output":str(directory/"output.bin"),"workspace":str(directory/"workspace.bin")}
        request_path=directory/"request.json";request_path.write_text(json.dumps(request,sort_keys=True)+"\n")
        completed=subprocess.run([sys.executable,"-I","-B",str(HERE/"application_probe.py"),str(request_path)],capture_output=True,timeout=30)
        (directory/"native.stdout").write_bytes(completed.stdout);(directory/"native.stderr").write_bytes(completed.stderr)
        require(completed.returncode==0 and not completed.stderr,label+": native observer failed: "+completed.stderr.decode(errors="replace"))
        receipt=json.loads(completed.stdout);output=(directory/"output.bin").read_bytes();workspace=(directory/"workspace.bin").read_bytes()
        require(receipt["status"]=="returned" and receipt["abi_status"]==0,label+": native ABI failed")
        require(receipt["source_unchanged"] and receipt["readonly_source"] and receipt["sealed_read_execute_image"]
                and receipt["inaccessible_buffer_boundary_pages"] and receipt["forbidden_compiler_modules_loaded"]==[],
                label+": observer ownership evidence differs")
        require(receipt["input_sha256"]==PIN(incoming)["sha256"] and receipt["artifact_sha256"]==PIN(selected_bytes)["sha256"]
                and receipt["output_sha256"]==PIN(output)["sha256"] and receipt["workspace_sha256"]==PIN(workspace)["sha256"]
                and receipt["runner_sha256"]==PIN(read(HERE/"application_probe.py"))["sha256"],label+": observer hashes differ")
        value=receipt["core_u32"]
        if compare_vm:
            program=programs[component];vm_output=bytearray([0xa5])*capacity;vm_work=bytearray([0x5a])*work_size
            owners=[_Owner(-1,bytearray(incoming)),_Owner(-2,vm_output),_Owner(-3,vm_work)]
            machine=_Machine(program,30000000,96<<20,None,128)
            expected=machine.invoke(program.as_dict()["functions"][0],[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])[0]
            require(owners[0].data==incoming and not machine.owners and not machine.chains
                    and machine.loans_started==machine.loans_ended,label+": Core VM ownership differs")
            require(value==expected and output==vm_output and workspace==vm_work,label+": native/Core VM complete buffers differ")
            counts["vm_complete_buffer_comparisons"]+=1
        counts["native_admission_calls" if component=="admission" else "native_downstream_calls"]+=1
        observation={"case":label,"component":component,"input":PIN(incoming),"output":PIN(output),"workspace":PIN(workspace),
                     "native_receipt":PIN(completed.stdout),"core_u32":value,"vm_complete_buffers_compared":compare_vm,
                     "capacity":capacity,"workspace_size":work_size,"native_elapsed_ns":receipt["native_elapsed_ns"]}
        observations.append(observation)
        return value,output,workspace,observation

    def text_at(output,pointer,size,pool_start,pool_end):
        if pointer==NONE:
            require(size==0,"null string has nonzero length")
            return None
        require(pool_start<=pointer<=pool_end and size<=pool_end-pointer,"string range leaves decoded pool")
        return output[pointer:pointer+size].decode("utf-8")

    def compare_success(reference,value,output):
        require(output[:8]==b"SMADOUT1" and output[8:48]==bytes(40),"admitted header differs")
        n,m=U(output,48),U(output,56);pool=U(output,96);size=U(output,104)
        require((n,m)==(len(reference["sources"]),len(reference["names"])),"declaration counts differ")
        require(U(output,80)==192 and U(output,88)==192+64*n and pool==192+64*n+24*m and value==pool+size,
                "declaration row/pool extents differ")
        require(U(output,64)==reference["content_declaration_count"] and U(output,72)==reference["new_indexed_lines"],
                "original content count/aggregate lines differ")
        require(U(output,160)==reference["source_start"] and U(output,168)==reference["name_start"]
                and U(output,176)==reference["ignore_origin"] and U(output,184)==reference["selected_ignore_count"],
                "prefix indexes or original ignore-list fallback differs")
        for at,key in [(112,"mappings"),(128,"file"),(144,"source_root")]:
            require(text_at(output,U(output,at),U(output,at+8),pool,value)==reference[key],"decoded text differs: "+key)
        for i,source in enumerate(reference["sources"]):
            at=192+64*i
            name=text_at(output,U(output,at),U(output,at+8),pool,value)
            content=text_at(output,U(output,at+16),U(output,at+24),pool,value)
            require(name==source["name"] and content==source["content"],"source name/content text differs")
            require(U(output,at+24)==(source["content_bytes"] or 0) and
                    U(output,at+32)==(source["content_lines"] or 0) and
                    U(output,at+40)==(source["content_utf16_units"] or 0) and
                    U(output,at+48)==int(source["ignored"]) and
                    U(output,at+56)==source["index"] and source["local_index"]==i,
                    "source declaration metrics or indexes differ")
            if content is not None:
                require(PIN(content.encode())["sha256"]==source["content_sha256"],"original content digest differs")
            require(source["root"]==reference["source_root"],"original root retention differs")
        for i,name in enumerate(reference["names"]):
            at=192+64*n+24*i
            require(text_at(output,U(output,at),U(output,at+8),pool,value)==name["value"]
                    and U(output,at+16)==name["index"] and name["local_index"]==i,
                    "name declaration text/index differs")
        counts["source_rows_compared"]+=n;counts["name_rows_compared"]+=m

    families={
        1:("EOF",),2:("expected value",),3:("key must be a string",),4:("expected ':'","expected \u0060:\u0060"),
        5:("expected ',' or '}'","expected \u0060,\u0060 or \u0060}\u0060"),
        6:("expected ',' or ']'","expected \u0060,\u0060 or \u0060]\u0060"),
        7:("trailing comma",),8:("trailing characters",),9:("expected ident",),
        10:("invalid number",),11:("control character",),12:("invalid escape","invalid unicode"),
        14:("unexpected end of hex escape",),15:("EOF",),16:("surrogate","unicode code point"),
        17:("invalid type",),18:("invalid value",),19:("duplicate field",),20:("missing field",),
        21:("invalid length",),23:("invalid type: floating point",),24:("number out of range",)}

    def admission_case(case):
        incoming=wire(case["text"],case["source_start"],case["name_start"],case["prior_indexed_lines"])
        reference,number=oracle({"op":"admission","text":case["text"],"source_start":case["source_start"],
                                 "name_start":case["name_start"],"prior_indexed_lines":case["prior_indexed_lines"]})
        raw_length=len(incoming)-64
        capacity=192+min(raw_length*24,16384*88)+raw_length+37 if reference["ok"] else 229
        work_size=POOL_BASE+raw_length*2+31 if raw_length<=8388608 else 31
        value,output,workspace,observation=execute(case["label"],incoming,capacity,work_size,case["vm"])
        require(value>=192 and output[:8]==b"SMADOUT1",case["label"]+": admission failed to publish a structured result")
        stage,code=U(output,8),U(output,16);native_stages.add(stage)
        if case.get("code") is not None:require(code==case["code"],case["label"]+": priority error code differs")
        if case.get("field") is not None:require(U(output,32)==case["field"],case["label"]+": priority field differs")
        if case.get("match") is not None:require(case["match"] in reference.get("error",""),case["label"]+": original fixture error differs")
        if reference["ok"]:
            require(stage==0,case["label"]+": original admitted but HIA refused "+str((stage,code)))
            compare_success(reference,value,output);counts["admitted_maps"]+=1
        else:
            require(value==192 and output[80:192]==bytes(112),case["label"]+": refusal released declaration rows")
            if reference["stage"]=="declaration":
                require(stage==2 and composition["semantic_errors"].get(str(code))==reference["error"],
                        case["label"]+": original semantic error differs: "+reference["error"]+" / "+str((stage,code)))
                counts["semantic_error_matches"]+=1;semantic_codes.add(code)
            elif reference["stage"]=="json":
                require(stage==1,case["label"]+": JSON/serde refusal priority differs")
                require(code in families and any(x in reference["serde_error"] for x in families[code]),
                        case["label"]+": JSON diagnostic family differs: "+reference["serde_error"]+" / "+str(code))
                counts["json_refusals"]+=1
                position=U(output,24);prefix=incoming[64:64+position]
                native_line=prefix.count(b"\n")+1
                native_column=len(prefix)-prefix.rfind(b"\n")-1 if b"\n" in prefix else len(prefix)
                require((native_line,native_column)==(reference["line"],reference["column"]),case["label"]+": original JSON diagnostic position differs")
                json_diagnostics.append({"case":case["label"],"native_code":code,"field":U(output,32),"item":U(output,40),
                    "native_byte_position":position,"native_line":native_line,"native_column":native_column,
                    "original_line":reference["line"],"original_column":reference["column"],
                    "position_equal":(native_line,native_column)==(reference["line"],reference["column"]),
                    "original_serde_error":reference["serde_error"],"original_category":reference["category"]})
            elif reference["stage"]=="indexed-deferred":
                require(stage==3 and code==22,case["label"]+": indexed boundary differs")
                counts["indexed_deferrals"]+=1
            else:raise ValueError("unexpected original oracle stage: "+repr(reference))
        require(output[value:]==bytes([0xa5])*(capacity-value),case["label"]+": output tail changed")
        if raw_length<=8388608:
            require(workspace[POOL_BASE+2*raw_length:]==bytes([0x5a])*31,case["label"]+": workspace tail changed")
        observation.update({"original_request":number,"original_ok":reference["ok"],"original_stage":reference["stage"],
                            "native_stage":stage,"native_code":code,"native_field":U(output,32),
                            "original_error":reference.get("error"),"mapping_phase_error":reference.get("mapping_phase_error")})
        return reference,output,observation

    try:
        cases=fixtures()
        if a.smoke:
            chosen={"minimal","source-null-empty","prefix-indexes","escapes","duplicate-file","unknown-object-key-surrogate",
                    "unknown-depth-129","syntax-missing-before-tail","version-number-10","version-number-24",
                    "version-number-34","version-number-35","version-number-36","ignore-primary-empty",
                    "content-prior-exact","content-prior-over","sequence-values","seeded-declarations-10"}
            cases=[case for case in cases if case["label"] in chosen]
        for i,case in enumerate(cases):
            admission_case(case)
            if i%25==24:print(json.dumps({"progress":counts,"last":case["label"]},sort_keys=True),flush=True)

        baseline=wire('{"version":3,"mappings":""}')
        base_need=POOL_BASE+2*(len(baseline)-64)
        controls=[
            ("short-input",b"",229,0,INVALID),
            ("input-63",baseline[:63],229,0,INVALID),
            ("bad-magic",b"BADMAGIC"+baseline[8:],229,base_need,INVALID),
            ("bad-version",baseline[:8]+Q(2)+baseline[16:],229,base_need,INVALID),
            ("bad-length",baseline[:16]+Q(0)+baseline[24:],229,base_need,INVALID),
            ("reserved-a",baseline[:48]+Q(1)+baseline[56:],229,base_need,INVALID),
            ("reserved-b",baseline[:56]+Q(1)+baseline[64:],229,base_need,INVALID),
            ("source-prefix-over",baseline[:24]+Q(16385)+baseline[32:],229,base_need,INVALID),
            ("name-prefix-over",baseline[:32]+Q(16385)+baseline[40:],229,base_need,INVALID),
            ("line-prefix-over",baseline[:40]+Q(1000001)+baseline[48:],229,base_need,INVALID),
            ("output-short",baseline,191,base_need,SHORT),
            ("output-empty",baseline,0,base_need,SHORT)]
        for i,raw in enumerate([b"\x80",b"\xc0\x80",b"\xe0\x80\x80",b"\xed\xa0\x80",
                                b"\xf0\x80\x80\x80",b"\xf4\x90\x80\x80",b"\xf5\x80\x80\x80",b"\xe2\x82"]):
            incoming=wire(b'{"version":3,"x":"'+raw+b'","mappings":""}')
            controls.append(("bad-utf8-"+str(i),incoming,229,POOL_BASE+2*(len(incoming)-64),INVALID))
        for label,incoming,capacity,work_size,expected in controls:
            value,output,workspace,obs=execute("private-"+label,incoming,capacity,work_size)
            require(value==expected and output==bytes([0xa5])*capacity and workspace==bytes([0x5a])*work_size,
                    label+": private refusal mutated data")
            obs["private_control"]=True;counts["private_controls"]+=1
        value,output,workspace,obs=execute("private-work-growth",baseline,229,base_need-1)
        require(value==GROW and output[:32]==b"HGRWS002"+Q(1,base_need,0)
                and output[32:]==bytes([0xa5])*(229-32) and workspace==bytes([0x5a])*(base_need-1),
                "workspace growth differs")
        obs["private_control"]=True;counts["private_controls"]+=1
        grow_case=dict(label="growth-baseline",text='{"version":3,"sources":["s"],"names":["n"],"mappings":"A"}',
                       source_start=0,name_start=0,prior_indexed_lines=0,vm=True)
        reference,full,_=admission_case(grow_case);needed=U(full,96)+U(full,104)
        incoming=wire(grow_case["text"]);work_size=POOL_BASE+2*(len(incoming)-64)+31
        value,output,workspace,obs=execute("private-output-growth",incoming,192,work_size)
        require(value==GROW and output[:32]==b"HGRWS002"+Q(2,needed,0)
                and output[32:]==bytes([0xa5])*160 and workspace[-31:]==bytes([0x5a])*31,
                "output growth differs")
        obs["private_control"]=True;counts["private_controls"]+=1

        maps=[
            {"version":3,"mappings":""},
            {"version":3,"sources":["s"],"names":["n"],"mappings":"AAAAA,CAAC;AACA","sourcesContent":["😀\r\nb\nc"],"sourceRoot":"../源码/"},
            {"version":3,"sources":["a","b"],"names":["a","b"],"mappings":"KAAAA,FAAAC,ACCA","sourcesContent":["x",None],"ignoreList":[1]},
            {"version":3,"mappings":"K,D,A;A","file":"x"},
            {"version":3,"sources":[None,""],"names":[""],"mappings":"ACAAA","sourcesContent":[None,""],"x_google_ignoreList":[1]},
            {"version":3,"sources":["x"],"names":[],"mappings":"AAAA;AACA;AACA","sourcesContent":["a\r\nb\u2028😀"]}]
        if a.smoke:maps=maps[:2]
        for index,data in enumerate(maps):
            raw=json.dumps(data,ensure_ascii=False,separators=(",",":"))
            case=dict(label="pipeline-admission-"+str(index),text=raw,source_start=0,name_start=0,prior_indexed_lines=0,vm=True)
            reference,admitted,admission_observation=admission_case(case)
            require(reference["ok"],"pipeline map did not admit")
            map_bytes=admitted[U(admitted,112):U(admitted,112)+U(admitted,120)]
            source_count,name_count=U(admitted,48),U(admitted,56)
            leaf,leaf_number=oracle({"op":"decode_leaf","map_text":raw})
            require(leaf["ok"],"pipeline original mapping was invalid")
            rows=leaf["sorted_rows"]
            incoming=b"SMAPIN01"+Q(1,2,source_count,name_count,0,0,0,0,0,len(map_bytes),0)+map_bytes
            value,mapped,workspace,obs=execute("pipeline-mappings-"+str(index),incoming,32+48*len(rows)+37,256+48*len(rows)+29,component="mappings")
            require(value==32+48*len(rows) and mapped[:24]==b"SMAPOUT1"+Q(0,len(rows))
                    and mapped[32:value]==numeric_rows(rows),"native admission-to-stable-mappings differs")
            require(mapped[value:]==bytes([0xa5])*37,"mapping output tail changed")
            obs.update({"original_request":leaf_number,"upstream_admission_case":case["label"],"rows_compared":len(rows)})
            payload=mapped[32:value]
            for j,position in enumerate([{"line":1,"column":0},{"line":1,"column":5},{"line":100,"column":9}]):
                report,number=oracle({"op":"report","request":{"text":raw,"expected_analysis_sha256":None,
                    "collection":"summary","offset":0,"limit":1,"generated_position":position}})
                require(report["ok"],"pipeline original report failed")
                query=report["report"]["query"];selected=[]
                for row in query["mappings"]:
                    g=row["generated"];origin=row["original"]
                    selected.append([g["line"]-1,g["column"]]+([None,None,None,None] if origin is None else
                        [origin["source_index"],origin["line"]-1,origin["column"],origin["name_index"]]))
                qinput=b"SMQIN001"+Q(1,len(rows),source_count,name_count,position["line"],position["column"],0)+payload
                qvalue,qout,qwork,qobs=execute("pipeline-query-"+str(index)+"-"+str(j),qinput,64+48*len(selected)+37,93,component="query")
                statuses={"no_recorded_mapping":0,"mapped":1,"explicitly_unmapped":2,"coincident_mappings":3}
                matched=query["matched_generated_position"]
                line,column=(matched["line"]-1,matched["column"]) if matched else (NONE,NONE)
                first=next((i for i,row in enumerate(rows) if row[:2]==[line,column]),NONE) if matched else NONE
                require(qvalue==64+48*len(selected) and qout[:64]==b"SMQOUT01"+Q(0,statuses[query["status"]],line,column,first,len(selected),0)
                        and qout[64:qvalue]==numeric_rows(selected) and qout[qvalue:]==bytes([0xa5])*37,
                        "native admission/mappings/query composition differs")
                qobs.update({"original_request":number,"upstream_mapping_case":obs["case"],"selected_rows":len(selected)})
                counts["pipeline_query_calls"]+=1
            for i,source in enumerate(reference["sources"]):
                if source["content"] is None:continue
                at=192+64*i;content=admitted[U(admitted,at+16):U(admitted,at+16)+U(admitted,at+24)]
                require(content==source["content"].encode(),"pipeline source content extraction differs")
                for j,position in enumerate([[0,0],[0,1],[1,0]]):
                    original_content,number=oracle({"op":"content","text":source["content"],"used":0,"positions":[position]})
                    require(original_content["ok"],"pipeline original content failed")
                    cin=b"HSMC0001"+Q(1,len(content),0,*position,1,0)+content
                    cv,co,cw,cobs=execute("pipeline-content-"+str(index)+"-"+str(i)+"-"+str(j),cin,
                        64+16*source["content_lines"]+37,93,component="content")
                    offset=original_content["offsets"][0]
                    require(cv==0 and co[:64]==b"HSMI0001"+Q(1,source["content_lines"],source["content_utf16_units"],
                        original_content["used_lines"],1,int(offset is not None),NONE if offset is None else offset),
                        "native admission/content composition differs")
                    require(co[64+16*source["content_lines"]:]==bytes([0xa5])*37,"content output tail changed")
                    cobs.update({"original_request":number,"upstream_admission_case":case["label"],"source_index":i})
                    counts["pipeline_content_calls"]+=1
            counts["pipeline_maps"]+=1

        original.stdin.close()
        require(original.wait(timeout=10)==0,"original oracle exited unsuccessfully")
        stderr=original.stderr.read();require(not stderr,"original oracle wrote stderr")
        trace.close()
        for path,raw in pins.items():require(path.read_bytes()==raw,"qualification input drift at completion: "+str(path))
        report={"schema":"hepta.runtime.source-map-admission.qualification.v1","status":"PASS",
                "counts":counts,"source":PIN(sources["admission"]),"image":PIN(images["admission"][1]),
                "native_build":PIN(read(HERE/"native-v3/BUILD.json")),
                "author_composition":PIN(read(HERE/"generated-v3/source_map_admission_v1_composition.json")),
                "official_hepta_commit":manifest["commit"],"official_hepta_inputs_manifest":PIN(read(a.official_inputs)),
                "official_vm_inputs":vm_inputs,"oracle":oracle_proof,
                "original_rust_trace":PIN(trace_path.read_bytes()),
                "observations":observations,"json_diagnostics":json_diagnostics,
                "json_diagnostic_family_matches":len(json_diagnostics),
                "json_diagnostic_positions_equal":sum(x["position_equal"] for x in json_diagnostics),
                "observed_stages":sorted(native_stages),"observed_semantic_error_codes":sorted(semantic_codes),
                "inputs":{str(path):PIN(raw) for path,raw in sorted(pins.items())},
                "observer_profile":{"source_bytes":16<<20,"output_bytes":32<<20,"workspace_bytes":32<<20,
                                    "address_bytes":256<<20,"cpu_seconds":10,"component_development_only":True},
                "observed_maximum_wire_bytes":max(x["input"]["bytes"] for x in observations),
                "observed_maximum_output_capacity":max(x["capacity"] for x in observations),
                "observed_maximum_workspace_bytes":max(x["workspace_size"] for x in observations),
                "serde_json_features_required":["float_roundtrip","raw_value"],
                "f64_infinity_rounding_boundary_decimal":str((1<<1024)-(1<<970)),
                "native_declaration_semantics":True,"semantic_error_texts_match_original":True,
                "unknown_extension_members_ignored_iteratively":True,"native_components_connected":True,
                "serde_textual_diagnostic_rendering_implemented":False,
                "serde_diagnostic_position_corpus_matches_required":True,
                "indexed_map_admission_implemented":False,"mappings_validation_owned_by_admission":False,
                "public_route_registered":False,"production_activated":False,"compiler_qualification_granted":False,
                "whole_runtime_replaced":False,"old_stack_removal_qualified":False}
        (a.output/"RESULT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
        print(json.dumps({"status":"PASS","result":str(a.output/"RESULT.json"),"counts":counts,
                          "json_positions_equal":report["json_diagnostic_positions_equal"],
                          "json_families":len(json_diagnostics),"stages":report["observed_stages"],
                          "semantic_errors":report["observed_semantic_error_codes"]},sort_keys=True),flush=True)
    except BaseException as error:
        (a.output/"FAILURE.json").write_text(json.dumps({"status":"FAIL","error":str(error),"counts":counts,
            "observations":observations,"json_diagnostics":json_diagnostics},sort_keys=True,indent=2)+"\n")
        raise
    finally:
        if not trace.closed:trace.close()
        if original.poll() is None:
            original.terminate()
            try:original.wait(timeout=5)
            except subprocess.TimeoutExpired:original.kill();original.wait()

if __name__=="__main__":main()
