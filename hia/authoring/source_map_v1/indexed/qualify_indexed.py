#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Differential qualification of native HIA indexed decoding against unchanged original Rust."""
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
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
Q=lambda *v:struct.pack("<"+"Q"*len(v),*v)
U=lambda b,p:struct.unpack_from("<Q",b,p)[0]
def require(ok,message):
    if not ok:raise ValueError(message)
def wire(text):
    raw=text.encode() if isinstance(text,str) else text
    return b"SMIXIN01"+Q(1,len(raw),0,0,0,0,0)+raw
def work_size(n):
    return 1327744+3*n+73728+min(n,16384)*160+min(n,200000)*128+32768
def output_size(n):
    return 256+min(n,16384)*160+min(n,200000)*64+n+32768

def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"use python3 -I -B without optimization")
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("hepta","official-inputs","oracle-build-manifest","base-oracle-recipe","output"):
        p.add_argument("--"+key,type=Path,required=True)
    p.add_argument("--version",default="v1")
    p.add_argument("--smoke",action="store_true")
    p.add_argument("--native-only-diagnostic",action="store_true")
    a=p.parse_args()
    sys.path.insert(0,str(HERE))
    from indexed_vectors import fixtures
    from regular_vectors import fixtures as regular_fixtures
    from verify_indexed_oracle import verify
    binary,pins,oracle_proof=verify(a.oracle_build_manifest,a.base_oracle_recipe)
    def read(path):
        path=path.resolve(strict=True);raw=path.read_bytes()
        if path in pins:require(pins[path]==raw,"input changed: "+str(path))
        pins[path]=raw;return raw
    for name in ("indexed.pseudo","author_indexed.py","build_indexed.py","qualify_indexed.py",
                 "indexed_vectors.py","regular_vectors.py","verify_indexed_oracle.py","application_probe.py"):
        read(HERE/name)
    manifest=json.loads(read(a.official_inputs))
    require(manifest["commit"]=="09b54a915d22d268cb8912600b91783923da9c87","official Hepta commit differs")
    hepta=a.hepta.resolve(strict=True)
    sys.path.insert(0,str(hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View
    source_path=HERE/("generated-"+a.version)/"source_map_indexed_v1.hepta"
    image_path=HERE/("native-"+a.version)/"source-map-indexed.image.bin"
    source=read(source_path);image=read(image_path)
    program=assemble_program(source)
    build=json.loads(read(HERE/("native-"+a.version)/"BUILD.json"))
    composition=json.loads(read(HERE/("generated-"+a.version)/"source_map_indexed_v1_composition.json"))
    require(build["status"]=="PASS" and build["source"]==PIN(source) and build["image"]==PIN(image),"native build identity differs")
    require(build["compiler"]["sha256"]=="6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3","development B3 differs")
    require(composition["pseudo"]==PIN(read(HERE/"indexed.pseudo")) and composition["author"]==PIN(read(HERE/"author_indexed.py")),"authored inputs drift")
    for name,identity in {**composition["hepta_inputs"],**build["hepta_loaded_inputs"]}.items():
        require(name in manifest["files"] and identity==manifest["files"][name]["identity"]==PIN(read(hepta/name)),"nonofficial author/build dependency "+name)
    vm_inputs={}
    for module in tuple(sys.modules.values()):
        name=getattr(module,"__file__",None)
        if name:
            path=Path(name).resolve()
            if path.is_relative_to(hepta) and path.is_file():
                relative=str(path.relative_to(hepta));identity=PIN(read(path))
                require(relative in manifest["files"] and identity==manifest["files"][relative]["identity"],"unofficial VM module "+relative)
                vm_inputs[relative]=identity
    for path in (a.oracle_build_manifest.parent/"original/Cargo.toml",a.oracle_build_manifest.parent/"project/Cargo.toml"):
        require(set(tomllib.loads(read(path).decode())["dependencies"]["serde_json"]["features"])>={"float_roundtrip","raw_value"},"original numeric features differ")
    a.output.mkdir(parents=True,exist_ok=False)
    original=subprocess.Popen([str(binary)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    trace=gzip.open(a.output/"original-rust.jsonl.gz","wb")
    counts={"native_calls":0,"vm_complete_buffers":0,"original_requests":0,"successful_maps":0,"json_refusals":0,
            "domain_refusals":0,"tree_maps_compared":0,"tree_sections_compared":0,"sources_compared":0,
            "names_compared":0,"mappings_compared":0,"private_controls":0}
    observations=[];diagnostics=[];codes=set();large=[]
    def oracle(request):
        raw=json.dumps(request,ensure_ascii=False,separators=(",",":")).encode()+b"\n"
        original.stdin.write(raw);original.stdin.flush()
        response=original.stdout.readline();require(bool(response),"original Rust oracle closed stdout")
        number=counts["original_requests"];counts["original_requests"]+=1
        trace.write(json.dumps({"index":number,"request":raw.decode(),"response":response.decode()},ensure_ascii=False,separators=(",",":")).encode()+b"\n")
        return json.loads(response),number
    def execute(label,incoming,capacity,workspace_size,vm):
        d=a.output/label;d.mkdir()
        (d/"input.bin").write_bytes(incoming)
        request={"format":"flat-x86-64-application-v1","source":str(d/"input.bin"),"source_sha256":PIN(incoming)["sha256"],
                 "image":str(image_path),"image_sha256":PIN(image)["sha256"],"capacity":capacity,"workspace_size":workspace_size,
                 "output":str(d/"output.bin"),"workspace":str(d/"workspace.bin")}
        (d/"request.json").write_text(json.dumps(request,sort_keys=True)+"\n")
        completed=subprocess.run([sys.executable,"-I","-B",str(HERE/"application_probe.py"),str(d/"request.json")],capture_output=True,timeout=40)
        (d/"native.stdout").write_bytes(completed.stdout);(d/"native.stderr").write_bytes(completed.stderr)
        require(completed.returncode==0 and not completed.stderr,label+": native observer failed "+completed.stderr.decode(errors="replace"))
        receipt=json.loads(completed.stdout)
        output=(d/"output.bin").read_bytes();workspace=(d/"workspace.bin").read_bytes()
        require(receipt["status"]=="returned" and receipt["abi_status"]==0 and receipt["source_unchanged"]
                and receipt["readonly_source"] and receipt["sealed_read_execute_image"]
                and receipt["inaccessible_buffer_boundary_pages"] and receipt["forbidden_compiler_modules_loaded"]==[],label+": native ownership receipt differs")
        require(receipt["input_sha256"]==PIN(incoming)["sha256"] and receipt["artifact_sha256"]==PIN(image)["sha256"]
                and receipt["output_sha256"]==PIN(output)["sha256"] and receipt["workspace_sha256"]==PIN(workspace)["sha256"]
                and receipt["runner_sha256"]==PIN(read(HERE/"application_probe.py"))["sha256"],label+": receipt bytes differ")
        require(receipt["profile"]["maximum_output_bytes"]==32<<20 and receipt["profile"]["maximum_workspace_bytes"]==64<<20
                and receipt["profile"]["address_bytes"]==384<<20,label+": observer profile differs")
        value=receipt["core_u32"]
        if vm and not a.native_only_diagnostic:
            vm_output=bytearray([0xa5])*capacity;vm_work=bytearray([0x5a])*workspace_size
            owners=[_Owner(-1,bytearray(incoming)),_Owner(-2,vm_output),_Owner(-3,vm_work)]
            machine=_Machine(program,60000000,160<<20,None,128)
            expected=machine.invoke(program.as_dict()["functions"][0],[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])[0]
            require(owners[0].data==incoming and not machine.owners and not machine.chains and machine.loans_started==machine.loans_ended,label+": VM ownership differs")
            require(value==expected and output==vm_output and workspace==vm_work,label+": native/VM complete buffers differ")
            counts["vm_complete_buffers"]+=1
        counts["native_calls"]+=1
        observation={"case":label,"input":PIN(incoming),"output":PIN(output),"workspace":PIN(workspace),"native_receipt":PIN(completed.stdout),
            "core_u32":value,"capacity":capacity,"workspace_size":workspace_size,"native_elapsed_ns":receipt["native_elapsed_ns"],
            "vm_complete_buffers_compared":vm and not a.native_only_diagnostic}
        observations.append(observation)
        return value,output,workspace,observation
    def text_at(output,ptr,size,pool,end):
        if ptr==NONE:
            require(size==0,"absent string length is nonzero");return None
        require(pool<=ptr<=end and size<=end-ptr,"string range leaves native pool")
        return output[ptr:ptr+size].decode("utf-8")
    def compare_tree(reference,workspace,incoming,label):
        tree=reference.get("tree")
        if tree is None:return
        n=len(incoming)-64;meta=1327744+2*n
        require(U(workspace,meta)==tree["map_count"] and U(workspace,meta+8)==tree["section_count"],label+": complete typed tree counts differ")
        for row in tree["maps"]:
            at=meta+512+row["id"]*128
            start,length=U(workspace,at),U(workspace,at+8)
            require(64<=start<len(incoming) and 2<=length<=len(incoming)-start and
                    incoming[start] in (91,123) and incoming[start+length-1] in (93,125),label+": retained map span invalid")
            parent=row["parent_section"]
            if parent is None or parent>=256:parent=NONE
            require([U(workspace,at+i) for i in (16,24,32,40,48,64,72,80)]==
                [row["version"],row["present_mask"],row["sections"],
                 NONE if row["first_section"] is None else row["first_section"],
                 NONE if row["last_section"] is None else row["last_section"],
                 row["file_bytes"],row["root_bytes"],parent],label+": retained map metadata differs")
            require((U(workspace,at+56)!=NONE)==row["file_present"],label+": retained file presence differs")
        for row in tree["sections"]:
            at=meta+33408+row["id"]*96
            require([U(workspace,at+i) for i in (0,8,16,24,32,40,48,64,72)]==
                [row["line"],row["column"],NONE if row["child_map"] is None else row["child_map"],int(row["url_present"]),
                 NONE if row["next_section"] is None else row["next_section"],
                 row["parent_map"],row["local_index"],row["url_bytes"],1],label+": retained section metadata differs")
        counts["tree_maps_compared"]+=len(tree["maps"]);counts["tree_sections_compared"]+=len(tree["sections"])
    def compare_success(reference,value,output,label):
        require(output[:8]==b"SMIXOUT1" and output[8:48]==bytes(40) and output[168:256]==bytes(88),label+": success header differs")
        expected=reference["counts"]
        keys=("sources","names","mappings","sections","leaf_maps","embedded_lines")
        values=[U(output,48+8*i) for i in range(6)]
        require(values==[expected[k] for k in keys],label+": aggregate counts differ")
        sources,names,mappings=values[:3]
        names_at=256+sources*112;mappings_at=names_at+names*48;sections_at=mappings_at+mappings*48;pool=sections_at+mappings*16
        require([U(output,96+i*8) for i in range(5)]==[256,names_at,mappings_at,sections_at,pool]
                and value==pool+U(output,136),label+": flattened extents differ")
        require(U(output,160)==int(reference["indexed"]) and
                text_at(output,U(output,144),U(output,152),pool,value)==reference["file"],label+": root metadata differs")
        for i,row in enumerate(reference["sources"]):
            at=256+i*112
            source=text_at(output,U(output,at),U(output,at+8),pool,value)
            content=text_at(output,U(output,at+16),U(output,at+24),pool,value)
            root=text_at(output,U(output,at+64),U(output,at+72),pool,value)
            section=text_at(output,U(output,at+88),U(output,at+96),pool,value)
            require((source,content,root,section)==(row["name"],row["content"],row["root"],row["section_pointer"]),label+": source strings differ")
            require([U(output,at+x) for x in (24,32,40,48,56,80,104)]==
                    [row["content_bytes"] or 0,row["content_lines"] or 0,row["content_utf16_units"] or 0,int(row["ignored"]),row["index"],row["local_index"],0],
                    label+": source metric/index differs")
            if content is not None:require(PIN(content.encode())["sha256"]==row["content_sha256"],label+": original content hash differs")
        for i,row in enumerate(reference["names"]):
            at=names_at+i*48
            require(text_at(output,U(output,at),U(output,at+8),pool,value)==row["value"] and
                    text_at(output,U(output,at+32),U(output,at+40),pool,value)==row["section_pointer"] and
                    U(output,at+16)==row["index"] and U(output,at+24)==row["local_index"],label+": name value/index/section differs")
        numeric=b"".join(Q(*(NONE if x is None else x for x in row)) for row in reference["sorted_rows"])
        require(output[mappings_at:sections_at]==numeric,label+": complete stable sorted mappings differ")
        for i,section in enumerate(reference["sorted_sections"]):
            at=sections_at+i*16
            require(text_at(output,U(output,at),U(output,at+8),pool,value)==section,label+": sorted section companion differs")
        require(sum(row[2] is None for row in reference["sorted_rows"])==expected["explicitly_unmapped"],label+": unmapped count differs")
        counts["sources_compared"]+=sources;counts["names_compared"]+=names;counts["mappings_compared"]+=mappings

    errors={
        64:"source-map version must be 3",65:"source-map declaration exceeds 16 KiB",
        66:"source-map declarations exceed 16384 rows",67:"source-map ignoreList index is outside sources",
        68:"source-map embedded content exceeds 1000000 indexed lines",69:"regular source map requires a mappings string",
        70:"source map exceeds 8 MiB",71:"source-map indexed nesting exceeds eight levels",
        72:"indexed source map cannot mix regular-map fields with sections",73:"source map exceeds 256 sections",
        74:"external source-map section URLs are not followed",75:"indexed section requires an embedded map",
        76:"source-map section line overflow",77:"source-map section line cannot be represented one-based",
        78:"source-map section column overflow",79:"source-map sections are unordered or their recorded mappings overlap",
        129:"invalid source-map Base64 VLQ character",130:"unterminated source-map VLQ",
        131:"source-map VLQ exceeds 32 bits",132:"source-map VLQ exceeds seven encoded digits",
        133:"source-map segment has more than five fields",134:"source-map segment must contain one, four or five fields",
        135:"source-map generated column is negative or exceeds the bounded coordinate range",
        136:"source-map section line overflow",137:"source-map section line cannot be represented one-based",
        138:"source-map section column overflow",139:"source-map source index is negative or exceeds the bounded coordinate range",
        140:"source-map original line is negative or exceeds the bounded coordinate range",
        141:"source-map original column is negative or exceeds the bounded coordinate range",
        142:"source-map source index is outside sources",143:"source-map name index is negative or exceeds the bounded coordinate range",
        144:"source-map name index is outside names",145:"source-map mappings exceed 200000 segments",
        146:"source-map mappings exceed 1000000 generated lines",
    }
    families={
        1:("EOF",),2:("expected value",),3:("key must be a string",),4:("expected ':'","expected `:`"),
        5:("expected ',' or '}'","expected `,` or `}`"),6:("expected ',' or ']'","expected `,` or `]`"),
        7:("trailing comma",),8:("trailing characters",),9:("expected ident",),10:("invalid number",),
        11:("control character",),12:("invalid escape","invalid unicode"),14:("unexpected end of hex escape",),
        15:("EOF",),16:("surrogate","unicode code point"),17:("invalid type",),18:("invalid value",),
        19:("duplicate field",),20:("missing field",),21:("invalid length",),23:("invalid type: floating point",),
        24:("number out of range",),25:("recursion limit exceeded",),
    }
    cases=fixtures()
    if a.smoke:
        cases=cases[:6]+[c for c in cases if c["label"] in (
            "all-struct-sequences","section-known-surrogate","section-ignored-surrogate","duplicate-section-map",
            "indexed-depth-8","indexed-depth-9","indexed-depth-43","typed-depth-leaf-array",
            "nonoverlap-maximum-not-last","nested-column-reset","empty-children-retain-max","vlq-error-1")]
    else:
        for c in regular_fixtures():
            if c["source_start"]==0 and c["name_start"]==0 and c["prior_indexed_lines"]==0:
                cases.append({"label":"regular-"+c["label"],"text":c["text"],"vm":c["vm"],
                              "code":None if c["code"]==22 else c["code"],"match":c["match"]})
    labels=[c["label"] for c in cases]
    require(len(labels)==len(set(labels)),"duplicate fixture label")
    log=(a.output/"observations.jsonl").open("w")
    for case in cases:
        label=case["label"];incoming=wire(case["text"]);n=len(incoming)-64
        reference,number=oracle({"op":"indexed","text":case["text"]})
        capacity=(output_size(n) if reference["ok"] else 256)+31
        workspace_size=(work_size(n) if n<=8388608 else 0)+31
        vm=case["vm"] and n<=10000
        value,output,workspace,observation=execute(label,incoming,capacity,workspace_size,vm)
        require(256<=value<=capacity and output[:8]==b"SMIXOUT1",label+": structured result absent")
        stage,code=U(output,8),U(output,16)
        if case.get("code") is not None:require(code==case["code"],label+": expected priority code differs "+str((code,case["code"],reference.get("error"))))
        if case.get("match") is not None:require(case["match"] in reference.get("error",""),label+": original fixture error differs")
        compare_tree(reference,workspace,incoming,label)
        if reference["ok"]:
            require(stage==0,label+": original success/native refusal "+str((stage,code)))
            compare_success(reference,value,output,label);counts["successful_maps"]+=1
        else:
            require(value==256 and output[80:256]==bytes(176),label+": refusal published partial result")
            if reference["stage"]=="json":
                require(stage==1 and code in families and any(x in reference["serde_error"] for x in families[code]),
                        label+": JSON diagnostic family differs "+str((stage,code,reference["serde_error"])))
                position=U(output,24);prefix=incoming[64:64+position]
                line=prefix.count(b"\n")+1
                column=len(prefix)-prefix.rfind(b"\n")-1 if b"\n" in prefix else len(prefix)
                require((line,column)==(reference["line"],reference["column"]),
                        label+": JSON diagnostic position differs "+str((position,line,column,reference["line"],reference["column"],reference["serde_error"])))
                diagnostics.append({"case":label,"code":code,"position":position,"line":line,"column":column,
                    "original_serde_error":reference["serde_error"],"original_category":reference["category"],
                    "diagnostic_family_equal":True,"source_position_equal":True})
                counts["json_refusals"]+=1
            else:
                require(reference["stage"]=="domain" and stage==2 and errors.get(code)==reference["error"],
                        label+": original/native domain refusal differs "+str((stage,code,reference.get("error"))))
                codes.add(code);counts["domain_refusals"]+=1
        require(output[value:]==bytes([0xa5])*(capacity-value),label+": output tail changed")
        used=work_size(n) if n<=8388608 else 0
        require(workspace[used:]==bytes([0x5a])*31,label+": workspace tail changed")
        observation.update({"original_request":number,"original_ok":reference["ok"],"original_stage":reference["stage"],
            "native_stage":stage,"native_code":code,"original_error":reference.get("error")})
        if not vm:large.append({"case":label,"input_bytes":n,"workspace_bytes":workspace_size,"reason":"explicit large/deep case; original Rust and native only"})
        log.write(json.dumps(observation,sort_keys=True)+"\n");log.flush()
        if counts["native_calls"]%25==0:print(json.dumps({"progress":counts,"last_case":label},sort_keys=True),flush=True)
    base=wire('{"version":3,"mappings":""}')
    n=len(base)-64;needed=work_size(n)
    controls=[]
    def change(data,at,value):return data[:at]+Q(value)+data[at+8:]
    controls.extend([
        ("empty-source",b"",256,0,INVALID),("short-header",base[:63],256,0,INVALID),
        ("wrong-magic",b"WRONGMAG"+base[8:],256,0,INVALID),
        ("wrong-version",change(base,8,2),256,0,INVALID),
        ("wrong-length",change(base,16,n+1),256,0,INVALID),
    ])
    for at in range(24,64,8):controls.append(("reserved-"+str(at),change(base,at,1),256,0,INVALID))
    for i,bad in enumerate((b"\xff",b"\xc0\x80",b"\xed\xa0\x80",b"\xf4\x90\x80\x80")):
        incoming=wire(bad);controls.append(("utf8-"+str(i),incoming,256,work_size(len(bad)),INVALID))
    for capacity in (0,1,31,255):
        controls.append(("short-output-"+str(capacity),base,capacity,0,SHORT))
    controls.extend([("workspace-empty",base,256,0,GROW),("workspace-short",base,256,needed-1,GROW)])
    for label,incoming,capacity,ws,expected in controls:
        value,output,workspace,observation=execute("private-"+label,incoming,capacity,ws,True)
        require(value==expected,label+": private status differs")
        if expected==GROW:
            require(output[:8]==b"HGRWS002" and [U(output,x) for x in (8,16,24)]==[1,needed,0]
                    and output[32:]==bytes([0xa5])*(capacity-32),label+": growth descriptor differs")
        else:require(output==bytes([0xa5])*capacity,label+": invalid input changed output")
        require(workspace==bytes([0x5a])*ws,label+": private refusal changed workspace")
        counts["private_controls"]+=1
    rich=next(c for c in cases if c["label"]=="indexed-rich");incoming=wire(rich["text"]);n=len(incoming)-64
    value,output,workspace,observation=execute("private-output-grow",incoming,256,work_size(n)+31,True)
    require(value==GROW and output[:8]==b"HGRWS002" and U(output,8)==2 and U(output,24)==0
            and output[32:]==bytes([0xa5])*224,"output growth differs")
    exact=U(output,16);counts["private_controls"]+=1
    reference,number=oracle({"op":"indexed","text":rich["text"]})
    value,output,workspace,observation=execute("private-output-exact",incoming,exact,work_size(n),True)
    require(value==exact,"exact output capacity differs");compare_success(reference,value,output,"private-output-exact")
    counts["private_controls"]+=1
    log.close();trace.close()
    original.stdin.close();original.wait(timeout=30)
    stderr=original.stderr.read()
    (a.output/"original.stderr").write_bytes(stderr)
    require(original.returncode==0 and not stderr,"original oracle did not exit cleanly")
    for path,raw in pins.items():require(path.read_bytes()==raw,"gate input changed: "+str(path))
    report={"schema":"hepta.runtime.source-map-indexed.qualification.v1",
        "status":"DIAGNOSTIC_PASS" if a.native_only_diagnostic else "PASS","smoke":a.smoke,
        "counts":counts,"fixtures":len(cases),"observations":observations,"json_diagnostics":diagnostics,
        "domain_error_codes":sorted(codes),"semantic_errors":errors,"large_cases_without_vm":large,
        "source":PIN(source),"image":PIN(image),"build":build,"composition":composition,"oracle":oracle_proof,
        "official_hepta_commit":manifest["commit"],"official_hepta_inputs":vm_inputs,
        "inputs":{str(path):PIN(raw) for path,raw in sorted(pins.items(),key=lambda item:str(item[0]))},
        "original_trace":PIN((a.output/"original-rust.jsonl.gz").read_bytes()),"original_stderr":PIN(stderr),
        "complete_original_jsonl_retained":True,"native_input_output_workspace_retained":True,
        "full_serde_diagnostic_text_implemented":False,"public_route_registered":False,"production_activated":False,
        "whole_runtime_replaced":False,"old_stack_removal_qualified":False,
        "observer_profile":{"maximum_output_bytes":32<<20,"maximum_workspace_bytes":64<<20,"address_bytes":384<<20,"cpu_seconds":10},
    }
    (a.output/"RESULT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"status":report["status"],"fixtures":len(cases),"counts":counts,"report":str(a.output/"RESULT.json")},sort_keys=True),flush=True)

if __name__=="__main__":
    main()
