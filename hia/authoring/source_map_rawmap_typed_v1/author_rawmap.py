#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source-only RawMap typed-admission author. Never invokes HIA native code."""
from __future__ import annotations
import argparse, hashlib, json, os, struct, sys, types
from pathlib import Path

BASE_SHA = "a78964aa97e7e8daf655014dc271d22c1fa9a4d863587ccb95fb001bc0bc5cc1"
SUPPORT_SHA = "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8"
PIN_COMMIT = "09b54a915d22d268cb8912600b91783923da9c87"
FIXED_END, STACK_BASE, KEY_BUFFER, SCHEMA_BASE = 10240, 256, 8448, 8512
FIELDS_BASE, NAMES_BASE = 8768, 9472
SCHEMAS = {
 100: [("version",5),("file",1001),("sourceRoot",1001),
       ("sources",1201),("names",1202),("mappings",1001),
       ("sourcesContent",1201),("ignoreList",1203),
       ("x_google_ignoreList",1203),("sections",1204)],
 101: [("offset",102),("map",1100),("url",1001)],
 102: [("line",5),("column",5)],
}
ROOTS = dict(get="f37",put="f38",read_word="f39",integer="f26",
             string_end="f27",string_copy="f28",literal="f30",
             ignored="f32",whitespace="f33")
def need(ok, message):
    if not ok: raise ValueError(message)
def pin(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def encoded(value):
    return (json.dumps(value,ensure_ascii=False,sort_keys=True,indent=2)+"\n").encode()
def layout_and_schema():
    memory=bytearray(FIXED_END)
    writes=[]
    def word(at,value):
        need(at%8==0 and 8512<=at and at+8<=9984, "schema write range")
        memory[at:at+8]=struct.pack("<Q",value);writes.append((at,value))
    fields,names=FIELDS_BASE,NAMES_BASE
    for typ,rows in SCHEMAS.items():
        at=SCHEMA_BASE+(typ-100)*64
        word(at,len(rows));word(at+8,3 if typ==102 else 1);word(at+16,fields)
        for name,child in rows:
            raw=name.encode("ascii")
            word(fields,names);word(fields+8,len(raw));word(fields+16,child)
            memory[names:names+len(raw)]=raw
            names+=len(raw)
            fields+=32
    need(fields==9248 and names<=9984, "schema extent")
    for at in range(NAMES_BASE,(names+7)&~7,8):
        writes.append((at,int.from_bytes(memory[at:at+8],"little")))
    regions=[("registers",0,256),("typed_stack",256,8448),
             ("decoded_key",8448,8512),("schemas",8512,8704),
             ("field_rows",8768,9248),("field_names",9472,9984)]
    need(all(a[2]<=b[1] for a,b in zip(regions,regions[1:])), "fixed regions overlap")
    need(all(any(lo<=at and at+8<=hi for _,lo,hi in regions[3:]) for at,_ in writes),
         "schema initializer outside declared regions")
    source="def schema_init(w:mutbuf) -> u64:\n"
    source+="".join(f"    put(w, {at}, {value})\n" for at,value in writes)
    source+="    return 0\n"
    proof=dict(fixed_regions=[dict(name=n,start=a,end=b) for n,a,b in regions],
        fixed_end=FIXED_END,typed_stack_physical_slots=128,
        maximum_admitted_typed_container_depth=127,
        serde_remaining_depth_initial=128,
        ignored_stack_start=FIXED_END,ignored_stack_bytes_formula="2*N",
        arena_base_formula="align8(10240+2*N)",
        node_bytes=64,node_region_formula="[A,A+64*M)",
        string_region_formula="[A+64*M,A+64*M+L)",
        workspace_required_formula="A+64*M+L",
        output_header_bytes=96,output_required_formula="96+64*M+L",
        input_json_max_bytes=8388608,
        valid_input_bounds=dict(nodes="M<=N",decoded_string_bytes="L<=N"),
        initializer_word_writes=writes,field_name_bytes_used=names-NAMES_BASE,
        proof="Fixed regions are disjoint. Ignored lexical depth consumes input bytes, so 2*N bounds two bytes/frame. Pass 0 touches no arena. Pass 1 follows exact measured M,L after capacity checks. Existing string-copy is called only after typed string validation and measured capacity. All dynamic arithmetic fits u64 under N<=8MiB.",
        tested=False)
    return source,proof
def main():
    need(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,
         "Use isolated python -I -B without optimization")
    need(not any(k.startswith("HEPTA_HIA_") for k in os.environ),
         "Native/helper selection is outside this source-only author")
    p=argparse.ArgumentParser()
    p.add_argument("--hepta",type=Path,required=True)
    p.add_argument("--typed-core",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    here=Path(__file__).resolve().parent
    pins=json.loads((here/"AUTHOR_INPUTS.json").read_bytes())
    need(pins["hepta_commit"]==PIN_COMMIT,"Hepta commit pin")
    hepta=a.hepta.resolve(strict=True)
    captures={name:(hepta/name).read_bytes() for name in pins["hepta_files"]}
    for name,raw in captures.items():
        need(pin(raw)==pins["hepta_files"][name],"Hepta source differs: "+name)
    need(captures["hepta/hia_default_native_pin.py"].endswith(b"RELEASE_PIN = None\n"),
         "Portable source profile required")
    baseline=a.typed_core.read_bytes()
    need(pin(baseline)["sha256"]==BASE_SHA,"typed core input identity")
    raw_support=(here/"author_support.py").read_bytes()
    need(pin(raw_support)["sha256"]==SUPPORT_SHA,"support identity")
    support=types.ModuleType("rawmap_pinned_source_support")
    exec(compile(raw_support,str(here/"author_support.py"),"exec"),support.__dict__)
    schema_source,layout=layout_and_schema()
    pseudo=(here/"rawmap.pseudo").read_text()
    combined=pseudo+"\n"+schema_source
    constants=dict(REQUEST_MAGIC=int.from_bytes(b"HSMRJ001","little"),
        RESULT_MAGIC=int.from_bytes(b"HSMRA001","little"),
        NONE=2**64-1,ERROR=2**32-1,LOW_ERROR=2**32-4,
        ALIGN_MASK=2**64-8,FIXED_END=FIXED_END,
        STACK_BASE=STACK_BASE,KEY_BUFFER=KEY_BUFFER,SCHEMA_BASE=SCHEMA_BASE)
    api=support.tools(hepta)
    raw,names,proof=support.compile_new(api,baseline,ROOTS,combined,constants,
                                      "runtime_source_map_rawmap_typed_v1")
    proof.update(schema="hepta.runtime.source-map-rawmap-typed.author.v1",
        hepta_commit=PIN_COMMIT,author=pin(Path(__file__).read_bytes()),
        pseudo=pin(pseudo.encode()),schema_pseudo=pin(schema_source.encode()),
        author_support=pin(raw_support),function_names=names,
        layout=layout,closed_schema={str(k):v for k,v in SCHEMAS.items()},
        native_executed=False,vm_executed=False,public_route_registered=False,
        whole_runtime_qualified=False,typed_error_text_equivalent=False)
    for name,original in captures.items():
        need((hepta/name).read_bytes()==original,"Hepta input changed: "+name)
    need(a.typed_core.read_bytes()==baseline,"baseline changed")
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/"rawmap_typed.hepta").write_bytes(raw)
    (a.output/"rawmap_typed_composition.json").write_bytes(encoded(proof))
    (a.output/"schema.pseudo").write_text(schema_source)
    (a.output/"LAYOUT.json").write_bytes(encoded(layout))
    print(json.dumps(dict(status="SOURCE_AUTHORED",source=pin(raw),
        functions=proof["functions"],blocks=proof["blocks"],operations=proof["operations"],
        imported_functions=len(proof["imports_inverse_ast_exact"]),native_executed=False)))
if __name__=="__main__":main()
