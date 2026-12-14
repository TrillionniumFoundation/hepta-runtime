#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Independent portable VM qualification. No HIA native compiler/loader/execution."""
from __future__ import annotations
import argparse,hashlib,json,os,struct,sys,time,types
from pathlib import Path
NONE=(1<<64)-1
SOURCE_SHA="7f5f7947f5180f3783171d5575318f6530ff80ec48520145fc77f3f1eab29aa2"
SCHEMAS={
100:[("version",5),("file",1001),("sourceRoot",1001),("sources",1201),("names",1202),
     ("mappings",1001),("sourcesContent",1201),("ignoreList",1203),("x_google_ignoreList",1203),("sections",1204)],
101:[("offset",102),("map",1100),("url",1001)],
102:[("line",5),("column",5)]}
VECTOR_CHILD={201:1001,202:1,203:3,204:101}
class Pairs(list): pass
class IntToken(str): pass
class FloatToken(str): pass
def need(ok,message):
    if not ok: raise AssertionError(message)
def pin(raw): return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def dump(value): return (json.dumps(value,ensure_ascii=True,sort_keys=True,indent=2)+"\n").encode()
def reject_constant(value): raise ValueError("non-JSON number "+value)
def expected_arena(text):
    """Binary contract encoder for already-accepted fixtures; not an admission oracle."""
    parsed=json.loads(text,object_pairs_hook=Pairs,parse_int=IntToken,parse_float=FloatToken,parse_constant=reject_constant)
    nodes=[];strings=bytearray();tails={}
    def append(typ,parent,slot):
        index=len(nodes);nodes.append([typ,parent,slot,NONE,0,NONE,NONE,0])
        if parent!=NONE:
            if parent in tails:nodes[tails[parent]][3]=index
            else:nodes[parent][5]=index
            tails[parent]=index;nodes[parent][4]+=1
        return index
    def visit(typ,value,parent,slot):
        if typ>=1000:
            if value is None:append(0,parent,slot);return None
            typ-=1000
        index=append(typ,parent,slot)
        if typ==1:
            need(type(value) is str,"expected accepted string")
            raw=value.encode("utf-8");nodes[index][6]=len(strings);nodes[index][7]=len(raw);strings.extend(raw)
            return value
        if typ in (3,5):
            need(type(value) is IntToken,"expected accepted integer")
            integer=int(value);need(0<=integer<(1<<(32 if typ==5 else 64)),"integer domain")
            nodes[index][4]=integer;return integer
        if typ in SCHEMAS:
            fields=SCHEMAS[typ];lookup={name:(i,child) for i,(name,child) in enumerate(fields)}
            normalized={name:None for name,_ in fields}
            if type(value) is Pairs:
                pairs=value
            else:
                need(type(value) is list and len(value)==len(fields),"full accepted sequence")
                pairs=[(name,item) for (name,_),item in zip(fields,value)]
            seen=set()
            for name,item in pairs:
                if name not in lookup:continue
                need(name not in seen,"no known duplicates in accepted fixture");seen.add(name)
                field,child=lookup[name];normalized[name]=visit(child,item,index,field)
            return normalized
        need(typ in VECTOR_CHILD and type(value) is list,"expected accepted vector")
        return [visit(VECTOR_CHILD[typ],item,index,i) for i,item in enumerate(value)]
    normalized=visit(100,parsed,NONE,NONE)
    for node in nodes:
        if node[0]==1:node[6]+=64*len(nodes)
    arena=b"".join(struct.pack("<8Q",*node) for node in nodes)+strings
    return arena,len(nodes),len(strings),normalized
def frame(text):
    raw=text.encode("utf-8") if isinstance(text,str) else bytes(text)
    return b"HSMRJ001"+struct.pack("<3Q",1,len(raw),0)+raw
def main():
    need(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"use python -I -B")
    need(not any(k.startswith("HEPTA_HIA_") for k in os.environ),"native helper selection is forbidden")
    p=argparse.ArgumentParser()
    p.add_argument("--hepta",type=Path,required=True);p.add_argument("--generated",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True);p.add_argument("--max-steps",type=int,default=50000000)
    p.add_argument("--oracle-jsonl",type=Path)
    a=p.parse_args();here=Path(__file__).resolve().parent
    sys.setrecursionlimit(20000)
    pins=json.loads((here/"AUTHOR_INPUTS.json").read_bytes())
    captures={name:(a.hepta/name).read_bytes() for name in pins["hepta_files"]}
    for name,raw in captures.items():need(pin(raw)==pins["hepta_files"][name],"Hepta changed: "+name)
    need(captures["hepta/hia_default_native_pin.py"].endswith(b"RELEASE_PIN = None\n"),"portable release pin")
    source=(a.generated/"rawmap_typed.hepta").read_bytes()
    need(pin(source)["sha256"]==SOURCE_SHA,"generated source identity")
    layout=json.loads((a.generated/"LAYOUT.json").read_bytes())
    corpus=types.ModuleType("rawmap_corpus")
    exec(compile((here/"cases.py").read_bytes(),str(here/"cases.py"),"exec"),corpus.__dict__)
    rows=corpus.cases()
    sys.path.insert(0,str(a.hepta.resolve()))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View
    program=assemble_program(source)
    a.output.mkdir(parents=True,exist_ok=False)
    oracle=None
    if a.oracle_jsonl:
        oracle=[json.loads(line) for line in a.oracle_jsonl.read_bytes().splitlines()]
        need(len(oracle)==len(rows),"one original Rust result per corpus row")
    results=[];failures=[]
    case_path=a.output/"cases.jsonl";result_path=a.output/"results.jsonl"
    cases_raw=b"".join((json.dumps(row,ensure_ascii=True,separators=(",",":"))+"\n").encode() for row in rows)
    case_path.write_bytes(cases_raw)
    maximum=dict(input_bytes=0,node_count=0,arena_bytes=0,output_bytes=0,workspace_bytes=0,vm_steps=0,typed_depth=0)
    totals=dict(vm_cases=0,typed_accepts=0,typed_rejects=0,private_controls=0,full_arena_compares=0,original_rust_compares=0)
    started=time.monotonic()
    def execute(raw,out_size,work_size):
        source_owner=_Owner(1,bytearray(raw));out_owner=_Owner(2,bytearray(b"\xa5"*out_size));work_owner=_Owner(3,bytearray(b"\x5a"*work_size))
        machine=_Machine(program,a.max_steps,0,None,128)
        need(machine.scalar_reference is None,"portable VM only")
        code=machine.invoke(machine.functions["f0"],[_View(source_owner,False),_View(out_owner,True),_View(work_owner,True)])[0]
        need(bytes(source_owner.data)==raw,"input was mutated")
        resource=machine.resources()
        need(resource["live_owners"]==0 and resource["live_bytes"]==0,"unexpected owned storage")
        need(resource["loans_started"]==resource["loans_ended"],"local loan imbalance")
        need(machine.allocations==0 and machine.allocation_attempts==0,"unexpected allocation")
        output=bytes(out_owner.data);workspace=bytes(work_owner.data)
        header=struct.unpack("<12Q",output[:96]) if len(output)>=96 else None
        if header:
            need(output[:8]==b"HSMRA001" and header[1]==1 and header[2]==code and header[11]==0,"header contract")
        return code,header,output,workspace,machine.steps,resource
    def static_guards(workspace,peak):
        need(0<=peak<=127,"typed depth bound")
        need(workspace[256+peak*64:8448]==b"\x5a"*(8448-256-peak*64),"unused typed stack touched")
        need(workspace[8448+19:8512]==b"\x5a"*(64-19),"decoded key exceeds maximum key length")
        expected=bytearray(b"\x5a"*(10240-8512))
        for at,value in layout["initializer_word_writes"]:expected[at-8512:at-8512+8]=struct.pack("<Q",value)
        need(workspace[8512:10240]==bytes(expected),"schema initializer/fixed gaps changed")
    def save(row):
        results.append(row)
        with result_path.open("ab") as output:output.write((json.dumps(row,ensure_ascii=True,separators=(",",":"))+"\n").encode())
    for ordinal,row in enumerate(rows):
        begin=time.monotonic()
        record=dict(case_id=row["case_id"],label=row["label"],expected_ok=row["expected_ok"],passed=False)
        try:
            raw=frame(row["text"]);n=len(raw)-32;base=(10240+2*n+7)&~7
            arena=normal=None;count=length=0
            if row["expected_ok"]:
                arena,count,length,normal=expected_arena(row["text"])
                out_size=96+len(arena)+23;work_size=base+len(arena)+31
            else:
                out_size=96+65*n+23;work_size=base+65*n+31
            code,header,output,workspace,steps,resources=execute(raw,out_size,work_size)
            record.update(status=code,error_code=header[3],error_position=header[4],error_type=header[5],error_slot=header[6],
                steps=steps,input=pin(raw),output=pin(output),workspace=pin(workspace),resources=resources)
            need(code==(0 if row["expected_ok"] else 1),"admission result differs; private growth/budget is not original rejection")
            if "expected_private_code" in row:need(header[3]==row["expected_private_code"],"private error kind/order differs")
            peak=struct.unpack_from("<Q",workspace,192)[0];record["typed_depth"]=peak
            if "expected_typed_depth" in row:need(peak==row["expected_typed_depth"],"typed depth differs")
            static_guards(workspace,peak)
            if row["expected_ok"]:
                wanted=struct.pack("<12Q",int.from_bytes(b"HSMRA001","little"),1,0,0,0,100,NONE,count,len(arena),96+len(arena),base+len(arena),0)
                need(output==wanted+arena+b"\xa5"*23,"complete output header/arena/tail differs")
                need(workspace[base:base+len(arena)]==arena,"materialized work arena differs")
                need(workspace[base+len(arena):]==b"\x5a"*31,"workspace arena tail changed")
                need(struct.unpack_from("<Q",workspace,72)[0]==count and struct.unpack_from("<Q",workspace,80)[0]==length,"measure/materialize counts differ")
                record.update(node_count=count,string_bytes=length,arena=pin(arena),normalized=normal)
                totals["typed_accepts"]+=1;totals["full_arena_compares"]+=1
                for key,value in dict(node_count=count,arena_bytes=len(arena),output_bytes=96+len(arena),workspace_bytes=base+len(arena)).items():maximum[key]=max(maximum[key],value)
            else:
                need(header[7:10]==(0,0,96) and header[10]==base,"error capacity metadata")
                need(output[96:]==b"\xa5"*(len(output)-96),"partial error payload")
                need(workspace[base:]==b"\x5a"*(len(workspace)-base),"measure pass materialized arena")
                totals["typed_rejects"]+=1
            maximum["input_bytes"]=max(maximum["input_bytes"],n);maximum["vm_steps"]=max(maximum["vm_steps"],steps);maximum["typed_depth"]=max(maximum["typed_depth"],peak)
            if oracle is not None:
                original=oracle[ordinal]
                if "case_id" in original:
                    need(original["case_id"]==row["case_id"],"oracle case order");original=original["result"]
                need(type(original.get("ok")) is bool and original["ok"]==row["expected_ok"],"original Rust admission differs")
                if original["ok"]:need(original["value"]==normal,"original Rust normalized values differ")
                record["original_rust_match"]=True;totals["original_rust_compares"]+=1
            record["passed"]=True
        except Exception as error:
            record["failure"]=type(error).__name__+": "+str(error);failures.append(record["case_id"])
        record["seconds"]=time.monotonic()-begin;save(record);totals["vm_cases"]+=1
        if (ordinal+1)%20==0 or not record["passed"]:
            print(json.dumps(dict(progress=ordinal+1,total=len(rows),failures=len(failures),latest=record["label"],seconds=time.monotonic()-started)),flush=True)
    control_text='{"version":3,"file":"a\\u0000中","sources":[null,"","z"],"names":[],"sections":[{"offset":[0,0],"map":null,"url":""}]}'
    raw=frame(control_text);n=len(raw)-32;base=(10240+2*n+7)&~7
    arena,count,string_count,normal=expected_arena(control_text);required_out=96+len(arena);required_work=base+len(arena)
    controls=[]
    def control(label,input_data,osize,wsize,wanted,kind):
        controls.append((label,input_data,osize,wsize,wanted,kind))
    control("output-short-header",raw,95,required_work,3,"unchanged")
    control("work-short-lexical",raw,required_out,base-1,2,"short-work")
    control("work-measure-only",raw,required_out,base,2,"measure")
    control("work-one-short-arena",raw,required_out,required_work-1,2,"measure")
    control("output-one-short-arena",raw,required_out-1,required_work,3,"measure")
    control("exact-output-exact-work",raw,required_out,required_work,0,"exact")
    control("empty-request",b"",96,32,4,"private")
    control("short-request",raw[:31],96,32,4,"private")
    for label,offset,value in [("magic",0,0),("version",8,2),("reserved",24,1),("size",16,n+1)]:
        changed=bytearray(raw);struct.pack_into("<Q",changed,offset,value)
        control("private-"+label,bytes(changed),96,32,4,"private")
    for label,bad in [("continuation",b"\x80"),("overlong",b"\xc0\x80"),("surrogate",b"\xed\xa0\x80"),("too-large",b"\xf4\x90\x80\x80"),("truncated",b"\xe4\xb8")]:
        invalid=frame(b'{"version":3,"file":"'+bad+b'"}');a_base=(10240+2*(len(invalid)-32)+7)&~7
        control("raw-utf8-"+label,invalid,113,a_base+17,4,"utf8")
    over=b"x"*8388609;control("input-one-over-8MiB",frame(over),96,0,4,"private")
    for ordinal,(label,input_data,osize,wsize,wanted,kind) in enumerate(controls):
        record=dict(case_id=f"control-{ordinal:04d}",label=label,passed=False)
        try:
            code,header,output,workspace,steps,resources=execute(input_data,osize,wsize)
            need(code==wanted,"control status")
            if kind=="unchanged":
                need(output==b"\xa5"*osize and workspace==b"\x5a"*wsize,"short output mutated buffers")
            elif kind=="short-work":
                need(header[7:11]==(0,0,96,base),"short lexical capacity metadata")
                need(workspace==b"\x5a"*wsize and output[96:]==b"\xa5"*(osize-96),"short lexical changed buffers")
            elif kind=="measure":
                need(header[7:11]==(count,len(arena),required_out,required_work),"measured growth metadata")
                need(output[96:]==b"\xa5"*(osize-96) and workspace[base:]==b"\x5a"*(wsize-base),"measure must leave arena/output untouched")
                need(struct.unpack_from("<Q",workspace,64)[0]==0,"growth entered materialize pass")
                static_guards(workspace,struct.unpack_from("<Q",workspace,192)[0])
            elif kind=="exact":
                need(output[96:]==arena and workspace[base:]==arena,"exact capacity full payload")
                need(header[7:11]==(count,len(arena),required_out,required_work),"exact capacity metadata")
                static_guards(workspace,struct.unpack_from("<Q",workspace,192)[0])
            elif kind=="private":
                need(header[3]==1 and output[96:]==b"\xa5"*(osize-96),"private frame diagnostic")
                need(workspace==b"\x5a"*wsize,"invalid frame mutated workspace")
            elif kind=="utf8":
                need(header[3]==11 and output[96:]==b"\xa5"*(osize-96),"private UTF8 diagnostic")
                expected=bytearray(b"\x5a"*wsize);struct.pack_into("<Q",expected,32,10240)
                need(workspace==bytes(expected),"UTF8 preflight touched unexpected workspace")
            record.update(status=code,steps=steps,input=pin(input_data),output=pin(output),workspace=pin(workspace),resources=resources,passed=True)
        except Exception as error:
            record["failure"]=type(error).__name__+": "+str(error);failures.append(record["case_id"])
        save(record);totals["vm_cases"]+=1;totals["private_controls"]+=1
    for name,original in captures.items():need((a.hepta/name).read_bytes()==original,"Hepta changed during run: "+name)
    need((a.generated/"rawmap_typed.hepta").read_bytes()==source,"HIA source changed during run")
    report=dict(schema="hepta.runtime.source-map-rawmap-typed.vm-qualification.v1",status="PASS" if not failures else "FAIL",
        hia_source=pin(source),hepta_commit=pins["hepta_commit"],driver=pin(Path(__file__).read_bytes()),
        corpus_source=pin((here/"cases.py").read_bytes()),cases=pin(cases_raw),results=pin(result_path.read_bytes()),
        totals=totals,maximum_observed=maximum,failed_cases=failures,seconds=time.monotonic()-started,
        native_compiled=False,native_executed=False,original_rust_compared=oracle is not None,
        complete_arena_bytes_compared=True,workspace_fixed_regions_and_unused_tails_checked=True,
        full_8MiB_positive_materialization_tested=False,theoretical_maximum_arena_65N_tested=False,
        typed_error_text_equivalent=False,public_route_registered=False,whole_runtime_qualified=False,
        note="Private framing/capacity/VM resource failures are not Rust typed rejections. No new native HIA run.")
    (a.output/"QUALIFICATION.json").write_bytes(dump(report))
    print(json.dumps(report,sort_keys=True),flush=True)
    return int(bool(failures))
if __name__=="__main__":raise SystemExit(main())

