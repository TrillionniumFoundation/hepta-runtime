#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare native HIA and the original Hepta Core interpreter with the original Rust parser."""
import argparse
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ORACLE_SHA = "e45865979897d2b05e8586a29d14f592b03633ba12d5fac66e67ef11395e304e"
SOURCE_SHA = "488506e3f0d5879eb8f8a2ec6abefad5a6f2f2c965078565889d2729733104f4"
IMAGE_SHA = "d4a71029516d08371c2833ede5c3b3208c7f4b3b6b94116b9948c0d662989604"
RUST_SHA = "201ac0637581eddad3a34af444279ce73febf5dad1d29cad28ae92d556cc8cef"
NONE = (1 << 64) - 1
INVALID, SHORT, GROW = 4294967295, 4294967294, 4294967248
Q = lambda *v: struct.pack("<" + "Q" * len(v), *v)
U = lambda b, i: struct.unpack_from("<Q", b, i)[0]
PIN = lambda b: {"bytes":len(b), "sha256":hashlib.sha256(b).hexdigest()}

def require(value, message):
    if not value:
        raise ValueError(message)

def encode(value):
    raw = 1 if value == -(1 << 31) else (abs(value) << 1) | (value < 0)
    out = ""
    while True:
        digit = raw & 31
        raw >>= 5
        out += "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[digit | (32 if raw else 0)]
        if not raw:
            return out

def request(mappings, **kwargs):
    sources = kwargs.pop("sources", ["a.js", "b.js"])
    names = kwargs.pop("names", ["x", "y"])
    return {"op":"decode_leaf", "map":{"version":3,"mappings":mappings,
            "sources":sources,"names":names}, **kwargs}

def wire(req, mode):
    data=req["map"]["mappings"].encode("utf-8")
    return b"SMAPIN01"+Q(1,mode,len(req["map"]["sources"]),len(req["map"]["names"]),
        req.get("source_start",0),req.get("name_start",0),req.get("offset_line",0),
        req.get("offset_column",0),req.get("prior_mapping_count",0),len(data),0)+data

def fixtures():
    cases=[]
    def add(label,mappings,**kw):
        cases.append((label,request(mappings,**kw),True,[0,1,2]))
    for index,text in enumerate(["",";",";;;","A","AAAA","AAAAA","AAAAA,KCCEC;ADDDD",
            "AAAA,K;","KAAA;;KACA","KAAA,LCAA,ADAA","AAAA,AAAA,ACAAA","A,,A",
            ",","AAAA,","!","g","gggggggA","//////E","AA","AAA","AAAAAA",
            "BAAA","AEAA","AACA,AAFA","AAAAE","ABAA","AABA","AAAB","AAAAB",
            "ggggggA","ggggggg","gggggg/","//////D","//////C","A!"]):
        add("original-and-vlq-"+str(index),text)
    for index,char in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"):
        add("all-base64-"+str(index),char)
    for number in (0,1,9,10,13,32,33,45,61,95,127,128,255,0x4e2d,0x1f642):
        add("invalid-character-"+str(number),chr(number))
    large=encode((1<<31)-1)
    add("largest-local-column",large+","+large)
    add("coordinate-exclusive-upper-bound",large+","+large+","+encode(1))
    add("signed-zero-minimum-after-positive",large+","+encode(1)+",B")
    add("signed-zero-original-line","AA"+large+"A,AA"+encode(1)+"A,AABA")
    add("signed-zero-original-column","AAA"+large+",AAA"+encode(1)+",AAAB")
    add("source-and-name-starts","AAAAA,KCCEC;ADDDD",source_start=7,name_start=11)
    add("first-child-offset-only","CAAA;AACA",offset_line=2,offset_column=7)
    add("maximum-offset-column-zero","A",offset_column=(1<<32)-1)
    add("offset-column-overflow","C",offset_column=(1<<32)-1)
    add("one-based-offset-line","A",offset_line=(1<<32)-1)
    add("offset-line-overflow",";A",offset_line=(1<<32)-1)
    add("empty-maximum-offset-leaf","",offset_line=(1<<32)-1,offset_column=(1<<32)-1)
    add("quota-one-left-success","A",prior_mapping_count=199999)
    add("quota-one-left-error","A,A",prior_mapping_count=199999)
    add("quota-priority-before-vlq-error","!",prior_mapping_count=200000)
    add("empty-quota-full",";",prior_mapping_count=200000)
    add("empty-declarations-unmapped","A",sources=[],names=[])
    add("empty-declarations-mapped","AAAA",sources=[],names=[])
    rng=random.Random(2026121409)
    for test in range(72):
        previous=[0,0,0,0]
        lines=[]
        for line in range(rng.randrange(1,7)):
            columns=0
            segments=[]
            for _ in range(rng.randrange(9)):
                count=rng.choice((1,4,5))
                column=rng.randrange(12)
                fields=[column-columns]
                columns=column
                if count>=4:
                    values=[rng.randrange(2),rng.randrange(32),rng.randrange(64)]
                    fields.extend(values[i]-previous[i] for i in range(3))
                    previous[:3]=values
                if count==5:
                    value=rng.randrange(2)
                    fields.append(value-previous[3])
                    previous[3]=value
                segments.append("".join(encode(x) for x in fields))
            lines.append(",".join(segments))
        add("random-valid-"+str(test),";".join(lines),
            source_start=rng.randrange(12),name_start=rng.randrange(12),
            offset_line=rng.randrange(9),offset_column=rng.randrange(9))
    for limit in (199999,200000,200001):
        cases.append(("mapping-budget-"+str(limit),request(",".join(["A"]*limit)),False,[0]))
    for lines in (999999,1000000,1000001):
        cases.append(("line-budget-"+str(lines),request(";"*(lines-1)),False,[0]))
    for prior in (0,199999,200000):
        cases.append(("prior-budget-"+str(prior),request("A",prior_mapping_count=prior),True,[0,1,2]))
    count=4096
    descending=",".join([encode(count-1)]+[encode(-1)]*(count-1))
    cases.append(("large-descending-stable-sort",request(descending),False,[2]))
    return cases

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--oracle",type=Path,required=True)
    p.add_argument("--hepta",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--oracle-root",type=Path,required=True)
    p.add_argument("--smoke",action="store_true")
    p.add_argument("--oracle-build-manifest",type=Path,
                   help="explicit BUILD.json for the pinned original oracle rebuilt at a new path")
    a=p.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode,"run with -I -B")
    a.output.mkdir(parents=True,exist_ok=False)
    source=HERE/"generated-v1/source_map_mappings_v1.hepta"
    image=HERE/"native-v1/source-map-mappings.image.bin"
    reference=HERE/"reference/rea_source_map_parser.rs"
    oracle_digest=ORACLE_SHA
    oracle_admission={"mode":"frozen_original","binary_sha256":ORACLE_SHA}
    evidence_pins={}
    if a.oracle_build_manifest is not None:
        verifier=HERE/"oracle_build_contract.py"
        verifier_raw=verifier.read_bytes()
        spec=importlib.util.spec_from_file_location("source_map_oracle_build_contract",verifier)
        module=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        oracle_admission,evidence_pins=module.verify_oracle_build(
            a.oracle_build_manifest,a.oracle,a.oracle_root)
        evidence_pins[verifier]=PIN(verifier_raw)["sha256"]
        oracle_digest=oracle_admission["binary"]["sha256"]
    pins={source:SOURCE_SHA,image:IMAGE_SHA,reference:RUST_SHA,
          a.oracle.resolve(strict=True):oracle_digest,**evidence_pins}
    for path,digest in pins.items():
        require(PIN(path.read_bytes())["sha256"]==digest,"input identity differs: "+str(path))
    oracle_original=a.oracle_root/"original/src/mcp/rea_source_map_parser.rs"
    require(oracle_original.read_bytes()==reference.read_bytes(),"oracle original source differs")
    original_test_stdout=(a.oracle_root/"receipts/test-original-source-map.stdout").read_bytes()
    require(b"23 passed; 0 failed" in original_test_stdout,"original 23-test gate is not complete")
    original_lock_receipt=(a.oracle_root/"receipts/dependency-lock-subset.json").read_bytes()
    pins[oracle_original]=RUST_SHA
    hepta=a.hepta.resolve(strict=True)
    sys.path.insert(0,str(hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine, _Owner, _View
    program=assemble_program(source.read_bytes())
    entry=program.as_dict()["functions"][0]
    vm_inputs={}
    for loaded in tuple(sys.modules.values()):
        filename=getattr(loaded,"__file__",None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(hepta) and path.is_file():
                pin=PIN(path.read_bytes())
                vm_inputs[str(path.relative_to(hepta))]=pin
                pins[path]=pin["sha256"]
    composition=json.loads((HERE/"generated-v1/source_map_mappings_v1_composition.json").read_bytes())
    errors=composition["errors"]
    probe=HERE/"native_probe.py"
    probe_before=probe.read_bytes()
    oracle=subprocess.Popen([str(a.oracle)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    trace=gzip.open(a.output/"original-rust.jsonl.gz","wb")
    observations=[]
    counts={"original_requests":0,"native_calls":0,"vm_complete_buffer_comparisons":0,
            "successful_rows":0,"original_error_matches":0,"abi_controls":0,
            "resource_boundary_native_original":0}
    seen_errors=set()

    def original(req):
        raw=json.dumps(req,ensure_ascii=False,separators=(",",":")).encode()+b"\n"
        oracle.stdin.write(raw)
        oracle.stdin.flush()
        received=oracle.stdout.readline()
        require(bool(received),"original oracle closed output")
        trace.write(json.dumps({"request":raw.decode(),"response":received.decode()},
                               ensure_ascii=False,separators=(",",":")).encode()+b"\n")
        counts["original_requests"]+=1
        return json.loads(received)

    def execute(label,incoming,capacity,work_size,compare_vm=True):
        directory=a.output/label
        directory.mkdir()
        (directory/"input.bin").write_bytes(incoming)
        r={"input":str(directory/"input.bin"),"input_sha256":PIN(incoming)["sha256"],
           "output":str(directory/"output.bin"),"workspace":str(directory/"workspace.bin"),
           "capacity":capacity,"workspace_size":work_size}
        rp=directory/"request.json"
        rp.write_text(json.dumps(r,sort_keys=True)+"\n")
        completed=subprocess.run([sys.executable,"-I","-B",str(probe),str(rp)],
                                 capture_output=True,timeout=25)
        (directory/"stdout.log").write_bytes(completed.stdout)
        (directory/"stderr.log").write_bytes(completed.stderr)
        require(completed.returncode==0,label+": native process failed "+completed.stderr.decode())
        receipt=json.loads(completed.stdout)
        require(receipt["status"]=="returned" and receipt["abi_status"]==0,label+": native ABI")
        require(receipt["source_unchanged"] and receipt["forbidden_compiler_modules_loaded"]==[],
                label+": execution ownership")
        output=(directory/"output.bin").read_bytes()
        work=(directory/"workspace.bin").read_bytes()
        require(PIN(output)["sha256"]==receipt["output_sha256"],label+": output identity")
        require(PIN(work)["sha256"]==receipt["workspace_sha256"],label+": workspace identity")
        value=receipt["core_u32"]
        if compare_vm:
            vm_output=bytearray([0xa5])*capacity
            vm_work=bytearray([0x5a])*work_size
            owners=[_Owner(-1,bytearray(incoming)),_Owner(-2,vm_output),_Owner(-3,vm_work)]
            machine=_Machine(program,20000000,64 << 20,None,128)
            expected=machine.invoke(entry,[_View(owners[0],False),_View(owners[1],True),
                                           _View(owners[2],True)])[0]
            require(owners[0].data==incoming,label+": independent VM changed the input")
            require(not machine.owners and not machine.chains and
                    machine.loans_started==machine.loans_ended,label+": independent VM leaked local owners")
            require(value==expected and output==vm_output and work==vm_work,
                    label+": native and independent VM complete buffers differ")
            counts["vm_complete_buffer_comparisons"]+=1
        counts["native_calls"]+=1
        row={"case":label,"input":PIN(incoming),"output":PIN(output),"workspace":PIN(work),
             "core_u32":value,"native_ns":receipt["native_elapsed_ns"],"vm_compared":compare_vm}
        observations.append(row)
        return value,output,work,row

    try:
        cases=fixtures()
        if a.smoke:
            cases=[cases[0],cases[4],cases[9],cases[16]]
        for label,req,compare_vm,modes in cases:
            expected=original(req)
            for mode in modes:
                expected_rows=expected.get("sorted_rows" if mode==2 else "rows",[])
                total=expected.get("total_new_rows",0)
                payload_count=total if mode!=0 and expected["ok"] else 0
                capacity=32+payload_count*48+37
                work_size=256+(payload_count*48 if mode==2 else 0)+29
                value,out,work,row=execute(label+"-mode-"+str(mode),wire(req,mode),capacity,work_size,compare_vm)
                require(out[:8]==b"SMAPOUT1",label+": wrong result format")
                if not expected["ok"]:
                    status=U(out,8)
                    require(str(status) in errors and errors[str(status)]==expected["error"],
                            label+": original error differs "+repr((status,expected)))
                    require(U(out,16)==0 and value==32 and out[32:]==bytes([0xa5])*(capacity-32),
                            label+": failed input released partial rows")
                    counts["original_error_matches"]+=1
                    seen_errors.add(status)
                else:
                    require(U(out,8)==0 and U(out,16)==total and U(out,24)==0,label+": header mismatch")
                    needed=32+payload_count*48
                    require(value==needed,label+": returned extent differs")
                    require(out[needed:]==bytes([0xa5])*(capacity-needed),label+": output tail changed")
                    if mode!=0:
                        actual=[]
                        for index in range(total):
                            values=[U(out,32+index*48+offset) for offset in range(0,48,8)]
                            actual.append([None if value==NONE else value for value in values])
                        require(actual==expected_rows,label+": full original rows differ")
                        counts["successful_rows"]+=total
                    else:
                        require(out[32:]==bytes([0xa5])*(capacity-32),label+": count mode wrote rows")
                tail=256+(total*48 if expected["ok"] and mode==2 else 0)
                require(work[tail:]==bytes([0x5a])*(work_size-tail),label+": workspace tail changed")
                row.update(original_ok=expected["ok"],mode=mode,original_error=expected.get("error"),
                           mapping_count=total)
                if not compare_vm:
                    counts["resource_boundary_native_original"]+=1
            if counts["native_calls"]%30==0:
                print(json.dumps({"progress":counts,"last":label},sort_keys=True),flush=True)
        good=wire(request("KAAA,LCAA,ADAA"),2)
        mutations=[
            ("wrong-magic",b"INVALID!"+good[8:]),
            ("wrong-version",good[:8]+Q(2)+good[16:]),
            ("wrong-mode",good[:16]+Q(3)+good[24:]),
            ("wrong-length",good[:80]+Q(len(good)-95)+good[88:]),
            ("reserved",good[:88]+Q(1)+good[96:]),
            ("short-header",good[:95]),
            ("source-count",good[:24]+Q(16385)+good[32:]),
            ("name-count",good[:32]+Q(16385)+good[40:]),
            ("source-start",good[:40]+Q(16385)+good[48:]),
            ("name-start",good[:48]+Q(16385)+good[56:]),
            ("source-sum",good[:40]+Q(16383)+good[48:]),
            ("name-sum",good[:48]+Q(16383)+good[56:]),
            ("line-over-u32",good[:56]+Q(1<<32)+good[64:]),
            ("column-over-u32",good[:64]+Q(1<<32)+good[72:]),
            ("prior-over-limit",good[:72]+Q(200001)+good[80:])]
        for label,incoming in mutations:
            value,out,work,row=execute("abi-"+label,incoming,256,512)
            require(value==INVALID and out==bytes([0xa5])*256 and work==bytes([0x5a])*512,
                    label+": invalid ABI changed buffers")
            counts["abi_controls"]+=1
        for capacity in (0,1,31):
            value,out,work,row=execute("abi-output-short-"+str(capacity),good,capacity,512)
            require(value==SHORT and out==bytes([0xa5])*capacity and work==bytes([0x5a])*512,
                    "short output changed state")
            counts["abi_controls"]+=1
        for size in (0,1,255):
            value,out,work,row=execute("abi-workspace-short-"+str(size),good,256,size)
            require(value==GROW and out[:32]==b"HGRWS002"+Q(1,256,0)
                    and out[32:]==bytes([0xa5])*224 and work==bytes([0x5a])*size,
                    "workspace growth contract differs")
            counts["abi_controls"]+=1
        needed=32+3*48
        for capacity in (32,needed-1):
            value,out,work,row=execute("abi-output-growth-"+str(capacity),good,capacity,512)
            require(value==GROW and out[:32]==b"HGRWS002"+Q(2,needed,0)
                    and out[32:]==bytes([0xa5])*(capacity-32),"output growth contract differs")
            counts["abi_controls"]+=1
        value,out,work,row=execute("abi-sort-workspace-growth",good,needed,256+3*48-1)
        require(value==GROW and out[:32]==b"HGRWS002"+Q(1,256+3*48,0)
                and out[32:]==bytes([0xa5])*(needed-32),"sort growth published partial rows")
        counts["abi_controls"]+=1
        value,out,work,row=execute("abi-exact-extents",good,needed,256+3*48)
        require(value==needed and U(out,8)==0 and U(out,16)==3,"exact-capacity request refused")
        counts["abi_controls"]+=1
        if not a.smoke:
            require(seen_errors==set(range(1,19)),"not every original error classification was exercised")
    finally:
        trace.close()
        oracle.stdin.close()
        code=oracle.wait(timeout=15)
        require(code==0,"original oracle terminated abnormally")
        (a.output/"original.stderr.log").write_bytes(oracle.stderr.read())
    for path,digest in pins.items():
        require(PIN(path.read_bytes())["sha256"]==digest,"terminal input identity changed")
    require(probe.read_bytes()==probe_before,"native probe changed during qualification")
    report={"schema":"hepta.runtime.source-map-mappings-equivalence.v1",
            "status":"SMOKE_PASS" if a.smoke else "PASS", "counts":counts,
            "original_error_codes":sorted(seen_errors), "observations":observations,
            "native_source":PIN(source.read_bytes()), "native_image":PIN(image.read_bytes()),
            "oracle":PIN(a.oracle.read_bytes()), "oracle_admission":oracle_admission, "independent_vm":{"consumer":"hepta.hia_program_runtime", "inputs":vm_inputs},
            "original_rust":PIN(reference.read_bytes()), "native_probe":PIN(probe_before),
            "qualifier":PIN(Path(__file__).read_bytes()),
            "original_test_stdout":PIN(original_test_stdout),
            "original_tests_passed":23, "original_cargo_lock_subset":PIN(original_lock_receipt),
            "whole_original_input_consumed_before_output":True,
            "stable_sort_preserves_coincident_mapping_order":True,
            "large_resource_controls_use_native_and_original_without_vm":True,
            "native_fixture_buffer_ceiling":1048576,
            "current_native_hia_image_separate_from_public_runtime":True,
            "public_route_registered":False,"public_route_qualified":False,
            "whole_runtime_replaced":False,"production_activated":False,
            "old_stack_removal_qualified":False,
            "terminal_inputs_rechecked":True,
            "original_trace":PIN((a.output/"original-rust.jsonl.gz").read_bytes())}
    (a.output/"RESULT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps({key:report[key] for key in ("status","counts","original_error_codes","native_source","native_image")},sort_keys=True),flush=True)

if __name__=="__main__":
    main()
