# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One bounded host semantic check of actual pseudo text; this is not HIA/native qualification."""
from pathlib import Path
import argparse
import ast
import copy
import json
import os
import platform
import resource
import struct
import sys
import time
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import contract as c
import fixtures
import layout_binding as lb
import reference as ref
from durable import verify_seal

def need(ok, why):
    if not ok:
        raise AssertionError(why)

def pin(raw):
    return {"bytes":len(raw), "sha256":c.sha(raw)}

def write(path, value):
    raw=(json.dumps(value,sort_keys=True,indent=2)+"\n").encode()
    with path.open("xb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return pin(raw)

def load_pseudo():
    source=(HERE/"bias_plan.pseudo").read_bytes()
    tree=ast.parse(source)
    need([n.name for n in tree.body if isinstance(n,ast.FunctionDef)]==["rank","unrank","entry"]
         and len(tree.body)==3,"exact three functions")
    for node in ast.walk(tree):
        need(not isinstance(node,(ast.Import,ast.ImportFrom,ast.Attribute,ast.Subscript,
             ast.Lambda,ast.With,ast.Try,ast.Raise,ast.ClassDef,ast.ListComp,ast.DictComp)),
             "closed scalar/buffer pseudo syntax")
        if isinstance(node,ast.Call):
            need(isinstance(node.func,ast.Name) and node.func.id in
                 {"rank","unrank","load","put","finite","length"},"closed calls")
    counters={"loads":0,"writes":0}
    def load(buffer,at):
        need(type(at) is int and at%8==0 and 0<=at<=len(buffer)-8,"in-bounds source load")
        counters["loads"]+=1
        return int.from_bytes(buffer[at:at+8],"little")
    def put(buffer,at,value):
        need(type(buffer) is bytearray and type(at) is int and at%8==0
             and 0<=at<=len(buffer)-8 and c.word_ok(value),"in-bounds u64 output")
        counters["writes"]+=1
        buffer[at:at+8]=value.to_bytes(8,"little")
    namespace={**c.HIA_CONSTANTS,"__builtins__":{},"u64":int,"u32":int,
        "readbuf":bytes,"mutbuf":bytearray,"load":load,"put":put,
        "finite":c.finite,"length":len}
    exec(compile(tree,str(HERE/"bias_plan.pseudo"),"exec"),namespace)
    return namespace,counters

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--source-witness-dir",required=True,type=Path)
    parser.add_argument("--out",required=True,type=Path)
    args=parser.parse_args()
    args.out.mkdir(parents=True,exist_ok=False)
    began=time.monotonic()
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
    resource.setrlimit(resource.RLIMIT_CPU,(10,10))
    source_seal=verify_seal(HERE)
    before={p.name:pin(p.read_bytes()) for p in HERE.iterdir() if p.is_file()}
    report={"schema":"wsp-hia-f64-bias-host-semantics-v1",
        "scope":"actual pseudo executed with checked Python word primitives and independent Fraction oracle; not Core or native",
        "model_calls":0,"DP_calls":0,"solver_calls":0,"native_calls":0,
        "old_qualification_calls":0,"provider_calls":0,"checks":[]}
    write(args.out/"STARTED.json",{"schema":report["schema"],"source_before":before,
        "single_attempt":True,"no_native_or_model":True})
    try:
        parsed=[]
        for path in sorted(HERE.glob("*.py")):
            ast.parse(path.read_bytes(),filename=str(path));parsed.append(path.name)
        namespace,counters=load_pseudo()
        results={}
        nearest=0
        for case in fixtures.cases():
            output=bytearray(b"\xa5"*case.output_length)
            initial=bytes(output);source_before=(case.base,case.request)
            counters.update(loads=0,writes=0)
            status=namespace["entry"](case.base,case.request,output)
            expected,packet=ref.evaluate(case.base,case.request,case.output_length)
            need(type(status) is int and status==case.expected_status==expected,"whole status "+case.name)
            need((case.base,case.request)==source_before,"input immutability "+case.name)
            if status==c.RESULT_BYTES:
                need(bytes(output)==packet and counters["writes"]==18,"exact forward/inverse "+case.name)
                edited=ref.apply_word_patch(case.base,packet[:72])
                restored=ref.apply_word_patch(edited,packet[72:])
                need(restored==case.base,"whole196 restoration "+case.name)
                original_words,new_words=c.words(case.base),c.words(edited)
                need(all(original_words[i]==new_words[i] for i in range(196)
                         if i not in c.BIAS_INDICES),"193 protected words "+case.name)
                if case.near_words:
                    for index in c.BIAS_INDICES:
                        distance=abs(ref.exact(new_words[index])-ref.exact(original_words[index]))
                        for other in case.near_words:
                            need(distance<=abs(ref.exact(other)-ref.exact(original_words[index])),
                                 "enumerated interval exact nearest distance")
                            nearest+=1
                results[case.name]=(status,packet)
            else:
                need(bytes(output)==initial and counters["writes"]==0,"refusal wrote output "+case.name)
            report["checks"].append({"name":case.name,"status":status,"pass":True,
                "loads":counters["loads"],"writes":counters["writes"]})
        sources={name:(args.source_witness_dir/name).read_bytes()
                 for name in c.layout()["source_pins"]}
        report["actual_source_layout_byte_checks"]=lb.verify_layout_sources(sources)
        base=fixtures.cases()[0].base
        values=struct.unpack("<196d",base)
        model={"schema":"joint-policy-v1","family":"renewal","public_dimensions":43,
            "head_dimensions":[85,48,4],"network":{"w1":[[0.0]*85 for _ in range(48)],
                "b1":[0.0]*48,"w2":[list(values[49*i:49*i+48]) for i in range(4)],
                "b2":[values[49*i+48] for i in range(4)]},
            "synthetic_fixture":True}
        raw=lb.canonical(model)
        boxes=[{"action":r["action"],"name":r["name"],"bias_word":r["bias_word"],
             "lower_hex":"ffefffffffffffff","upper_hex":"7fefffffffffffff"}
             for r in c.layout()["editable"]]
        head,request,binding=lb.bind_request(raw,sources,boxes)
        need(head==base and request==fixtures.cases()[0].request,"actual source-bound head layout")
        status,packet=results["three_singletons"]
        candidate,detail=lb.finish_plan(raw,fixtures.cases()[1].request,status,packet)
        need(detail["changed_words"]==3 and detail["protected_words"]==193,"host finish exact support")
        controls=[]
        def rejected(name,fn):
            try: fn()
            except (ValueError,TypeError,OverflowError): controls.append({"name":name,"pass":True});return
            raise AssertionError("malformed host binding accepted: "+name)
        def change_model(path,value):
            changed=copy.deepcopy(model);target=changed
            for key in path[:-1]:target=target[key]
            target[path[-1]]=value
            return lb.canonical(changed)
        for name,path,value in (
            ("wrong_family",("family",),"gru"),
            ("wrong_public_width",("public_dimensions",),44),
            ("wrong_head_shape",("head_dimensions",),[85,48,6]),
            ("wrong_bias_shape",("network","b2"),[0.0]*3),
            ("wrong_w2_shape",("network","w2"),[[0.0]*47 for _ in range(4)]),
            ("wrong_w1_shape",("network","w1"),[[0.0]*84 for _ in range(48)])):
            rejected(name,lambda p=path,v=value:lb.bind_request(change_model(p,v),sources,boxes))
        for name,key,value in (("wrong_name","name","READ"),("wrong_action","action",4),
             ("belief_index","bias_word",195),("non_word_hex","lower_hex","0"*17)):
            changed=copy.deepcopy(boxes);changed[0][key]=value
            rejected(name,lambda b=changed:lb.bind_request(raw,sources,b))
        changed_sources=dict(sources);changed_sources["joint_deploy.py"]+=b" "
        rejected("wrong_actor_source",lambda:lb.bind_request(raw,changed_sources,boxes))
        rejected("dirty_native_high_status",lambda:lb.finish_plan(raw,fixtures.cases()[1].request,
                 (1<<32)|144,packet))
        rejected("tampered_inverse",lambda:lb.finish_plan(raw,fixtures.cases()[1].request,144,
                 packet[:-1]+bytes([packet[-1]^1])))
        extra=copy.deepcopy(model);extra["network"]["padding"]=[]
        rejected("undeclared_network_padding",lambda:lb.bind_request(lb.canonical(extra),sources,boxes))
        after={p.name:pin(p.read_bytes()) for p in HERE.iterdir() if p.is_file()}
        need(before==after,"source before/after identity")
        need(len(report["checks"])==63 and len(controls)==14 and nearest==315,"fixed counts")
        report.update(status="PASS_HOST_SEMANTICS_ONLY",source_seal=source_seal,python_ast_files=parsed,pseudo_calls=63,
            success_cases=27,refusal_cases=36,exact_nearest_inequalities=nearest,
            host_layout_positive_checks=2,host_layout_negative_checks=controls,
            source_before=before,source_after_equal=True,
            python=platform.python_version(),cpu_affinity=sorted(os.sched_getaffinity(0)),
            acceptance_wall_seconds=time.monotonic()-began,
            native_build_started=False,native_qualification_started=False)
        result_pin=write(args.out/"RESULTS.json",report)
        write(args.out/"COMPLETE.json",{"status":report["status"],"result":result_pin,
            "native_calls":0,"model_calls":0})
        print(json.dumps({"status":report["status"],"pseudo_calls":63,"native_calls":0,
              "host_negative_checks":14,"result":result_pin},sort_keys=True))
    except BaseException as error:
        report.update(status="FAIL",error_type=type(error).__name__,error=str(error)[:4096],
                      elapsed_seconds=time.monotonic()-began)
        write(args.out/"FAILURE.json",report)
        raise

if __name__=="__main__":
    main()
