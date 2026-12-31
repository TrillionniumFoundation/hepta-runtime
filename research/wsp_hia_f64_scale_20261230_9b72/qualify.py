"""Compile HIA to a native shared object and compare raw bits with an integer oracle."""
import argparse
from collections import Counter
import ctypes
import gzip
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def save(path, value):
    with path.open("x") as f:
        json.dump(value,f,indent=2,sort_keys=True,allow_nan=False)
        f.write("\n")

def main():
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--compiler",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    args = p.parse_args()
    resource.setrlimit(resource.RLIMIT_AS,(512<<20,512<<20))
    resource.setrlimit(resource.RLIMIT_CPU,(60,70))
    resource.setrlimit(resource.RLIMIT_FSIZE,(16<<20,16<<20))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    signal.alarm(180)
    os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    os.nice(10)
    args.output.mkdir(parents=True,exist_ok=False)
    start=time.monotonic()
    report={"schema":"hepta.weight-f64-scale.qualification.v1","status":"started",
            "abi_calls":0,"transport_rejections":0,"source":{},"all_input_machine_proof":False}
    try:
        from reference import checked_words,admitted,exact_product,QNAN
        from cases import all_cases
        for name in ["weight_f64_scale.hepta","reference.py","cases.py","qualify.py"]:
            raw=(ROOT/name).read_bytes()
            report["source"][name]={"bytes":len(raw),"sha256":digest(raw)}
        compiler=args.compiler.resolve(strict=True)
        expected="6af8724c9127b1357ec1d3906f5d5e0a732736fb8f5361b0237c82612dfc592c"
        assert digest((compiler/"hepta/hia_program_native.py").read_bytes())==expected
        sys.path.insert(0,str(compiler))
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import emit_program_machine,compile_program_machine
        source=(ROOT/"weight_f64_scale.hepta").read_bytes()
        core=assemble_program(source)
        save(args.output/"core.json",core.as_dict() if hasattr(core,"as_dict") else core)
        image=emit_program_machine(core)
        (args.output/"weight_f64_scale.o").write_bytes(image.object_bytes)
        library=args.output/"weight_f64_scale.so"
        build=compile_program_machine(image,program=core,output=library,linker="ld",timeout_seconds=30)
        save(args.output/"build_receipt.json",build)
        assert set(build["exports"])=={"weight_f64_scale_admit","weight_f64_scale_rne"}
        report["build"]={"artifact_sha256":digest(library.read_bytes()),"object_sha256":digest(image.object_bytes),
                         "backend_sha256":image.implementation_sha256,"profile":build["profile"]}
        lib=ctypes.CDLL(str(library.resolve()))
        functions=[lib.weight_f64_scale_admit,lib.weight_f64_scale_rne]
        for fn in functions:
            fn.argtypes=[ctypes.c_uint64,ctypes.c_uint64]
            fn.restype=ctypes.c_uint64
        rows=list(all_cases())
        assert len(rows)==4704
        report["case_counts"]=dict(Counter(x[0] for x in rows))
        words=b"".join(w.to_bytes(8,"little")+k.to_bytes(8,"little") for _,_,w,k in rows)
        report["case_stream_sha256"]=digest(words)
        report["named_results"]=[]
        with gzip.open(args.output/"observations.jsonl.gz","wt",encoding="utf8") as log:
            for category,name,w,k in rows:
                words=checked_words((w,k))
                expected=[1 if admitted(w,k) else 2,exact_product(w,k)]
                for i,fn in enumerate(functions):
                    index=report["abi_calls"]+1
                    log.write(json.dumps({"event":"dispatch","index":index,"function":i,"category":category,
                              "words":[f"{w:016x}",f"{k:016x}"],"expected":f"{expected[i]:016x}"})+"\n")
                    log.flush()
                    observed=int(fn(*words))
                    report["abi_calls"]+=1
                    log.write(json.dumps({"event":"return","index":index,"observed":f"{observed:016x}"})+"\n")
                    assert observed==expected[i],(category,name,hex(w),hex(k),i,hex(observed),hex(expected[i]))
                if name and category=="named":
                    report["named_results"].append({"name":name,"w":f"{w:016x}","k":f"{k:016x}","result":f"{expected[1]:016x}"})
        invalid=[]
        for pos in range(2):
            for value in [True,-1,1<<64,None,1.0,"0"]:
                pair=[0,0];pair[pos]=value;invalid.append(pair)
        invalid += [[0],[0,0,0]]
        for pair in invalid:
            try:
                checked_words(pair)
            except ValueError:
                report["transport_rejections"]+=1
            else:
                raise AssertionError("invalid transport accepted")
        assert report["abi_calls"]==9408 and report["transport_rejections"]==14
        for name,record in report["source"].items():
            assert digest((ROOT/name).read_bytes())==record["sha256"]
        report["status"]="passed"
    except BaseException as e:
        report["status"]="failed"
        report["error"]=repr(e)
        raise
    finally:
        report["wall_seconds"]=time.monotonic()-start
        report["max_rss_kib"]=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        save(args.output/"RESULT.json",report)
        print(json.dumps({k:v for k,v in report.items() if k in {"status","abi_calls","transport_rejections","error","wall_seconds","max_rss_kib"}}))

if __name__=="__main__":
    main()
