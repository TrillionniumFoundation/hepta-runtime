# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute the actual HIA-produced private ELF replay process and its constructor.

All original call bytes and expected Rust results remain frozen. The Python
observer frames input, records real process status and compares complete JSON.
It supplies no parser/hash/decoder/renderer implementation to the executable.
This private 8-MiB transport does not qualify the public worker lifecycle.
"""
from pathlib import Path
import argparse,collections,ctypes,gzip,hashlib,json,os,re,resource,stat,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'scripts'))
from hia_native_loader import NativeModule
sys.path.insert(0,str(Path(__file__).resolve().parent))
import qualify_rea_elf_parser as baseline
import qualify_rea_elf_captured as captured
SHA=lambda b:hashlib.sha256(b).hexdigest()
PRODUCT="2eea454987202b6836b25cbf9d73d651bc97f07db1dda57e0f0479a1275ed075"
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in("product","packer","reference","corpus","additional","oracle","output"):ap.add_argument("--"+name,type=Path,required=True)
    args=ap.parse_args();out=args.output;out.mkdir(mode=0o700,exist_ok=False);(out/"driver.py").write_bytes(Path(__file__).read_bytes());start=time.monotonic();report={};rows=[];controls=[]
    executable=args.product.resolve(strict=True);product=executable.read_bytes();assert len(product)==942941 and SHA(product)==PRODUCT
    identity=captured.module_identity(args.packer);assert identity["source_sha256"]=="0e732ee297edc85bbd03c5e22197a30a0b5af449a061f109e8b582a972e74b1f"and identity["image_sha256"]=="0903cb84f3e1495df6d909f7d3efcd228092402b58377d1458fdd62e544e5c2a"
    original=args.oracle.read_bytes();assert SHA(original)=="eb21895135140b6b5d3765da4874e269635a4b26dec27b69c2883c506888fe78"
    packet=(args.reference/"producer-input.bin").read_bytes();meta=json.loads((args.reference/"mechanical-code.json").read_bytes());assert SHA(packet)==meta["input_sha256"] and meta["product_sha256"]==PRODUCT
    catalog_raw=(args.corpus/"index.jsonl").read_bytes();catalog=[json.loads(s)for s in catalog_raw.splitlines()];assert len(catalog)==2165 and [r["index"]for r in catalog]==list(range(2165))
    (out/"original-catalog.jsonl").write_bytes(catalog_raw)
    try:
        cases=[]
        for row in catalog:
            wire=(args.corpus/row["request"]).read_bytes();gold=(args.corpus/row["response"]).read_bytes();assert len(wire)==row["request_bytes"]and SHA(wire)==row["request_sha256"]and len(gold)==row["response_bytes"]and SHA(gold)==row["response_sha256"]
            cases.append(("captured-"+str(row["index"]).zfill(6),wire,gold))
        fixtures=baseline.fixtures();control_input=b"".join(struct.pack("<Q",len(wire))+wire for _,wire in fixtures);(out/"original-control-input.bin").write_bytes(control_input)
        old=subprocess.run([str(args.oracle)],input=control_input,capture_output=True,timeout=120);(out/"original-control.stdout").write_bytes(old.stdout);(out/"original-control.stderr").write_bytes(old.stderr);assert old.returncode==0 and not old.stderr
        control_gold=baseline.read_frames(old.stdout);assert len(control_gold)==20
        cases.extend(("existing-control-"+str(n)+"-"+label,wire,gold)for n,((label,wire),gold)in enumerate(zip(fixtures,control_gold)))
        extra_catalog_raw=(args.additional/"additional-corpus/index.json").read_bytes();extra_catalog=json.loads(extra_catalog_raw);extra_gold=baseline.read_frames((args.additional/"original.stdout").read_bytes());assert len(extra_catalog)==len(extra_gold)==88
        (out/"additional-catalog.json").write_bytes(extra_catalog_raw)
        for row,gold in zip(extra_catalog,extra_gold):
            wire=(args.additional/"additional-corpus"/row["label"]/"request.bin").read_bytes();assert len(wire)==row["request_bytes"]and SHA(wire)==row["request_sha256"];cases.append(("additional-"+row["label"],wire,gold))
        assert len(cases)==2273
        batch=b"".join(struct.pack("<Q",len(wire))+wire for _,wire,_ in cases);(out/"native-all-requests.bin").write_bytes(batch)
        trace=out/"native-process.exec.trace";argv=["strace","-f","-e","trace=execve,execveat,open,openat,openat2,clone,clone3,fork,vfork,socket,socketpair,connect","-o",str(trace),"--",str(executable)]
        tick=time.monotonic();run=subprocess.run(argv,input=batch,capture_output=True,timeout=120)
        (out/"native-process.stdout").write_bytes(run.stdout);(out/"native-process.stderr").write_bytes(run.stderr);process={"argv":argv,"returncode":run.returncode,"seconds":time.monotonic()-tick,"input_bytes":len(batch),"input_sha256":SHA(batch),"stdout_bytes":len(run.stdout),"stdout_sha256":SHA(run.stdout),"stderr_bytes":len(run.stderr),"stderr_sha256":SHA(run.stderr)}
        (out/"native-process-terminal.json").write_text(json.dumps(process,sort_keys=True,indent=2)+"\n")
        assert run.returncode==0 and not run.stderr,process
        actual=baseline.read_frames(run.stdout);assert len(actual)==2273
        with(out/"results.jsonl").open("x")as ledger:
            for (label,wire,gold),got in zip(cases,actual):
                folder=out/label;folder.mkdir(mode=0o700);(folder/"request.bin").write_bytes(wire);(folder/"original.json").write_bytes(gold);(folder/"native.json").write_bytes(got)
                row={"label":label,"status":"EXACT"if json.loads(got)==json.loads(gold)else"DIFFERENT","request_sha256":SHA(wire),"original_sha256":SHA(gold),"native_sha256":SHA(got)}
                if row["status"]!="EXACT":row["difference"]={"original":json.loads(gold),"native":json.loads(got)}
                rows.append(row);ledger.write(json.dumps(row,sort_keys=True)+"\n")
        trace_raw=trace.read_bytes();text=trace_raw.decode();calls=[line for line in text.splitlines()if re.search(r"\b(execve|execveat|open|openat|openat2|clone|clone3|fork|vfork|socket|socketpair|connect)\(",line)]
        assert len(calls)==1 and "execve("in calls[0]and str(executable)in calls[0]and "= 0"in calls[0],calls
        (out/"process-boundary.json").write_text(json.dumps({"trace_bytes":len(trace_raw),"trace_sha256":SHA(trace_raw),"observed_calls":calls,"external_programs_after_entry":[],"path_opens_after_entry":[],"network_calls":[],"semantic_host_fallback":False,"scope":"One real HIA-produced ELF process over all 2273 frozen complete calls; private transport only."},sort_keys=True,indent=2)+"\n")
        variants=[("empty",b"",len(product),1184,0xffffffff),("short",packet[:-1],len(product),1184,0xffffffff),("extra",packet+b"\0",len(product),1184,0xffffffff),("output-one-short",packet,len(product)-1,1184,0xfffffffe),("workspace-one-short",packet,len(product),1183,0xfffffffe)]
        for label,at in [("wrong-opcode",8),("reserved",16),("wrong-body-header",24)]:
            raw=bytearray(packet);raw[at]^=1;variants.append((label,bytes(raw),len(product),1184,0xffffffff))
        for row in meta["modules"]:
            for suffix,at in[("first",row["input_offset"]),("last",row["input_offset"]+row["image_bytes"]-1)]:
                raw=bytearray(packet);raw[at]^=1;variants.append((row["role"]+"-"+suffix,bytes(raw),len(product),1184,0xffffffff))
        assert len(variants)==18
        with NativeModule(args.packer,manifest_sha256=identity["manifest_sha256"])as module:
            for label,wire,capacity,workspace,expected in variants:
                folder=out/("constructor-"+label);folder.mkdir(mode=0o700);(folder/"input.bin").write_bytes(wire);tick=time.monotonic()
                code,output,state=module.invoke_raw(wire,output_capacity=capacity,workspace_capacity=workspace,output_fill=0xA5,workspace_fill=0x5A)
                a=captured.snapshot(folder,"entire-output",output);b=captured.snapshot(folder,"entire-workspace",state)
                row={"label":label,"code":code,"expected":expected,"status":"EXACT"if code==expected else"DIFFERENT","seconds":time.monotonic()-tick,"output":a,"workspace":b};controls.append(row);(folder/"result.json").write_text(json.dumps(row,sort_keys=True,indent=2)+"\n")
        assert executable.read_bytes()==product and args.oracle.read_bytes()==original and captured.module_identity(args.packer)==identity
        assert (args.corpus/"index.jsonl").read_bytes()==catalog_raw and (args.additional/"additional-corpus/index.json").read_bytes()==extra_catalog_raw
        counts=dict(collections.Counter(row["status"]for row in rows));control_counts=dict(collections.Counter(row["status"]for row in controls))
        report={"status":"EXACT"if counts=={"EXACT":2273}and control_counts=={"EXACT":18}else"FAILED","calls":2273,"original_captured_calls":2165,"existing_controls":20,"additional_original_comparisons":88,"counts":counts,"constructor_controls":18,"constructor_counts":control_counts,"real_process":process,"seconds":time.monotonic()-start,"native_product_sha256":PRODUCT,"input_profile_bytes":8388608,"complete_original_34_method_gate_qualified":False,"public_worker_qualified":False,"whole_runtime_qualified":False}
        assert report["status"]=="EXACT","actual HIA-produced private process or constructor has differences"
    except BaseException as e:
        if not report:report={"status":"FAILED","error":repr(e),"traceback":traceback.format_exc(),"completed_comparisons":len(rows),"completed_constructor_controls":len(controls),"seconds":time.monotonic()-start,"public_worker_qualified":False}
        raise
    finally:
        (out/"terminal.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)
if __name__=="__main__":main()
