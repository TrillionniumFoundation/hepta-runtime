"""Native F64 head147 edit, HIA quality rejection, and native exact inverse."""
import argparse, hashlib, json, os, resource, stat, struct, time, traceback
from pathlib import Path
from common import need,sha,loads,encoded,read_regular,pin,Writer
from mcp_bounded import Mcp
from native_quality import NativeQualityGate
RUNTIME_SHA="1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52"
ELF_SHA="0ec33c255385152f08616d2304df9da89e7ce7ba9aae1aecccd69554ddcfee8c"
PARENT_SHA="da7e77018f55126fe75cb83b1013ac117b444314228438a1e1abde866b620e3d"
CHILD_SHA="1b557abbd3826a8e280da9d60c33cc42a731413f8c9fb244335344a61b33f3c7"
INVENTORY_SHA="441e70db1e32889a1b8fa5c981ce7df2da15b032e1da80735b3272194239edb5"
PWORDS_SHA="a41aeb98bc068e0788bca39f4c2f2d2923d9fea97c43d5cd9d3e69498f724956"
CWORDS_SHA="903487ecf10f0d2b1b02da32433ac1a26cedc9b36a2cb75f04c72912549fec56"
QRECEIPT_SHA="b9b273550a13dd06816749f1eee9c8a9dbf8ab5a965fd12d105c1747cdd8951c"
def pinned(path,digest):
    raw=read_regular(path,2*1024*1024);need(sha(raw)==digest,"INPUT_PIN");return raw
def open_runtime(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC);before=os.fstat(fd)
    need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_size==61627936,"RUNTIME_METADATA")
    h=hashlib.sha256()
    while True:
        raw=os.read(fd,65536)
        if not raw:break
        h.update(raw)
    after=os.fstat(fd)
    need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
         (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),"RUNTIME_STABLE")
    need(h.hexdigest()==RUNTIME_SHA,"RUNTIME_PIN");os.lseek(fd,0,os.SEEK_SET);return fd
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--root",type=Path,required=True);ap.add_argument("--binary",type=Path,required=True)
    args=ap.parse_args();root=args.root.resolve();need(root==args.root and root.is_dir(),"RESEARCH_ROOT")
    start=time.monotonic();r0=resource.getrusage(resource.RUSAGE_SELF);c0=resource.getrusage(resource.RUSAGE_CHILDREN)
    out=root/"output";out.mkdir(mode=0o700);w=Writer(out);state=root/"controller-state"
    cfg_raw=read_regular(root/"runtime-config.json",8192);cfg=loads(cfg_raw)
    need(cfg["controller_workspace_roots"]==[str(root)] and cfg["state_dir"]==str(state) and cfg["weight_workers"]=={},"ISOLATED_CONFIGURATION")
    inputs=root/"inputs"
    pw=pinned(inputs/"PARENT_HEAD147.f64le",PWORDS_SHA);cw=pinned(inputs/"CANDIDATE_HEAD147.f64le",CWORDS_SHA)
    inv=loads(pinned(inputs/"HEAD147_WORDS.private.json",INVENTORY_SHA))
    need(inv["parent_checkpoint_sha256"]==PARENT_SHA and inv["candidate_checkpoint_sha256"]==CHILD_SHA,"CHECKPOINT_BINDING")
    need(inv["storage_dtype"]=="F64" and len(inv["words"])==147 and len(pw)==len(cw)==1176,"EXACT_F64_FOOTPRINT")
    for i,row in enumerate(inv["words"]):
        need(row["footprint_index"]==i and bytes.fromhex(row["parent_f64_le_hex"])==pw[i*8:(i+1)*8]
             and bytes.fromhex(row["candidate_f64_le_hex"])==cw[i*8:(i+1)*8],"ALL_147_WORD_IDENTITIES")
    need(sum(row["changed"] for row in inv["words"])==87,"87_ACTUAL_CHANGES")
    qreport=loads(pinned(inputs/"QUALITY_SOURCE_RECEIPT.private.json",QRECEIPT_SHA))
    qrows=[r for r in qreport["observations"] if (r["law"],r["candidate"],r["parent"],r["cohort"])==("learned","direct","e6","pooled")]
    need(len(qrows)==1,"ACTUAL_DIRECT_QUALITY_ROW");q=qrows[0]
    need(q["parent_sha256"]==PARENT_SHA and q["candidate_sha256"]==CHILD_SHA and q["native_reject_mask"]==30,"QUALITY_MODELS")
    qargs=[int(x,16) for x in q["arguments_hex"]];need(len(qargs)==6 and qargs[-1]==2,"QUALITY_ARGUMENT_WORDS")
    header={"__metadata__":{"schema":"hepta.wsp.actual-head147-view.v1","parent_checkpoint_sha256":PARENT_SHA,
      "candidate_checkpoint_sha256":CHILD_SHA,"coordinate_manifest_sha256":INVENTORY_SHA,
      "layout":"w2 rows 0..2 row-major, then b2 indices 0..2"},
      "head147":{"dtype":"F64","shape":[147],"data_offsets":[0,1176]}}
    head=json.dumps(header,sort_keys=True,separators=(",",":")).encode();head+=b" "*((-len(head))%8)
    prefix=struct.pack("<Q",len(head))+head;parent=prefix+pw;child=prefix+cw
    w.put("PARENT.safetensors",parent);w.put("EXPECTED_CANDIDATE.safetensors",child);w.put("ACTIVE.safetensors",parent)
    edits=[{"index":i,"expected_hex":pw[i*8:(i+1)*8].hex(),"replacement_hex":cw[i*8:(i+1)*8].hex()} for i in range(147)]
    w.obj("HEAD147_BINDING.json",{"source_inventory_sha256":INVENTORY_SHA,"parent_checkpoint_sha256":PARENT_SHA,
      "candidate_checkpoint_sha256":CHILD_SHA,"parent_typed_artifact":pin(parent),"candidate_typed_artifact":pin(child),
      "header_bytes":len(prefix),"payload_bytes":1176,"dtype":"F64","tensor_name":"head147","coordinates":147,
      "changed_words":87,"unchanged_words":60,"host_serialization_only":True,"lossy_cast":False})
    server=None;fd=None
    def call(name,arguments,label):
        w.obj(label+"_REQUEST.json",{"name":name,"arguments":arguments})
        value=server.call(name,arguments);w.obj(label+"_RESPONSE.json",value);return value
    def artifact(receipt,wanted):
        path=Path(receipt["artifact_path"]);path.resolve().relative_to(state)
        got=read_regular(path,65536)
        need(got==wanted and receipt["sha256"]==sha(wanted) and receipt["byte_length"]==len(wanted),"NATIVE_ARTIFACT_BYTES")
        need(receipt["source_modified"] is False and receipt["production_eligible"] is False and receipt["behavior_evaluated"] is False,"ARTIFACT_SCOPE")
        return got
    def inspect(path,wanted,body,label):
        d=call("rea_inspect_model",{"path":str(path),"collection":"tensors","hash":"full","offset":0,"limit":16},label+"_INSPECT")
        need(d["source"]["full_sha256"]==sha(wanted) and d["result"]["total"]==1,"INSPECT_IDENTITY")
        t=d["result"]["rows"][0]
        need(t["name"]=="head147" and t["dtype"]=="F64" and t["shape"]==["147"] and t["elements"]=="147" and t["byte_length"]==1176,"NATIVE_TYPED_DESCRIPTOR")
        r=call("rea_read_model",{"path":str(path),"expected_version":d["source"]["observed_version"],
          "expected_header_sha256":d["source"]["header_sha256"],"expected_full_sha256":sha(wanted),
          "tensor_name":"head147","offset":0,"length":1176},label+"_READ")
        need(r["result"]["bytes_hex"]==body.hex() and r["result"]["sha256"]==sha(body),"NATIVE_ALL_WORDS_READBACK")
        return d
    def active(expected,replacement,label):
        need(read_regular(out/"ACTIVE.safetensors",65536)==expected,"ACTIVE_CAS")
        w.put(label+".pending",replacement);os.replace(out/(label+".pending"),out/"ACTIVE.safetensors");w.fsync_root()
        need(read_regular(out/"ACTIVE.safetensors",65536)==replacement,"ACTIVE_READBACK")
    result={"schema":"hepta.wsp.actual-head147-native-transaction.v1","passed":False,
      "source_parent_checkpoint_sha256":PARENT_SHA,"source_candidate_checkpoint_sha256":CHILD_SHA,
      "source_head147_inventory_sha256":INVENTORY_SHA,"runtime_sha256":RUNTIME_SHA,
      "runtime_source_commit":"3c9ee04059f2e9b5f7258b9f1ed7fa6e80e8283d",
      "runtime_source_tree":"0239a5b8aacf88df4aad5a074962e19b7486b4a6",
      "runtime_is_retained_isolated_binary":True,"new_runtime_build":False,
      "native_dtype":"F64","coordinates":147,"changed_words":87,"unchanged_words":60,
      "parent_typed_artifact":pin(parent),"candidate_typed_artifact":pin(child),
      "quality_source_receipt_sha256":QRECEIPT_SHA,"quality_elf_sha256":ELF_SHA,
      "quality_source_is_numeric_diagnostic":True,"quality_source_full_packet_builder_called":False,
      "native_tensor_edit_component":"Rust Runtime immutable single-tensor artifact API",
      "native_quality_component":"HIA emitted machine code",
      "host_components":["typed-input serialization","MCP coordination","isolated active-file CAS"],
      "complete_transaction_hia_native":False,"production_writes":0,"installed_server_modified":False,
      "new_model_forward":0,"new_Actor":0,"new_DP":0,"new_training":0,
      "population_quality_qualified":False,"deployment_authorized":False}
    try:
        fd=open_runtime(args.binary);server=Mcp(fd,out,root/"runtime-config.json",w)
        server.request("initialize",{"protocolVersion":"2026-07-28","capabilities":{},
            "clientInfo":{"name":"wsp29b5-head147-native-transaction","version":"1"}})
        server.send({"jsonrpc":"2.0","method":"notifications/initialized","params":{}})
        all_tools=server.request("tools/list",{})["tools"]
        names={"rea_inspect_model","rea_read_model","rea_model_session_open","rea_model_session_query",
               "rea_model_session_read","weight_artifact_patch","weight_artifact_restore"}
        actual={t["name"]:t for t in all_tools if t["name"] in names}
        need(set(actual)==names and "F64" in actual["weight_artifact_patch"]["description"],"ISOLATED_OFFICIAL_F64_CONTRACT")
        w.obj("ACTUAL_TOOL_CONTRACTS.json",actual)
        pd=inspect(out/"PARENT.safetensors",parent,pw,"PARENT")
        opened=call("rea_model_session_open",{"path":str(out/"PARENT.safetensors"),"expected_sha256":sha(parent)},"SESSION_OPEN")
        need(opened["snapshot_sha256"]==sha(parent) and opened["tensor_count"]==1 and opened["source_modified"] is False,"SNAPSHOT_IDENTITY")
        sid=opened["session_id"]
        directory=call("rea_model_session_query",{"session_id":sid,"collection":"tensors","offset":0,"limit":16},"SESSION_QUERY")
        need(directory["result"]["rows"]==pd["result"]["rows"],"SNAPSHOT_DIRECTORY")
        snap1=call("rea_model_session_read",{"session_id":sid,"offset":0,"length":len(parent)},"SNAPSHOT_BEFORE")
        need(bytes.fromhex(snap1["bytes_hex"])==parent,"INITIAL_SNAPSHOT")
        request={"path":str(out/"PARENT.safetensors"),"expected_sha256":sha(parent),"tensor_name":"head147","edits":edits}
        patched=call("weight_artifact_patch",request,"PATCH147");got=artifact(patched,child)
        w.put("MCP_CANDIDATE.safetensors",got)
        retry=call("weight_artifact_patch",request,"PATCH147_RETRY")
        need(retry["artifact_id"]==patched["artifact_id"] and retry["reused"] is True,"EXACT_RETRY_REUSE");artifact(retry,child)
        inspect(out/"MCP_CANDIDATE.safetensors",child,cw,"CANDIDATE")
        snap2=call("rea_model_session_read",{"session_id":sid,"offset":0,"length":len(parent)},"SNAPSHOT_AFTER")
        need(bytes.fromhex(snap2["bytes_hex"])==parent and snap2["sha256"]==snap1["sha256"],"SNAPSHOT_UNCHANGED")
        active(parent,child,"APPLY")
        with NativeQualityGate(inputs/"QUALITY_GATE.so",ELF_SHA) as gate:
            mask=gate.evaluate_words(qargs);need(gate.calls==1 and mask==30,"ACTUAL_HIA_REJECTION")
        w.obj("HIA_QUALITY_OBSERVATION.json",{"argument_hex":q["arguments_hex"],"native_mask":mask,
          "native_calls":1,"native_sha256":ELF_SHA,"source_receipt_sha256":QRECEIPT_SHA,
          "source_comparison":"/".join(q[k] for k in ("law","candidate","parent","cohort")),"external_statistical_validity_verified":False,"deployment_authorized":False})
        restored=call("weight_artifact_restore",{"artifact_id":patched["artifact_id"]},"RESTORE147")
        final=artifact(restored,parent);w.put("MCP_RESTORED.safetensors",final)
        inspect(out/"MCP_RESTORED.safetensors",parent,pw,"RESTORED")
        active(child,final,"ROLLBACK")
        need(read_regular(out/"PARENT.safetensors",65536)==parent and read_regular(out/"ACTIVE.safetensors",65536)==parent,"FULL_PARENT_RESTORED")
        need(read_regular(root/"runtime-config.json",8192)==cfg_raw,"CONFIG_UNCHANGED")
        need(pinned(inputs/"PARENT_HEAD147.f64le",PWORDS_SHA)==pw and pinned(inputs/"CANDIDATE_HEAD147.f64le",CWORDS_SHA)==cw,"SOURCE_WORDS_UNCHANGED")
        result.update(passed=True,actual_tools=server.counts,native_tools_total=server.tool_total,
          native_patch_calls=2,native_patch_unique_operation=1,native_restore_calls=1,native_quality_calls=1,native_quality_mask=30,
          all_147_candidate_words_match_original_checkpoint_projection=True,
          all_147_restored_words_match_original_parent_projection=True,full_parent_artifact_restored=True,
          parent_snapshot_unchanged=True,exact_retry_reused=True,source_input_words_unchanged=True,
          final_active_sha256=sha(final),patch_artifact_id=patched["artifact_id"],
          restored_artifact_id=restored["artifact_id"],native_patch_changed_bytes=patched["changed_bytes"],
          outer_gzip_checkpoint_not_parsed_or_modified_by_native_component=True)
    except BaseException as ex:
        result["error_type"]=type(ex).__name__;result["error"]=str(ex);w.put("FAILURE.txt",traceback.format_exc().encode())
        raise
    finally:
        if server is not None:
            closed=server.close();result["mcp_close"]=closed
            if closed["exit_code"]!=0 or closed["forced_close"] is not None or closed["trailing_partial_line"] or closed["request_unknown_observed"]:result["passed"]=False
        if fd is not None:os.close(fd)
        r1=resource.getrusage(resource.RUSAGE_SELF);c1=resource.getrusage(resource.RUSAGE_CHILDREN)
        result.update(cpu_self_seconds=(r1.ru_utime+r1.ru_stime)-(r0.ru_utime+r0.ru_stime),
          cpu_waited_children_seconds=(c1.ru_utime+c1.ru_stime)-(c0.ru_utime+c0.ru_stime),
          wall_seconds=time.monotonic()-start,source_script_sha256=sha(Path(__file__).read_bytes()),
          mcp_client_sha256=sha((Path(__file__).parent/"mcp_bounded.py").read_bytes()))
        rp=w.obj("RESULT.private.json",result)
        public={k:v for k,v in result.items() if k not in {"patch_artifact_id","restored_artifact_id","error"}}
        public["private_result_sha256"]=rp["sha256"];pp=w.obj("NATIVE147_RESULT.json",public)
        w.obj("OUTPUT_MANIFEST.private.json",{str(p.relative_to(out)):pin(p.read_bytes()) for p in sorted(out.rglob("*")) if p.is_file()})
        w.fsync_root()
        print(json.dumps({"passed":result["passed"],"result":rp,"public":pp,"out":str(out),
                         "native_tools_total":result.get("native_tools_total"),"quality_mask":result.get("native_quality_mask")},sort_keys=True))
    need(result["passed"],"TRANSACTION_QUALIFICATION")
if __name__=="__main__":main()
