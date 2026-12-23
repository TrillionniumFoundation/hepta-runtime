"""Capture a live plan only after actual same-source Rust and binary evidence exists."""
import argparse,os,sys,time
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).absolute().parent
sys.path.insert(0,str(HERE))
import live_read_capture as capture
import live_read_protocol as p
import live_read_release_gate as release_gate
import live_read_transport as transport
from qualify_live_read import DRIVER_FILES, admit_staging, driver_paths
CORE = {'root': '/home/qq/hia-core-native-subject-evidence-domains-author-a79e-r1/Core',
 'commit': '866105d23c472ea8ccff269909c90f1351b736a7',
 'tree': 'b97dbfbfb01586f4f04a688e28ddddf1a63dc7c5',
 'files': 4710,
 'bytes': 145243434}
LOCAL={"config":"manager-success/staging-r1/runtime-config.json",
       "staging":"manager-success/staging-r1/STAGING.json",
       "success_manifest":"manager-success/staging-r1/success-manifest.original.json",
       "subject":"evidence/selection-r1/subject.json","profile":"evidence/selection-r1/profile.json",
       "ledger":"evidence/selection-r1/ledger.json","entry":"evidence/selection-r1/entry.json",
       "artifacts":"evidence/preparation-r1/ARTIFACTS.json","core_rows":"CORE_SOURCE_ROWS.json"}
def prepare(args):
    return prepare_selected(args,None)

def prepare_selected(args,context):
    deadline=time.monotonic()+60;captured={};raws={}
    selected_core=CORE if context is None else context.core
    business_core=p.BUSINESS_SOURCE["core"] if context is None else context.business_core
    catalog=p.CATALOG if context is None else context.catalog
    locations=LOCAL if context is None else context.local
    collection_path=p.absolute(args.collection)
    def keep(name,path,maximum=16<<20):
        raw,row=capture.read(p.absolute(str(path)),maximum,deadline)
        captured[name]={"path":row["path"],"maximum":maximum,**p.pin(raw)};raws[name]=raw
        return raw
    root=Path(p.absolute(args.inputs))
    for name,path in locations.items():keep(name,root/path,65536 if name=="evidence_domain" else 16<<20)
    binary,binrow=capture.read(args.binary,1<<30,deadline)
    p.require(len(binary)>=64 and binary[:6]==b"\x7fELF\x02\x01" and binary[18:20]==b"\x3e\0","actual Linux x86_64 ELF required")
    runtime={"path":binrow["path"],**p.pin(binary)}
    if args.release_inputs is not None:
        p.require(args.build_report is None and args.runtime_rows is None and args.jobctl is not None
          and not any(getattr(args,"prior_"+k) for k in ("report","receipt","exit","started")),"closed original release input selection")
        selection=p.decode(keep("release_inputs",args.release_inputs,1<<20))
        p.require(set(selection)=={"schema","files"} and selection["schema"]=="hepta.native-read-release-gate-inputs.v1"
          and type(selection["files"]) is dict,"closed actual release input manifest")
        material={}
        for key,row in selection["files"].items():
            raw=keep("release-"+key,row["path"],1<<30 if key=="archive" else 64<<20)
            p.check_pin(raw,row);material[key]=raw
        admission,members=release_gate.admit_for_catalog(material,catalog)
        p.require(admission["build_pair_core"]==business_core,"actual release Core differs from business Core")
        jobctl=keep("jobctl",args.jobctl,512<<20)
        jobrow=capture.read(args.jobctl,512<<20,deadline)[1]
        p.require(binary==members["hepta-runtime"] and jobctl==members["hepta-runtime-jobctl"]
          and binrow["mode"]==jobrow["mode"]==0o755,"two exact private executable copies required")
        rows=admission["source_rows"];tree=admission["runtime_source"]["tree"]
        rowspath=p.absolute(args.output)+".runtime-rows.json"
        transport.save(rowspath,p.wire(rows,True));keep("runtime_rows",rowspath)
        gate={k:v for k,v in admission.items() if k not in ("source_rows","source_sha_rows")}
    else:
        p.require(args.build_report is not None and args.runtime_rows is not None and args.jobctl is None,
                  "complete original dev report/source selection required")
        keep("runtime_rows",args.runtime_rows);keep("rust_report",args.build_report,4<<20)
        rows=p.decode(raws["runtime_rows"]);rust=p.decode(raws["rust_report"])
        p.require(type(rows) is list and rows==sorted(rows,key=lambda r:r["path"]),"full sorted Runtime Git rows required")
        tree=capture.tree_hash(rows);p.require(rust["candidate_tree"]==tree,"actual Rust source differs")
        logs={}
        for feature in ("nextest-all-features","nextest-no-default-features"):
            logs[feature]={}
            for stream in ("stdout","stderr"):
                logs[feature][stream]=keep(feature+"-"+stream,Path(args.build_report).parent/(feature+"."+stream))
        prior=None;provided=[getattr(args,"prior_"+k) for k in ("report","receipt","exit","started")]
        if any(provided):
            p.require(all(provided),"all four original continuation records required")
            prior={k:keep("prior-"+k,getattr(args,"prior_"+k),4<<20) for k in ("report","receipt","exit","started")}
        gate=p.check_runtime_gate(rust,runtime,tree,logs,prior)
        p.require(rust["source_rows_sha256"]==p.sha(raws["runtime_rows"]),"original complete Git manifest pin differs")
    info={"root":p.absolute(args.runtime_source),"tree":tree,"files":len(rows),"bytes":sum(r["bytes"] for r in rows)}
    before=capture.snapshot(info["root"],rows,tree,deadline)
    p.require(len(before)==info["files"],"Runtime source capture incomplete")
    pairpath="deploy/contracts/hia-release-pair.json"
    pairraw=keep("runtime_pair_contract",Path(info["root"])/pairpath,1<<20)
    pairrows=[row for row in rows if row["path"]==pairpath]
    p.require(len(pairrows)==1 and pairrows[0]["bytes"]==len(pairraw)
      and pairrows[0]["blob"]==capture.git_blob(pairraw),"captured Runtime pair differs from complete Git source")
    p.check_business_pair_for_core(pairraw,business_core)
    if args.release_inputs is not None:
        expected={r["path"]:r["sha256"] for r in admission["source_sha_rows"]}
        p.require({r["path"]:r["sha256"] for r in before}==expected,"complete actual release source SHA differs")
    corerows=p.decode(raws["core_rows"])
    p.require(len(corerows)==selected_core["files"] and sum(r["bytes"] for r in corerows)==selected_core["bytes"]
      and capture.tree_hash(corerows)==selected_core["tree"],"complete selected helper Core identity differs")
    subject,profile,ledger,config=(p.decode(raws[k]) for k in ("subject","profile","ledger","config"))
    p.require(config["hia_native_read"]==profile and profile["identity"]==subject["identity"]
      and profile["identity"]["catalog_sha256"]==catalog and profile["limits"]==p.LIMITS
      and config["hia_worker_terminal"]["profile"]==p.PROFILE,"explicit current-catalog success profile differs")
    if context is None:admit_staging(raws, config, profile, ledger)
    else:context.admit(raws,config,profile,ledger)
    for name in ("subject","ledger"):
        selected=profile["selection"][name]
        p.require(type(selected) is dict and set(selected)=={"path","sha256"}
          and selected["sha256"]==p.sha(raws[name]),"original selected "+name+" pin differs")
    installed_root=p.absolute(subject["installation"]["root"])
    p.require(collection_path!=installed_root and not collection_path.startswith(installed_root+"/")
      and not installed_root.startswith(collection_path+"/"),"collection must be external to the installed tree")
    ledger_schema="hepta.hia.installed-release-ledger-helper-config.v2" if context is None else context.ledger_schema
    p.require(ledger["schema"]==ledger_schema and len(ledger["modules"])==9,
              "explicit selected nine-module journal required")
    remote={}
    def add(row,maximum=16<<20,retain=False,expected=None):
        path=p.absolute(row["path"]);p.digest(row["sha256"])
        pin=expected or {k:row[k] for k in ("bytes","sha256","mode") if k in row}
        item={"path":path,"maximum":maximum,"retain":retain,"expected":pin}
        if path in remote:p.require(remote[path]==item,"inconsistent immutable locator")
        remote[path]=item
    add({**profile["selection"]["subject"],**p.pin(raws["subject"])},1<<20)
    add({**profile["selection"]["ledger"],**p.pin(raws["ledger"])},1<<20)
    if context is not None:add(context.evidence_domain,65536)
    add({"path":collection_path,**{key:subject["collection"][key] for key in ("bytes","sha256")}},64<<20)
    for key in ("capsule","native_identity"):add(subject[key])
    for key in ("installation","capsule","ordinary_read"):add(subject["evidence"][key]["report"],4<<20)
    for key in ("helper","policy_source","policy_image"):add(ledger[key],1<<20)
    for row in ledger["modules"].values():add(row,1<<20)
    manifest=p.decode(raws["success_manifest"]);selection=config["hia_worker_terminal"]
    p.require(selection["manifest_sha256"]==p.sha(raws["success_manifest"]),"success manifest selection differs")
    add({"path":selection["manifest"],**p.pin(raws["success_manifest"])},1<<20)
    for key in ("policy_source","policy_image","compiler_input","compiler_output","compiler_receipt"):
        p.require(type(manifest.get(key)) is dict,"complete fixed success author material "+key+" missing")
        add(manifest[key],2<<20)
    drivers={}
    paths=driver_paths() if context is None else context.driver_paths()
    for name,path in paths.items():
        raw,row=capture.read(path,1<<20,deadline)
        drivers[name]={"path":row["path"],**p.pin(raw)}
    plan={"schema":"hepta.native-read.current-live-plan.v1" if context is None else context.schema,
       "scope":p.SCOPE if context is None else context.scope,
       "qualification_seconds":150,"cleanup_seconds":3,"runtime_binary":runtime,"runtime_source":info,
       "business_core":business_core,"helper_core":selected_core,"local_inputs":captured,"remote_inputs":[remote[k] for k in sorted(remote)],
       "driver_sources":drivers,"runtime_gate":gate,"source_controls_do_not_authorize_live":True,**p.FALSE_SCOPE}
    if context is not None:plan["evidence_domain"]=dict(context.evidence_domain)
    transport.save(args.output,p.wire(plan,True))
    return {"path":args.output,**p.pin(p.wire(plan,True)),"runtime_binary_executed":False,"live_qualified":False}
def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    for name in ("inputs","runtime-source","binary","collection","output"):
        parser.add_argument("--"+name,required=True)
    for name in ("runtime-rows","build-report","release-inputs","jobctl"):parser.add_argument("--"+name)
    for name in ("report","receipt","exit","started"):parser.add_argument("--prior-"+name)
    args=parser.parse_args();print(p.wire(prepare(args),True).decode(),end="")
if __name__=="__main__":main()
