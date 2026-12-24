"""Execute the original NativeRead chain through actual operator MCP records."""
import hashlib,os,stat,sys,types
from pathlib import Path
_COMMON=Path(__file__).absolute().with_name("ci_common.py")
_fd=os.open(_COMMON,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
_primary=None
try:
    _before=os.fstat(_fd)
    if not stat.S_ISREG(_before.st_mode)or _before.st_nlink!=1 or _before.st_size!=14129:raise ValueError("fixed common source shape")
    _raw=b""
    while len(_raw)<14129:
        _part=os.read(_fd,14129-len(_raw))
        if not _part:raise ValueError("short common source")
        _raw+=_part
    if os.read(_fd,1)or hashlib.sha256(_raw).hexdigest()!="0753fb036d401cf64bbb9fa0509751350df50fc1b1b4de6fce3fe3178cd6b34d":raise ValueError("fixed common source pin")
    _stamp=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    if _stamp(_before)!=_stamp(os.fstat(_fd))or _stamp(_before)!=_stamp(_COMMON.lstat()):raise ValueError("common source custody")
except BaseException as _error:_primary=_error;raise
finally:
    try:os.close(_fd)
    except BaseException as _error:
        if _primary is None:raise
        _primary.add_note("common source close: "+repr(_error))
C=types.ModuleType("_native_ci_common_"+Path(__file__).stem);C.__file__=str(_COMMON);C.__package__=""
sys.modules[C.__name__]=C
exec(compile(_raw,str(_COMMON),"exec",dont_inherit=True,optimize=0),C.__dict__)

import argparse,json,traceback
SCHEMA="hepta.audit.native-read-disposable-ci-pipeline.v1"
FIRST=("request","business","store","artifact","carrier","collection","launcher")
SLOT_KIND={"CURRENT_INVENTORY_INPUTS.json":"inventory","READ_SET_INPUTS.json":"read_set",
 "CAPSULE_SOURCE_PINS.json":"capsule","WORD_READ_SET_INPUTS.json":"word_set",
 "WORD_LAUNCHER_INSTALL_FIXTURES.json":"word_set","WORD_CAPSULE_INPUTS.json":"word_capsule",
 "WORD_READ_WORKER_INPUTS.json":"worker","WORD_READ_WORKER_ORIGINAL_FIXTURES.json":"worker"}
class Pipeline:
    def __init__(self,cfg,captures,commands_module,rebind):
        self.cfg=cfg;self.c=captures;self.core=Path(cfg["core_source"]["path"]);self.runtime=Path(cfg["runtime_source"]["path"])
        self.root=C.absolute(cfg["workspace"]);self.root.mkdir(mode=0o700)
        self.python=cfg["python"]["path"];self.environment=dict(cfg["environment"])
        self.owners=commands_module.Commands(captures,self.core,self.root/"commands",self.environment)
        self.report={"schema":SCHEMA,"status":"STARTED","source_pair":{n:cfg[n+"_source"]for n in("runtime","core")},
          "phases":{},"data_authors":{},"source_groups":{},"contracts":{},"original_processes_closed":True,
          "native_qualification_inherited":False,"runtime_owner_observed":False,"installed_success_consumed":False,
          "complete_pipeline_passed":False,"errors":[]}
        inputs=self.root/"inputs";inputs.mkdir(mode=0o700)
        for kind in("core","runtime"):
            original=captures.reference(cfg["source_rows"][kind],cap=4<<20)
            C.publish(inputs/(kind.upper()+"_SOURCE_ROWS.json"),original,0o400)
        self.assets=cfg["original_assets"];self.compiler=self.assets["B3.image.bin"]
        captures.reference(self.compiler,cap=1<<20)
        self.plan=C.decode(captures.reference(self.assets["PIPELINE_PLAN.json"],cap=65536))
        C.require(self.plan["schema"]=="hepta.audit.native-read-word-inline-fresh-pipeline-plan.v1"
          and self.plan["source_controls"]["all_methods"]==234
          and self.plan["source_controls"]["all_modules"]==17,"original complete pipeline plan")
        self.specs={x["phase"]:x for x in self.plan["phases"]}
        C.require(len(self.specs)==14,"original phase inventory")
        self.selection=rebind.bind_initial(captures,self.assets,self.python,self.runtime,self.core,self.root,cfg["authority"])
        self.files=self.selection["files"];self.rebind=rebind
        self.inputs={};self.sources={};self.phases={};self.authors={};self.slots={};self.contracts={}
        self.remote_closed=True
    def ref(self,path,cap=64<<20):return self.c.pin(path,cap=cap)
    def json(self,row,cap=64<<20):return C.decode(self.c.reference(row,cap=cap))
    def save(self,name,value):return C.publish(self.root/name,C.wire(value),0o400)
    def direct(self,label,entry,args,seconds,env=None):
        self.c.reference(entry,cap=1<<20)
        return self.owners.run(label,[self.python,"-I","-B",entry["path"],*map(str,args)],self.core,seconds,env)
    def require_report(self,path,*,status="PASS"):
        row=self.ref(path);value=self.json(row)
        C.require(value.get("status")==status,"original report failed: "+str(path))
        C.require(not value.get("evidence_errors"),"original evidence closure failed")
        return row,value
    def prepare_base(self):
        out=self.root/"execution-inputs-r1"
        args=["--mode","base","--core-root",str(self.core),"--core-rows",str(self.root/"inputs/CORE_SOURCE_ROWS.json"),
          "--runtime-root",str(self.runtime),"--runtime-rows",str(self.root/"inputs/RUNTIME_SOURCE_ROWS.json"),
          "--overlay-rows",self.files["PACKAGE_SOURCE_ROWS.json"]["path"],"--runtime-commit",C.RUNTIME["commit"],
          "--runtime-tree",C.RUNTIME["tree"],"--runtime-rows-sha256",C.RUNTIME_ROWS_PIN["sha256"],"--output",str(out)]
        self.direct("prepare-base",self.files["prepare_execution_inputs.py"],args,60)
        actual=self.json(self.ref(out/"REPORT.json"))
        C.require(actual.get("passed")is True and actual.get("phase")is None,"original base preparation")
        self.base=self.ref(out/"RUN_INPUTS.json");self.context=self.json(self.base)["context"]
        self.report["base_inputs"]=self.base;self.report["adapter_rebinding"]=self.selection["report"]
    def source_authors(self):
        helper=self.files["run_original_source_gate.py"];out=self.root/"author-controls-r1"
        args=["--inputs",self.base["path"],"--inputs-sha256",self.base["sha256"],"--output",str(out),"--action","author-controls"]
        self.direct("author-controls",helper,args,180)
        controls,value=self.require_report(out/"REPORT.json")
        C.require(value["tests"]==21 and value["skipped"]==0 and value["complete_source_unchanged"]is True,"complete original author21")
        out=self.root/"authors-r1"
        args=["--inputs",self.base["path"],"--inputs-sha256",self.base["sha256"],"--output",str(out),"--action","authors",
          "--controls-report",controls["path"],"--controls-report-sha256",controls["sha256"]]
        self.direct("source-write-and-check",helper,args,480)
        self.author_report,value=self.require_report(out/"REPORT.json")
        C.require(value["programs"]==12 and value["schema_partitions"]==2
          and value["complete_source_unchanged"]is True and len(value["commands"])==2,"original complete source author")
        self.generated=self.ref(out/"write/GENERATED_PROGRAMS.json")
        C.require({k:self.generated[k]for k in("bytes","sha256")}==value["generated_programs"],"actual generated pin")
        self.selection=self.rebind.bind_authors_after_generation(self.c,self.selection,self.base,self.generated,self.compiler)
        self.files=self.selection["files"];self.report["late_author_rebinding"]=self.selection["late_report"]
        self.report["author_controls"]=controls;self.report["authors"]=self.author_report;self.report["generated_programs"]=self.generated
    def first_source_groups(self):
        args=["--authors-report-sha256",self.author_report["sha256"],"--runtime-commit",C.RUNTIME["commit"],
          "--runtime-tree",C.RUNTIME["tree"],"--base-inputs-sha256",self.base["sha256"],"--base-inputs-bytes",self.base["bytes"]]
        self.direct("first-seven-source",self.files["RUN_FIRST_SEVEN_SOURCE.py"],args,780)
        row,result=self.require_report(self.root/"first-seven-source-r1/REPORT.json",status="PASS_PUBLIC_SOURCE_HELPERS")
        C.require(result["tests"]==97 and result["skipped"]==0 and result["phases_count"]==7,"complete original first97")
        C.require(tuple(r["phase"]for r in result["phases"])==FIRST,"original first-seven order")
        for item in result["phases"]:
            name=item["phase"];self.c.reference(item["run_inputs"]);self.c.reference(item["report"])
            self.inputs[name]=item["run_inputs"];self.sources[name]=item["report"]
            self.report["source_groups"][name]=item["report"]
        self.report["first_seven_source"]=row
    def prepare_phase(self,name):
        C.require(name in self.specs and name not in self.inputs,"one original phase preparation")
        files={filename:self.generated if filename=="GENERATED_PROGRAMS.json"else self.slots[filename]["data"]
          for filename in self.specs[name]["phase_files"]}
        selection=self.save("selection-"+name+".json",{"schema":"hepta.hia.native-read-phase-data-selection.v1","phase":name,"files":files})
        out=self.root/("phase-inputs-"+name)
        args=["--mode","phase","--base-inputs",self.base["path"],"--base-inputs-sha256",self.base["sha256"],
          "--selection",selection["path"],"--selection-sha256",selection["sha256"],"--output",str(out)]
        self.direct("prepare-"+name,self.files["prepare_execution_inputs.py"],args,60)
        value=self.json(self.ref(out/"REPORT.json"))
        C.require(value.get("passed")is True and value.get("phase")==name,"actual phase preparation")
        self.inputs[name]=self.ref(out/"RUN_INPUTS.json")
    def source_group(self,name):
        if name in self.sources:return
        if name not in self.inputs:self.prepare_phase(name)
        ip=self.inputs[name];out=self.root/("source-"+name)
        args=["--inputs",ip["path"],"--inputs-sha256",ip["sha256"],"--output",str(out),"--action","helper-controls","--group",name]
        self.direct("source-"+name,self.files["run_original_source_gate.py"],args,180)
        row,value=self.require_report(out/"REPORT.json");count=sum(v for _,v in self.specs[name]["source_suites"])
        C.require(value["tests"]==count and value["skipped"]==0 and value["complete_source_unchanged"]is True,"complete original source group")
        self.sources[name]=row;self.report["source_groups"][name]=row

    def bridge(self,label,entry,args,owner_seconds,discriminator,completion_value,report_path,extra=()):
        C.require(label not in self.report.get("transports",{}),"one original transport attempt")
        command_inputs=[self.cfg["python"],entry]
        for row in extra:
            if row["path"]not in{v["path"]for v in command_inputs}:command_inputs.append(row)
        for row in command_inputs:self.c.reference(row,cap=64<<20,links=None if row["path"]==self.python else 1)
        pure=owner_seconds is None
        C.require(not pure or(discriminator=="kind"and completion_value in("word_source","file_resource")
          and Path(entry["path"]).name=="capture_word_contract.py"),"explicit owner-free capture only")
        limit=180 if pure else{20:60,90:120,150:180}[owner_seconds]
        value={"schema":"hepta.audit.native-read-ci-original-process-bridge.v1.input",
          "driver":self.cfg["driver"],"binary":self.cfg["binary"],"build_receipt":self.cfg["build_receipt"],
          "runtime_source":self.cfg["runtime_source"],"core_source":self.cfg["core_source"],
          "runtime_config":self.cfg["ordinary_runtime_config"],"host":"ci-original-producers",
          "command":{"host":"ci-original-producers","executable":self.python,"args":["-I","-B",entry["path"],*map(str,args)],
            "cwd":str(self.core),"env":self.environment,"timeout_seconds":limit,"cpu_quota_percent":200,
            "memory_max_bytes":4294967296 if pure else 2147483648,"nice":10,
            "idempotency_key":"hia-ci-producer-"+self.cfg["token"]+"-"+label},
          "command_inputs":command_inputs,
          "producer_owner":None if pure else{"qualification_seconds":owner_seconds,"cleanup_seconds":3},
          "completion":{"discriminator":discriminator,"value":completion_value,"report":str(report_path)},
          "output":str(self.root/("mcp-"+label))}
        selected=self.save("bridge-"+label+".json",value);self.remote_closed=False
        args=["--input",selected["path"],"--expected-input-sha256",selected["sha256"],
          "--expected-bridge-sha256",self.cfg["bridge"]["sha256"]]
        self.direct("mcp-"+label,self.cfg["bridge"],args,480)
        row,result=self.require_report(Path(value["output"])/"REPORT.json")
        C.require(result["terminal_fields_synthesized"]is False and result["process_cancel_calls"]==0
          and result["complete_source_pair_unchanged"]is True and not result["cleanup_errors"],"complete actual MCP transport")
        terminal=self.json(result["original_trio"]["terminal"])
        C.require(terminal["state"]=="succeeded"and terminal["exit_code"]==0
          and terminal["terminal_publication_confirmed"]is True and terminal["output_complete"]is True
          and terminal["output_durable"]is True and not terminal["timed_out"]and not terminal["cancelled"],"original job not complete")
        self.remote_closed=True;self.report.setdefault("transports",{})[label]=row
        return result["original_trio"]
    def base_native_args(self,name,out):
        ip=self.inputs[name];sr=self.sources[name]
        return ["--observer",self.files["run_original_source_gate.py"]["path"],"--inputs",ip["path"],
          "--inputs-sha256",ip["sha256"],"--runtime-commit",C.RUNTIME["commit"],"--runtime-tree",C.RUNTIME["tree"],
          "--authors-report",self.author_report["path"],"--authors-report-sha256",self.author_report["sha256"],
          "--source-report",sr["path"],"--source-report-sha256",sr["sha256"],"--phase",name,
          "--compiler",self.compiler["path"],"--output",str(out)]
    def products(self,name):return self.root/("native-"+name+"-r1")/"products"
    def roots(self,name):
        slot={"inventory":"CURRENT_INVENTORY_INPUTS.json","install":"READ_SET_INPUTS.json",
          "word_install":"WORD_READ_SET_INPUTS.json"}[name]
        manifest=self.json(self.slots[slot]["data"]);names=tuple(manifest["components"])
        expected=("request","business","store","artifact","carrier")if name=="inventory"else("inventory","launcher","collection")
        C.require(set(names)==set(expected),"original component roots inventory")
        roots={}
        for key in expected:
            actual="word_launcher"if name=="word_install"and key=="launcher"else key
            root=self.products(actual);built=self.ref(root/"BUILD.json");wanted=manifest["components"][key]["report"]
            C.require({k:built[k]for k in("bytes","sha256")}==wanted,"actual root BUILD differs from author")
            roots[key]={"path":str(root),"report":wanted}
        selected=self.json(self.inputs[name]);phase=self.json(self.ref(selected["context"]["phase_inputs"]))
        value={"schema":"hepta.hia.native-read-original-component-roots.v1","phase":name,
          "core":{k:C.CORE[k]for k in("commit","tree")},"runtime":{k:C.RUNTIME[k]for k in("commit","tree")},
          "package_map":phase["package_map"],"roots":roots}
        return self.save("roots-"+name+".json",value)
    def installed(self,name):
        release=self.ref(self.products(name)/"collection.hiaset");root=self.products(name)/"depot"/release["sha256"]
        C.require(root.is_dir()and stat.S_IMODE(root.lstat().st_mode)==0o500,"actual installed release directory")
        return release,root
    def native(self,name):
        C.require(name not in self.phases,"native phase cannot be replayed")
        self.source_group(name);out=self.root/("native-"+name+"-r1");args=self.base_native_args(name,out)
        extra=[self.inputs[name],self.author_report,self.sources[name],self.compiler]
        if name in FIRST:entry=self.files["run_original_component.py"]
        elif name in("inventory","install"):
            entry=self.files["run_original_inventory_install.py"];roots=self.roots(name);extra.append(roots)
            args+=["--roots",roots["path"],"--roots-sha256",roots["sha256"]]
        elif name=="capsule":
            entry=self.files["run_original_capsule.py"];release,installed=self.installed("install")
            installation=self.phases["install"]["report"];extra.append(installation)
            args+=["--installation-report",installation["path"],"--installation-report-sha256",installation["sha256"],
              "--release-set",release["path"],"--installed-root",str(installed)]
        elif name=="word_launcher":
            entry=self.files["run_original_word_launcher.py"];release,installed=self.installed("install")
            installation=self.phases["install"]["report"];capsule=self.phases["capsule"]["report"];extra.extend([installation,capsule])
            args+=["--native-observer",self.files["run_original_component.py"]["path"],
              "--capsule-observer",self.files["run_original_capsule.py"]["path"],
              "--installation-report",installation["path"],"--installation-report-sha256",installation["sha256"],
              "--capsule-report",capsule["path"],"--capsule-report-sha256",capsule["sha256"],
              "--release-set",release["path"],"--installed-root",str(installed),"--capsule",str(self.products("capsule")/"capsule.bin")]
        elif name=="word_install":
            entry=self.files["run_original_word_install.py"];roots=self.roots(name);word=self.phases["word_launcher"]["report"];extra.extend([roots,word])
            args+=["--native-observer",self.files["run_original_component.py"]["path"],
              "--capsule-observer",self.files["run_original_capsule.py"]["path"],
              "--word-observer",self.files["run_original_word_launcher.py"]["path"],
              "--roots",roots["path"],"--roots-sha256",roots["sha256"],
              "--word-launcher-report",word["path"],"--word-launcher-report-sha256",word["sha256"]]
        elif name in("word_capsule","ordinary"):
            entry=self.files["run_original_word_capsule.py"if name=="word_capsule"else"run_original_word_worker.py"]
            args+=["--native-observer",self.files["run_original_component.py"]["path"],
              "--baseline-observer",self.files["run_original_capsule.py"]["path"],
              "--word-observer",self.files["run_original_word_launcher.py"]["path"],
              "--install-observer",self.files["run_original_word_install.py"]["path"]]
            if name=="word_capsule":
                release,installed=self.installed("word_install");installation=self.phases["word_install"]["report"];extra.append(installation)
                args+=["--installation-report",installation["path"],"--installation-report-sha256",installation["sha256"],
                  "--release-set",release["path"],"--installed-root",str(installed)]
            else:
                capsule=self.phases["word_capsule"]["report"];extra.append(capsule)
                args+=["--capsule-observer",self.files["run_original_word_capsule.py"]["path"],
                  "--capsule-report",capsule["path"],"--capsule-report-sha256",capsule["sha256"],
                  "--read-set-root",str(self.products("word_install")),"--capsule-root",str(self.products("word_capsule"))]
        else:raise ValueError("unknown original phase")
        trio=self.bridge(name,entry,args,150,"phase",name,out/"REPORT.json",extra)
        value=self.json(trio["report"])
        C.require(value["phase"]==name and value["complete_source_unchanged"]is True
          and value["runtime"]=={k:C.RUNTIME[k]for k in("commit","tree")},"same-head original phase report")
        self.c.reference(value["build"],cap=32<<20)
        self.phases[name]=trio;self.report["phases"][name]={"trio":trio,"build":value["build"]}
        return trio

    def author(self,kind):
        C.require(kind not in self.authors and kind in self.plan["data_authors"],"one original author kind")
        spec=self.plan["data_authors"][kind];output=self.root/("io-plan-"+kind+"-r1")
        request={"schema":"hepta.audit.native-read-io-plan-request.v1","kind":kind,
          "inputs":self.base,"generated":self.generated,
          "predecessors":{n:self.phases[n]for n in spec["predecessors"]},
          "slots":{n:self.slots[n]for n in spec["slots"]},
          "contracts":{n:self.contracts[n]for n in spec["contracts"]},
          "reader_manifest":self.files["READER_MANIFEST.json"],
          "authors":{"component":self.files["author_component_slots.py"],"component_model":self.files["component_slot_model.py"],
            "word":self.files["author_word_slots.py"],"word_model":self.files["word_slot_model.py"]},
          "runtime":{k:C.RUNTIME[k]for k in("commit","tree")},"output":str(output),
          "author_output":str(self.root/("data-author-"+kind+"-r1"))}
        rp=self.save("io-request-"+kind+".json",request)
        self.direct("prepare-io-"+kind,self.files["prepare_io_plan.py"],[rp["path"]],60)
        prep=self.ref(output/"REPORT.json");pr=self.json(prep)
        C.require(pr["status"]=="PLAN_PREPARED"and pr["kind"]==kind and pr["author_executed"]is False,"original IO preparation")
        out=self.root/("io-author-run-"+kind+"-r1")
        trio=self.bridge("author-"+kind,self.files["RUN_IO_AUTHOR.py"],
          ["--kind",kind,"--prepared-report-sha256",prep["sha256"]],90,"kind",kind,out/"REPORT.json",[prep,rp,self.base,self.generated])
        result=self.json(trio["report"]);self.c.reference(result["author_report"])
        expected={n for n,k in SLOT_KIND.items()if k==kind}
        C.require(set(result["outputs"])==expected and result["native_executed"]is False,"complete original data outputs")
        for name,row in result["outputs"].items():
            C.require(row["path"]==str(self.root/("data-author-"+kind+"-r1")/name),"original data output coordinates")
            self.c.reference(row);self.slots[name]={"data":row,"author_report":result["author_report"]}
        self.authors[kind]=trio;self.report["data_authors"][kind]={"trio":trio,"author_report":result["author_report"],"outputs":result["outputs"]}
    def contract(self,kind):
        C.require(kind in("word_source","file_resource")and kind not in self.contracts,"one explicit original contract")
        phase="word_launcher"if kind=="word_source"else"word_capsule";ip=self.inputs[phase];out=self.root/("contract-"+kind)
        args=["--observer",self.files["run_original_source_gate.py"]["path"],"--inputs",ip["path"],
          "--inputs-sha256",ip["sha256"],"--runtime-commit",C.RUNTIME["commit"],"--runtime-tree",C.RUNTIME["tree"],
          "--kind",kind,"--output",str(out)]
        trio=self.bridge("contract-"+kind,self.files["capture_word_contract.py"],args,None,"kind",kind,out/"REPORT.json",[ip])
        report=self.json(trio["report"]);expected="WORD_SOURCE_CONTRACT.json"if kind=="word_source"else"FILE_RESOURCE_CONTRACT.json"
        C.require(report["kind"]==kind and report["contract"]["path"]==str(out/expected)
          and report["complete_source_unchanged"]is True and report["native_executed"]is False,"original captured contract")
        self.c.reference(report["contract"]);self.contracts[kind]={**trio,"inputs":ip}
        self.report["contracts"][kind]={"selection":self.contracts[kind],"contract":report["contract"],
          "producer_internal_owner":None,"transport_seconds":180,"native_executed":False}
    def products_for_subject(self):
        release,installed=self.installed("word_install")
        capsule=self.ref(self.products("word_capsule")/"capsule.bin")
        identity=self.ref(self.products("word_capsule")/"native-identity.json")
        reports={key:self.report["phases"][name]["build"]for key,name in
          (("installation","word_install"),("capsule","word_capsule"),("ordinary_read","ordinary"))}
        for row in(release,capsule,identity,*reports.values()):self.c.reference(row)
        return {"collection":release,"installed_root":str(installed),"capsule":capsule,"native_identity":identity,"reports":reports}
    def subject(self,mode,products=None,domain=None):
        out=self.root/("declared-"+mode+"-r1")
        cfg={"schema":"hepta.audit.declared-native-read-subject-author-input.v1","mode":mode,"output":str(out),
          "source_observer":self.files["run_original_source_gate.py"],"base_inputs":self.base,
          "core_validator":self.ref(self.core/"hepta/hia_native_read_release_subject.py"),
          "runtime_evidence":self.ref(self.runtime/"src/mcp/runtime/hia_native_read_evidence.py"),
          "retained_b3":self.compiler,"independent_domain":domain,"products":products}
        selected=self.save("declared-"+mode+"-input.json",cfg)
        self.direct("declared-"+mode,self.files["RUN_SUBJECT_AUTHOR.py"],
          ["--mode",mode,"--config",selected["path"],"--config-sha256",selected["sha256"]],180)
        wrapper,w=self.require_report(self.root/("declared-"+mode+"-owner-r1")/"REPORT.json")
        author,value=self.require_report(out/"REPORT.json");key="independent_domain"if mode=="domain"else"subject"
        C.require(w["author_report"]==author and w["products"]==value["products"]
          and set(value["products"])=={key},"actual subject author original report")
        product=value["products"][key];self.c.reference(product)
        self.report[mode]={"wrapper":wrapper,"author":author,"product":product}
        return product
    def ledger(self,domain,subject):
        policy_out=self.root/"ledger-policy-r1"
        plan=self.save("ledger-policy-input.json",{"schema":"hepta.audit.native-read-ledger-input.v1",
          "action":"build-policy","base_inputs":self.base,"compiler":self.compiler})
        entry=self.files["initialize_declared_ledger.py"]
        self.direct("ledger-policy",entry,["--action","build-policy","--inputs",plan["path"],
          "--inputs-sha256",plan["sha256"],"--output",str(policy_out)],180)
        policy,p=self.require_report(policy_out/"REPORT.json")
        C.require(p["native_execution_observed"]is True and p["complete_source_unchanged"]is True
          and p["original_command_seconds"]==20 and p["cleanup_seconds"]==3,"original ledger policy20/3")
        out=self.root/"ledger-initialize-r1"
        plan=self.save("ledger-initialize-input.json",{"schema":"hepta.audit.native-read-ledger-input.v1",
          "action":"initialize","base_inputs":self.base,"domain":domain,"subject":subject,
          "subject_author_report":self.report["subject"]["author"],"authority":self.cfg["authority"],
          "policy_report":policy,"journal_root":self.cfg["journal_root"]})
        self.direct("ledger-initialize",entry,["--action","initialize","--inputs",plan["path"],
          "--inputs-sha256",plan["sha256"],"--output",str(out)],180)
        row,value=self.require_report(out/"REPORT.json")
        C.require(value["native_execution_observed"]is True and value["complete_source_unchanged"]is True
          and value["original_command_seconds"]==20 and value["cleanup_seconds"]==3
          and value["authority"]["input"]==self.cfg["authority"],"original declared ledger initialize")
        configuration=value["products"]["configuration"];self.c.reference(configuration)
        self.report["ledger"]={"policy":policy,"initialization":row,"configuration":configuration}
        return configuration
    def fixed_store(self):
        ordinary=self.phases["ordinary"];build=self.report["phases"]["ordinary"]["build"]
        output=self.root/"fixed-store-r1"
        child={"schema":"hepta.audit.native-read-fixed-store-seed-plan.v1",
          "core":{k:C.CORE[k]for k in("commit","tree")},"runtime":{k:C.RUNTIME[k]for k in("commit","tree")},
          "run_inputs":self.inputs["ordinary"],"source_helper":self.files["run_original_source_gate.py"],
          "projection":self.files["fixed_store_projection.py"],"ordinary_reader":self.files["run_original_word_worker.py"],
          "authority":self.cfg["authority"],"ordinary_report":ordinary["report"],"ordinary_build":build,
          "word_roots":{"read_set":str(self.products("word_install")),"capsule":str(self.products("word_capsule"))},
          "output":str(output/"products")}
        childpin=self.save("fixed-store-child-plan.json",child)
        plan={"schema":"hepta.audit.native-read-fixed-store-observer.v1.plan",
          "core":child["core"],"runtime":child["runtime"],"reader_manifest":self.files["READER_MANIFEST.json"],
          "child":self.files["seed_fixed_store.py"],"child_plan":childpin,
          "ordinary_terminal":ordinary["terminal"],"ordinary_terminal_read":ordinary["terminal_read"],
          "owner_validator":self.files["initialize_declared_ledger.py"],"output":str(output)}
        planpin=self.save("fixed-store-plan.json",plan)
        trio=self.bridge("fixed-store",self.files["run_fixed_store_seed.py"],
          ["--plan",planpin["path"],"--plan-bytes",planpin["bytes"],"--plan-sha256",planpin["sha256"]],
          150,"phase","fixed_store",output/"REPORT.json",[planpin,childpin])
        value=self.json(trio["report"])
        C.require(value["native_execution_observed"]is True and value["complete_source_unchanged"]is True
          and value["ordinary_worker_reexecuted"]is False,"original fixed seven Store calls")
        seed=self.ref(output/"products/SEED.json");self.report["fixed_store"]={"trio":trio,"seed":seed}
        return seed
    def execute(self):
        self.prepare_base();self.source_authors();self.first_source_groups()
        for name in FIRST[:5]:self.native(name)
        self.author("inventory");self.native("collection");self.native("launcher");self.native("inventory")
        self.author("read_set");self.native("install");self.author("capsule");self.native("capsule");self.native("word_launcher")
        self.contract("word_source");self.author("word_set");self.native("word_install")
        self.author("word_capsule");self.native("word_capsule");self.contract("file_resource")
        self.author("worker");self.native("ordinary")
        products=self.products_for_subject();domain=self.subject("domain");subject=self.subject("subject",products,domain)
        ledger=self.ledger(domain,subject);seed=self.fixed_store()
        C.require(len(self.phases)==14 and len(self.authors)==6 and len(self.sources)==14
          and sum(sum(v for _,v in self.specs[n]["source_suites"])for n in self.sources)==234,"complete same-head pipeline inventory")
        self.report["native_products"]={"domain":domain,"subject":subject,"ledger_config":ledger,
          "ordinary_report":products["reports"]["ordinary_read"],"store_seed":seed,
          "installed_root":products["installed_root"],"collection":products["collection"],
          "capsule":products["capsule"],"native_identity":products["native_identity"]}
        self.report["complete_pipeline_passed"]=True

def run(input_path,expected):
    held=C.Capture();held.read(_COMMON,{"bytes":14129,"sha256":"0753fb036d401cf64bbb9fa0509751350df50fc1b1b4de6fce3fe3178cd6b34d"})
    C.require(held.files[str(_COMMON)][1]==_stamp(_before),"initial common source identity")
    held.modules.append((C.__name__,C,str(_COMMON)))
    raw=held.read(input_path,cap=4<<20);C.require(C.sha(raw)==expected,"independent pipeline input")
    cfg=C.decode(raw);C.closed(cfg,("schema","core_source","runtime_source","source_rows","original_assets","python",
      "authority","ordinary_runtime_config","binary","build_receipt","driver","bridge","implementation",
      "workspace","journal_root","environment","token"),"pipeline input")
    C.require(cfg["schema"]==SCHEMA+".input"and os.getuid()==os.geteuid()!=0
      and sys.flags.isolated and sys.dont_write_bytecode,"original nonadministrator pipeline")
    for name in("core","runtime"):
        C.require(cfg[name+"_source"]==C.selected_source(cfg[name+"_source"]["path"],name),"fixed source pair")
    held.reference(cfg["python"],cap=128<<20,links=None)
    C.require(sys.executable==cfg["python"]["path"],"actual selected interpreter")
    for row in(cfg["authority"],cfg["ordinary_runtime_config"],cfg["build_receipt"],cfg["driver"],cfg["bridge"]):held.reference(row,cap=8<<20)
    C.require(cfg["driver"]=={"path":str(Path(cfg["runtime_source"]["path"])/C.DRIVER_REL),**C.DRIVER_PIN},"actual product consumer source")
    implementations=cfg["implementation"]
    C.closed(implementations,("ci_commands.py","rebind_original_adapters.py","run_original_pipeline.py"),"pipeline implementation")
    C.require(implementations["run_original_pipeline.py"]["path"]==str(Path(__file__).absolute()),"pipeline origin")
    held.reference(implementations["run_original_pipeline.py"],cap=1<<20)
    commands=held.module(implementations["ci_commands.py"]["path"],"_native_ci_commands",
      {k:implementations["ci_commands.py"][k]for k in("bytes","sha256")})
    rebind=held.module(implementations["rebind_original_adapters.py"]["path"],"_native_ci_adapter_rebind",
      {k:implementations["rebind_original_adapters.py"][k]for k in("bytes","sha256")})
    driver=C.source_driver(held,cfg["runtime_source"]["path"])
    primary=None;pipeline=None;before=None;result=None
    try:
        pipeline=Pipeline(cfg,held,commands,rebind)
        C.publish(pipeline.root/"INPUT.json",raw,0o600)
        before={name:driver.source_snapshot(cfg[name+"_source"])for name in("core","runtime")}
        pipeline.report["source_before"]={n:C.publish(pipeline.root/(n+"-source-before.json"),C.pretty(v),0o600)for n,v in before.items()}
        pipeline.execute()
    except BaseException as error:
        primary=error
        if pipeline is not None:pipeline.report["errors"].append({"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()})
    finally:
        if pipeline is not None:
            if before is not None:
                try:
                    after={name:driver.source_snapshot(cfg[name+"_source"])for name in("core","runtime")}
                    pipeline.report["source_after"]={n:C.publish(pipeline.root/(n+"-source-after.json"),C.pretty(v),0o600)for n,v in after.items()}
                    C.require(after==before,"complete pipeline source changed")
                    pipeline.report["complete_source_unchanged"]=True
                except BaseException as error:
                    pipeline.report["errors"].append({"where":"source closure","error":repr(error)})
                    if primary is None:primary=error
                    else:primary.add_note("source closure: "+repr(error))
            try:
                held.recheck();pipeline.report["captured_inputs"]=held.rows()
                pipeline.report["captured_inputs_unchanged"]=True
            except BaseException as error:
                pipeline.report["errors"].append({"where":"input closure","error":repr(error)})
                if primary is None:primary=error
                else:primary.add_note("input closure: "+repr(error))
            pipeline.report["orchestration_commands"]=pipeline.owners.rows
            pipeline.report["original_processes_closed"]=pipeline.owners.all_closed and pipeline.remote_closed
            pipeline.report["status"]="PASS"if(primary is None and pipeline.report["complete_pipeline_passed"]
              and pipeline.report.get("complete_source_unchanged")is True and pipeline.report.get("captured_inputs_unchanged")is True
              and pipeline.report["original_processes_closed"])else"FAIL"
            try:result=C.publish(pipeline.root/"REPORT.json",C.pretty(pipeline.report),0o600)
            except BaseException as error:
                if primary is None:primary=error
                else:primary.add_note("pipeline publication: "+repr(error))
    if primary is not None:raise primary
    C.require(result is not None and pipeline.report["status"]=="PASS","complete pipeline not qualified")
    print(json.dumps({"status":"PASS","kind":"ci-original-native-read-pipeline","report":result["path"],
      "bytes":result["bytes"],"sha256":result["sha256"]},sort_keys=True))
    return result
def main():
    p=argparse.ArgumentParser(allow_abbrev=False);p.add_argument("--input",required=True)
    p.add_argument("--expected-input-sha256",required=True);a=p.parse_args()
    run(a.input,a.expected_input_sha256)
if __name__=="__main__":main()
