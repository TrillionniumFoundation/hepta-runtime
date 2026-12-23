"""One explicit current-catalog native Read live qualification. No automatic retries."""
import argparse,base64,copy,os,sys,time
from pathlib import Path
sys.dont_write_bytecode=True
HERE=Path(__file__).absolute().parent
sys.path.insert(0,str(HERE))
import live_read_capture as capture
import live_read_protocol as p
import live_read_release_gate as release_gate
import live_read_transport as transport
TEXT=b"Current native Read retained bytes.\n"*31
BINARY=b"\0HIA\xff"+bytes(range(64))
DRIVER_FILES=("live_read_release_gate.py","live_read_capture.py","live_read_protocol.py","live_read_transport.py",
              "qualify_live_read.py","prepare_live_plan.py","run_owned_live_read.py",
              "retained_hia_selfhost_process_owner.py")
def driver_paths():return {name:HERE/name for name in DRIVER_FILES}
JOB_FILES={"request.json":4<<20,"stdin.bin":1<<19,"started.json":16384,"launch.json":16384,
 "child.json":4096,"worker-release-cgroup.json":16384,"worker-release-entry.json":16384,"native-read-process.json":65536,
 "exit.json":1<<20,"exit.witness.json":4096,"worker-terminal-success-custody.json":65536,"worker-terminal-success-retain.bin":256,
 "worker-terminal-success-custody-proof.json":32768,"worker-success-system-manager-observations.jsonl":131072,
 "stdout.log":8<<20,"stderr.log":65536}
def read_pinned(row,deadline,maximum=16<<20):
    p.absolute(row["path"])
    return capture.read(row["path"],maximum,deadline,{k:row[k] for k in ("bytes","sha256")})[0]
def local_records(folder,deadline):
    folder=Path(folder)
    if not folder.exists():return {}
    fd=capture.open_path(folder,directory=True);os.close(fd)
    result={}
    for path in sorted(folder.glob("*.json")):
        raw,row=capture.read(path,4<<20,deadline)
        result[path.stem]={"raw":raw,"data":p.decode(raw),"row":row}
    return result
def decode_records(result,requested,folder):
    folder=Path(folder);folder.mkdir(mode=0o700,exist_ok=False)
    transport.save(folder/"CAPTURE.json",p.wire(result,True))
    rows=result["files"]
    p.require(type(rows) is list and [r["path"] for r in rows]==[r["path"] for r in requested],"full requested observation set differs")
    out={};failures=[]
    for index,(row,request) in enumerate(zip(rows,requested)):
        if "error" in row:
            if request.get("optional") and row.get("optional_absence") is True:out[row["path"]]=None
            else:failures.append((row["path"],row["error"]))
            continue
        raw=base64.b64decode(row["base64"],validate=True) if request["retain"] else None
        if raw is not None:
            p.check_pin(raw,row);transport.save(folder/("%03d.bin"%index),raw)
        expected=request.get("expected")
        if expected is not None:p.require(all(row.get(k)==v for k,v in expected.items()),"observed file identity differs")
        out[row["path"]]=raw if raw is not None else row
    p.require(not failures,"required original evidence missing: "+repr(failures))
    return out
def pending_identity(value):
    p.require(value.get("status") in ("accepted","unknown"),"closed pending state")
    op=value.get("operation");p.require(type(op) is dict,"original pending operation required")
    p.require(type(op.get("host")) is str and type(op.get("job_id")) is str
      and value.get("request_id")=="hia_"+p.digest(op["request_sha256"]),"original pending identity incomplete")
    return op
def rpc_request(tool,arguments):
    if tool=="hia_read":return "tools/call",{"name":tool,"arguments":arguments},False
    p.require(tool=="hia_resource_read" and set(arguments)=={"uri","max_bytes"} and arguments["max_bytes"]==65536,
              "closed public Read/resource request")
    return "resources/read",{"uri":arguments["uri"]},True

def admit_staging(local,config,profile,ledger):
    staging=p.decode(local["staging"])
    p.require(staging.get("schema")=="hepta.hia.native-read-success-manager-staging.v1"
      and staging.get("phase")=="LOCAL_DATA_PREPARED"
      and staging.get("scope")==p.STAGING_SCOPE,
      "original 826 staging scope differs")
    subject=p.decode(local["subject"])
    p.require(subject.get("source")==staging.get("business_source")==p.BUSINESS_SOURCE
      and staging.get("helper_core")==p.HELPER_CORE
      and staging.get("native_seed_source")==p.NATIVE_SEED_SOURCE,
      "complete business, helper, and original native seed domains differ")
    components=subject.get("evidence")
    p.require(type(components) is dict and components==staging.get("component_evidence")
      and set(components)==set(p.COMPONENT_PRODUCERS)
      and all(components[name].get("producer")==producer for name,producer in p.COMPONENT_PRODUCERS.items()),
      "original installation, capsule, and ordinary component producers differ")
    false_fields=("current_host_authority_observed","lease_acquired","lease_released","live_read_qualified",
      "live_release_qualified","manager_invoked","manager_success_qualified","remote_staging_written",
      "runtime_binary_selected","runtime_provider_invoked","rust_start_golden_verified","whole_worker_release_qualified")
    p.require(all(staging.get(name) is False for name in false_fields),"source staging cannot claim live authority")
    p.require(staging.get("profile")==p.PROFILE and staging.get("manager_scope")==p.MANAGER_SCOPE
      and staging.get("limits")==p.LIMITS and staging.get("journal_root")==ledger["journal_root"]
      and staging.get("authority_sha256")==ledger["authority_sha256"]
      and staging.get("original_subject_profile_ledger_entry_unchanged") is True
      and staging.get("source_before_after_equal") is True,"original staging bindings differ")
    host=config["hosts"][profile["host"]]
    authority={"controller_state_dir":config["state_dir"],"execution_mode":host["execution_mode"],
      "host":profile["host"],"remote_state_dir":host["remote_state_dir"],"ssh_target":host["ssh_target"],
      "worker_state_root":profile["state_root"]}
    p.require(staging["authority"]==authority,"staging selected original authority differs")
    for name in ("subject","profile","ledger","entry"):
        p.require(staging["original_inputs"]["evidence/selection-r1/"+name+".json"]==p.pin(local[name]),
                  "original staging "+name+" changed")
    p.require(staging["outputs"]["runtime-config.json"]==p.pin(local["config"])
      and staging["outputs"]["success-manifest.original.json"]==p.pin(local["success_manifest"]),
      "actual staging output bytes differ")
    selected=config["hia_worker_terminal"];policy_root=str(Path(p.absolute(selected["manifest"])).parent)
    p.require(selected["manifest_sha256"]==p.sha(local["success_manifest"]),"selected staging manifest differs")
    restored=copy.deepcopy(config);del restored["hia_worker_terminal"]
    prefixes=restored["hosts"][profile["host"]]["allowed_read_path_prefixes"]
    p.require(prefixes[-1:]==[policy_root] and prefixes.count(policy_root)==1,
              "one explicit original policy prefix required")
    prefixes.pop()
    p.require(p.pin(p.wire(restored,True))==staging["original_inputs"]["evidence/selection-r1/runtime-config.json"]
      and staging["configuration_changes"]==["hia_worker_terminal",
        "hosts."+profile["host"]+".allowed_read_path_prefixes:+"+policy_root],
      "staging does not invert to the original complete config")
    return staging

class Qualification:
    catalog=p.CATALOG
    business_core=p.BUSINESS_SOURCE["core"]
    def driver_paths(self):return driver_paths()
    def __init__(self,plan,output,deadline):
        self.plan,self.output,self.deadline=plan,Path(output),deadline
        self.counter=0;self.session=None;self.sessions=[];self.calls=[];self.local_raw={}
        self.environment={k:os.environ[k] for k in ("PATH","HOME","USER","LOGNAME","SSH_AUTH_SOCK",
                          "XDG_RUNTIME_DIR","DBUS_SESSION_BUS_ADDRESS") if k in os.environ}
        self.environment.update(PYTHONDONTWRITEBYTECODE="1",LANG="C",LC_ALL="C")
        self.driver_raw={}
        paths=self.driver_paths()
        p.require(set(plan["driver_sources"])==set(paths),"complete fixed driver source set required")
        folder=self.output/"captured-driver";folder.mkdir(mode=0o700)
        for name,path in paths.items():
            row=plan["driver_sources"][name]
            p.require(row["path"]==str(path),"driver origin differs")
            self.driver_raw[name]=read_pinned(row,deadline,1<<20)
            transport.save(folder/name,self.driver_raw[name])
        for name,row in plan["local_inputs"].items():
            self.local_raw[name]=read_pinned(row,deadline,row.get("maximum",16<<20))
            transport.save(self.output/("input-"+name+".bin"),self.local_raw[name])
        self.config=p.decode(self.local_raw["config"]);self.subject=p.decode(self.local_raw["subject"])
        self.profile=p.decode(self.local_raw["profile"]);self.entry=p.decode(self.local_raw["entry"])
        self.ledger=p.decode(self.local_raw["ledger"]);self.artifacts=p.decode(self.local_raw["artifacts"])
        self.admit_inputs()
        p.require(self.artifacts["payloads"]=={"text":p.pin(TEXT),"binary":p.pin(BINARY)},"original seed payloads differ")
        self.host=self.config["hosts"][self.profile["host"]]
        p.require(self.host["platform"]=="linux" and self.host["execution_mode"]=="operator",
                  "configured Linux operator host required")
        self.state=Path(self.config["state_dir"])
        self.observer=self.driver_raw["live_read_capture.py"].decode()
    def admit_inputs(self):
        p.require(self.config["hia_native_read"]==self.profile and self.config.get("hia_worker") is None
          and self.profile["artifact_roots"]==[] and self.profile["limits"]==p.LIMITS
          and self.profile["identity"]["catalog_sha256"]==p.CATALOG,"explicit current Read selection required")
        p.require(self.config["hia_worker_terminal"]["profile"]==p.PROFILE,"success custody profile differs")
        admit_staging(self.local_raw,self.config,self.profile,self.ledger)
    def check_business_pair(self,raw):return p.check_business_pair(raw)
    def check_owner(self,raw,job,tool,arguments):
        return p.check_owner(raw,job,tool,arguments,self.config,self.local_raw["subject"],self.profile,self.entry)
    def recheck_local(self):
        for name,row in self.plan["local_inputs"].items():
            p.require(read_pinned(row,self.deadline,row.get("maximum",16<<20))==self.local_raw[name],"original local input changed")
        for name,row in self.plan["driver_sources"].items():
            p.require(read_pinned(row,self.deadline,1<<20)==self.driver_raw[name],"driver source changed")
        read_pinned(self.plan["runtime_binary"],self.deadline,1<<30)
    def source_snapshot(self):
        info=self.plan["runtime_source"];rows=p.decode(self.local_raw["runtime_rows"])
        p.require(len(rows)==info["files"] and sum(r["bytes"] for r in rows)==info["bytes"],"Runtime source inventory differs")
        return capture.snapshot(info["root"],rows,info["tree"],self.deadline)
    def remote(self,operation,**fields):
        self.counter+=1;folder=self.output/("remote-%03d-%s"%(self.counter,operation))
        return transport.readonly_ssh(self.host["ssh_target"],self.observer,
          {"schema":"hepta.native-read.live-readonly-request.v1","operation":operation,**fields},
          cwd=str(HERE),environment=self.environment,output=folder,deadline=min(self.deadline,time.monotonic()+20))
    def remote_sources(self):
        info=self.plan["helper_core"];rows=p.decode(self.local_raw["core_rows"])
        p.require(len(rows)==info["files"] and sum(r["bytes"] for r in rows)==info["bytes"],"Core full source inventory differs")
        return self.remote("source",root=info["root"],tree=info["tree"],rows=rows)["source"]
    def installed(self):
        installation=self.subject["installation"]
        return self.remote("installed",root=installation["root"],inventory=installation["inventory"])["installed"]
    def immutable(self):
        items=self.plan["remote_inputs"]
        result=self.remote("files",files=items)
        return decode_records(result,items,self.output/("immutable-%03d"%self.counter))
    def state_snapshot(self):return self.remote("tree",root=self.profile["state_root"])["state"]
    def open(self,config=None):
        p.require(self.session is None,"one original controller at a time")
        config=config or self.plan["local_inputs"]["config"]["path"];p.absolute(config)
        command=[self.plan["runtime_binary"]["path"],"mcp","--path",str(self.output),"--runtime-config",config]
        self.session=transport.Session(command,cwd=str(HERE),environment=self.environment,
          output=self.output/("controller-%02d"%len(self.sessions)),deadline=self.deadline)
        self.sessions.append(self.session)
    def close(self,primary=None):
        if self.session is not None:
            original=self.session;self.session=None;original.close(primary)
            if primary is None:
                p.require(original.receipt["returncode"]==0 and not original.receipt.get("controller_group_cleanup"),
                          "controller restart must follow original normal termination")
    def owners(self):return local_records(self.state/"hia-worker-release-owners",self.deadline)
    def jobs(self):return local_records(self.state/"jobs",self.deadline)
    def one_call(self,tool,arguments,label,replay=None):
        oldowners,oldjobs=self.owners(),self.jobs()
        method,params,resource=rpc_request(tool,arguments)
        response=p.domain_result(self.session.rpc(method,params),resource)
        pending=None
        if response.get("status") in ("accepted","unknown"):
            pending=pending_identity(response)
            observed=self.session.rpc("tools/call",{"name":"process_wait","arguments":{
              "host":pending["host"],"job_id":pending["job_id"],"timeout_seconds":20}})
            transport.save(self.output/(label+"-wait.json"),p.wire(observed,True))
            response=p.domain_result(self.session.rpc(method,params),resource)
        p.require(response.get("status")=="completed","original native business did not complete; no replacement request")
        owners,jobs=self.owners(),self.jobs()
        matches=[(key,row) for key,row in owners.items() if row["data"].get("tool")==tool
                 and row["data"].get("transport_arguments")==arguments]
        p.require(len(matches)==1,"unique original complete owner missing")
        key,record=matches[0];owner=record["data"];job=jobs[owner["job_id"]]["data"]
        if replay is None:
            p.require(set(owners)==set(oldowners)|{key} and key not in oldowners
              and set(jobs)==set(oldjobs)|{owner["job_id"]} and owner["job_id"] not in oldjobs,"exactly one original launch required")
        else:
            p.require(set(owners)==set(oldowners) and set(jobs)==set(oldjobs)
              and record["raw"]==replay["owner_raw"] and response==replay["response"],"replay replaced owner/job/body")
        if pending is not None:
            p.require(pending["job_id"]==owner["job_id"] and pending["host"]==self.profile["host"]
              and pending["request_sha256"]==owner["prepared"]["worker"]["request_sha256"],"pending original identity changed")
        self.check_owner(record["raw"],job,tool,arguments)
        return self.capture_call(label,record["raw"],owner,job,response,replay)
    def capture_call(self,label,owner_raw,owner,job,response,replay):
        folder=self.output/label;folder.mkdir(mode=0o700)
        for name,raw in (("owner.json",owner_raw),("job.json",p.wire(job,True)),("response.json",p.wire(response,True))):
            transport.save(folder/name,raw)
        status=p.generic_result(self.session.rpc("tools/call",{"name":"process_status","arguments":{
           "host":job["host"],"job_id":job["id"]}}))
        transport.save(folder/"process-status.json",p.wire(status,True))
        p.require(status.get("job_id")==job["id"] and status.get("state")=="succeeded"
          and status.get("exit_code")==0 and status.get("terminal_publication_confirmed") is True,
          "original public process status incomplete")
        remote=job["remote_job_dir"]
        requested=[{"path":remote+"/"+name,"maximum":maximum,"retain":True} for name,maximum in JOB_FILES.items()]
        journal=self.ledger["journal_root"]
        requested += [{"path":journal+"/ledger.bin","maximum":320+144*4096,"retain":True},
                      {"path":journal+"/intent.json","maximum":1<<20,"retain":True,"optional":True},
                      {"path":journal+"/next.bin","maximum":320+144*4096,"retain":True,"optional":True}]
        records=decode_records(self.remote("files",files=requested),requested,folder/"remote-originals")
        files={name:records[remote+"/"+name] for name in JOB_FILES}
        p.require(records[journal+"/intent.json"] is None and records[journal+"/next.bin"] is None,"unfinished journal transaction")
        timing=p.check_native_process(p.decode(files["native-read-process.json"]),files["stdout.log"],files["stderr.log"])
        p.require(files["stderr.log"]==b"","successful native Worker stderr nonempty")
        report=p.decode(files["stdout.log"],canonical=True);worker=owner["prepared"]["worker"]
        p.require(report.get("schema")=="hia-agent-worker-report-v1" and report.get("complete") is True
          and report.get("tool")==owner["tool"] and report.get("response")==response
          and report.get("request_sha256")==worker["request_sha256"] and report.get("profile_sha256")==worker["profile_sha256"]
          and all(report.get(k)==v for k,v in self.profile["identity"].items()),"complete native business report changed")
        entry=p.decode(files["worker-release-entry.json"])
        p.require(entry["schema"]=="hepta.hia.worker-release-entry-capture.v2"
          and entry["subject_sha256"]==p.sha(self.local_raw["subject"]) and entry["entry_sha256"]==p.sha(p.wire(self.entry))
          and entry["job_id"]==job["id"] and entry["request_digest"]==job["request_digest"]
          and entry["image_bytes"]==self.entry["executable"]["bytes"] and entry["stdin_bytes"]==len(owner["prepared"]["params"]["stdin"].encode())
          and entry["native_process_seconds"]==3 and entry["stdin_transport"]=="original-bytes-pipe-v1"
          and entry["image_seals"]==15 and entry["stdin_seals"]==15
          and entry["stdin_sha256"]==p.sha(owner["prepared"]["params"]["stdin"].encode()),"sealed entry binding differs")
        review=p.check_success_proof(files["worker-terminal-success-custody-proof.json"],files,owner_raw,owner,job,records[journal+"/ledger.bin"])
        p.require(bytes.fromhex(p.decode(files["worker-terminal-success-custody-proof.json"])["terminal_request_hex"])[2048:2304]
                  ==files["worker-terminal-success-retain.bin"],"retained success receipt differs from original packet")
        if replay is not None:
            p.require(files["worker-terminal-success-custody-proof.json"]==replay["proof_raw"] and review["keeper"]==replay["review"]["keeper"]
              and records[journal+"/ledger.bin"]==replay["ledger_raw"],"same original keeper/proof/lease did not replay")
        result={"label":label,"job_id":job["id"],"owner_sha256":p.sha(owner_raw),**timing,**review,**p.FALSE_SCOPE}
        transport.save(folder/"REVIEW.json",p.wire(result,True));self.calls.append(result)
        return {"tool":owner["tool"],"arguments":owner["transport_arguments"],"owner_raw":owner_raw,
                "response":response,"proof_raw":files["worker-terminal-success-custody-proof.json"],
                "ledger_raw":records[journal+"/ledger.bin"],"review":review}
    def replay(self,original,label):
        path=self.ledger["journal_root"]+"/ledger.bin"
        requested=[{"path":path,"maximum":320+144*4096,"retain":True}]
        original=dict(original)
        original["ledger_raw"]=decode_records(self.remote("files",files=requested),requested,
                    self.output/(label+"-before"))[path]
        return self.one_call(original["tool"],original["arguments"],label,replay=original)
    def final_source_check(self,before):
        errors=[]
        for key,action in (("runtime",self.source_snapshot),("core",self.remote_sources),
                           ("installed",self.installed),("immutable",self.immutable)):
            try:
                value=action()
                if key=="immutable":
                    value={k:p.pin(v) if isinstance(v,bytes) else v for k,v in value.items()}
                transport.save(self.output/(key+"-after.json"),p.wire(value,True))
                p.require(key in before and value==before[key],"full original "+key+" changed or unavailable")
            except BaseException as error:errors.append(key+": "+repr(error))
        if errors:raise p.Refusal("; ".join(errors))

def runtime_gate(q):
    q.check_business_pair(q.local_raw["runtime_pair_contract"])
    if "release_inputs" not in q.local_raw:
        rust=p.decode(q.local_raw["rust_report"])
        logs={feature:{stream:q.local_raw[feature+"-"+stream] for stream in ("stdout","stderr")}
              for feature in ("nextest-all-features","nextest-no-default-features")}
        prior={k:q.local_raw["prior-"+k] for k in ("report","receipt","exit","started")} if "prior-report" in q.local_raw else None
        return p.check_runtime_gate(rust,q.plan["runtime_binary"],q.plan["runtime_source"]["tree"],logs,prior)
    selection=p.decode(q.local_raw["release_inputs"])
    material={k:q.local_raw["release-"+k] for k in selection["files"]}
    report,members=release_gate.admit_for_catalog(material,q.catalog)
    p.require(report["build_pair_core"]==q.business_core,"actual release Core differs from business Core")
    p.require(p.decode(q.local_raw["runtime_rows"])==report["source_rows"]
      and all(q.plan["runtime_source"][k]==report["runtime_source"][k] for k in ("tree","files","bytes"))
      and {k:q.plan["runtime_binary"][k] for k in ("bytes","sha256")}==report["runtime_binary"],
      "release artifact differs from actual selected source/binary")
    p.require(read_pinned(q.plan["runtime_binary"],q.deadline,1<<30)==members["hepta-runtime"]
      and q.local_raw["jobctl"]==members["hepta-runtime-jobctl"],"both physical release copies differ")
    return {k:v for k,v in report.items() if k not in ("source_rows","source_sha_rows")}

def run(plan,output):
    p.require(plan.get("schema")=="hepta.native-read.current-live-plan.v1" and plan.get("scope")==p.SCOPE
      and plan.get("qualification_seconds")==150 and plan.get("cleanup_seconds")==3,"closed live scope/budget")
    p.require(plan.get("business_core")==p.BUSINESS_SOURCE["core"]
      and {key:plan["helper_core"].get(key) for key in ("commit","tree")}==p.HELPER_CORE,
      "live plan business and helper source domains differ")
    return run_selected(plan,output,Qualification,p.SCOPE,"hepta.native-read-current-live-qualification.v1")

def run_selected(plan,output,qualification_type,scope,report_schema):
    p.require(plan.get("scope")==scope and plan.get("qualification_seconds")==150
      and plan.get("cleanup_seconds")==3,"closed selected live scope/budget")
    output=Path(p.absolute(str(output)));output.mkdir(mode=0o700,exist_ok=False)
    transport.save(output/"PLAN.json",p.wire(plan,True))
    report={"schema":report_schema,"scope":scope,"passed":False,
            "live_started":False,"live_qualified":False,"failure":None,"cleanup_errors":[],
            "source_before":False,"source_after":False,"native_process_seconds":3,
            "process_wall_seconds":20,"cleanup_seconds":3,"qualification_seconds":150,**p.FALSE_SCOPE}
    started=time.monotonic();deadline=started+150;q=None;primary=None;before={}
    try:
        q=qualification_type(plan,output,deadline)
        report["runtime_gate"]=runtime_gate(q)
        q.recheck_local()
        for name,action in (("runtime",q.source_snapshot),("core",q.remote_sources),
                            ("installed",q.installed),("immutable",q.immutable)):
            value=action()
            if name=="immutable":value={k:p.pin(v) if isinstance(v,bytes) else v for k,v in value.items()}
            before[name]=value;transport.save(output/(name+"-before.json"),p.wire(value,True))
        report["source_before"]=True
        p.require(not q.owners() and not q.jobs(),"fresh private controller state required; never relaunch existing fixture")
        transport.save(output/"state-before.json",p.wire(q.state_snapshot(),True))
        q.open();report["live_started"]=True
        textref=q.artifacts["references"]["text"];binaryref=q.artifacts["references"]["binary"]
        pages=[];cursor=None
        for index in range(3):
            arguments={"catalog_sha256":q.catalog,"artifact":textref,"max_bytes":512}
            if cursor is not None:arguments["cursor"]=cursor
            original=q.one_call("hia_read",arguments,"text-page-%d"%index)
            raw,cursor=p.check_response(original["response"],textref,TEXT[index*512:(index+1)*512])
            p.require((cursor is None)==(index==2),"original three page completion differs")
            pages.append(raw);q.replay(original,"text-page-%d-observe"%index)
        p.require(b"".join(pages)==TEXT,"complete text across original cursor pages differs")
        original=q.one_call("hia_read",{"catalog_sha256":q.catalog,"artifact":binaryref,"max_bytes":512},"binary")
        p.require(p.check_response(original["response"],binaryref,BINARY)[1] is None,"binary did not complete")
        q.replay(original,"binary-observe")
        resource=q.one_call("hia_resource_read",{"uri":textref["uri"],"max_bytes":65536},"resource")
        p.require(p.check_response(resource["response"],textref,TEXT)[1] is None,"resource did not complete")
        q.replay(resource,"resource-observe")
        p.require(len(q.jobs())==len(q.owners())==5,"unexpected original owner/job inventory")
        state=q.state_snapshot();owners=q.owners();jobs=q.jobs()
        q.close();q.open()
        q.replay(resource,"resource-controller-recovery")
        p.require(q.state_snapshot()==state and {k:v["raw"] for k,v in q.owners().items()}==
                  {k:v["raw"] for k,v in owners.items()} and set(q.jobs())==set(jobs),"controller reopen changed original state/owners")
        report["same_current_controller_recovery"]=True
        q.close()
        changed=copy.deepcopy(q.config);changed["hia_native_read"]["state_root"]+="-different-observer-state"
        badpath=output/"foreign-authority-config.json";transport.save(badpath,p.wire(changed,True))
        q.open(str(badpath))
        method,params,isresource=rpc_request(resource["tool"],resource["arguments"])
        rejected=False
        try:
            value=q.session.rpc(method,params)
            if value.get("isError") is True:rejected=True
            else:rejected=p.domain_result(value,isresource).get("status")=="rejected"
        except transport.RPCError:rejected=True
        p.require(rejected,"different original authority was accepted")
        q.close()
        p.require(q.state_snapshot()==state and {k:v["raw"] for k,v in q.owners().items()}==
                  {k:v["raw"] for k,v in owners.items()} and set(q.jobs())==set(jobs),"refusal changed original owner/state")
        report.update(text_pages=3,original_jobs=5,original_owner_observations=6,different_authority_refused=True,
                      actual_lease_released=True,live_qualified=True)
    except BaseException as error:
        primary=error;report["failure"]={"type":type(error).__name__,"message":str(error)}
    finally:
        if q is not None:
            try:q.close(primary)
            except BaseException as error:report["cleanup_errors"].append("controller: "+repr(error))
            try:q.recheck_local()
            except BaseException as error:report["cleanup_errors"].append("local: "+repr(error))
            if before:
                try:q.final_source_check(before);report["source_after"]=True
                except BaseException as error:report["cleanup_errors"].append("full sources: "+repr(error))
            report["calls"]=q.calls;report["sessions"]=[s.receipt for s in q.sessions]
        report["elapsed_seconds"]=time.monotonic()-started
        report["passed"]=primary is None and not report["cleanup_errors"] and report["live_qualified"] and report["source_after"]
        try:transport.save(output/"REPORT.json",p.wire(report,True))
        except BaseException as error:
            if primary is not None:primary.add_note("live original report: "+repr(error))
            else:primary=error
        if primary is not None:raise primary
    p.require(report["passed"],"original live qualification incomplete")
    return report

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    for name in ("plan","plan-sha256","output"):parser.add_argument("--"+name,required=True)
    parser.add_argument("--plan-bytes",type=int,required=True)
    args=parser.parse_args()
    raw=read_pinned({"path":args.plan,"bytes":args.plan_bytes,"sha256":args.plan_sha256},time.monotonic()+20)
    print(p.wire(run(p.decode(raw,canonical=True),args.output),True).decode(),end="")
if __name__=="__main__":main()
