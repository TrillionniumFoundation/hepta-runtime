"""Versioned research-copy CLI; never installs or accepts a production model."""
import argparse,contextlib,hashlib,json,os,re,stat,sys,time,uuid
from pathlib import Path
from hia_backend import HiaBackend,INPUT_PINS,load_inputs
from transaction_recovery import RecoveryStore,encoded,identity
from stored_patch_plan import (CoordinatorError,require,read_file,strict_json,u64,
    inspect_bytes,make_plan,validate_plan,kernel_binding,PLAN_SCHEMA)
COUNTS={"parameter":0,"quality":0,"model_forward":0}
HERE=Path(__file__).resolve().parent
WORKSPACE_SCHEMA="hepta.wsp.research-workspace.v1"
STATE_SCHEMA="hepta.wsp.research-coordinator-state.v1"
MAX_TRIALS=64
def dependencies():
    raw=read_file(HERE/"DEPENDENCIES.json")
    data=strict_json(raw)
    require(type(data) is dict and set(data)=={"schema","files"} and data["schema"]=="hepta.wsp.research-coordinator-dependencies.v1","WrongDependencies","dependency schema")
    require(set(data["files"])=={"coordinator.py","stored_patch_plan.py","hia_backend.py","native_parameter_transaction.py","transaction_recovery.py"},"WrongDependencies","complete source dependency set")
    for name,pin in data["files"].items():
        require(re.fullmatch("[A-Za-z0-9_.-]+",name) is not None,"WrongDependencies","local dependency name")
        require(identity(read_file(HERE/name))==pin,"WrongDependencies","pinned source changed: "+name)
    return identity(raw)
def create_file(path,data,mode=0o600):
    require(type(data) is bytes,"InvalidFile","exact bytes required")
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode)
    try:
        view=memoryview(data)
        while view:
            n=os.write(fd,view);require(n>0,"IOFailure","short write");view=view[n:]
        os.fchmod(fd,mode);os.fsync(fd)
    finally:os.close(fd)
    fd=os.open(Path(path).parent,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:os.fsync(fd)
    finally:os.close(fd)
def atomic_meta(store,name,expected,new):
    require(name=="COORDINATOR_STATE.json","InvalidState","only coordinator state replacement")
    require(store.read(name)==expected,"StateConflict","cooperating state compare failed")
    tmp=".coordinator-"+uuid.uuid4().hex
    try:
        store.create(tmp,encoded(new))
        os.replace(tmp,name,src_dir_fd=store.dirfd,dst_dir_fd=store.dirfd);os.fsync(store.dirfd)
        require(store.read(name)==encoded(new),"IOFailure","state readback")
    finally:
        try:os.unlink(tmp,dir_fd=store.dirfd)
        except FileNotFoundError:pass
def workspace_path(value):
    p=Path(value).absolute()
    require(p.resolve(strict=True)==p,"InvalidWorkspace","workspace path must not traverse symlinks")
    return p
def check_state(state,marker):
    require(type(state) is dict and set(state)=={"schema","workspace_id","generation","pending_trial","history"},"InvalidState","state fields")
    require(state["schema"]==STATE_SCHEMA and state["workspace_id"]==marker["workspace_id"],"InvalidState","state identity")
    gen=u64(state["generation"]);hist=state["history"];pending=state["pending_trial"]
    require(type(hist) is list and len(hist)<=MAX_TRIALS,"InvalidState","bounded trial history")
    require(gen==len(hist)+(pending is not None),"InvalidState","generation/history accounting")
    for row in hist+([] if pending is None else [pending]):
        require(type(row) is dict and set(row)=={"trial","plan_id","generation","outcome"},"InvalidState","trial reference")
        require(type(row["plan_id"]) is str and re.fullmatch("[0-9a-f]{64}",row["plan_id"]) is not None,"InvalidState","plan identity")
        g=u64(row["generation"])
        require(1<=g<=MAX_TRIALS and row["trial"]==f"trial-{g:020d}-{row['plan_id'][:16]}","InvalidState","owned trial path")
        require(row["outcome"] in ("reserved","rolled_back_unproved","recovered_unproved","abandoned_before_publish"),"InvalidState","trial outcome")
    require(all(x["generation"]==str(i+1) for i,x in enumerate(hist)),"InvalidState","ordered generation history")
    if pending is not None:require(pending["generation"]==str(gen) and pending["outcome"]=="reserved","InvalidState","pending generation")
    return state
@contextlib.contextmanager
def locked_workspace(value):
    root=workspace_path(value);dep=dependencies()
    with RecoveryStore(root) as lock:
        marker=strict_json(lock.read("RESEARCH_WORKSPACE.json"))
        require(set(marker)=={"schema","workspace_id","parent","candidate","kernel","dependencies","research_only","promotion_supported","created_ns"},"InvalidWorkspace","marker fields")
        require(marker["schema"]==WORKSPACE_SCHEMA and marker["research_only"] is True and marker["promotion_supported"] is False,"InvalidWorkspace","explicit research-copy marker")
        require(re.fullmatch("[0-9a-f]{32}",marker["workspace_id"]) is not None,"InvalidWorkspace","workspace identity")
        require(marker["dependencies"]==dep and marker["kernel"]==kernel_binding(),"WrongDependencies","workspace component pins")
        rawstate=lock.read("COORDINATOR_STATE.json");state=check_state(strict_json(rawstate),marker)
        current=lock.read("CURRENT.safetensors")
        require(identity(current)==marker["parent"],"WrongModel","current research copy differs from the bound parent")
        parent,child,input_pins=load_inputs(root/"inputs")
        require(current==parent and identity(child)==marker["candidate"],"WrongModel","frozen research pair differs")
        yield root,lock,marker,state,rawstate,parent,child,dep
def command_init(args):
    require(args.ack_research_copy,"ResearchOnly","explicit research-copy initialization required")
    root=Path(args.workspace).absolute()
    require(not root.exists() and root.parent.resolve(strict=True)==root.parent,"InvalidWorkspace","new private workspace required")
    parent,child,pins=load_inputs(Path(args.inputs))
    blobs={n:read_file(Path(args.inputs)/n) for n in INPUT_PINS}
    require(all(identity(blobs[n])==pins[n] for n in blobs),"ChangedFile","input capture changed")
    dep=dependencies();wid=uuid.uuid4().hex
    root.mkdir(mode=0o700);(root/"inputs").mkdir(mode=0o700);(root/"plans").mkdir(mode=0o700);(root/"trials").mkdir(mode=0o700)
    for n,b in blobs.items():create_file(root/"inputs"/n,b,0o400)
    marker={"schema":WORKSPACE_SCHEMA,"workspace_id":wid,"parent":identity(parent),"candidate":identity(child),
        "kernel":kernel_binding(),"dependencies":dep,"research_only":True,"promotion_supported":False,"created_ns":str(time.time_ns())}
    state={"schema":STATE_SCHEMA,"workspace_id":wid,"generation":"0","pending_trial":None,"history":[]}
    with RecoveryStore(root) as lock:
        lock.create("RESEARCH_WORKSPACE.json",encoded(marker),0o400)
        lock.create("COORDINATOR_STATE.json",encoded(state))
        lock.create("CURRENT.safetensors",parent,0o400)
    return {"workspace_id":wid,"workspace":str(root),"generation":"0","parent":identity(parent),"candidate":identity(child)}
def command_plan(args):
    with locked_workspace(args.workspace) as (root,lock,m,state,raw,parent,child,dep):
        require(state["pending_trial"] is None,"PendingTrial","recover pending trial first")
        require(u64(state["generation"])<MAX_TRIALS,"BudgetExhausted","research workspace trial limit")
        plan=make_plan(parent,child,m["workspace_id"],state["generation"],dep)
        path=root/"plans"/(plan["plan_id"]+".private.json");data=encoded(plan)
        if path.exists():require(read_file(path)==data,"PlanConflict","immutable plan differs")
        else:create_file(path,data,0o400)
        return {"plan_id":plan["plan_id"],"plan_path":str(path),"plan":identity(data),
            "expected_generation":plan["expected_generation"],"changed_words":plan["changed_words"],
            "changed_bytes":plan["changed_bytes"],"allowed_tensors":plan["allowed_tensors"],
            "expected_native_calls":plan["expected_native_calls"],"planner_kind":plan["planner_kind"]}
def load_plan(args,root):
    raw=read_file(args.plan);plan=strict_json(raw)
    require(type(plan) is dict and type(plan.get("plan_id")) is str and re.fullmatch("[0-9a-f]{64}",plan["plan_id"]) is not None,"InvalidPlan","plan identity")
    saved=root/"plans"/(plan["plan_id"]+".private.json")
    require(saved.is_file() and read_file(saved)==raw,"InvalidPlan","exact stored workspace plan required")
    return plan,raw
def quality_status(path):
    if path is None:return {"state":"unproved_missing_evidence","quality_proved":False,"input":None},None
    raw=read_file(path);data=strict_json(raw)
    negative=isinstance(data,dict) and data.get("status") in ("failed","not_qualified","rejected","unproved")
    return {"state":"unproved_external_negative" if negative else "unproved_external_assertion",
        "quality_proved":False,"input":identity(raw),"external_statement_not_verified":True},raw
def finalize_state(lock,state,rawstate,pending,outcome):
    state={**state,"pending_trial":None,"history":[*state["history"],{**pending,"outcome":outcome}]}
    atomic_meta(lock,"COORDINATOR_STATE.json",rawstate,state)
    return state


def command_apply(args):
    with locked_workspace(args.workspace) as (root,lock,m,state,rawstate,parent,child,dep):
        require(state["pending_trial"] is None,"PendingTrial","recover pending trial first")
        require(u64(state["generation"])<MAX_TRIALS,"BudgetExhausted","research workspace trial limit")
        plan,planraw=load_plan(args,root)
        expected,replacement=validate_plan(plan,parent,child,m["workspace_id"],state["generation"],dep)
        quality,qraw=quality_status(args.quality)
        generation=u64(state["generation"])+1
        pending={"trial":f"trial-{generation:020d}-{plan['plan_id'][:16]}",
                 "plan_id":plan["plan_id"],"generation":str(generation),"outcome":"reserved"}
        reserved={**state,"generation":str(generation),"pending_trial":pending}
        atomic_meta(lock,"COORDINATOR_STATE.json",rawstate,reserved)
        state,rawstate=reserved,encoded(reserved)
        trial=root/"trials"/pending["trial"]
        trial.mkdir(mode=0o700)
        fd=os.open(root/"trials",os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
        try:os.fsync(fd)
        finally:os.close(fd)
        with RecoveryStore(trial) as tx:
            tx.initialize(parent)
            tx.create("PLAN.private.json",planraw,0o400)
            if qraw is not None:tx.create("QUALITY_INPUT.private.json",qraw,0o400)
            tx.create("COORDINATOR_BINDING.private.json",encoded({
                "schema":"hepta.wsp.research-coordinator-trial-binding.v1",
                "workspace_id":m["workspace_id"],"generation":str(generation),
                "plan_id":plan["plan_id"],"plan":identity(planraw),"dependencies":dep,
                "parent":identity(parent),"candidate":identity(child),"kernel":kernel_binding(),
                "journal_owner":"unchanged host RecoveryStore; file publication and durability are host operations",
                "quality_evaluation_supported":False,"production_installation_supported":False}),0o400)
            backend=HiaBackend(root/"inputs",tx)
            try:
                with backend.trial(expected=expected,replacement=replacement,source=parent):
                    require(tx.active()==child,"NativeMismatch","published trial is not the exact engineering target")
                    decision={"schema":"hepta.wsp.research-coordinator-quality-decision.v1",
                        "transaction_id":backend.transaction_id,**quality,
                        "decision":"rollback_required_quality_unproved","native_quality_gate_calls":0,
                        "model_forward_calls":0,"quality_acceptance_supported":False}
                    tx.create("QUALITY_DECISION.private.json",encoded(decision),0o400)
                    tx.event("coordinator_quality_unproved",plan_id=plan["plan_id"],decision=decision)
                    restored=backend.restore_and_readback()
                    require(restored==parent,"NativeMismatch","inverse does not equal the complete parent bytes")
                    native_inverse_recovery=tx.recover(provided_parent=restored)
                require(tx.active()==parent and tx.journal()["phase"]=="rolled_back","RecoveryMismatch","complete trial parent readback")
                result={"schema":"hepta.wsp.research-coordinator-trial-result.v1",
                    "plan_id":plan["plan_id"],"generation":str(generation),"outcome":"rolled_back_unproved",
                    "quality":quality,"active":identity(tx.active()),"complete_parent_bytes_equal":True,
                    "native_calls":{"parameter":backend.parameter.calls,"quality":0,"model_forward":0},
                    "native_inverse_publication":native_inverse_recovery,
                    "native_receipt_files":[x["receipt"] for x in backend.receipts],
                    "journal":identity(tx.read("JOURNAL.json")),
                    "journal_owner":"host RecoveryStore","persistent_file_transaction_is_pure_HIA":False}
                require(backend.parameter.calls==2,"UnexpectedCalls","one forward and one inverse expected")
                tx.create("CLI_RESULT.private.json",encoded(result),0o400)
            finally:
                COUNTS["parameter"]+=backend.parameter.calls
                backend.close()
        state=finalize_state(lock,state,rawstate,pending,"rolled_back_unproved")
        require(lock.read("CURRENT.safetensors")==parent,"WrongModel","bound research parent changed")
        return {"workspace_id":m["workspace_id"],"generation":state["generation"],"trial":pending["trial"],
            "plan_id":plan["plan_id"],"outcome":"rolled_back_unproved","quality":quality,
            "trial_active":identity(parent),"complete_parent_bytes_equal":True,
            "bound_current_unchanged":True,"promotion_supported":False}

def native_receipts(tx):
    rows=[]
    names=sorted(p.name for p in tx.root.iterdir() if re.fullmatch("HIA_CALL_[0-9]{4}\\.private\\.json",p.name))
    require(len(names)<=2,"InvalidTrial","at most one forward and one inverse for this coordinator")
    for i,name in enumerate(names,1):
        row=strict_json(tx.read(name))
        require(row.get("schema")=="hepta.wsp.laya-f32-durable-native-call.v1"
                and row.get("sequence")==i
                and row.get("native_sha256")==kernel_binding()["sha256"]
                and row.get("native_symbol")==kernel_binding()["symbol"],"InvalidTrial","pinned native receipt")
        require(row.get("operation")==("forward" if i==1 else "inverse")
                and row.get("packed_status")==0 and row.get("abi_status")==0 and row.get("core_status")==0,
                "InvalidTrial","successful ordered native receipt")
        rows.append({"file":name,**identity(tx.read(name)),"operation":row["operation"],
                     "input_artifact":row["input_artifact"],"output_artifact":row["output_artifact"]})
    return rows


def inspect_trial(root,row,m,parent,child,dep):
    trial=root/"trials"/row["trial"]
    if not trial.exists():
        require(row["outcome"] in ("reserved","abandoned_before_publish"),"MissingTrial","completed trial directory missing")
        return {"trial":row["trial"],"state":"reserved_before_directory","observed_native_receipts":0,
                "recorded_count_is_complete":False,"quality_status":"unproved"}
    require(trial.resolve(strict=True)==trial,"InvalidTrial","trial must not traverse symlinks")
    with RecoveryStore(trial) as tx:
        planraw=tx.read("PLAN.private.json",missing=True)
        if planraw is not None:
            plan=strict_json(planraw)
            validate_plan(plan,parent,child,m["workspace_id"],str(u64(row["generation"])-1),dep)
            require(plan["plan_id"]==row["plan_id"],"InvalidTrial","trial plan identity differs")
        receipts=native_receipts(tx)
        for i,receipt in enumerate(receipts):
            expected_input=parent if i==0 else child;expected_output=child if i==0 else parent
            require(receipt["input_artifact"]==identity(expected_input)
                    and receipt["output_artifact"]==identity(expected_output),"InvalidTrial","native full-artifact identity")
        journal=tx.journal()
        active=tx.read("ACTIVE.safetensors",missing=True)
        if journal is not None:
            require(tx.verified("parent",journal)==parent and tx.verified("candidate",journal)==child,
                    "InvalidTrial","journal snapshots differ from the fixed pair")
            require(active in (parent,child),"WrongModel","unknown trial active bytes")
        if row["outcome"]=="rolled_back_unproved":
            require(planraw is not None and journal is not None and journal["phase"]=="rolled_back"
                    and active==parent and len(receipts)==2,"InvalidTrial","completed native cycle evidence")
            result=strict_json(tx.read("CLI_RESULT.private.json"))
            require(result["plan_id"]==row["plan_id"] and result["generation"]==row["generation"]
                    and result["outcome"]=="rolled_back_unproved" and result["active"]==identity(parent)
                    and result["complete_parent_bytes_equal"] is True
                    and result["native_calls"]=={"parameter":2,"quality":0,"model_forward":0}
                    and result["quality"]["quality_proved"] is False,"InvalidTrial","trial result")
            decision=strict_json(tx.read("QUALITY_DECISION.private.json"))
            require(decision["decision"]=="rollback_required_quality_unproved"
                    and decision["quality_proved"] is False,"InvalidTrial","quality is unproved")
        elif row["outcome"]=="recovered_unproved":
            require(journal is not None and journal["phase"]=="rolled_back" and active==parent,
                    "InvalidTrial","recovered host cycle evidence")
        elif row["outcome"]=="abandoned_before_publish":
            require(journal is None and active in (None,parent),"InvalidTrial","abandoned cycle must not have published")
        return {"trial":row["trial"],"state":row["outcome"],"journal_phase":None if journal is None else journal["phase"],
            "active":None if active is None else identity(active),"observed_native_receipts":len(receipts),
            "recorded_count_is_complete":row["outcome"]=="rolled_back_unproved",
            "quality_status":"unproved","complete_parent_bytes_equal":active==parent}

def command_verify(args):
    with locked_workspace(args.workspace) as (root,lock,m,state,raw,parent,child,dep):
        rows=state["history"]+([] if state["pending_trial"] is None else [state["pending_trial"]])
        trials=[inspect_trial(root,row,m,parent,child,dep) for row in rows]
        return {"workspace_id":m["workspace_id"],"generation":state["generation"],
            "bound_current":identity(parent),"pending_trial":state["pending_trial"],
            "trials":trials,"all_completed_trial_files_restored":all(
                x["complete_parent_bytes_equal"] for x in trials if x["state"]=="rolled_back_unproved"),
            "quality_status":"unproved","promotion_supported":False,
            "observation_limit":"Saved native receipts from interrupted trials are lower bounds; no missing calls are reconstructed."}

def command_recover(args):
    with locked_workspace(args.workspace) as (root,lock,m,state,rawstate,parent,child,dep):
        pending=state["pending_trial"]
        if pending is None:return {"workspace_id":m["workspace_id"],"generation":state["generation"],
            "outcome":"no_pending_trial","bound_current":identity(parent),"quality_status":"unproved"}
        trial=root/"trials"/pending["trial"]
        outcome="abandoned_before_publish";details={"status":"reserved_before_directory"}
        if trial.exists():
            require(trial.resolve(strict=True)==trial,"InvalidTrial","owned trial path")
            with RecoveryStore(trial) as tx:
                journal=tx.journal();active=tx.read("ACTIVE.safetensors",missing=True)
                if journal is None:
                    require(active in (None,parent),"WrongModel","unjournaled unknown bytes; refusing overwrite")
                    details={"status":"no_published_journal","active":None if active is None else identity(active)}
                else:
                    require(tx.verified("parent",journal)==parent and tx.verified("candidate",journal)==child,
                            "InvalidTrial","pending snapshots differ from bound plan")
                    details=tx.recover();outcome="recovered_unproved"
                    require(tx.active()==parent,"RecoveryMismatch","host recovery full-parent readback")
                report={"schema":"hepta.wsp.research-coordinator-recovery.v1","plan_id":pending["plan_id"],
                    "generation":pending["generation"],"outcome":outcome,"details":details,
                    "native_calls_in_this_recovery":0,"recovery_owner":"host RecoveryStore",
                    "quality_status":"unproved","recovered_without_quality_acceptance":True}
                tx.create("COORDINATOR_RECOVERY_"+uuid.uuid4().hex+".private.json",encoded(report),0o400)
        state=finalize_state(lock,state,rawstate,pending,outcome)
        return {"workspace_id":m["workspace_id"],"generation":state["generation"],"trial":pending["trial"],
                "outcome":outcome,"details":details,"quality_status":"unproved",
                "native_calls_in_this_recovery":0,"bound_current":identity(parent)}


def command_describe(args):
    return {"schema":"hepta.wsp.research-coordinator-interface.v1",
        "interface":"Python CLI; no registered MCP tool","plan_schema":PLAN_SCHEMA,
        "commands":["describe","init-research","inspect","plan-stored-patch","apply-isolated","verify","recover"],
        "supported_pair":"actual fixed six-tensor Laya current preimage and explicitly constructed one-word scorer engineering target",
        "kernel":kernel_binding(),"dependency_manifest":dependencies(),
        "native_scope":"one in-memory F32 forward patch and inverse; host supplies locks, snapshots, journals, fsync and publication",
        "planner_scope":"exact stored-parent-child differences and name/layout role contract; no autonomous semantic optimization",
        "quality_scope":"unproved by default; missing, negative and asserted external evidence all require rollback in this version",
        "production_installation_supported":False,"promotion_supported":False,
        "boundaries":["Linux cooperating single-writer research directories, not hostile owners",
            "Live native buffers and correct borrowed-view extent assumptions remain required",
            "This integration does not establish model quality, calibrated risk, all-hardware correctness, or arbitrary power-loss durability",
            "Interrupted native calls may occur before a receipt; recovery never invents a missing observation"]}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    commands=parser.add_subparsers(dest="command",required=True)
    commands.add_parser("describe")
    p=commands.add_parser("init-research")
    p.add_argument("--workspace",required=True);p.add_argument("--inputs",required=True)
    p.add_argument("--ack-research-copy",action="store_true")
    p=commands.add_parser("inspect");p.add_argument("--model",required=True)
    p=commands.add_parser("plan-stored-patch");p.add_argument("--workspace",required=True)
    p=commands.add_parser("apply-isolated")
    p.add_argument("--workspace",required=True);p.add_argument("--plan",required=True);p.add_argument("--quality")
    p=commands.add_parser("verify");p.add_argument("--workspace",required=True)
    p=commands.add_parser("recover");p.add_argument("--workspace",required=True)
    args=parser.parse_args();start=time.monotonic();cpu=time.process_time()
    try:
        if args.command=="inspect":
            dependencies();result=inspect_bytes(read_file(args.model))
        else:
            func={"describe":command_describe,"init-research":command_init,"plan-stored-patch":command_plan,
                "apply-isolated":command_apply,"verify":command_verify,"recover":command_recover}[args.command]
            result=func(args)
        row={"schema":"hepta.wsp.research-coordinator-response.v1","status":"completed",
            "command":args.command,"result":result};exit_code=0
    except CoordinatorError as e:
        row={"schema":"hepta.wsp.research-coordinator-response.v1","status":"rejected",
            "command":args.command,"error":{"code":e.code,"message":str(e)}};exit_code=3
    except Exception as e:
        import traceback
        traceback.print_exc()
        row={"schema":"hepta.wsp.research-coordinator-response.v1","status":"failed",
            "command":args.command,"error":{"code":type(e).__name__,"message":str(e)}};exit_code=1
    row.update({"native_calls_this_invocation":COUNTS.copy(),"quality_proved":False,
        "body_CPU_seconds":time.process_time()-cpu,"body_wall_seconds":time.monotonic()-start,
        "cost_scope":"command body only; import/startup excluded; see qualification complete-process ledger"})
    print(json.dumps(row,sort_keys=True,allow_nan=False))
    return exit_code
if __name__=="__main__":raise SystemExit(main())
