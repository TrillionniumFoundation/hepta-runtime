#!/usr/bin/env python3
"""Development-only localhost MCP leaf lifecycle; not the GitHub joint gate."""
from __future__ import annotations
import copy, hashlib, importlib.util, json, os, pathlib, sqlite3, subprocess, sys, time, traceback

ROOT = pathlib.Path("/home/qian-qi/hia-audit-38b4-20261211")
RUNTIME = ROOT / "runtime-leaf-common-4fa-38b4"
HEPTA = ROOT / "common-ac8-local-mcp-4fa-38b4"
OUT = ROOT / "evidence/runtime/b11-common-4fa/local-mcp-v3"
PRIVATE = ROOT / "evidence/runtime/b11-common-4fa/local-mcp-v3.private"
HEAD = "4fa469049b256c6e7be12107d37565fb1c340ab3"
HEPTA_HEAD = "ac8d09cc80808d2e6bbbe22e47b9f6d0f0426db6"
HANDOFF = ROOT / "evidence/root-common-ac8/persistent-producer-v1/runtime-inputs.json"
HANDOFF_SHA = "6af4d4f689954d5b8c42f9470d4c3990974773a3e1884e848d6495a9ebc59066"
DELIVERY = "selfhost-scalar-leaf-v1"
EXECUTION = "selfhost-scalar-leaf-execution-v1"

def sha(raw): return hashlib.sha256(raw).hexdigest()
def put(path, value):
    data=(json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False)+"\n").encode()
    with path.open("wb") as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
    return sha(data)
def require(condition, message):
    if not condition: raise RuntimeError(message)

require(sys.flags.isolated == 1 and sys.dont_write_bytecode, "driver requires -I -B")
require(not OUT.exists() and not PRIVATE.exists(), "reconcile original local operation; never replay")
os.umask(0o077)
OUT.mkdir(); PRIVATE.mkdir()
temporary=PRIVATE/"tmp"; temporary.mkdir()
os.environ["TMPDIR"]=str(temporary)
report={"schema":"hepta.audit.runtime-local-leaf-lifecycle.v1","status":"STARTED",
    "scope":{"development_local":True,"official_github_joint":False,
             "production_deployed":False,"fresh_model_learning_test":False,
             "net_optimization_benefit_proved":False,"whole_worker_self_hosted":False,
             "ssh":"existing configured localhost authentication; no key or sshd changes",
             "source_harness_main_called":False},
    "checks":{},"transports":[],"sessions":{},"original_operation_jobs":[],
    "predecessor_attempt":{"job_id":"1a26e7d3ffe-10ced-1274e","status":"HOLD",
        "report_sha256":"7105b3f3bdfd5fdf2ffeb0bc26fc7dace3906cacadc6ed3514b1cc33410c0850",
        "scope":"Source import inventory rejected a bytecode cache before any MCP connection. Original attempt is preserved; v2 uses a separate clean checkout of the same immutable source."}}
report["v2_predecessor_attempt"]={"job_id":"1a26e831674-10ced-12816","status":"HOLD",
    "report_sha256":"9afa13be2f580e784a90168a5d291aead785d4e98a2443f467321c9ed4160b88",
    "scope":"Real delivery and finite evaluation passed; adoption rejected after observer reads consumed the original 120000ms context. Original calls are not replayed."}
journal=(OUT/"calls.jsonl").open("xb")
transport=consumer=None
current_client=None
start=time.monotonic_ns()
spec=importlib.util.spec_from_file_location("bound_runtime_leaf_validators",RUNTIME/"tests/hia_native_helper_mcp_integration.py")
helpers=importlib.util.module_from_spec(spec);spec.loader.exec_module(helpers)
def save():
    report["elapsed_ns"]=time.monotonic_ns()-start
    put(OUT/"report.json",report)
def note(event): helpers.record(journal,event)
def sources():
    return {"runtime":helpers.source_identity(RUNTIME,HEAD),
            "hepta":helpers.source_identity(HEPTA,HEPTA_HEAD)}
def check_imports():
    require([helpers.source_import_inventory(p) for p in (HEPTA,RUNTIME)]==report["source_imports"],
            "selected Python source/import inventory changed")
def close_transport():
    global transport
    if transport is not None:
        report["transports"].append({"initialize":transport.initialized,
            "protocol":transport.protocol_records,"stderr":transport.stderr()})
        transport.close(); transport=None; save()
def call(tool,arguments):
    check_imports()
    value=transport.call(tool,arguments)
    check_imports()
    return value
try:
    report["sources_before"]=sources()
    report["source_imports"]=helpers.prepare_source_imports([HEPTA,RUNTIME],PRIVATE/"driver-import-cache")
    sys.path.insert(0,str(HEPTA))
    from tools.hia_agent_native_transport import MCPStdio
    from tools.hia_agent_native_qualification import ToolClient,Session,add_program,exhaustive_u8_workload,campaign_binding
    from hepta.hia_program import verify_program
    sys.path.insert(0,str(RUNTIME/"deploy"))
    from hia_mcp_catalog import verify_native,freeze
    handoff_raw=HANDOFF.read_bytes()
    require(sha(handoff_raw)==HANDOFF_SHA,"handoff changed")
    handoff=json.loads(handoff_raw)
    require(handoff["head"]==HEPTA_HEAD and handoff["source_unchanged"] is True,"handoff source mismatch")
    manifest_path=pathlib.Path(handoff["producer_manifest"])
    manifest_raw=manifest_path.read_bytes()
    manifest=json.loads(manifest_raw)
    manifest_sha=sha(manifest_raw)
    require(manifest_sha==handoff["producer_manifest_sha256"],"producer manifest changed")
    cold_report=ROOT/"evidence/root-common-ac8/cold-v1/cold.json"
    compiler,cold_bytes,cold_binding=helpers.admit_cold_compiler(HEPTA,cold_report)
    require(sha(cold_bytes)==handoff["cold_report_sha256"],"cold handoff mismatch")
    report["cold_binding"]=cold_binding
    report["cold_report_sha256"]=sha(cold_bytes)
    report["handoff"]={"path":str(HANDOFF),"sha256":HANDOFF_SHA,"content":handoff}
    cargo=json.loads((OUT.parent/"cargo-source-controls-v1.json").read_bytes())
    require(cargo["status"]=="PASS" and cargo["head"]==HEAD and cargo["source_unchanged"] is True,
            "current candidate binary is not ready")
    binary=pathlib.Path(cargo["binary"]["path"])
    require(sha(binary.read_bytes())==cargo["binary"]["sha256"],"compiled binary changed")
    report["runtime_binary"]=cargo["binary"]
    report["driver_sha256"]=sha(pathlib.Path(__file__).read_bytes())
    report["validators_sha256"]=sha((RUNTIME/"tests/hia_native_helper_mcp_integration.py").read_bytes())
    env=helpers.clean_environment()
    env["TMPDIR"]=str(temporary)
    env["PYTHONDONTWRITEBYTECODE"]="1"
    ssh=subprocess.run(["ssh","-o","BatchMode=yes","-o","ConnectTimeout=10","localhost","true"],
        capture_output=True,timeout=15,env=env,check=False)
    (OUT/"existing-localhost-ssh.stdout").write_bytes(ssh.stdout)
    (OUT/"existing-localhost-ssh.stderr").write_bytes(ssh.stderr)
    require(ssh.returncode==0,"existing localhost SSH unavailable; no authorization changed")
    inputs=PRIVATE/"inputs";inputs.mkdir()
    catalog=HEPTA/"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"
    require(sha(catalog.read_bytes())==sha((RUNTIME/"src/mcp/hia_tool_catalog.json").read_bytes())
            ==handoff["installation"]["catalog_sha256"],"catalog mismatch")
    campaign=campaign_binding("local-b11-4fa-ac8-v3-38b4")
    workload=exhaustive_u8_workload()
    def plan(core,before=False):
        return {"schema":"hepta.hia.scalar-leaf-plan.v1",
            "profile":"hepta.hia.pure-u8-sysv-leaf.x86_64.v1",
            "core_sha256":verify_program(core).sha256,
            "value_registers":({"x":"r8","increment":"r9","initial_answer":"rdx","zero":"r8","answer":"r9"}
                if before else {"x":"r8","increment":"r9","answer":"rdx"})}
    def configuration(label,execution):
        argv=[sys.executable,"-B","-E","-s","-m","hepta.hia_agent_worker","--installation-manifest",
            "--selfhost-compiler-manifest",str(manifest_path),"--selfhost-compiler-sha256",manifest_sha,
            "--selfhost-delivery-profile",DELIVERY]
        if execution: argv += ["--selfhost-execution-profile",EXECUTION]
        p=subprocess.run(argv,cwd=HEPTA,env=env,capture_output=True,timeout=30,check=False)
        (OUT/(label+"-installation.stdout.json")).write_bytes(p.stdout)
        (OUT/(label+"-installation.stderr")).write_bytes(p.stderr)
        require(p.returncode==0,"selected worker installation failed")
        pins=json.loads(p.stdout)
        require(set(pins)=={"worker_sha256","backend_sha256","catalog_sha256"},"unexpected selected pins")
        require(pins["worker_sha256"]==handoff["installation"]["worker_sha256"]
                and pins["catalog_sha256"]==handoff["installation"]["catalog_sha256"],"selected source pins differ")
        if execution: require(pins==handoff["installation"],"execution pins differ from exact handoff")
        state=PRIVATE/(label+"-worker-state")
        cfg={"state_dir":str(PRIVATE/(label+"-controller-state")),
            "controller_workspace_roots":[str(OUT),str(PRIVATE)],
            "hosts":{"loopback":{"execution_mode":"operator","ssh_target":"localhost","platform":"linux",
                "remote_state_dir":str(PRIVATE/(label+"-owner-state")),
                "allow_execute":True,"allow_write":True,"allow_job_network":True,
                "allow_detached_fallback":False,
                "allowed_read_path_prefixes":[str(HEPTA),str(OUT),str(PRIVATE),str(manifest_path.parent),
                    str(pathlib.Path(sys.executable).parent),"/usr/bin"],
                "allowed_write_path_prefixes":[str(PRIVATE),str(OUT)]}},
            "hia_worker":{"host":"loopback","python_executable":sys.executable,
                "working_directory":str(HEPTA),"state_root":str(state),"artifact_roots":[str(inputs)],**pins,
                "selfhost_compiler_manifest":str(manifest_path),"selfhost_compiler_sha256":manifest_sha,
                "selfhost_delivery_profile":DELIVERY,"timeout_seconds":120,"memory_max_bytes":1073741824}}
        if execution: cfg["hia_worker"]["selfhost_execution_profile"]=EXECUTION
        path=OUT/(label+"-runtime-config.json");put(path,cfg)
        return path,cfg,pins,state
    def begin(label,execution):
        global transport,current_client
        close_transport()
        cfg_path,cfg,pins,state=configuration(label,execution)
        check_imports()
        transport=MCPStdio([str(binary),"mcp","--path",str(OUT),"--runtime-config",str(cfg_path)],
            cwd=RUNTIME,env=env,timeout=180)
        listing=transport.list_tools();verify_native(listing)
        require(json.loads((RUNTIME/"deploy/contracts/hepta-hia-agent-native-v1.json").read_bytes())==freeze(),
                "frozen family contract differs")
        client=ToolClient(call,catalog_path=catalog,journal=note); current_client=client
        session=Session(client,prefix=campaign["request_prefix"]+"/"+label)
        require(session.manifest["installation"]==pins,"MCP discovery changed installation")
        backend=session.read_json(session.manifest["profile_manifests"]["backend"])
        require(backend["delivery_profile"]==DELIVERY and backend["output_kinds"]==["shared"]
            and backend["codegen_kinds"]==["explicit_scalar_leaf"] and backend["machine_plans"] is True,
            "leaf discovery scope differs")
        require(backend["evaluate_supported"] is execution and backend["adopt_supported"] is execution,
                "execution discovery differs")
        if execution: require(backend["execution_profile"]==EXECUTION,"execution selector missing")
        report["sessions"][label]={"configuration":cfg,"installation":pins,"discovery":session.discovery,
            "backend":backend,"calls":client.records,"tools_list":listing}
        save()
        return session,client,backend,pins,state,cfg
    def publication(session,backend,pins,label,program,core,admission,plan_value,*,defer_export=False):
        build=session.emit(program,receipts=[admission["verification_receipt"]],
            codegen={"kind":"explicit_scalar_leaf","plan_profile":session.profiles["plan"],
                     "plan":session.artifact(plan_value)})
        arguments=session.arguments(candidate=program,base_program=None,validation_profile=session.profiles["validation"],
            subject={"kind":"native_artifact","backend_profile":session.backend,
                     "native_artifact":build["native_artifact"],"build_receipt":build["build_receipt"]},
            claims=["lowering_refinement"])
        proof=session.client.result("hia_verify",arguments)
        require(session.client.result("hia_verify",arguments)==proof,"proof retry changed original result")
        if defer_export:
            return build,proof,{"core":core,"plan":plan_value,"candidate":program,"admission":admission,
                "build":build,"proof":proof,"observer_export_pending":True}
        return export_publication(session,backend,pins,label,program,core,admission,plan_value,build,proof)
    def export_publication(session,backend,pins,label,program,core,admission,plan_value,build,proof):
        receipt=session.read_json(build["build_receipt"]);native=receipt["native_build"]
        linked=session.read_json(native["linked_receipt"])
        object_bytes=session.read(native["object_artifact"])
        image_bytes=session.read(build["native_artifact"])
        evidence=session.read_json(proof["checks"][0]["evidence_artifact"])
        queries={q["sha256"]:session.read(q["artifact"]) for q in native["linked_validation_queries"]+evidence["queries"]}
        helpers.validate_selfhost_scalar_leaf_capture(build,receipt,linked,proof,evidence,object_bytes,image_bytes,queries,
            pins=pins,producer=backend["producer"],manifest=manifest,manifest_sha256=manifest_sha,
            cold_report_sha256=report["cold_report_sha256"],plan=plan_value)
        helpers.retain_execution_query_bytes(OUT/(label+"-queries"),queries)
        (OUT/(label+".o")).write_bytes(object_bytes);(OUT/(label+".so")).write_bytes(image_bytes)
        result={"core":core,"plan":plan_value,"candidate":program,"admission":admission,"build":build,
            "proof":proof,"receipt":receipt,"linked":linked,"proof_evidence":evidence,
            "queries":sorted(queries),"object_sha256":sha(object_bytes),"image_sha256":sha(image_bytes)}
        return build,proof,result
    def freeze_recorded(session,state,label,workload,**fields):
        dispatch=time.time_ns()
        result=session.freeze(workload,**fields)
        observed=time.time_ns()
        database=state/"state.sqlite3"
        connection=sqlite3.connect(database.resolve().as_uri()+"?mode=ro",uri=True,timeout=5)
        try:
            connection.execute("PRAGMA query_only=ON")
            row=connection.execute("SELECT created_ns FROM contexts WHERE id=? AND sha256=?",
                (result["context"]["id"],result["context"]["sha256"])).fetchone()
        finally:
            connection.close()
        require(row is not None,"budget observer could not bind the exact created context")
        created=int(row[0]);budget=fields.get("budget",{}).get("max_total_wall_ms",600000)
        require(dispatch<=created<=observed,"context creation clock lies outside its observed request")
        timing={"label":label,"context":result["context"],"budget_ms":budget,
            "context_dispatch_unix_ns":str(dispatch),"context_created_unix_ns":str(created),
            "context_observed_unix_ns":str(observed),
            "clock_source":"read-only exact-context state.sqlite3 created_ns used by the unchanged worker budget check",
            "observer_is_execution_authority":False}
        report.setdefault("context_timing",[]).append(timing)
        return result,timing
    session,client,backend,pins,state,cfg=begin("delivery",False)
    delivery_context,delivery_timing=freeze_recorded(session,state,"delivery",workload,budget={"max_total_wall_ms":120000})
    core=add_program(optimized=True);core["schema"]="hepta.hia.program.v8"
    candidate=session.import_program(core);admitted=session.verify(candidate)
    build,proof,pub=publication(session,backend,pins,"delivery",candidate,core,admitted,plan(core))
    encoded=session.encoding(candidate,build)
    require(encoded["checks"][0]["status"]=="proved"
        and encoded["checks"][0]["checker"]["method"]=="complete_native_rederivation","encoding observation differs")
    refused_evaluation=client.call("hia_evaluate",session.arguments(baseline_artifact=build["native_artifact"],
        candidate_artifact=build["native_artifact"],build_receipt=build["build_receipt"],
        verification_receipts=[admitted["verification_receipt"]]),expected_status="rejected")
    refused_adoption=client.call("hia_adopt",session.arguments(target_slot=campaign["target_slot"]+"/disabled",
        expected_current={"generation":"0","epoch":"0"},candidate_artifact=build["native_artifact"],
        evaluation_receipt=admitted["verification_receipt"],
        verification_receipts=[admitted["verification_receipt"]]),expected_status="rejected")
    require(refused_evaluation["error"]["code"]==refused_adoption["error"]["code"]=="E_HIA_EXECUTION_PROFILE",
            "delivery-only selection gained execution")
    report["sessions"]["delivery"].update(publication=pub,encoding=encoded,
        evaluation_refusal=refused_evaluation,adoption_refusal=refused_adoption)
    report["checks"]["delivery_real_emit_independent_proof_and_execution_refusal"]=True;save()
    delivery_pins=pins
    session,client,backend,pins,state,cfg=begin("execution",True)
    require(pins["backend_sha256"]!=delivery_pins["backend_sha256"],"delivery/execution identities collapsed")
    setup_context,setup_timing=freeze_recorded(session,state,"execution-setup",workload,budget={"max_total_wall_ms":120000})
    before=add_program(optimized=True,redundant_additions=1);after=add_program(optimized=True)
    before["schema"]=after["schema"]="hepta.hia.program.v8"
    baseline=session.import_program(before)
    cost_policy=session.artifact({"schema":"hepta.hia.agent.cost-policy.v1","external_costs":{
        "model_tokens":None,"model_wall_ns":None,"discovery_wall_ns":None},
        "external_costs_complete":False,"expected_invocations":"3"})
    comparison_context,business_timing=freeze_recorded(session,state,"execution-comparison",workload,baseline=baseline,objective={"schema":"hepta.hia.agent.objective.v1",
        "metric":"artifact_bytes","required_claims":["core_admission","behavior_equivalence","lowering_refinement"],
        "allow_unchanged":True,"min_improvement_ratio":0.0,"require_net_benefit":False},
        budget={"max_total_wall_ms":120000,"cost_policy":cost_policy})
    critical_call_start=len(client.records)
    candidate=session.import_program(after)
    base_check=session.verify(baseline)
    candidate_check=session.verify(candidate,base=baseline,claims=["core_admission","behavior_equivalence"])
    require(all(c["status"]=="proved" for c in base_check["checks"]+candidate_check["checks"]),"Core/semantic proof failed")
    base_build,base_proof,base_pub=publication(session,backend,pins,"baseline",baseline,before,base_check,plan(before,True),defer_export=True)
    candidate_build,candidate_proof,candidate_pub=publication(session,backend,pins,"candidate",candidate,after,candidate_check,plan(after),defer_export=True)
    receipts=[candidate_check["verification_receipt"],candidate_proof["verification_receipt"]]
    evaluation=session.evaluate(base_build,candidate_build,receipts=receipts)
    slot=campaign["target_slot"]+"/execution"
    adopt_args=session.arguments(target_slot=slot,expected_current={"generation":"0","epoch":"0"},
        candidate_artifact=candidate_build["native_artifact"],evaluation_receipt=evaluation["evaluation_receipt"],
        verification_receipts=receipts)
    business_timing["adopt_dispatch_unix_ns"]=str(time.time_ns())
    adopted=client.result("hia_adopt",adopt_args)
    business_timing["adopt_observed_unix_ns"]=str(time.time_ns())
    require(adopted["selfhost_execution_profile"]==EXECUTION and adopted["current"]=={"generation":"1","epoch":"1"},"adoption mismatch")
    jobs=helpers.job_ids(transport,journal)
    require(client.result("hia_adopt",adopt_args)==adopted and helpers.job_ids(transport,journal)==jobs,"adoption retry acquired a new owner")
    consumer_out=OUT/"consumer";consumer_out.mkdir()
    consumer=helpers.Consumer([sys.executable,"-I","-B",str(RUNTIME/"tests/hia_native_helper_mcp_integration.py"),
        "--consumer","--hepta",str(HEPTA),"--selfhost-compiler-manifest",str(manifest_path),
        "--selfhost-compiler-sha256",manifest_sha,"--selfhost-scalar-leaf-execution",
        "--state-root",str(state),"--artifact-root",str(inputs),"--import-cache",str(PRIVATE/"consumer-import-cache")],
        cwd=HEPTA,env=env,output=consumer_out,journal=journal)
    require(consumer.result("installation")==pins,"consumer installation mismatch")
    held=consumer.result("acquire",slot=slot);observations=[]
    def invoke(lease,value):
        observation=consumer.result("invoke",lease=lease,arguments=[value])
        require(observation.get("status")=="returned" and observation.get("values")==[(value+7)&255]
            and observation.get("selfhost_execution_profile")==EXECUTION
            and observation.get("generation")==lease["generation"]
            and observation.get("artifact")==lease["artifact"] and observation.get("termination_confirmed") is True,
            "lease outcome mismatch")
        observations.append({"lease":lease,"argument":value,"observation":observation})
    require(held["generation"]=="1" and held["artifact"]==candidate_build["native_artifact"],"held lease lost adopted generation")
    invoke(held,255)
    business_timing["rollback_dispatch_unix_ns"]=str(time.time_ns())
    rollback=client.result("hia_rollback",session.arguments(target_slot=slot,expected_current=adopted["current"],
        retained_generation="0",reason="restore retained local leaf baseline"))
    business_timing["rollback_observed_unix_ns"]=str(time.time_ns())
    require(rollback["current"]=={"generation":"0","epoch":"2"} and rollback["active_artifact"]==base_build["native_artifact"],"rollback mismatch")
    invoke(held,128)
    following=consumer.result("acquire",slot=slot)
    require(following["generation"]=="0" and following["artifact"]==base_build["native_artifact"],"new lease missed rollback")
    invoke(following,0)
    released=[consumer.result("release",lease=lease) for lease in (held,following)]
    require(all(r["released"] is True for r in released),"release not durable")
    refused=consumer.call("invoke",lease=held,arguments=[255])
    require(refused.get("ok") is False and refused.get("error",{}).get("code")=="E_HIA_LEASE","released lease callable")
    business_timing["business_completed_unix_ns"]=str(time.time_ns())
    business_timing["critical_client_artifact_reads"]=sum(
        row["tool"]=="hia_read" for row in client.records[critical_call_start:])
    require(business_timing["critical_client_artifact_reads"]==0,
        "observer artifact pages entered the bounded business phase")
    for stage in ("adopt_dispatch","adopt_observed","rollback_dispatch","rollback_observed"):
        business_timing[stage+"_elapsed_ns"]=str(int(business_timing[stage+"_unix_ns"])
            -int(business_timing["context_created_unix_ns"]))
    require(0<=int(business_timing["adopt_dispatch_elapsed_ns"])<120000*1000000
        and 0<=int(business_timing["rollback_dispatch_elapsed_ns"])<120000*1000000,
        "business calls did not fit the unchanged context budget")
    report["sessions"]["execution"]["business_timing"]=business_timing
    save()
    # The worker already proved and admitted both exact subjects before every
    # native run and adoption. Export all immutable observer records only now.
    _,_,base_pub=export_publication(session,backend,pins,"baseline",baseline,before,
        base_check,plan(before,True),base_build,base_proof)
    _,_,candidate_pub=export_publication(session,backend,pins,"candidate",candidate,after,
        candidate_check,plan(after),candidate_build,candidate_proof)
    measured=session.read_json(evaluation["measurements"]);costs=session.read_json(evaluation["full_cost_ledger"])
    queries={};subjects={}
    for label,build,expected_plan in [("baseline",base_build,plan(before,True)),("candidate",candidate_build,plan(after))]:
        run=measured["native_runs"][label]["normal"]
        subject=session.read_json(run["execution_subject"])
        require(subject["schema"]=="hepta.hia.agent.selfhost-scalar-leaf-execution-subject.v1"
            and subject["execution_profile"]==EXECUTION and helpers.encoded(subject["machine_plan"])==helpers.encoded(expected_plan)
            and subject["native_build"]["machine_plan_sha256"]==sha(helpers.encoded(expected_plan))
            and subject["final_image_sha256"]==build["native_artifact"]["sha256"],"immutable execution subject mismatch")
        subjects[label]={"reference":run["execution_subject"],"subject":subject}
        for query in run["execution_queries"]: queries[query["sha256"]]=session.read(query["artifact"])
    child_pids=helpers.validate_selfhost_scalar_execution_capture(evaluation,measured,costs,
        baseline=base_build,candidate=candidate_build,cases=workload["cases"],query_data=queries,execution_profile=EXECUTION)
    helpers.retain_execution_query_bytes(OUT/"execution-queries",queries)
    report["sessions"]["execution"].update(publication={"baseline":base_pub,"candidate":candidate_pub},
        evaluation=evaluation,measurements=measured,full_cost_ledger=costs,subjects=subjects,workload=workload)
    report["checks"]["evaluation_all_u8_fresh_proof_live_RX_full_RAX_and_unknown_costs"]=True;save()
    def validate_retained_lease(item):
        lease,value,observation=item["lease"],item["argument"],item["observation"]
        receipt=session.read_json(observation["execution_receipt"]);outcome=receipt["outcome"]
        require(receipt["schema"]=="hepta.hia.agent.lease-execution.v1"
            and receipt["lease"]==lease and receipt["arguments"]==[value] and receipt["function"]=="transform","lease receipt mismatch")
        side="candidate" if lease["artifact"]==candidate_build["native_artifact"] else "baseline"
        require(outcome["execution_subject"]==subjects[side]["reference"],"lease changed immutable evaluated subject")
        for query in outcome["execution_queries"]: queries[query["sha256"]]=session.read(query["artifact"])
        pid=helpers.validate_selfhost_scalar_execution_run(outcome,artifact=lease["artifact"],
            cases=[{"function":"transform","arguments":[value],"expected":{"status":"returned","values":[(value+7)&255]}}],
            query_data=queries,execution_profile=EXECUTION)
        require(pid not in child_pids,"reused earlier execution process");child_pids.add(pid)
        helpers.retain_execution_query_bytes(OUT/"execution-queries",queries)
        item["receipt"]=receipt
    for item in observations:
        validate_retained_lease(item)
    business_timing["observer_export_completed_unix_ns"]=str(time.time_ns())
    report["sessions"]["execution"].update(adoption=adopted,rollback=rollback,
        leases=observations,released=released,released_refusal=refused,execution_child_pids=sorted(child_pids),
        query_sha256=sorted(queries),adoption_replay_job_inventory=jobs)
    report["checks"]["adopt_same_owner_replay_held_lease_rollback_future_lease_release_refusal"]=True
    report["sources_after"]=sources()
    require(report["sources_after"]==report["sources_before"],"source identity changed")
    report["status"]="PASS"
except BaseException as exc:
    report["status"]="HOLD"
    report["error"]={"type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc()}
finally:
    if consumer is not None:
        try:consumer.close()
        except BaseException as exc:report.setdefault("cleanup_errors",[]).append(str(exc))
    for path in PRIVATE.glob("*-controller-state/jobs/*.json"):
        try:report["original_operation_jobs"].append({"path":str(path),"record":json.loads(path.read_bytes())})
        except BaseException as exc:report.setdefault("cleanup_errors",[]).append(str(exc))
    try:close_transport()
    except BaseException as exc:report.setdefault("cleanup_errors",[]).append(str(exc))
    if report.get("cleanup_errors") and report["status"]=="PASS":report["status"]="HOLD_CLEANUP"
    save();journal.close()
    print(json.dumps({"status":report["status"],"report":str(OUT/"report.json"),
        "sha256":sha((OUT/"report.json").read_bytes()),"checks":report["checks"],
        "error":report.get("error"),"runtime":HEAD,"hepta":HEPTA_HEAD}),flush=True)
if report["status"]!="PASS":raise SystemExit(1)
