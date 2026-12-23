"""Original-byte live checks; source fixtures never authorize execution."""
import base64,hashlib,json,math,re,stat,struct,uuid
SCOPE="core826-read-core866-helper-native83be-current676"
STAGING_SCOPE = 'core826 business / core866 helper / original83be native seed development inputs'
BUSINESS_SOURCE = {'catalog': {'bytes': 451842,
             'sha256': '6762588b7fc910a444726ec6fe83855372ae4983ab1ddc14f53d67791d91af7b'},
 'core': {'commit': '82624c4070a947982595e49b49d1a428675f6dd0',
          'tree': 'd1ad8a28295df6368492e01a6e08bb251c6fe998'},
 'core_snapshot': {'bytes': 788011,
                   'sha256': '624a42ff4f5e29836628f198a008e314c5d16b8503e941f418e6ecd15250760c'},
 'retained_b3': {'bytes': 628108,
                 'sha256': 'b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96'},
 'source_profiles': {'artifact': {'commit': 'dd414ac33e2d2461da93e7da83f19711899731a8',
                                  'tree': '466df4afd3e66ba4c31be3fe180c4c3d61a88dba'},
                     'business': {'commit': '8602d05305aeabbf35fc09b37a60ab1278262a18',
                                  'tree': '4870551ce7027427c9b14b52c6ed277684c894ba'},
                     'carrier': {'commit': 'dd414ac33e2d2461da93e7da83f19711899731a8',
                                 'tree': '466df4afd3e66ba4c31be3fe180c4c3d61a88dba'},
                     'launcher': {'commit': 'cecbfa8e0200979c5e14d5515ca597df6f4fec66',
                                  'tree': '28a98612d97135204f8331bec08262c843544e83'},
                     'request': {'commit': 'be1034f2eec1097b224a3450b2e6236c25cf0cd3',
                                 'tree': '29762a02bd7d74723dbc6544ffc236148709a8dd'},
                     'store': {'commit': '95edccf1cd7c0ee8a09e188ae600327fb539632d',
                               'tree': 'e844f60e63782c52010317e702b7fc8bd9926534'}}}
HELPER_CORE = {'commit': '866105d23c472ea8ccff269909c90f1351b736a7',
 'tree': 'b97dbfbfb01586f4f04a688e28ddddf1a63dc7c5'}
NATIVE_SEED_SOURCE = {'commit': '83be1421d785133cec77363e9b17ff48ec29488f',
 'tree': '71058ec3f571a68ce4c40d4da1be3f62a6fb05d6'}
COMPONENT_PRODUCERS = {'capsule': {'commit': 'd288749479ff883d03d85e7cf9823998fb301880',
             'tree': 'c974abda22d5e9eb71e1b6e04680c96744f05aab'},
 'installation': {'commit': '2b9efc6356b8a2128edbbd79b8e5cdd05bcf9758',
                  'tree': 'b2ce134c166cf9e93c3d2706190b5d5ac152b4d5'},
 'ordinary_read': {'commit': '83be1421d785133cec77363e9b17ff48ec29488f',
                   'tree': '71058ec3f571a68ce4c40d4da1be3f62a6fb05d6'}}
PROFILE="same-boot-native-read-system-manager-owned-parent-success-sudo-n-development-v1"
MANAGER_SCOPE="system-manager-owned-parent-success-sudo-n-v1"
CATALOG="6762588b7fc910a444726ec6fe83855372ae4983ab1ddc14f53d67791d91af7b"
POLICY_SOURCE="794c8001fc6c26d8f3c0184d61ecac36ab4ac5bbeefcc986713a727c1bb2e632"
POLICY_IMAGE="1be709704664768c64d5ae4e5b27e24b8020bc05be95cba7399ec6a6a5c2d872"
NATIVE_START="befcd7774b5a8d8fcb6e930f950a617451cf88c6bf8d60507a4426b533ac78e8"
OWNER_SCHEMA="hepta.hia.worker-release-request-owner.v2"
REQUEST_SCHEMA="hepta.hia.worker-terminal-success-custody-request.v1"
PROOF_SCHEMA="hepta.hia.worker-terminal-success-custody-proof.v1"
LIMITS={"CPU_seconds":10,"address_bytes":2<<30,"cleanup_seconds":3,"core_bytes":0,"file_bytes":67112960,
 "native_process_seconds":3,"nofile":"inherit-and-check","output_bytes":8<<20,"request_bytes":1<<19,
 "stack_bytes":8<<20,"stderr_bytes":1<<16,"wall_seconds":20}
BINDINGS={"owner_key","owner_sha256","job_id","job_dir","unit","request_digest","subject_sha256",
 "collection_sha256","inventory_sha256","authority_sha256","lease_sha256","job_sha256"}
GOLDEN_NAMES=("native_read_manager_receives_the_complete_pinned_launcher",
              "success_manager_requires_the_actual_native_launcher_and_closed_observation_kind")
FALSE_SCOPE={"cross_catalog_release_qualified":False,"cross_boot_qualified":False,"keeper_restart_qualified":False,
 "whole_worker_qualified":False,"changed_core_execution_qualified":False,"production_deployed":False,"automatic_retry":False}
class Refusal(ValueError):pass
def require(value,message):
    if not value:raise Refusal("native Read live evidence: "+message)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def pin(raw):return {"bytes":len(raw),"sha256":sha(raw)}
def wire(value,newline=False):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()+(b"\n" if newline else b"")
def decode(raw,canonical=None):
    def pairs(rows):
        result={}
        for key,value in rows:
            require(key not in result,"duplicate JSON field");result[key]=value
        return result
    value=json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:require(False,"nonfinite JSON"))
    if canonical is not None:require(wire(value,canonical)==raw,"noncanonical complete JSON")
    return value
def digest(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}",value) and value!="0"*64,"complete nonzero digest")
    return value
def absolute(value):
    require(type(value) is str and value.startswith("/") and value!="/" and "\0" not in value
            and len(value.encode())<=4095 and all(p not in ("",".","..") for p in value.split("/")[1:]),"absolute canonical path")
    return value
def check_pin(raw,row):
    require(type(row) is dict and type(row.get("bytes")) is int
            and pin(raw)=={"bytes":row["bytes"],"sha256":digest(row["sha256"])},"complete captured pin differs")
    return raw
def finite_time(value):
    require(type(value) in (int,float) and math.isfinite(value) and value>=0,"finite monotonic timestamp")
    return value
def check_business_pair(raw):
    return check_business_pair_for_core(raw,BUSINESS_SOURCE["core"])

def check_business_pair_for_core(raw,expected_core):
    require(type(expected_core) is dict and set(expected_core)=={"commit","tree"}
      and all(type(value) is str and re.fullmatch("[0-9a-f]{40}",value)
              and value!="0"*40 for value in expected_core.values()),"closed selected Core Git pair required")
    value=decode(raw)
    require(value.get("schema")=="hepta.runtime.release-pair.v1"
      and value.get("profile")=="linux-x86_64-core-runtime.v1"
      and value.get("core")=={"repository":"TrillionniumFoundation/Hepta",**expected_core},
      "actual Runtime source contract does not select the complete expected business Core")
    return dict(expected_core)
def command_completed(row):
    require(type(row) is dict and row.get("returncode")==row.get("expected_returncode")==0
       and all(row.get(k) is True for k in ("completed","child_reaped","echild_confirmed"))
       and row.get("timed_out") is False and row.get("cancelled") is False,"original Rust command incomplete")
def check_continuation(report,tree,prior):
    require(type(prior) is dict and set(prior)=={"report","receipt","exit","started"},"four original continuation records")
    for name,key in (("report","prior_report_sha256"),("receipt","prior_two_receipt_sha256"),("exit","prior_two_exit_sha256")):
        require(sha(prior[name])==digest(report[key]),"original continuation pin differs")
    old,receipt,exited,started=(decode(prior[k]) for k in ("report","receipt","exit","started"))
    require(old["candidate_tree"]==tree and old["source_before"] is True and old["source_after"] is True
            and old["cancelled"] is True,"prior complete source/cancellation differs")
    require(receipt["cancelled"] is True and receipt["timed_out"] is False and receipt["returncode"]==-9
       and receipt["completed"] is True and receipt["echild_confirmed"] is True
       and exited["cancelled"] is True and exited["timed_out"] is False and exited["exit_code"]==-9
       and exited["output_complete"] is True and exited["output_durable"] is True
       and exited["job_id"]==started["job_id"]==report["prior_job_ids"][1]
       and exited["launch_nonce"]==started["launch_nonce"],"original cancelled incarnation differs")
    elapsed=(exited["at_unix_ms"]-started["at_unix_ms"])/1000
    previous=finite_time(old["elapsed_seconds"])+elapsed
    require(0<finite_time(receipt["elapsed_seconds"])<=elapsed and elapsed==report["prior_two_elapsed_seconds"]
       and previous==report["prior_elapsed_seconds"] and report["original_budget_seconds"]==9000
       and report["budget_seconds"]==int(9000-previous)>0
       and abs(report["aggregate_elapsed_seconds"]-previous-report["elapsed_seconds"])<0.01
       and report["aggregate_elapsed_seconds"]<=9000
       and report["prior_two_original_aggregate_report_present"] is False
       and report["prior_two_original_source_after_recorded"] is False and report["automatic_retry"] is False,
       "original aggregate budget/unavailable evidence boundary differs")
def check_runtime_gate(report,runtime,tree,logs,prior=None):
    require(report.get("schema") in ("hepta.native-read-complete-rust-controls.v1",
      "hepta.native-read-complete-rust-controls-continuation.v1","hepta.native-read-complete-rust-controls-continuation.v2"),"unknown Rust report")
    require(report.get("passed") is True and report.get("failure") is None and report.get("cancelled") is False
       and report.get("source_before") is True and report.get("source_after") is True and report.get("candidate_tree")==tree
       and report.get("build_jobs")==1 and report.get("test_threads")==1 and report.get("retries")==0,"same-source actual Rust incomplete")
    if report["schema"].endswith("continuation.v2"):check_continuation(report,tree,prior)
    else:require(prior is None,"unexpected continuation originals")
    actual=report.get("runtime_binary")
    require(type(actual) is dict and all(actual.get(k)==runtime[k] for k in ("path","bytes","sha256"))
      and actual.get("profile")=="dev" and actual.get("release_binary_qualified") is False,"actual immutable dev binary missing")
    rows=report["commands"];require(type(rows) is list and len({r["name"] for r in rows})==len(rows),"duplicate Rust commands")
    indexed={r["name"]:r for r in rows};command_completed(indexed["development-binary"])
    from live_read_release_gate import complete_nextest_summary
    summaries={}
    for feature in ("all-features","no-default-features"):
        name="nextest-"+feature;row=indexed[name];command_completed(row);argv=row["argv"]
        require(argv==["cargo","nextest","run","--locked","--all-targets","--"+feature,
          "--test-threads","1","--retries","0","--no-fail-fast"],"complete unfiltered original nextest argv differs")
        for stream in ("stdout","stderr"):check_pin(logs[name][stream],row["logs"][stream])
        require(all(type(logs[name][stream]) is bytes and (not logs[name][stream] or logs[name][stream].endswith(b"\n"))
          for stream in ("stdout","stderr")),"complete original Rust log lines required")
        text=re.sub(r"\x1b\[[0-9;]*[A-Za-z]","",b"\n".join(logs[name][s] for s in ("stdout","stderr")).decode())
        summaries[feature]=complete_nextest_summary(text)
        for test in GOLDEN_NAMES:
            found=[line for line in text.splitlines() if re.search(r"\bPASS\s+\[[^]]+\]",line) and line.rstrip().endswith("::"+test)]
            require(len(found)==1,"actual Rust digest-equality golden missing/duplicated: "+test)
    return {"actual_binary":runtime,"actual_start_sha256":NATIVE_START,"both_feature_digest_equality_golden":True,
       "rust_start_bytes_exported":False,"release_binary_qualified":False,"prior_cancelled_execution_preserved":prior is not None,
       "original_full_nextest_summaries":summaries}

def domain_result(value,resource=False):
    require(type(value) is dict and value.get("isError") is not True,"MCP original error")
    if resource:
        content=value.get("contents")
        require(type(content) is list and len(content)==1 and type(content[0].get("text")) is str,"one full resource")
        result=decode(content[0]["text"].encode())
    else:
        result=value.get("structuredContent")
        if result is None:
            content=value.get("content")
            require(type(content) is list and len(content)==1 and content[0].get("type")=="text","one full tool result")
            result=decode(content[0]["text"].encode())
    require(type(result) is dict and result.get("contract_version")=="hepta.hia.agent-native.v1","typed HIA result missing")
    return result
def generic_result(value):
    require(type(value) is dict and value.get("isError") is not True,"MCP inspection failed")
    if type(value.get("structuredContent")) is dict:return value["structuredContent"]
    content=value.get("content")
    require(type(content) is list and len(content)==1 and content[0].get("type")=="text","one complete inspection")
    return decode(content[0]["text"].encode())
def check_response(response,artifact,expected=None):
    require(response.get("status")=="completed","business response incomplete")
    value=response.get("result")
    require(type(value) is dict and value.get("artifact")==artifact and type(value.get("content")) is str
      and value.get("encoding") in ("utf8","base64"),"complete artifact/encoding differs")
    raw=value["content"].encode() if value["encoding"]=="utf8" else base64.b64decode(value["content"],validate=True)
    if expected is not None:require(raw==expected,"original complete payload differs")
    cursor=value.get("next_cursor");require(cursor is None or (type(cursor) is str and bool(cursor)),"invalid cursor")
    return raw,cursor

def check_owner(raw,job,tool,arguments,config,subject_raw,profile,entry):
    return check_owner_for_catalog(raw,job,tool,arguments,config,subject_raw,profile,entry,CATALOG)

def check_owner_for_catalog(raw,job,tool,arguments,config,subject_raw,profile,entry,expected_catalog):
    digest(expected_catalog)
    owner=decode(raw)
    require(owner.get("schema")==OWNER_SCHEMA and owner.get("tool")==tool
      and wire(owner.get("transport_arguments"))==wire(arguments),"original owner body/version differs")
    prepared,capture=owner["prepared"],owner["capture"];params,worker=prepared["params"],prepared["worker"]
    require(owner["job_id"]==job["id"] and owner["owner_key"]==params["idempotency_key"]==job["idempotency_key"]
      and re.fullmatch("hia-agent-[0-9a-f]{64}",owner["owner_key"]),"owner/job/key differs")
    require(prepared["profile"]==profile and params["host"]==job["host"]==profile["host"]
      and capture["subject_json"].encode()==subject_raw and capture["subject_sha256"]==sha(subject_raw)
      and capture["profile_json"].encode()==wire(profile) and capture["entry_json"].encode()==wire(entry),"frozen subject/profile/entry differs")
    require(profile["identity"]["catalog_sha256"]==expected_catalog and profile["limits"]==LIMITS
      and profile["artifact_roots"]==[],"non-current or unimplemented scope")
    require(params["executable"]==entry["argv"][0] and params["args"]==entry["argv"][1:]
      and params["stdin"].encode()==wire(worker,True) and params["timeout_seconds"]==20 and params["nice"]==0
      and params["cpu_quota_percent"]==100 and params["memory_max_bytes"]==2<<30,"frozen invocation/resource differs")
    require(worker["tool"]==tool and worker["arguments"]==arguments and worker["catalog_sha256"]==expected_catalog,"Worker request differs")
    require(owner["manager_scope"]==job.get("manager_scope")==MANAGER_SCOPE
      and owner["terminal"]["selection"]["profile"]==PROFILE,"success owner scope differs")
    host=config["hosts"][profile["host"]]
    require(job["remote_job_dir"]==host["remote_state_dir"].rstrip("/")+"/jobs/"+job["id"]
      and job["ssh_target"]==host["ssh_target"],"configured original host/job differs")
    return owner

def check_native_process(value,stdout,stderr):
    require(value.get("schema")=="hepta.hia.native-read-original-process.v1"
      and value.get("native_process_seconds")==3 and value.get("cleanup_seconds")==3,"native protocol/budget differs")
    require(all(value.get(k) is True for k in ("spawn_attempted","child_spawned","child_reaped","completed","output_complete"))
      and value.get("native_returncode")==0 and value.get("timed_out") is False and value.get("cancelled") is False
      and value.get("automatic_retry") is False and value.get("cleanup_errors")==[],"native outcome/cleanup incomplete")
    start,deadline,end=(finite_time(value[k]) for k in ("started_monotonic","deadline_monotonic","completed_monotonic"))
    require(abs(deadline-start-3)<1e-7 and start<=end<deadline,"unchanged three-second interval exceeded")
    for key in ("fork_returned_monotonic","child_exit_observed_monotonic","child_reaped_monotonic"):
        require(start<=finite_time(value[key])<=end,"original event ordering differs")
    for name,raw,bound in (("stdout",stdout,8<<20),("stderr",stderr,1<<16)):
        require(len(raw)<=bound and value["output_eof"][name] is True and value["output_truncated"][name] is False
          and value["output_seen_bytes"][name]==len(raw) and value[name]==sha(raw)
          and start<=finite_time(value["output_eof_monotonic"][name])<=end,"full stream/EOF differs")
    require(value["input_pipe"].get("input_complete") is True
      and value["input_pipe"].get("writer_alive") is False,"input still incomplete")
    return {"elapsed_seconds":end-start,"deadline_seconds":3,"native_calls":1}
def fd_same(now,old):
    require(type(now) is dict and type(old) is dict and all(type(old.get(k)) is int and old[k]>=0
      and type(now.get(k)) is int and now[k]==old[k] for k in ("device","inode","mode","mount_id")),"held descriptor changed")
def check_cleanup(value,origin):
    require(value.get("schema")=="hepta.hia.worker-owned-parent-cleanup.v1" and value.get("manager_scope")==MANAGER_SCOPE
      and value.get("cleanup_complete") is True and value.get("cleanup_errors")==[],"original cleanup incomplete")
    initial=value["initial"];directory=initial["directory"];events=initial["events_fd"]
    fd_same(directory,directory);fd_same(events,events)
    require(stat.S_ISDIR(directory["mode"]) and stat.S_ISREG(events["mode"])
      and directory["device"]==events["device"] and directory["mount_id"]==events["mount_id"]
      and directory["link"]=="/sys/fs/cgroup/"+value["parent_unit"]
      and events["link"]==directory["link"]+"/cgroup.events","original physical descriptor kinds/paths differ")
    require(value["unit_invocation"]==origin["invocation_id"]
      and re.fullmatch("[0-9a-f]{32}",value["parent_invocation"]),"original invocation differs")
    zeros=value["terminal_zero"];require(type(zeros) is list and len(zeros)==2,"two actual terminal zero reads")
    for row in [*zeros,value["before_cleanup_zero"]]:
        kernel,manager=row["kernel"],row["manager"]
        require(kernel.get("state")=="retained_empty_original" and kernel.get("events",{}).get("populated")=="0"
          and manager.get("InvocationID")==value["parent_invocation"] and manager.get("Id")==value["parent_unit"]
          and manager.get("ActiveState")=="active","actual original zero population absent")
        for name in ("directory","events_fd"):
            fd_same(kernel[name],initial[name])
            require(kernel[name]["link"]==initial[name]["link"],"original FD path changed before stop")
    kernel=value["removed"]["kernel"]
    require(kernel.get("state")=="removed_original_kernel_object" and kernel.get("events_read_errno")==19
      and kernel.get("original_path_errno")==2,"original held removal ENODEV/ENOENT absent")
    for name in ("directory","events_fd"):fd_same(kernel[name],initial[name])
    require(kernel["directory"]["link"]==directory["link"]+" (deleted)"
      and kernel["events_fd"]["link"] in (events["link"],events["link"]+" (deleted)"),"original deleted descriptors differ")
    props=value["removed"]["manager"]
    require(props.get("ActiveState")=="inactive" and props.get("Id")==value["parent_unit"]
      and props.get("InvocationID") in ("",value["parent_invocation"]),"post-stop manager differs")
    return {"terminal_zero_reads":2,"before_cleanup_zero_reads":1,"same_held_descriptors":True,"original_removed":True}
def check_success_receipt(receipt,request,operation):
    require(len(request)==3008 and request[:8]==b"HHTSRQ01" and struct.unpack_from("<QQ",request,8)==(1,operation),"success request/operation differs")
    require(len(receipt)==256 and receipt[:8]==b"HHTSRS01"
      and struct.unpack_from("<7Q",receipt,8)==(1,0,operation,4,operation,0,0),"success result cannot relabel failure")
    require(receipt[64:96]==request[256:288] and receipt[160:192].hex()==POLICY_SOURCE
      and receipt[192:224]==request[320:352] and receipt[224:256]==request[384:416],"native original binding/policy differs")
def ledger_snapshot(raw):
    require(type(raw) is bytes and len(raw)>=320 and (len(raw)-320)%144==0,"ledger extent differs")
    values=struct.unpack_from("<8Q",raw)
    require(raw[:8]==b"HIRJNL01" and values[1]==1 and values[4]<=4096
      and len(raw)==320+values[4]*144 and values[7]==0,"ledger header differs")
    rows=[]
    for at in range(320,len(raw),144):
        require(raw[at+136:at+144]==bytes(8),"ledger reserved bytes differ")
        rows.append({"lease":raw[at:at+32].hex(),"body":raw[at+32:at+64].hex(),
          "job":raw[at+64:at+96].hex(),"receipt":raw[at+96:at+128].hex(),"state":struct.unpack_from("<Q",raw,at+128)[0]})
    require(len({r["lease"] for r in rows})==len(rows),"duplicate lease")
    return {"sequence":values[2],"phase":values[3],"subject":raw[64:96].hex(),"collection":raw[96:128].hex(),
      "inventory":raw[128:160].hex(),"authority":raw[160:192].hex(),"leases":rows}

def check_success_proof(proof_raw,files,owner_raw,owner,job,ledger_raw):
    proof=decode(proof_raw,True)
    fields={"schema","bindings","query_sha256","config_sha256","terminal_source_sha256","terminal_image_sha256",
            "terminal_request_hex","native_result_hex","observations","manager_scope","owned_parent_cleanup"}
    require(set(proof)==fields and proof["schema"]==PROOF_SCHEMA and proof["manager_scope"]==MANAGER_SCOPE,"success proof version/scope differs")
    b=proof["bindings"]
    require(set(b)==BINDINGS and b["owner_key"]==owner["owner_key"] and b["owner_sha256"]==sha(owner_raw)
      and b["job_id"]==job["id"] and b["job_dir"]==job["remote_job_dir"] and b["unit"]==job["unit"]
      and b["request_digest"]==job["request_digest"],"proof belongs to another original owner/job")
    for k in ("subject_sha256","collection_sha256","inventory_sha256","authority_sha256"):
        require(b[k]==owner["lease_subject"][k],"complete original lease subject differs")
    lease={"schema":"hepta.hia.worker-release-lease.v1","owner_key":b["owner_key"],"job_id":b["job_id"],
           "subject_sha256":b["subject_sha256"],"authority_sha256":b["authority_sha256"]}
    require(b["lease_sha256"]==sha(wire(lease))
      and b["job_sha256"]==sha(b"hepta.hia.worker-release-job.v1\0"+b["job_id"].encode()),"lease/job digest differs")
    request=decode(files["request.json"]);q=request["hia_worker_terminal"]
    require(q["schema"]==REQUEST_SCHEMA and q["bindings"]==b and sha(wire(q,True))==proof["query_sha256"]
      and q["ledger"]["config_sha256"]==proof["config_sha256"] and 0<q["timeout_seconds"]<=15
      and q["custody_seconds"]==request["timeout_seconds"]+60 and request["timeout_seconds"]==20
      and request["manager_scope"]==MANAGER_SCOPE,"original keeper envelope/budget differs")
    require(proof["terminal_source_sha256"]==POLICY_SOURCE and proof["terminal_image_sha256"]==POLICY_IMAGE,"success policy differs")
    custody=decode(files["worker-terminal-success-custody.json"])
    require(custody["schema"]=="hepta.hia.worker-terminal-success-original-keeper.v1" and custody["bindings"]==b
      and custody["request_sha256"]==sha(files["request.json"]) and custody["query_sha256"]==proof["query_sha256"]
      and custody["profile"]==PROFILE and type(custody["pid"]) is int and custody["pid"]>0
      and type(custody["socket"]) is str and bool(custody["socket"]),"original Keeper identity differs")
    origin=decode(files["worker-release-cgroup.json"]);started=decode(files["started.json"])
    require(origin["boot_id"]==custody["boot_id"] and started["invocation_id"]==origin["invocation_id"]
      and origin["job_id"]==b["job_id"] and origin["request_digest"]==b["request_digest"]
      and origin["subject_sha256"]==b["subject_sha256"],"pre-exec custody differs")
    require(all(request.get(k)==b[k] for k in ("job_id","job_dir","unit","request_digest"))
      and request["hia_worker_cgroup_protocol"]==1 and request["hia_worker_release"]==owner["capture"]
      and origin["schema"]=="hepta.hia.worker-cgroup-origin.v1" and origin["unit"]==b["unit"]+".service"
      and started["job_id"]==b["job_id"] and started["launch_nonce"]==origin["launch_nonce"]==request["launch_nonce"]
      and all(started[k]==origin[k] for k in ("supervisor_pid","supervisor_uid"))
      and started["supervisor_identity"]=={"kind":"proc_start_ticks","value":origin["boot_id"]+":"+str(origin["supervisor_start_ticks"])},
      "original request/launch/entry incarnation differs")
    terminal,witness=decode(files["exit.json"]),decode(files["exit.witness.json"])
    require(terminal.get("exit_code")==0 and terminal.get("timed_out") is False and terminal.get("cancelled") is False
      and terminal.get("child_reaped") is True and terminal.get("output_complete") is True
      and terminal.get("output_durable") is True and witness["exit_sha256"]==sha(files["exit.json"]),"physical original success absent")
    for name in ("stdout","stderr"):
        raw=files[name+".log"]
        require(terminal["log_bytes"][name]=={"seen":len(raw),"stored":len(raw)} and terminal["log_synced"][name] is True
          and terminal["log_truncated"][name] is False and terminal["log_errors"][name] is None,"durable full stream differs")
    packet=bytes.fromhex(proof["terminal_request_hex"]);receipt=bytes.fromhex(proof["native_result_hex"])
    check_success_receipt(receipt,packet,2)

    binding=bytes.fromhex(sha(b"hepta.hia.worker-terminal-success-custody-binding.v1\0"+wire(q,True)
        +files["request.json"]+files["started.json"]+files["worker-release-cgroup.json"]+files["worker-terminal-success-custody.json"]))
    binding+=b"".join(bytes.fromhex(b[k]) for k in ("owner_sha256","request_digest","subject_sha256",
        "lease_sha256","job_sha256","authority_sha256"))
    binding+=bytes.fromhex(origin["launch_nonce"])+bytes.fromhex(origin["invocation_id"])+uuid.UUID(origin["boot_id"]).bytes
    ns=re.fullmatch(r"cgroup:\[([0-9]+)\]",origin["cgroup_namespace"])
    require(ns is not None,"original namespace spelling differs")
    binding+=struct.pack("<6Q",int(ns[1]),origin["cgroup_device"],origin["cgroup_inode"],origin["supervisor_pid"],
                         int(origin["supervisor_start_ticks"]),origin["supervisor_uid"])
    description="Hepta Runtime job "+request["job_id"]+" "+request["launch_nonce"]
    binding+=b"".join(bytes.fromhex(sha(raw)) for raw in
        (origin["unit"].encode(),origin["cgroup_path"].encode(),description.encode(),files["request.json"]))
    require(len(binding)==448 and packet[256:704]==packet[704:1152]==packet[2304:2752]==binding
      and terminal["hia_terminal"]["bindings_hex"]==binding.hex()
      and receipt[96:128].hex()==sha(files["exit.json"])
      and receipt[128:160].hex()==sha(files["worker-release-cgroup.json"]),"full native terminal binding/receipt differs")
    require(proof["observations"]["input_sha256"]==sha(packet),"native packet pin differs")
    facts={k:sha(files[v]) for k,v in {"request":"request.json","started":"started.json","origin":"worker-release-cgroup.json",
      "exit":"exit.json","witness":"exit.witness.json","custody":"worker-terminal-success-custody.json"}.items()}
    facts["query"]=sha(wire(q,True))
    require(proof["observations"]["private_evidence_sha256"]==facts,"all original evidence facts differ")
    cleanup=check_cleanup(proof["owned_parent_cleanup"],origin)
    state=ledger_snapshot(ledger_raw)
    require(all(state[k]==b[v] for k,v in (("subject","subject_sha256"),("collection","collection_sha256"),
      ("inventory","inventory_sha256"),("authority","authority_sha256"))),"journal authority differs")
    rows=[row for row in state["leases"] if row["lease"]==b["lease_sha256"]]
    require(len(rows)==1 and rows[0]=={"lease":b["lease_sha256"],"body":b["request_digest"],"job":b["job_sha256"],
      "receipt":sha(proof_raw),"state":3},"actual native Journal RELEASE absent/different")
    return {"proof_sha256":sha(proof_raw),"lease":rows[0],"sequence":state["sequence"],
      "keeper":{k:custody[k] for k in ("pid","start_ticks","boot_id","socket","query_sha256","request_sha256")},
      "cleanup":cleanup,"native_outcome":4}
