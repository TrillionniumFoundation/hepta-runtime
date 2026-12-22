"""Synthetic data only; no Runtime, service, native policy or lease execution."""
import copy
import stat
import struct
import uuid
import live_read_protocol as p

def process(stdout=b"fixture\n", stderr=b""):
    value={"schema":"hepta.hia.native-read-original-process.v1","native_process_seconds":3,
        "cleanup_seconds":3,"native_returncode":0,"timed_out":False,"cancelled":False,
        "automatic_retry":False,"cleanup_errors":[],"started_monotonic":10.0,
        "deadline_monotonic":13.0,"completed_monotonic":10.3,"fork_returned_monotonic":10.1,
        "child_exit_observed_monotonic":10.2,"child_reaped_monotonic":10.25,
        "input_pipe":{"input_complete":True,"writer_alive":False}}
    value.update({k:True for k in ("spawn_attempted","child_spawned","child_reaped","completed","output_complete")})
    for field,fn in (("output_eof",lambda raw:True),("output_truncated",lambda raw:False),
                     ("output_seen_bytes",len),("output_eof_monotonic",lambda raw:10.2)):
        value[field]={name:fn(raw) for name,raw in (("stdout",stdout),("stderr",stderr))}
    value.update(stdout=p.sha(stdout),stderr=p.sha(stderr))
    return value

def cleanup(invocation="1"*32):
    parent="source-only-fixture.slice"
    directory={"device":17,"inode":201,"mode":stat.S_IFDIR|0o755,"mount_id":37,"link":"/sys/fs/cgroup/"+parent}
    events={"device":17,"inode":202,"mode":stat.S_IFREG|0o444,"mount_id":37,"link":directory["link"]+"/cgroup.events"}
    initial={"directory":directory,"events_fd":events,"events":{"populated":"0"}}
    zero={"kernel":{**copy.deepcopy(initial),"state":"retained_empty_original"},
          "manager":{"InvocationID":"2"*32,"Id":parent,"ActiveState":"active"}}
    removed={"state":"removed_original_kernel_object","directory":copy.deepcopy(directory),
             "events_fd":copy.deepcopy(events),"events_read_errno":19,"original_path_errno":2}
    removed["directory"]["link"]+=" (deleted)"
    return {"schema":"hepta.hia.worker-owned-parent-cleanup.v1","manager_scope":p.MANAGER_SCOPE,
        "cleanup_complete":True,"cleanup_errors":[],"initial":initial,"unit_invocation":invocation,
        "parent_invocation":"2"*32,"parent_unit":parent,"terminal_zero":[copy.deepcopy(zero),copy.deepcopy(zero)],
        "before_cleanup_zero":copy.deepcopy(zero),
        "removed":{"kernel":removed,"manager":{"ActiveState":"inactive","Id":parent,"InvocationID":""}}}

def rust_gate():
    runtime={"path":"/source-only-fixture/runtime.bin","bytes":4,"sha256":p.sha(b"NONE")}
    tree="a"*40
    logs,rows={},[]
    for feature in ("all-features","no-default-features"):
        name="nextest-"+feature
        stdout=b""
        stderr="".join("PASS [0.001s] fixture::"+test+"\n" for test in p.GOLDEN_NAMES).encode()
        stderr+=b"Summary [0.002s] 2 tests run: 2 passed\n"
        logs[name]={"stdout":stdout,"stderr":stderr}
        rows.append({"name":name,"returncode":0,"expected_returncode":0,"completed":True,"child_reaped":True,
            "echild_confirmed":True,"timed_out":False,"cancelled":False,
            "argv":["cargo","nextest","run","--locked","--all-targets","--"+feature,"--test-threads","1","--retries","0","--no-fail-fast"],
            "logs":{"stdout":p.pin(stdout),"stderr":p.pin(stderr)}})
    rows.append({**rows[0],"name":"development-binary","argv":["cargo","build"]})
    report={"schema":"hepta.native-read-complete-rust-controls.v1","passed":True,"failure":None,
        "cancelled":False,"source_before":True,"source_after":True,"candidate_tree":tree,
        "build_jobs":1,"test_threads":1,"retries":0,"commands":rows,
        "runtime_binary":{**runtime,"profile":"dev","release_binary_qualified":False}}
    return report,runtime,tree,logs

def continuation():
    report,runtime,tree,logs=rust_gate()
    old={"candidate_tree":tree,"source_before":True,"source_after":True,"cancelled":True,"elapsed_seconds":100.0}
    receipt={"cancelled":True,"timed_out":False,"returncode":-9,"completed":True,"echild_confirmed":True,"elapsed_seconds":50.0}
    started={"job_id":"original-cancel","launch_nonce":"3"*32,"at_unix_ms":100000}
    exited={**started,"at_unix_ms":160000,"cancelled":True,"timed_out":False,"exit_code":-9,
            "output_complete":True,"output_durable":True}
    prior={k:p.wire(v,True) for k,v in (("report",old),("receipt",receipt),("started",started),("exit",exited))}
    report.update(schema="hepta.native-read-complete-rust-controls-continuation.v2",
        prior_report_sha256=p.sha(prior["report"]),prior_two_receipt_sha256=p.sha(prior["receipt"]),
        prior_two_exit_sha256=p.sha(prior["exit"]),prior_job_ids=["prior-first","original-cancel"],
        prior_two_elapsed_seconds=60.0,prior_elapsed_seconds=160.0,original_budget_seconds=9000,
        budget_seconds=8840,aggregate_elapsed_seconds=162.0,elapsed_seconds=2.0,
        prior_two_original_aggregate_report_present=False,prior_two_original_source_after_recorded=False,automatic_retry=False)
    return report,runtime,tree,logs,prior

def proof_fixture():
    h=lambda label:p.sha(("source-fixture:"+label).encode())
    subject={k:h(k) for k in ("subject_sha256","collection_sha256","inventory_sha256","authority_sha256")}
    owner={"schema":p.OWNER_SCHEMA,"owner_key":"hia-agent-"+h("owner"),"job_id":"source-test-job",
           "lease_subject":subject,"capture":{"fixture_only":True}}
    owner_raw=p.wire(owner)
    job={"id":owner["job_id"],"remote_job_dir":"/source-fixture/jobs/source-test-job",
         "unit":"source-test-unit","request_digest":h("request")}
    lease={"schema":"hepta.hia.worker-release-lease.v1","owner_key":owner["owner_key"],"job_id":job["id"],
           "subject_sha256":subject["subject_sha256"],"authority_sha256":subject["authority_sha256"]}
    b={**subject,"owner_key":owner["owner_key"],"owner_sha256":p.sha(owner_raw),"job_id":job["id"],
       "job_dir":job["remote_job_dir"],"unit":job["unit"],"request_digest":job["request_digest"],
       "lease_sha256":p.sha(p.wire(lease)),"job_sha256":p.sha(b"hepta.hia.worker-release-job.v1\0"+job["id"].encode())}
    q={"schema":p.REQUEST_SCHEMA,"bindings":b,"ledger":{"config_sha256":h("config")},"timeout_seconds":15,"custody_seconds":80}
    request={**{k:b[k] for k in ("job_id","job_dir","unit","request_digest")},"hia_worker_terminal":q,
        "timeout_seconds":20,"manager_scope":p.MANAGER_SCOPE,"launch_nonce":"3"*32,
        "hia_worker_release":owner["capture"],"hia_worker_cgroup_protocol":1}
    origin={"schema":"hepta.hia.worker-cgroup-origin.v1","job_id":job["id"],"unit":job["unit"]+".service",
        "request_digest":job["request_digest"],"subject_sha256":subject["subject_sha256"],
        "boot_id":"12345678-1234-1234-1234-123456789abc","invocation_id":"1"*32,"launch_nonce":request["launch_nonce"],
        "supervisor_pid":210,"supervisor_start_ticks":70,"supervisor_uid":1000,"cgroup_namespace":"cgroup:[301]",
        "cgroup_device":17,"cgroup_inode":41,"cgroup_path":"/fixture/source-test-unit.service"}
    started={k:origin[k] for k in ("job_id","launch_nonce","supervisor_pid","supervisor_uid","invocation_id")}
    started["supervisor_identity"]={"kind":"proc_start_ticks","value":origin["boot_id"]+":70"}
    files={"request.json":p.wire(request,True),"started.json":p.wire(started,True),
           "worker-release-cgroup.json":p.wire(origin,True),"stdout.log":b"source-only\n","stderr.log":b""}
    custody={"schema":"hepta.hia.worker-terminal-success-original-keeper.v1","bindings":b,
        "query_sha256":p.sha(p.wire(q,True)),"request_sha256":p.sha(files["request.json"]),
        "profile":p.PROFILE,"pid":211,"start_ticks":69,"boot_id":origin["boot_id"],"socket":"source-only-socket"}
    files["worker-terminal-success-custody.json"]=p.wire(custody,True)
    binding=bytes.fromhex(p.sha(b"hepta.hia.worker-terminal-success-custody-binding.v1\0"+p.wire(q,True)
        +files["request.json"]+files["started.json"]+files["worker-release-cgroup.json"]+files["worker-terminal-success-custody.json"]))
    binding+=b"".join(bytes.fromhex(b[k]) for k in ("owner_sha256","request_digest","subject_sha256","lease_sha256","job_sha256","authority_sha256"))
    binding+=bytes.fromhex(origin["launch_nonce"]+origin["invocation_id"])+uuid.UUID(origin["boot_id"]).bytes
    binding+=struct.pack("<6Q",301,17,41,210,70,1000)
    description="Hepta Runtime job "+job["id"]+" "+request["launch_nonce"]
    binding+=b"".join(bytes.fromhex(p.sha(raw)) for raw in
        (origin["unit"].encode(),origin["cgroup_path"].encode(),description.encode(),files["request.json"]))
    terminal={"exit_code":0,"timed_out":False,"cancelled":False,"child_reaped":True,
        "output_complete":True,"output_durable":True,"hia_terminal":{"bindings_hex":binding.hex()},
        "log_bytes":{k:{"seen":len(files[k+".log"]),"stored":len(files[k+".log"])} for k in ("stdout","stderr")},
        "log_synced":{"stdout":True,"stderr":True},"log_truncated":{"stdout":False,"stderr":False},
        "log_errors":{"stdout":None,"stderr":None}}
    files["exit.json"]=p.wire(terminal,True)
    files["exit.witness.json"]=p.wire({"exit_sha256":p.sha(files["exit.json"])},True)
    packet=bytearray(3008);packet[:24]=b"HHTSRQ01"+struct.pack("<2Q",1,2)
    for at in (256,704,2304):packet[at:at+448]=binding
    receipt=b"HHTSRS01"+struct.pack("<7Q",1,0,2,4,2,0,0)+binding[:32]
    receipt+=bytes.fromhex(p.sha(files["exit.json"])+p.sha(files["worker-release-cgroup.json"])+p.POLICY_SOURCE)
    receipt+=bytes(packet[320:352])+bytes(packet[384:416])
    facts={k:p.sha(files[v]) for k,v in {"request":"request.json","started":"started.json",
        "origin":"worker-release-cgroup.json","exit":"exit.json","witness":"exit.witness.json",
        "custody":"worker-terminal-success-custody.json"}.items()}
    facts["query"]=p.sha(p.wire(q,True))
    proof={"schema":p.PROOF_SCHEMA,"bindings":b,"query_sha256":facts["query"],"config_sha256":h("config"),
        "terminal_source_sha256":p.POLICY_SOURCE,"terminal_image_sha256":p.POLICY_IMAGE,
        "terminal_request_hex":packet.hex(),"native_result_hex":receipt.hex(),
        "observations":{"input_sha256":p.sha(packet),"private_evidence_sha256":facts},
        "manager_scope":p.MANAGER_SCOPE,"owned_parent_cleanup":cleanup()}
    raw=p.wire(proof,True)
    ledger=bytearray(464);ledger[:64]=b"HIRJNL01"+struct.pack("<7Q",1,2,1,1,0,0,0)
    for at,name in ((64,"subject_sha256"),(96,"collection_sha256"),(128,"inventory_sha256"),(160,"authority_sha256")):
        ledger[at:at+32]=bytes.fromhex(b[name])
    ledger[320:448]=bytes.fromhex(b["lease_sha256"]+b["request_digest"]+b["job_sha256"]+p.sha(raw))
    ledger[448:456]=struct.pack("<Q",3)
    return raw,files,owner_raw,owner,job,bytes(ledger)
