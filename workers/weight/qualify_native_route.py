#!/usr/bin/env python3
"""Actual AF_UNIX/native-owner qualification in fresh private u8 service stores."""
import argparse
from contextlib import redirect_stdout, redirect_stderr
import hashlib
import json
import os
from pathlib import Path
import resource
import selectors
import socket
import sqlite3
import subprocess
import sys
import time
import traceback

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from weight_runtime.transport import Dispatcher, package_identity
from weight_runtime.errors import canonical, digest
from weight_runtime.native_factory import AUTHORITY_SCHEMA, PROVIDER, hepta_source_identity


def pin(path):
    raw = Path(path).read_bytes()
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def database_state(roots):
    result = {}
    for alias, root in roots.items():
        db = sqlite3.connect("file:" + str(root / "state.sqlite3") + "?mode=ro", uri=True)
        try:
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            result[alias] = {"logical_sha256": hashlib.sha256("\n".join(db.iterdump()).encode()).hexdigest(),
                "active": db.execute("SELECT count(*) FROM leases WHERE active=1").fetchone()[0],
                "owners": db.execute("SELECT count(*) FROM hia_owned_lease_owners_v1").fetchone()[0]
                    if "hia_owned_lease_owners_v1" in tables else 0,
                "owned_calls": db.execute("SELECT count(*) FROM hia_owned_lease_calls_v1").fetchone()[0]
                    if "hia_owned_lease_calls_v1" in tables else 0}
        finally:
            db.close()
    return result


def build_manifest(directory, source, entry):
    from hepta.hia_agent_service import HIAAgentService
    from tools.hia_agent_native_qualification import ToolClient, Session, add_program, exhaustive_u8_workload
    from weight_runtime.native_lifecycle import SCHEMA
    directory.mkdir(mode=0o700)
    services, roles, evidence = {}, {}, {}
    try:
        for alias in ("affine", "ray"):
            service = HIAAgentService(directory / alias, artifact_roots=(str(directory),))
            services[alias] = service
            program = Session(ToolClient(service.call, validate=False), prefix="route-" + alias)
            program.freeze(exhaustive_u8_workload(), budget={"max_candidates":4,"max_total_wall_ms":60000})
            candidate = program.import_program(add_program(optimized=True))
            verified = program.verify(candidate)
            built = program.emit(candidate, receipts=[verified["verification_receipt"]])
            encoded = program.encoding(candidate, built)
            receipts = [verified["verification_receipt"], encoded["verification_receipt"]]
            evaluated = program.evaluate(built, built, receipts=receipts)
            assert evaluated["planned_workload_complete"] and evaluated["termination_confirmed"]
            adopted = program.client.result("hia_adopt", program.arguments(target_slot="route/" + alias,
                expected_current={"generation":"0","epoch":"0"}, candidate_artifact=built["native_artifact"],
                evaluation_receipt=evaluated["evaluation_receipt"], verification_receipts=receipts))
            for role in (["patch"] if alias == "ray" else ["affine", "quality"]):
                roles[role] = {"service":alias, "target_slot":adopted["target_slot"],
                    "expected_generation":adopted["current"]["generation"],
                    "expected_artifact":adopted["active_artifact"], "functions":["transform"]}
            evidence[alias] = {"evaluation_receipt":evaluated["evaluation_receipt"],
                "native_artifact":built["native_artifact"], "exhaustive_u8":True}
        scope = digest({"scope":"isolated native route u8 fixture", "evidence":evidence})
        profile = {"schema":SCHEMA, "worker_package_sha256":package_identity(entry)["package_sha256"],
            "program_manifest_sha256":digest(roles), "control_profile_sha256":scope,
            "parameter_sha256":scope, "evidence_sha256":scope, "roles":roles,
            "services":{alias:{"state_root":str(service.store.root),"implementation":service.identities}
                        for alias,service in services.items()}, "max_native_invocations":4,"max_cleanup_attempts":3}
        manifest = {"schema":AUTHORITY_SCHEMA,"provider":PROVIDER,"profile":profile}
        path = directory / "manifest.json"
        path.write_bytes(canonical(manifest)+b"\n")
        authority = {"native_manifest":str(path),"native_manifest_sha256":pin(path)["sha256"],
            "hepta_source":str(source),"hepta_source_sha256":hepta_source_identity(source),
            "native_service_roots":[str(service.store.root) for service in services.values()],
            "worker_package_sha256":profile["worker_package_sha256"]}
        return authority, evidence
    finally:
        for service in services.values():
            service.close()


def qualification_entry(lost_ack):
    name = "qualify_native_route_" + ("lost_ack" if lost_ack else "release_failure") + "_worker.py"
    source = '''"""Qualification-only pinned entry. Never install as a production worker."""
import sys
sys.dont_write_bytecode = True
from weight_runtime.native_factory import NativeTransportSession
from weight_runtime import transport
from weight_runtime.errors import digest
original_open = NativeTransportSession.open
def qualified_open(self, params):
    result = original_open(self, params)
    service = self.services["affine"]
    original_release = service._reference_slot_release
    attempts = []
    def fail_first(lease):
        attempts.append(lease["id"])
        if len(attempts) == 1:
            raise RuntimeError("qualification-only transient release failure")
        return original_release(lease)
    service._reference_slot_release = fail_first
    return result
NativeTransportSession.open = qualified_open
LOST_ACK = ''' + repr(lost_ack) + '''
if LOST_ACK:
    original_publish = transport.atomic_create
    failures = []
    def fail_close_completion(path, data):
        if path.name == digest("close") + ".done.json" and not failures:
            failures.append(True)
            raise OSError("qualification-only lost transport completion")
        return original_publish(path, data)
    transport.atomic_create = fail_close_completion
raise SystemExit(transport.main(__file__))
'''
    path = ROOT / name
    if path.exists():
        assert path.read_text() == source
    else:
        with path.open("x") as stream:
            stream.write(source)
    return path


def rpc(path, request):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(20)
        connection.connect(str(path))
        connection.sendall(canonical(request)+b"\n")
        with connection.makefile("rb") as stream:
            raw = stream.readline(1048577)
    assert raw.endswith(b"\n") and len(raw) <= 1048576
    return json.loads(raw)


def launch(directory, authority, entry, session):
    directory.mkdir(mode=0o700)
    path = directory / "worker.sock"
    assert len(os.fsencode(path)) < 104
    identity = package_identity(entry)
    command = [sys.executable,str(entry),"--serve","--socket",str(path),"--session-id",session,
        "--max-request-ms","30000","--lifetime-s","180","--expected-worker-sha256",identity["worker_sha256"],
        "--expected-package-sha256",identity["package_sha256"]]
    for key in ("native_manifest","native_manifest_sha256","hepta_source","hepta_source_sha256"):
        command += ["--"+key.replace("_","-"),authority[key]]
    for root in authority["native_service_roots"]:
        command += ["--native-service-root",root]
    request = {"id":"open","op":"open","session_id":session,"params":{"provider":PROVIDER,
        "input_roots":[str(directory)],"output_root":str(directory/"artifacts"),"timeout_ms":30000,
        "idle_timeout_s":120,"cpu_threads":1,"max_memory_bytes":1024**3}}
    error = (directory / "worker.stderr").open("wb")
    child = subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=error,
        env=dict(os.environ,PYTHONDONTWRITEBYTECODE="1",PYTHONUNBUFFERED="1"))
    child.stdin.write(canonical(request)+b"\n");child.stdin.flush()
    with selectors.DefaultSelector() as selector:
        selector.register(child.stdout,selectors.EVENT_READ)
        if not selector.select(40):
            child.kill();child.wait();error.close()
            raise AssertionError("resident native admission did not return")
        raw = child.stdout.readline()
    (directory/"open.response.json").write_bytes(raw)
    response = json.loads(raw)
    if not response.get("ok"):
        child.wait(timeout=10);error.close()
        raise AssertionError("native open failed: " + json.dumps(response))
    assert response["result"]["torch_initialized"] is False
    assert response["result"]["fresh_official_leases"] == 3
    return child,error,path,response


def negative_admission(root, authority):
    root.mkdir(mode=0o700)
    roots = {str(index):Path(path) for index,path in enumerate(authority["native_service_roots"])}
    before = database_state(roots)
    cases = []
    changes = ["missing_authority","model","owner","hepta_source","services","bad_manifest_pin",
               "bad_source_pin","ungranted_service_root","manifest_symlink","source_symlink"]
    for index, change in enumerate(changes):
        case = root / str(index);case.mkdir(mode=0o700)
        params = {"provider":PROVIDER,"input_roots":[str(case)],"output_root":str(case/"artifacts")}
        permission = dict(authority)
        if change in {"model","owner","hepta_source","services"}:
            params[change] = "caller-selected"
        elif change == "bad_manifest_pin":
            permission["native_manifest_sha256"] = "0"*64
        elif change == "bad_source_pin":
            permission["hepta_source_sha256"] = "0"*64
        elif change == "ungranted_service_root":
            permission["native_service_roots"] = [str(case)]
        elif change == "manifest_symlink":
            (case/"manifest.json").symlink_to(authority["native_manifest"])
            permission["native_manifest"] = str(case/"manifest.json")
        elif change == "source_symlink":
            (case/"source").symlink_to(authority["hepta_source"],target_is_directory=True)
            permission["hepta_source"] = str(case/"source")
        dispatcher = Dispatcher("negative-"+str(index), None if change == "missing_authority" else permission)
        response = dispatcher.handle({"id":"open","op":"open","session_id":"negative-"+str(index),"params":params})
        assert not response["ok"], change
        if getattr(dispatcher.session,"is_native",False):
            assert dispatcher.session.native is None and not dispatcher.session.services
            dispatcher.session.detach()
        assert database_state(roots) == before, change
        cases.append({"case":change,"error":response["error"]["code"],"native_owner_state_unchanged":True})
    assert "torch" not in sys.modules
    return cases


def worker_case(root, source, *, fault=False, lost_ack=False):
    root.mkdir(mode=0o700)
    entry = qualification_entry(lost_ack) if fault else ROOT/"worker.py"
    authority,evaluation = build_manifest(root/"services",source,entry)
    negatives = negative_admission(root/"denied",authority) if not fault else []
    child=error=None
    history=[]
    session="native-"+root.name
    roots={str(i):Path(p) for i,p in enumerate(authority["native_service_roots"])}
    try:
        child,error,path,opened=launch(root/"session",authority,entry,session)
        history.append(opened)
        assert sum(row["active"] for row in database_state(roots).values()) == 3
        count = 0
        for role,number,expected in (("affine",10,17),("patch",255,6),("quality",0,7)):
            request={"id":"probe-"+role,"op":"probe","session_id":session,
                     "params":{"role":role,"function":"transform","arguments":[number],"timeout_ms":30000}}
            response=rpc(path,request);history.append(response)
            assert response["ok"] and response["result"]["values"] == [expected]
            assert response["result"]["termination_confirmed"]
            assert rpc(path,request) == response
            count += 1
        assert sum(row["owned_calls"] for row in database_state(roots).values()) == count == 3
        conflict={**request,"params":{**request["params"],"arguments":[1]}}
        assert rpc(path,conflict)["error"]["code"] == "IDEMPOTENCY_CONFLICT"
        for op,params in [("patch",{}),("probe",{"role":"affine","function":"ungranted","arguments":[1]}),
                          ("probe",{"role":"affine","function":"transform","arguments":[1],"request_id":"replacement"})]:
            denied=rpc(path,{"id":"denied-"+str(len(history)),"op":op,"session_id":session,"params":params})
            assert not denied["ok"];history.append(denied)
        close={"id":"close","op":"close","session_id":session,"params":{"timeout_ms":30000}}
        response=rpc(path,close);history.append(response)
        native_ack=root/"session/artifacts/native/close.ack.json"
        original_ack=native_ack.read_bytes()
        if not fault:
            assert response["ok"] and response["result"]["closed"]
        else:
            finish_fault_case(path,session,close,response,authority,roots,history,lost_ack)
        assert child.wait(timeout=30) == 0
        assert native_ack.read_bytes() == original_ack
        final=database_state(roots)
        assert sum(row["active"] for row in final.values()) == 0
        assert sum(row["owned_calls"] for row in final.values()) == 3
        return {"passed":True,"fault":fault,"lost_transport_completion":lost_ack,
                "negative_admissions":negatives,"actual_native_probes":3,"duplicate_extra_invocations":0,
                "three_fresh_role_leases":True,"service_stores":2,"final_store_state":final,
                "first_native_close_ack_unchanged":True,"worker_exit_code":0,
                "entry_identity":package_identity(entry),"evaluation":evaluation,"history":history}
    finally:
        if child is not None and child.poll() is None:
            child.terminate()
            try:child.wait(timeout=10)
            except subprocess.TimeoutExpired:child.kill();child.wait(timeout=10)
        if error is not None:error.close()


def finish_fault_case(path, session, close, response, authority, roots, history, lost_ack):
    assert sum(row["active"] for row in database_state(roots).values()) == 1
    if lost_ack:
        assert not response["ok"]
        assert rpc(path,close)["error"]["code"] == "UNKNOWN_OPERATION_STATE"
    else:
        assert response["ok"] and not response["result"]["closed"]
        assert rpc(path,close) == response
    denied=rpc(path,{"id":"after-close","op":"probe","session_id":session,
        "params":{"role":"affine","function":"transform","arguments":[10]}})
    assert not denied["ok"] and denied["error"]["code"] == "NATIVE_SESSION_CLOSING"
    params={"timeout_ms":30000,"original_close_request_sha256":digest(close),
            "expected_manifest_sha256":authority["native_manifest_sha256"]}
    before=database_state(roots)
    for key in ("original_close_request_sha256","expected_manifest_sha256"):
        wrong={**params,key:"0"*64}
        refused=rpc(path,{"id":"wrong-"+key,"op":"cleanup_status","session_id":session,"params":wrong})
        assert not refused["ok"] and refused["error"]["code"] == "NATIVE_IDENTITY"
    status_request={"id":"status-1","op":"cleanup_status","session_id":session,"params":params}
    status=rpc(path,status_request);history.append(status)
    assert status["ok"] and not status["result"]["cleanup_confirmed"]
    assert status["result"]["read_only"] and not status["result"]["lease_release_performed"]
    assert not status["result"]["native_execution_performed"]
    assert not status["result"]["worker_termination_confirmed"]
    assert database_state(roots) == before
    assert rpc(path,status_request) == status
    resumed=rpc(path,{"id":"resume-1","op":"resume_original_close","session_id":session,
        "params":{**params,"attempt":1}})
    history.append(resumed)
    assert resumed["ok"] and resumed["result"]["closed"]
    assert resumed["result"]["first_close_ACK_unchanged"]
    assert not resumed["result"]["native_execution_performed"]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta-source",required=True)
    parser.add_argument("--output",required=True)
    args=parser.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CPU,(200,220))
    resource.setrlimit(resource.RLIMIT_AS,(2*1024**3,)*2)
    source=Path(args.hepta_source).resolve(strict=True)
    out=Path(args.output).resolve();out.mkdir(mode=0o700,parents=True,exist_ok=False)
    sys.path.insert(0,str(source))
    files=[ROOT/"worker.py",ROOT/"weight_runtime/native_factory.py",ROOT/"weight_runtime/native_lifecycle.py",
           ROOT/"weight_runtime/transport.py",source/"hepta/hia_owned_leases.py",Path(__file__)]
    before={str(path):pin(path) for path in files}
    result={"schema":"hepta.native-route-python-qualification.v1","completed":False,"passed":False,
            "cases":[],"source_pins":before,"full159_quality":False,"Rust_MCP_qualified":False,
            "production_adoption":False,"original_q4_evidence_changed":False}
    started=time.monotonic()
    try:
        with (out/"native.stdout").open("w") as stdout,(out/"native.stderr").open("w") as stderr:
            with redirect_stdout(stdout),redirect_stderr(stderr):
                for label,fault,lost in (("normal",False,False),("false_ack",True,False),("lost_ack",True,True)):
                    case=worker_case(out/label,source,fault=fault,lost_ack=lost)
                    case["label"]=label;result["cases"].append(case)
        result["completed"]=True
        result["sources_unchanged"]=before=={str(path):pin(path) for path in files}
        result["torch_imported_in_qualifier"]="torch" in sys.modules
        result["passed"]=len(result["cases"])==3 and result["sources_unchanged"] and "torch" not in sys.modules
    except BaseException as error:
        result["error"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
    finally:
        result["wall_seconds"]=time.monotonic()-started
        result["peak_RSS_KiB"]=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        (out/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"passed":result["passed"],"cases":len(result["cases"]),"error":result.get("error"),
                      "wall_seconds":result["wall_seconds"],"result":pin(out/"RESULT.json")}))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
