"""Source-pinned existing Linux group owner, specialized only to one-state outputs."""
import argparse
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import resource
import sys
import time

START=time.monotonic()
CAP=32 << 20


def read(path,expected=None,cap=CAP):
    path=Path(path)
    if path.is_symlink() or not path.is_file():raise ValueError("regular source")
    with path.open("rb") as stream:raw=stream.read(cap+1)
    if len(raw)>cap or (expected is not None and hashlib.sha256(raw).hexdigest()!=expected):
        raise ValueError("complete source pin")
    return raw


def load(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def qualified(process,result):
    if type(result) is not dict or type(result.get("work")) is not dict:
        return False
    finite=lambda x:type(x) in (int,float) and math.isfinite(x) and x>=0
    return (process.get("terminal")=="SUCCEEDED" and process.get("child_exit_code")==0
        and process.get("child_signal") is None and process.get("child_reaped") is True
        and process.get("cleanup_certain") is True and process.get("process_group_terminated") is True
        and process.get("scientific_cost_complete") is True
        and finite(process.get("scientific_cpu_seconds")) and process["scientific_cpu_seconds"]<=60
        and finite(process.get("scientific_wall_seconds")) and process["scientific_wall_seconds"]<=90
        and type(result) is dict and result.get("schema")=="hepta.renewal.fixed-state-localization.v1"
        and result.get("complete") is True and result.get("cleanup_certain") is True
        and result.get("fixed_fit")==11 and result.get("fixed_gen_index")==0
        and result.get("fixed_world_index")==62
        and result.get("fixed_state_sha256")=="1ce5f4e410815c00bfe020783cbc9deee015b4c5bebcd6784a71c34316747e49"
        and result.get("work",{}).get("native_child_launches_attempted")==1)


GATES = {
    "python_X85_equals_native_X85", "python_z48_equals_native_z48",
    "original_python_hidden_equals_original_cache",
    "new_native_hidden_equals_original_native_dump",
    "python_same_z_numpy_equals_original_hidden",
    "python_same_z_libc_equals_native_hidden",
    "native_same_z_tanh_equals_native_hidden",
    "original_native_replay_flag", "native_trace_flag"}


def causal_result(result):
    report=result.get("report",{})
    if type(report) is not dict:return False
    gates=report.get("gates",{})
    differences=report.get("old_mismatch_columns",[])
    return (type(gates) is dict and set(gates)==GATES
        and all(value is True for value in gates.values())
        and type(differences) is list and any(type(value) is int and value==0 for value in differences)
        and report.get("causal_chain_confirmed_for_this_state") is True)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("request")
    parser.add_argument("request_sha256")
    parser.add_argument("owner_protocol_sha256")
    args=parser.parse_args()
    root=Path(__file__).resolve().parent
    protocol=json.loads(read(root/"OWNER_PROTOCOL.json",args.owner_protocol_sha256,65536))
    if protocol["status"]!="FROZEN_FOR_ONE_FIXED_STATE_ONCE":
        raise ValueError("owner source/profile/ELF seal remains DRAFT")
    for name,expected in protocol["local_sources"].items():
        relative=Path(name)
        if relative.is_absolute() or ".." in relative.parts:raise ValueError("fixed local source")
        read(root/relative,expected)
    request=json.loads(read(args.request,args.request_sha256,65536))
    if set(request)!={"schema","owned_root","profile","program","native","old_native","data"} or request["schema"]!="hepta.renewal.one-state-owned-request.v1":
        raise ValueError("fixed owner request schema")
    for name,pin in (("profile","profile_sha256"),("program","program_sha256"),
                     ("native","native_elf_sha256"),("old_native","old_native_sha256")):
        item=request[name]
        if type(item) is not dict or set(item)!={"path","sha256"} or item["sha256"]!=protocol[pin]:
            raise ValueError("fixed input pin "+name)
        read(item["path"],item["sha256"])
    profile=json.loads(read(request["profile"]["path"],protocol["profile_sha256"]))
    if Path("/proc/sys/kernel/random/boot_id").read_text().strip()!=profile["boot_id"]:
        raise ValueError("qualified boot changed")
    # Preserve the authenticated interpreter invocation (including a venv).
    # Resolve only for ELF identity; exec of the resolved ELF can lose its venv.
    executable=Path(os.path.abspath(sys.executable))
    read(executable.resolve(strict=True),profile["numeric_capsule"]["python_executable_sha256"])
    archive=load(root/"artifacts.py","_one_state_artifacts_owner")
    supervisor=load(root/"reference/owned_process.py","_one_state_original_supervisor")
    provenance=dict(schema="hepta.renewal.one-state-owner-binding.v1",
        request_sha256=args.request_sha256,owner_protocol_sha256=args.owner_protocol_sha256,
        scientific_protocol_sha256=protocol["scientific_protocol_sha256"],
        native_elf_sha256=protocol["native_elf_sha256"],profile_sha256=protocol["profile_sha256"],
        external_supervisor_unchanged=True,actual_call_wall_seconds=90,
        entry_cpu_soft_seconds=60,entry_cpu_hard_seconds=65,no_automatic_retry=True)
    launch,process=supervisor.supervise([str(executable),"-B",str(root/"entry.py"),
        args.request,args.request_sha256,args.owner_protocol_sha256],request["owned_root"],provenance,
        environment=dict(os.environ),run_wall=90,cleanup_wall=30)
    def budget():
        usage=resource.getrusage(resource.RUSAGE_SELF)
        child=process.get("scientific_cpu_seconds")
        total=None if child is None else usage.ru_utime+usage.ru_stime+child
        wall=time.monotonic()-START
        if total is None or total>60 or wall>90:
            raise TimeoutError("complete owner+science+archive readback60CPU90wall")
        return dict(cpu_seconds=total,entry_wall_seconds=wall,
            scope="Cumulative owner plus complete waited science; wall excludes earliest owner stdlib imports")
    result,summary,closure,cost,error=None,None,None,None,None
    try:
        if not (process.get("child_reaped") and process.get("cleanup_certain")
                and process.get("process_group_terminated")):
            raise RuntimeError("UNKNOWN writer must not be read or archived")
        result=json.loads(archive.read(Path(request["owned_root"])/"attempt/RESULT.json"))
        summary=json.loads(archive.read(Path(request["owned_root"])/"SUMMARY.json"))
        if (result["protocol_sha256"]!=protocol["scientific_protocol_sha256"]
                or summary["protocol_sha256"]!=protocol["scientific_protocol_sha256"]):
            raise ValueError("fixed science identity")
        closure=archive.verify(request["owned_root"],summary,budget)
        expected=summary["members"]["attempt/RESULT.json"]["sha256"]
        archive.read(Path(request["owned_root"])/"attempt/RESULT.json",expected)
        cost=budget()
    except Exception as exc:
        error=type(exc).__name__+": "+str(exc)
    diagnostic=error is None and closure is not None and qualified(process,result)
    causal=diagnostic and causal_result(result)
    final=dict(schema="hepta.renewal.one-state-owned-final.v1",
        request_sha256=args.request_sha256,owner_protocol_sha256=args.owner_protocol_sha256,
        scientific_protocol_sha256=protocol["scientific_protocol_sha256"],
        native_elf_sha256=protocol["native_elf_sha256"],original_process_result=process,
        result=None if summary is None else summary["members"]["attempt/RESULT.json"],
        artifact_closure=closure,whole_cost=cost,error=error,
        complete_diagnostic_qualified=diagnostic,causal_chain_confirmed_for_this_state=causal,
        original_five_parent_gate="UNCHANGED_0_OF_5",production_promotions=0,
        requires="Same immutable original h terminal exit0 and verified full closure; final bool alone is insufficient",
        final_os_teardown_cost_unknown=True)
    supervisor.write(Path(request["owned_root"])/"ONE_STATE_OWNER_FINAL.json",final)
    if diagnostic:budget()
    print(json.dumps(dict(complete_diagnostic_qualified=diagnostic,
        causal_chain_confirmed_for_this_state=causal,artifact_closure=closure),sort_keys=True))
    return 0 if diagnostic else 1


if __name__=="__main__":
    raise SystemExit(main())
