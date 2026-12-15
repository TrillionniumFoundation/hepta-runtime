# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One three-call ROG C ABI qualification; no data, reference DP or old78 rerun."""
import argparse, hashlib, json, os, resource, signal, sys, time
from pathlib import Path
PINS = {"python":{"path":"/home/qian-qi/wsp28_native_margin_20261214_5177_v1/host_run_v1/python_install/python/bin/python3.12","bytes":21233840,"sha256":"869ff4b1d2d51e48d4b8cbba2decabccf5a4dc1c57c3890079dd486070eb6dff"},"runner":{"bytes":22529,"sha256":"18fbd3c17eeaa7079a9860fc992f0a50ac1924bacae590347cc72831e98eff54"},"source_seal_sha256":"3ef9a575cd2cdf0f032d6b7f33d362c6b1b791422616f03116f74c71b928341d","image_sha256":"318e4f1e5415d3292ab17a2fd483e225150ab3e7a3e6bf58321cc2afa19b30d5","api_sha256":"3d3a8cf1992a6e72c2b4dcdc9cab31d19a21783e70cde97806c04038436c99e5","contract_sha256":"80da37b56fadfbdd66109e80a90929eb6df9ab0e32ea067eea2ab040c70ff31d"}
def need(ok, message):
    if not ok: raise ValueError(message)
def main():
    start=time.monotonic(); native=None; out=None; emit=None; claimed=False
    returned=[]; phase="preflight"
    try:
        p=argparse.ArgumentParser()
        p.add_argument("--source-dir",required=True)
        p.add_argument("--image",required=True)
        p.add_argument("--out",required=True)
        a=p.parse_args(); src=Path(a.source_dir); out=Path(a.out)
        need(sys.platform=="linux" and sys.version_info[:3]==(3,12,16)
             and os.uname().machine=="x86_64","actual ROG platform")
        need(Path(sys.executable).resolve()==Path(PINS["python"]["path"]),"Python path")
        os.umask(0o077); os.sched_setaffinity(0,{0})
        resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456))
        resource.setrlimit(resource.RLIMIT_CPU,(5,5))
        resource.setrlimit(resource.RLIMIT_FSIZE,(131072,131072))
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        def alarm(_a,_b): raise TimeoutError("qualification8s")
        signal.signal(signal.SIGALRM,alarm)
        signal.setitimer(signal.ITIMER_REAL,max(.001,8-(time.monotonic()-start)))
        need(src.is_absolute() and src.resolve()==src,"real source directory")
        raw=(src/"run_native.py").read_bytes()
        need(len(raw)==PINS["runner"]["bytes"]
             and hashlib.sha256(raw).hexdigest()==PINS["runner"]["sha256"],"runner source")
        need(not {"run_native","common","api","contract"}.intersection(sys.modules),
             "module ownership")
        sys.path.insert(0,str(src))
        import run_native as helpers
        helpers.verify_sources(PINS["source_seal_sha256"])
        exe=helpers.hash_executable(PINS["python"]["path"],PINS["python"]["sha256"])
        need(exe=={k:PINS["python"][k] for k in ("bytes","sha256")},"Python image")
        image=helpers.read_control(Path(a.image),PINS["image_sha256"],65536)
        need(len(image)==48544,"original ELF bytes")
        from common import durable_bytes, encoded, syncdir
        def emit(name,obj):
            raw=encoded(obj); need(len(raw)<=131072,"small qualification receipt")
            return durable_bytes(out/name,raw)
        need(out.is_absolute() and out.parent.resolve()==out.parent
             and out.name=="rog_abi3_attempt_v1","exclusive ROG qualification output")
        out.mkdir(mode=0o700,exist_ok=False); claimed=True; syncdir(out.parent)
        emit("ATTEMPT.json",{"pins":PINS,"native_calls_max":3,"automatic_retry":False,
             "reference_DP":0,"private_data":0,"model":0,"solver":0,"old78_reruns":0})
        durable_bytes(out/"q32_branch_dag.so",image)
        import api
        import contract as c
        phase="image_load"
        emit("LOAD_INTENT.json",{"image_sha256":PINS["image_sha256"],"native_calls_so_far":0})
        native=api.NativeQ32DAG(out,{"native_image_sha256":PINS["image_sha256"],
                                    "entry":"wspndu_q32dag_f10"})
        graph=api.Graph((
            api.State(0,0,(
                api.Action(0,0,(api.Edge(1,1<<32),)),
                api.Action(1,0,(api.Edge(1,1<<31),)),
                api.Action(1,4,(api.Edge(2,1<<31),)))),
            api.State(1,3,()),api.State(1,-3,())))
        packet=api.encode_graph(graph); extent=api.output_bytes(3)
        phase="call1_signed_RN_mask_first_tie"
        emit("CALL1_INTENT.json",{"packet_hex":packet.hex(),"output_bytes":extent})
        status,raw,unchanged=native.raw(packet,extent)
        returned.append({"case":1,"status_u64":str(status),"output_hex":raw.hex(),
                         "output_unchanged":unchanged})
        emit("CALL1_RETURN.json",returned[-1])
        d=api.decode_output(raw,graph)
        need(status==72 and d["values_raw"]==[2,3,-3] and
             d["chosen_action_rows"]==[1,c.NO_ACTION,c.NO_ACTION],"fixed valid words")
        phase="call2_invalid_magic_no_write"
        bad=b"\0"*8+packet[8:]
        emit("CALL2_INTENT.json",{"packet_hex":bad.hex(),"output_bytes":extent})
        status,raw,unchanged=native.raw(bad,extent)
        returned.append({"case":2,"status_u64":str(status),"output_hex":raw.hex(),
                         "output_unchanged":unchanged})
        emit("CALL2_RETURN.json",returned[-1])
        need(status==c.INVALID_MAGIC==4294967293 and unchanged and raw==b"\xa5"*extent,
             "invalid magic no write")
        phase="call3_live_alias_u64"
        emit("CALL3_INTENT.json",{"packet_hex":packet.hex(),"offset":0,"output_bytes":extent})
        status=native.aliased(packet,0,extent)
        returned.append({"case":3,"status_u64":str(status),"shared_buffer_unchanged":True})
        emit("CALL3_RETURN.json",returned[-1])
        need(status==c.ABI_ALIAS==17179869184,"full64bit alias status")
        need(native.attempted_calls==native.returned_calls==3,"exact three calls")
        need(time.monotonic()-start<=8,"acceptance deadline")
        result={"schema":"fixed66-rog-abi3-result-v1","status":"PASS_ROG_ABI_3",
            "pins":PINS,"native_call_intents":3,"native_returns":3,"returns":returned,
            "elapsed_seconds":time.monotonic()-start,"reference_DP":0,"private_data":0,
            "model":0,"solver":0,"build":0,"original78_reruns":0,
            "scope":"three fixed cases and this ROG borrowed-buffer C ABI only",
            "external_exit_and_timeout_receipt_required":True}
        receipt=emit("RESULT.json",result); signal.setitimer(signal.ITIMER_REAL,0)
        print(json.dumps({"status":result["status"],"RESULT":receipt,"native_calls":3}),flush=True)
        return 0
    except BaseException as exc:
        signal.setitimer(signal.ITIMER_REAL,0)
        failure={"status":"INCOMPLETE","phase":phase,"error_type":type(exc).__name__,
            "message":str(exc),"claimed":claimed,"returns":returned,
            "native_call_intents":0 if native is None else native.attempted_calls,
            "native_returns":0 if native is None else native.returned_calls,
            "elapsed_seconds":time.monotonic()-start,"automatic_retry":False}
        if claimed:
            try: emit("FAILURE.json",failure)
            except BaseException: pass
        print(json.dumps(failure),flush=True); return 1
if __name__=="__main__": raise SystemExit(main())
