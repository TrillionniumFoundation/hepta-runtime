# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise a private explicit block layout through the native SDK adapters.

Place beside check_hia_native_sdk_loop.py. Run with the same three arguments.
The fixture is the select_value branch from the source qualification suite.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def main(root,direct,control):
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python3 -IB")
    os.umask(0o077)
    path = Path(__file__).with_name("check_hia_native_sdk_loop.py")
    need(digest(path.read_bytes()) == "58ea1873785a0ec47bab14762c4be87303bf4ee3412a177545c5d49a10bd39f7", "different SDK test module")
    sdk = runpy.run_path(str(path))
    names,images = sdk["inputs"](root,direct,control)
    from hepta.hia_agent_service import HIAAgentService
    from tools.hia_agent_native_qualification import Session,ToolClient,branch_program
    workload = {"schema":"hepta.hia.agent.workload.v1","cases":[
        {"function":"select_value","arguments":[True],"expected":{"status":"returned","values":[19]}},
        {"function":"select_value","arguments":[False],"expected":{"status":"returned","values":[83]}}],
        "warmup_iterations":0,"repetitions":1}
    # The audit events cover operations dispatched through CPython.
    observing = False
    events = []

    def observe(event,args):
        if not observing:
            return
        if event in {"subprocess.Popen","os.system","os.exec","os.posix_spawn","os.fork","socket.connect"}:
            events.append(event)
        elif event == "import" and "llvm" in str(args[0]).lower():
            events.append("llvm_import")

    sys.addaudithook(observe)
    with TemporaryDirectory(prefix="sdk-plan-") as directory:
        service = HIAAgentService(Path(directory)/"private")
        try:
            native = sdk["Local"](names,images,service.call)
            client = ToolClient(native.invoke)
            session = Session(client,prefix="isolated-layout")
            session.freeze(workload)
            candidate = session.import_program(branch_program())
            plan = {"schema":"hepta.hia.agent.block-layout.v1","core_sha256":candidate["sha256"],
                    "block_order":{"select_value":["entry","no","yes"]}}
            ref = session.artifact(plan)
            checked = session.verify(candidate,subject={
                "kind":"agent_machine_plan","backend_profile":session.backend,
                "plan_profile":session.profiles["plan"],"plan":ref},
                claims=["lowering_refinement"])
            need(checked["checks"][0]["status"] == "proved","plan verification")
            codegen = {"kind":"agent_plan","plan_profile":session.profiles["plan"],
                       "plan":ref,"verification_receipt":checked["verification_receipt"]}
            objects = []
            observing = True
            try:
                for selection in (None,codegen):
                    build = session.emit(candidate,kind="object",codegen=selection)
                    need(not build["linker_used"] and not build["llvm_codegen_used"]
                         and not build["external_assembler_used"],"object tool flags")
                    body = session.read(build["native_artifact"])
                    need(body[:6] == b"\x7fELF\x02\x01" and body[16:20] == b"\x01\x00\x3e\x00",
                         "x86-64 relocatable object")
                    objects.append(dict(bytes=len(body),sha256=digest(body)))
            finally:
                observing = False
            need(not events and objects[0]["sha256"] != objects[1]["sha256"],"layout object drift")
            alternate = session.artifact(dict(plan,block_order={"select_value":["entry","yes","no"]}))
            rejected = client.call("hia_emit",session.arguments(candidate=candidate,
                backend_profile=session.backend,output_kind="object",
                codegen=dict(codegen,plan=alternate),verification_receipts=[]),
                expected_status="rejected")
            base = session.emit(candidate)
            revised = session.emit(candidate,codegen=codegen)
            need(base["native_artifact"] != revised["native_artifact"],"unchanged layout")
            core = session.verify(candidate)
            encoded = session.encoding(candidate,revised)
            need(core["checks"][0]["status"] == encoded["checks"][0]["status"] == "proved",
                 "Core or encoding")
            result = session.evaluate(base,revised,receipts=[core["verification_receipt"],
                                      encoded["verification_receipt"]])
            need(result["planned_workload_complete"] and result["outcome"] != "incorrect","observations")
            return dict(schema="hepta.audit.native_sdk_layout.v1",core_sha256=candidate["sha256"],
                        requests=len(client.records),native_calls=native.native,plan=plan["block_order"],
                        objects=objects,object_cpython_events=events,plan_receipt_mismatch=rejected["error"]["code"],
                        verification=["lowering_refinement","core_admission","encoding_check"],
                        evaluation=result["outcome"],cases=2,worker_started=False,server_started=False)
        finally:
            service.close()


if __name__ == "__main__":
    need(len(sys.argv)==4,"supply ROOT DIRECT CONTROLLER_FLAT")
    print(json.dumps(main(*(Path(s).resolve(strict=True) for s in sys.argv[1:])),sort_keys=True))
