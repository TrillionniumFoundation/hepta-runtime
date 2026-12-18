#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Explicit development journal/slot transactions through the original hosted SQL.

The ordinary matching-cold builders and selectors remain unchanged. This separate
diagnostic dependency-injection entry accepts fully bound development images.
Fresh isolated databases contain controlled rows; native HIA owns replay and
slot decisions, while SQLite, object/schema and business adapters remain hosted.
"""
from __future__ import annotations
import argparse, ast, ctypes, hashlib, importlib.util, json, os
from pathlib import Path
import sqlite3, struct, sys, time, traceback, unittest
from contextlib import ExitStack
from unittest.mock import patch

SDK_CALLER_SHA="3f54449c21ffa38b279ac991f3edfb2849c8ddf69014bb70dd7375d79ee2f3b1"
OUTPUT_CALLER_SHA="ac84e6e0e2b22047f955d46cd240398fcdbcbadcb7fab143a8c57697c56ea544"
CATALOG_SHA="96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771"
ROLE_PINS={
 "agent_journal":("e9742fa222d573061d97c679ea3093d7eb0e935666d97bd09e1578dc2b868825",
                  "7ad9823ef27180754b863d15d107dad2874c83e1e5565ee2b71c9dd3304e2879"),
 "slot_ledger":("fbd8e74c95458534c61bdd06ce90dfc1a0fb46950df366846b29c3670a8359b9",
                "c91d34c14ee556599cc777d66bd15f1b70e0279fc36e32ab0e9ad13bd5938b98")}

def require(ok,message):
    if not ok:raise ValueError(message)
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def imported(name,path):
    sp=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m);return m

def derived_runner(inputs,sdk_path):
    raw=inputs.read(sdk_path);require(pin(raw)["sha256"]==SDK_CALLER_SHA,"qualified SDK caller differs")
    original=raw.decode();tree=ast.parse(original)
    node=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=="Runner")
    source="\n".join(original.splitlines()[node.lineno-1:node.end_lineno])+"\n"
    old="initial_work=None,unchanged=False):"
    new="initial_work=None,initial_out=None,unchanged=False):"
    require(source.count(old)==1,"caller argument site differs")
    first=source.replace(old,new,1)
    old_line="        before_out,before_work=out.read(),work.read()\n"
    inserted=("        if initial_out is not None:\n"
              "            require(len(initial_out)==out_size,\"original output extent differs\");out.write(initial_out)\n")
    require(first.count(old_line)==1,"caller initialization site differs")
    candidate=first.replace(old_line,inserted+old_line,1)
    require(candidate.replace(inserted,"",1).replace(new,old,1)==source,"caller inverse differs")
    module=imported("slot_business_sdk_caller",sdk_path);namespace=dict(vars(module))
    exec(compile(candidate,str(sdk_path)+":development-output-copy","exec"),namespace)
    return namespace["Runner"],{"predecessor":pin(raw),"derived_runner":pin(candidate.encode()),
        "whole_original_runner_inverse_exact":True,"all_original_guards_preserved":True,
        "additional_initial_output_bytes_preserved":True}

def development_journal_entry(inputs,module):
    raw=inputs.read(Path(module.__file__).resolve());source=raw.decode();tree=ast.parse(source)
    node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="call_with_native_journal")
    original="\n".join(source.splitlines()[node.lineno-1:node.end_lineno])+"\n"
    edits=(
      ("def call_with_native_journal(service, tool, arguments, manifest):",
       "def call_with_development_journal(service, tool, arguments, development_image):"),
      ("session = installed_agent_journal(manifest).session()",
       "session = development_image.session()"))
    candidate=original
    for before,after in edits:
        require(candidate.count(before)==1,"native journal dependency site differs")
        candidate=candidate.replace(before,after,1)
    inverse=candidate
    for before,after in reversed(edits):inverse=inverse.replace(after,before,1)
    require(inverse==original,"mechanical journal adapter inverse differs")
    namespace=dict(vars(module));exec(compile(candidate,str(module.__file__)+":development-image-entry","exec"),namespace)
    return namespace["call_with_development_journal"],{"original_module":pin(raw),
        "original_function":pin(original.encode()),"explicit_development_function":pin(candidate.encode()),
        "whole_original_function_inverse_exact":True,"ordinary_function_modified":False,
        "installed_selection_created":False,"cold_builder_or_selector_gate_modified":False}

class DevelopmentImage:
    def __init__(self,role,run,identity):
        self.role,self.run,self.identity=role,run,identity
        self.session_count=0;self.entry_count=0

    def _observation_identity(self):return dict(self.identity)

    def _entry(self,source,size,output,capacity,workspace,work_size):
        values=[ctypes.cast(v,ctypes.c_void_p).value for v in (source,output,workspace)]
        extents=list(zip(values,(size,capacity,work_size)))
        require(all(type(n) is int and 0<=n<=64<<20 and a is not None and a>=0
            and a+n<=1<<64 for a,n in extents),"foreign native argument extent differs")
        require(all(a+n<=b or b+m<=a for i,(a,n) in enumerate(extents)
            for b,m in extents[i+1:]),"foreign source/output/workspace aliases")
        raw=ctypes.string_at(values[0],size)
        before_out=ctypes.string_at(values[1],capacity);before_work=ctypes.string_at(values[2],work_size)
        label=self.role.replace("_","-")+"-"+str(self.entry_count);self.entry_count+=1
        code,out,work=self.run.call(label,raw,None,image=self.role,
            out_size=capacity,work_size=work_size,initial_work=before_work,initial_out=before_out)
        require(ctypes.string_at(values[0],size)==raw and
            ctypes.string_at(values[1],capacity)==before_out and
            ctypes.string_at(values[2],work_size)==before_work,"original caller changed during owned native entry")
        if capacity:ctypes.memmove(values[1],out,capacity)
        if work_size:ctypes.memmove(values[2],work,work_size)
        return code

    def session(self):
        from hepta.hia_agent_journal_native import JournalSession
        self.session_count+=1
        return JournalSession(self)

    def bind_catalog(self,raw):
        from hepta.hia_agent_journal_native import NativeAgentJournal
        return NativeAgentJournal.bind_catalog(self,raw)

    def transition(self,request,state=None):
        from hepta.hia_slot_ledger_native import NativeSlotLedger
        return NativeSlotLedger.transition(self,request,state)

def transaction_suite(fixture,entry,journal,ledger,output,schema_runner):
    from hepta.hia_agent_service import HIAAgentService
    from hepta.hia_agent_store import wire
    from hepta.hia_slot_ledger_native import NativeSlotLedgerStore
    case_rows=[];responses=[]
    (output/"databases").mkdir(mode=0o700)
    (output/"responses").mkdir(mode=0o700)

    class DevelopmentSlotCases(fixture.SlotStatusCases,unittest.TestCase):
        native=True
        selections={}

        def setUp(self):
            super().setUp()
            self.service._slot_ledger=NativeSlotLedgerStore(self.service.store,ledger)
            self.first_native=len(journal.run.rows)
            self.first_response=len(responses)

        def invoke(self,key,slot="live",*,arguments=None,service=None):
            service=self.service if service is None else service
            if service._slot_ledger is None:
                service._slot_ledger=NativeSlotLedgerStore(service.store,ledger)
            require(service._slot_ledger.image is ledger,"development ledger binding changed")
            arguments=({"catalog_sha256":service.catalog_sha256,"request_key":key,"target_slot":slot}
                       if arguments is None else arguments)
            with ExitStack() as guards:
                for name in ("_reference_call","_reference_slot_snapshot","_reference_slot_snapshot_with_presence"):
                    guards.enter_context(patch.object(HIAAgentService,name,
                        side_effect=AssertionError("development native component fell back: "+name)))
                response=entry(service,"hia_slot_status",arguments,journal)
            raw=wire(response)
            label="business-response-"+str(len(responses))
            path=output/"responses"/(label+".json")
            path.write_bytes(raw)
            schema_runner.call(label,raw,0,role=12)
            responses.append({"case":self._testMethodName,"path":str(path.relative_to(output)),
                **pin(raw),"status":response["status"],"native_output_schema_return":schema_runner.rows[-1]["return_word"],
                "controlled_foreign_snapshot_test":self._testMethodName=="test_invalid_observed_lease_count_cannot_complete"})
            return response

        def tearDown(self):
            require(not self.service.store.db.in_transaction,"development case left an open transaction")
            path=output/"databases"/(self._testMethodName+".sqlite")
            require(not path.exists(),"case database backup already exists")
            copy=sqlite3.connect(path)
            try:self.service.store.db.backup(copy)
            finally:copy.close()
            case_rows.append({"case":self._testMethodName,
                "native_component_calls":len(journal.run.rows)-self.first_native,
                "responses":len(responses)-self.first_response,
                "database":{"path":str(path.relative_to(output)),**pin(path.read_bytes())},
                "transaction_closed":True,
                "controlled_foreign_snapshot_test":self._testMethodName=="test_invalid_observed_lease_count_cannot_complete"})

    suite=unittest.defaultTestLoader.loadTestsFromTestCase(DevelopmentSlotCases)
    result=unittest.TextTestRunner(stream=sys.stdout,verbosity=2).run(suite)
    return {"tests_run":result.testsRun,"success":result.wasSuccessful(),
        "errors":[{"test":str(t),"traceback":e} for t,e in result.errors],
        "failures":[{"test":str(t),"traceback":e} for t,e in result.failures],
        "skipped":[{"test":str(t),"reason":r} for t,r in result.skipped],
        "cases":case_rows,"responses":responses}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","bootstrap","compiled","output-consumer","output-bridge","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args();require(not sys.flags.optimize,"development native gate requires assertions")
    paths={name:getattr(args,name).resolve(strict=True) for name in
           ("runtime","hepta","bootstrap","compiled","output_consumer","output_bridge")}
    output=args.output.resolve();output.mkdir(mode=0o700,parents=True,exist_ok=False)
    require(not any(key.startswith("HEPTA_HIA_") for key in os.environ),"foreign native selection in development gate")
    runtime,hepta=paths["runtime"],paths["hepta"]
    sys.path.insert(0,str(hepta))
    from tools.build_hia_json_preflight import current_sources
    from hepta import hia_agent_journal_native as journal_module
    from hepta import hia_slot_ledger_native as ledger_module
    transport=imported("slot_transaction_transport",runtime/"authoring/public_hia_slot_status_v1/qualify_native.py")
    loader,loader_proof=transport.admitted_loader(runtime,output);inputs=loader.Inputs()
    own=inputs.read(Path(__file__).resolve())
    support_path=runtime/"authoring/public_hia_slot_status_v1/qualify_output_schema.py"
    require(pin(inputs.read(support_path))["sha256"]==OUTPUT_CALLER_SHA,"output schema caller differs")
    support=imported("slot_transaction_output_support",support_path)
    Runner,runner_proof=derived_runner(inputs,runtime/"authoring/public_hia_slot_status_v1/qualify_sdk_native.py")
    entry,entry_proof=development_journal_entry(inputs,journal_module)
    inputs.read(Path(ledger_module.__file__).resolve())
    for path in (hepta/"hepta/hia_agent_service.py",hepta/"hepta/hia_agent_store.py",
                 hepta/"tools/build_hia_json_preflight.py",hepta/"tools/build_hia_slot_ledger.py"):
        inputs.read(path)
    fixture_path=hepta/"tests/test_hia_agent_slot_status.py"
    fixture_raw=inputs.read(fixture_path);fixture=imported("slot_transaction_original_cases",fixture_path)
    catalog=inputs.read(hepta/"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
    require(pin(catalog)["sha256"]==CATALOG_SHA,"complete catalog differs")
    compiler=transport.admit_bootstrap(inputs,paths["bootstrap"],
        inputs.read(hepta/"examples/hia_bootstrap/selfhost.hepta"))
    compiled_raw=inputs.read(paths["compiled"]/"REPORT.json");compiled=json.loads(compiled_raw)
    require(compiled["status"]=="DEVELOPMENT_COMPONENT_COMPILED_UNEXECUTED" and compiled["errors"]=={}
        and compiled["cold_qualification_passed"] is False and compiled["installed_selection_created"] is False
        and current_sources()==compiled["source_manifest"],"development compiler/source report differs")
    images={};run=None;schema_image=None;schema_run=None;started=time.monotonic();error=None
    report={"schema":"hepta.runtime.development-slot-journal-transactions.v1","status":"HOLD",
        "source_author":pin(own),"original_fixture":pin(fixture_raw),"compile_report":pin(compiled_raw),
        "compiler":compiler,"loader_derivation":loader_proof,"native_caller_derivation":runner_proof,
        "journal_adapter_derivation":entry_proof,"catalog":pin(catalog),
        "native_journal_and_slot_decisions":True,"original_SQLite_connection_and_transactions":True,
        "hosted_SQLite_and_object_schema_adapters":True,"hosted_business_result_assembly":True,
        "controlled_database_fixture_rows":True,"qualified_cold_builder_used":False,
        "production_builder_or_selector_modified":False,"installed_selection_created":False,
        "ordinary_HIAAgentService_call_qualified":False,"ordinary_slot_status_native_fixture_executed":False,
        "native_dispatch_input_schema_chain":False,"durable_embedded_service_qualified":False,
        "installed_worker_business_observed":False,"public_route_qualified":False,
        "cold_qualified":False,"default_route_enabled":False,"old_stack_removed":False}
    try:
        selections={}
        for role,(source_sha,image_sha) in ROLE_PINS.items():
            row=compiled["images"][role]
            require(row["source_sha256"]==source_sha and row["image_sha256"]==image_sha,"complete HIA component differs")
            images[role]=loader.Image(row,inputs)
            selected={"schema":"hepta.runtime.development-slot-component-selection.v1","role":role,
                "source_sha256":source_sha,"image_sha256":image_sha,
                "compile_receipt":pin(inputs.read(Path(row["compile_receipt"]))),
                "compiler_image_sha256":"515c38463d19e40c88f136b70386902d5dfc9b6cc7ca8ddd2f18bee7a702aa3a",
                "cold_qualified":False,"ordinary_installed_helper_manifest":False}
            raw=(json.dumps(selected,sort_keys=True,indent=2)+"\n").encode()
            p=output/(role+".DEVELOPMENT_SELECTION.json");p.write_bytes(raw)
            require(inputs.read(p)==raw,"development image record changed")
            selections[role]={"manifest_sha256":pin(raw)["sha256"],"source_sha256":source_sha,"image_sha256":image_sha}
        run=Runner(images,output/"native-cases",support)
        journal=DevelopmentImage("agent_journal",run,selections["agent_journal"])
        ledger=DevelopmentImage("slot_ledger",run,selections["slot_ledger"])
        journal.bind_catalog(catalog)
        schema_image=support.BridgeImage(inputs,paths["output_consumer"],paths["output_bridge"])
        schema_run=support.Runner(schema_image,output/"schema-cases")
        report["output_schema_producer_custody"]=schema_image.proof
        report["development_selections"]=selections
        result=transaction_suite(fixture,entry,journal,ledger,output,schema_run)
        report["transactions"]=result
        require(result["success"] and not result["skipped"],"original transaction cases did not all pass")
        inputs.recheck();schema_image.recheck()
        require(current_sources()==compiled["source_manifest"],"complete source changed during transactions")
        report.update(status="PASS",development_component_transactions_qualified=True,
            native_output_schema_consumed_actual_business_responses=True,
            complete_caller_buffers_retained=True,actual_request_replay_and_WAL_observed=True)
    except BaseException as exc:
        error={"type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc()}
        report.update(status="FAIL",development_component_transactions_qualified=False);raise
    finally:
        report.update(error=error,elapsed_seconds=time.monotonic()-started,
            native_component_calls=0 if run is None else len(run.rows),
            native_schema_calls=0 if schema_run is None else len(schema_run.rows),
            component_observations=[] if run is None else run.rows,
            schema_observations=[] if schema_run is None else schema_run.rows)
        (output/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
        for image in images.values():image.close()
        if schema_image is not None:schema_image.close()
        print(json.dumps({key:report.get(key) for key in ("status","native_component_calls","native_schema_calls",
            "elapsed_seconds","development_component_transactions_qualified","cold_qualified","public_route_qualified","error")},sort_keys=True),flush=True)

if __name__=="__main__":main()

