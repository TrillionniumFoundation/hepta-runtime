#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Controls for the explicit current catalog edges; no native target entry is loaded."""
from __future__ import annotations
import argparse, ast, copy, hashlib, inspect, json, struct, sys, tempfile, types, unittest
from unittest.mock import patch
from pathlib import Path

HERE=Path(__file__).resolve().parent
parser=argparse.ArgumentParser(description=__doc__)
for name in ("runtime","hepta","original-fixture","output"):
    parser.add_argument("--"+name,type=Path,required=True)
args=parser.parse_args()
runtime,hepta=args.runtime.resolve(strict=True),args.hepta.resolve(strict=True)
output=args.output.resolve()
output.mkdir(mode=0o700,parents=True)
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
captured={}
def read(path):
    path=Path(path).resolve(strict=True)
    raw=path.read_bytes()
    if path in captured:assert captured[path]==raw
    captured[path]=raw
    return raw
def module(name,path,expected=None):
    raw=read(path)
    if expected is not None:assert pin(raw)["sha256"]==expected
    assert name not in sys.modules
    value=types.ModuleType(name);value.__file__=str(path)
    sys.modules[name]=value
    exec(compile(raw,str(path),"exec"),value.__dict__)
    return value
binding=module("_current_v2_catalog_control",HERE/"current_catalog_binding.py")
executor=module("_current_v2_executor_control",HERE/"current_protocol_executor.py")
qualifier=module("_current_v2_qualifier_control",HERE/"qualify_current_protocol.py")
helper=runtime/"authoring/public_hia_slot_status_v1"
protocol=module("_current_v2_original_protocol_control",helper/"qualify_protocol_transactions.py",binding.PROTOCOL_SHA)
support=module("_current_v2_original_schema_control",helper/"qualify_output_schema.py",binding.SUPPORT_SHA)
sdk=module("_current_v2_original_sdk_control",helper/"qualify_sdk_native.py",
    "3f54449c21ffa38b279ac991f3edfb2849c8ddf69014bb70dd7375d79ee2f3b1")
strict=module("_current_v2_actual_test_result",helper/"transaction_result_admission.py",
    "8edb2c250fd1592fdb2fee4e0c69702222cfac653adaf1ae3d072807f045eb24")
custody=module("_current_v2_original_custody_controls",helper/"test_current_protocol_custody.py",
    "81254b942709977128d6af65d63748eb860bba9501988c0a2a5127ade878a1f0")
# Reuse the retained test bodies with explicit v2 subjects. No production module is changed.
custody.executor, custody.qualifier = executor, qualifier
original_executor=read(helper/"current_protocol_executor.py")
assert pin(original_executor)["sha256"]=="38ccb9d72c3cbfe0e1a551307c9408b8d7018762f7019eda82de6b81426e7dab"
current_fixture=read(hepta/"tests/test_hia_agent_slot_status.py")
original_fixture=read(args.original_fixture)
CurrentProtocol,derivation=binding.derived_current_protocol(
    protocol,read(helper/"qualify_protocol_transactions.py"),binding.CATALOG_SHA)
sys.path.insert(0,str(hepta))
from hepta.hia_agent_service import HIAAgentService
from hepta.hia_agent_store import AgentRejected
result_support=module("_current_v2_original_result_control",helper/"qualify_slot_result.py",
    "ed379fcbc3311305c64417f37d5d151c7832a556dd37c504c7a145bef93ce0cd")
result_oracle=module("_current_v2_current_result_oracle_control",HERE/"current_result_oracle.py")
service_source=read(hepta/"hepta/hia_agent_service.py")


class RecordingRunner:
    def __init__(self):
        self.rows=[];self.kwargs=[];self.default_used=False
    def call(self,label,raw,expected,*,catalog=binding.LEGACY_CATALOG_SHA,**kwargs):
        self.default_used=catalog==binding.LEGACY_CATALOG_SHA
        self.kwargs.append({"catalog":catalog,**kwargs})
        self.rows.append({"catalog_sha256":catalog,"case":label,"return_word":expected})
        return "original-return"

class InputCaptured(Exception):pass

class RecordingInput:
    def __init__(self):self.rows=[];self.calls=[]
    def call(self,*args,**kwargs):
        self.calls.append((args,kwargs))
        raise InputCaptured()

class CurrentCatalogControls(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=output)
        self.root=Path(self.tmp.name).resolve()
    def tearDown(self):self.tmp.cleanup()

    def test_omitted_schema_catalog_is_passed_explicitly(self):
        original=RecordingRunner()
        selected=binding.CatalogBoundRunner(original,binding.CATALOG_SHA,RecordingRunner)
        self.assertEqual(selected.call("selected",b"{}",0,role=12),"original-return")
        self.assertEqual(original.kwargs,[{"catalog":binding.CATALOG_SHA,"role":12}])
        self.assertFalse(original.default_used)
        self.assertEqual(selected.explicit_catalog_calls,1)

    def test_matching_explicit_schema_catalog_preserves_all_arguments(self):
        original=RecordingRunner()
        selected=binding.CatalogBoundRunner(original,binding.CATALOG_SHA,RecordingRunner)
        selected.call("selected",b"{}",9,catalog=binding.CATALOG_SHA,role=12,
                      out_size=37,work_size=81,unchanged=True)
        self.assertEqual(original.kwargs[0],{"catalog":binding.CATALOG_SHA,"role":12,
            "out_size":37,"work_size":81,"unchanged":True})
        self.assertEqual(original.rows[0]["return_word"],9)

    def test_other_schema_catalogs_refuse_before_original_runner(self):
        for catalog in (binding.LEGACY_CATALOG_SHA,"0"*64,binding.CATALOG_SHA.upper(),b"x"):
            with self.subTest(catalog=repr(catalog)):
                original=RecordingRunner()
                selected=binding.CatalogBoundRunner(original,binding.CATALOG_SHA,RecordingRunner)
                with self.assertRaises(ValueError):
                    selected.call("refuse",b"{}",0,catalog=catalog)
                self.assertEqual(original.rows,[])
                self.assertEqual(selected.explicit_catalog_calls,0)

    def test_changed_bound_schema_catalog_refuses_before_original_runner(self):
        original=RecordingRunner()
        selected=binding.CatalogBoundRunner(original,binding.CATALOG_SHA,RecordingRunner)
        selected.catalog_sha256=binding.LEGACY_CATALOG_SHA
        with self.assertRaises(ValueError):selected.call("refuse",b"{}",0)
        self.assertEqual(original.rows,[])

    def test_wrong_original_schema_runner_type_is_refused(self):
        with self.assertRaises(ValueError):
            binding.CatalogBoundRunner(RecordingRunner(),binding.CATALOG_SHA,object)

    def test_schema_observation_must_retain_the_actual_catalog(self):
        class IncorrectObservation(RecordingRunner):
            def call(self,*args,**kwargs):
                super().call(*args,**kwargs)
                self.rows[-1]["catalog_sha256"]=binding.LEGACY_CATALOG_SHA
        original=IncorrectObservation()
        selected=binding.CatalogBoundRunner(original,binding.CATALOG_SHA,IncorrectObservation)
        with self.assertRaises(ValueError):selected.call("bad-observation",b"{}",0)
        self.assertEqual(selected.explicit_catalog_calls,0)

    def test_service_catalog_difference_refuses_before_protocol_or_business(self):
        run=RecordingInput()
        selected=CurrentProtocol(run,sdk,self.root,catalog_sha=binding.CATALOG_SHA)
        called=[]
        with self.assertRaises(ValueError):
            selected.invoke(types.SimpleNamespace(catalog_sha256=binding.LEGACY_CATALOG_SHA),
                            "hia_slot_status",{},None,lambda *a:called.append(a))
        self.assertEqual(run.calls,[])
        self.assertEqual(selected.requests,[])
        self.assertEqual(called,[])

    def test_current_catalog_reaches_input_workspace_and_changed_argument_is_not_masked(self):
        run=RecordingInput()
        selected=CurrentProtocol(run,sdk,self.root,catalog_sha=binding.CATALOG_SHA)
        arguments={"catalog_sha256":binding.LEGACY_CATALOG_SHA,
                   "request_key":"catalog-control","target_slot":"live"}
        def exchange(_label,raw,modern):
            args_raw=protocol.wire(arguments)
            at=raw.index(args_raw);end=at+len(args_raw)
            identifier=protocol.wire(json.loads(raw)["id"])
            id_at=raw.index(b'"id":'+identifier)+5
            descriptor=bytearray(96);descriptor[:8]=b"HIAMSQ01"
            for offset,value in ((8,2),(16,id_at),(24,len(identifier)),(32,16),
                                 (40,at),(48,len(args_raw)),(56,int(modern))):
                struct.pack_into("<Q",descriptor,offset,value)
            sdk_out=bytearray(160)
            struct.pack_into("<Q",sdk_out,48,(at+1)|(end<<24))
            struct.pack_into("<Q",sdk_out,56,15)
            return bytes(sdk_out),protocol.DISPATCH,bytes(descriptor)
        selected.exchange=exchange
        with self.assertRaises(InputCaptured):
            selected.invoke(types.SimpleNamespace(catalog_sha256=binding.CATALOG_SHA),
                            "hia_slot_status",arguments,None,lambda *a:self.fail("no input result yet"))
        self.assertEqual(len(run.calls),1)
        call_args,kwargs=run.calls[0]
        self.assertEqual(kwargs["image"],"input_schema")
        self.assertEqual(kwargs["initial_work"][8:72],binding.CATALOG_SHA.encode())
        self.assertEqual(struct.unpack_from("<Q",kwargs["initial_work"])[0],(1<<32)+12)
        self.assertEqual(json.loads(call_args[1]),arguments)
        self.assertEqual(selected.explicit_catalog_invocations,1)

    def test_protocol_source_changes_are_refused_before_derivation(self):
        raw=read(helper/"qualify_protocol_transactions.py")
        with self.assertRaises(ValueError):
            binding.derived_current_protocol(protocol,raw+b"\n",binding.CATALOG_SHA)
        self.assertEqual(protocol.CATALOG_SHA,binding.LEGACY_CATALOG_SHA)

    def test_current_binding_never_changes_legacy_defaults(self):
        proof=binding.check_schema_runner_source(read(helper/"qualify_output_schema.py"),support)
        self.assertTrue(proof["original_runner_unchanged"])
        self.assertTrue(derivation["whole_original_invoke_inverse_exact"])
        self.assertEqual(protocol.CATALOG_SHA,binding.LEGACY_CATALOG_SHA)
        self.assertEqual(support.CATALOG_SHA,binding.LEGACY_CATALOG_SHA)

    def test_complete_original_transaction_class_is_preserved(self):
        proof=binding.fixture_case_domain(current_fixture,original_fixture)
        self.assertTrue(proof["complete_original_transaction_class_AST_unchanged"])
        self.assertEqual(len(proof["all_seventeen_case_methods"]),17)
        self.assertEqual(proof["selected_transaction_cases"]+proof["additional_protocol_cases"],18)

    def test_changed_fixture_cannot_replace_either_complete_origin(self):
        for current,old in ((current_fixture+b"\n",original_fixture),
                            (current_fixture,original_fixture+b"\n")):
            with self.subTest(current_bytes=len(current),original_bytes=len(old)):
                with self.assertRaises(ValueError):binding.fixture_case_domain(current,old)

    def test_sealed_mapping_and_complete_original_call_domain_are_unchanged(self):
        def sealed(raw):
            node=next(n for n in ast.parse(raw).body if isinstance(n,ast.ClassDef) and n.name=="SealedClassicImage")
            return ast.dump(node,include_attributes=False)
        self.assertEqual(sealed(read(HERE/"current_protocol_executor.py")),sealed(original_executor))
        old_module=types.ModuleType("_old_executor_constants_only")
        old_module.__file__=str(helper/"current_protocol_executor.py")
        exec(compile(original_executor,old_module.__file__,"exec"),old_module.__dict__)
        self.assertEqual(executor.ROLES,old_module.ROLES)
        self.assertEqual(executor.EXPECTED_CALLS,old_module.EXPECTED_CALLS)
        self.assertEqual(sum(executor.EXPECTED_CALLS.values()),415)
        self.assertEqual(executor.SUPPORT_PINS,old_module.SUPPORT_PINS)

    def test_protocol_constructor_requires_the_current_catalog(self):
        with self.assertRaises(ValueError):
            CurrentProtocol(RecordingInput(),sdk,self.root,catalog_sha=binding.LEGACY_CATALOG_SHA)


class CurrentResultOracleControls(unittest.TestCase):
    def setUp(self):
        self.before=dict(vars(result_support))
        self.selected,self.proof=result_oracle.current_result_owner(
            result_support,read(helper/"qualify_slot_result.py"),HIAAgentService,service_source)
        self.method=HIAAgentService._hia_slot_status
        self.payload={"catalog_sha256":binding.CATALOG_SHA,
            "arguments":{"catalog_sha256":binding.CATALOG_SHA,"request_key":"oracle-control","target_slot":"live"},
            "snapshot":{"target_slot":"live","current":{"generation":"0","epoch":"0"},
                "active_artifact":{"nested":[1]},"context":"ctx","in_flight_leases":0,
                "snapshot_is_adoption_authority":False},
            "present":True,"ledger_receipt":b"controlled-oracle-receipt".hex(),
            "ledger_identity":{"manifest_sha256":"0"*64,"source_sha256":"1"*64,"image_sha256":"2"*64}}
        self.schema="controlled-oracle-schema"
    def tearDown(self):
        self.assertEqual(vars(result_support),self.before)
    def expected(self,payload):
        receipt=bytes.fromhex(payload["ledger_receipt"])
        provenance={"schema":self.schema,**payload["ledger_identity"],"opcode":2,
                    "receipt_sha256":hashlib.sha256(receipt).hexdigest()}
        owner=object.__new__(HIAAgentService)
        owner.catalog_sha256=payload["catalog_sha256"]
        observed=(copy.deepcopy(payload["snapshot"]),payload["present"],provenance)
        try:
            value=HIAAgentService._reference_slot_status_result(owner,copy.deepcopy(payload["arguments"]),observed)
            return {"result":value,"error":None}
        except AgentRejected as error:
            return {"result":None,"error":{"code":error.code,"message":str(error)}}
    def call(self,payload):
        return self.selected.foreign_oracle(self.method,payload,self.schema)

    def test_proxy_accepts_only_original_three_fields(self):
        preserved=inspect.getclosurevars(self.selected.foreign_oracle).nonlocals["preserved"]
        factory=preserved.__globals__["SimpleNamespace"]
        fields={"catalog_sha256":binding.CATALOG_SHA,"_slot_status_snapshot":None,
                "_observe_slot":lambda target,reader:None}
        value=factory(**fields)
        self.assertIs(type(value),HIAAgentService)
        self.assertIsNone(value._slot_result)
        self.assertIs(value._reference_slot_status_result.__func__,HIAAgentService._reference_slot_status_result)
        invalid=[{k:v for k,v in fields.items() if k!=missing} for missing in fields]
        invalid += [{**fields,"extra":True},{**fields,"_slot_status_snapshot":object()},
                    {**fields,"_observe_slot":None}]
        for candidate in invalid:
            with self.subTest(keys=sorted(candidate)):
                with self.assertRaises(ValueError):factory(**candidate)

    def test_actual_current_reference_valid_results_match(self):
        absent=copy.deepcopy(self.payload)
        absent["present"]=False
        absent["snapshot"].update(active_artifact=None,context=None)
        maximum=copy.deepcopy(self.payload)
        maximum["snapshot"].update(current={"generation":str((1<<64)-1),"epoch":str((1<<64)-1)},
                                  in_flight_leases=(1<<64)-1)
        for candidate in (self.payload,absent,maximum):
            with self.subTest(present=candidate["present"],version=candidate["snapshot"]["current"]):
                observed=self.call(candidate)
                self.assertEqual(observed,self.expected(candidate))
                self.assertIsNone(observed["error"])

    def test_actual_current_reference_refusals_match(self):
        candidates=[]
        for count in (-1,1<<64,True,"1",1.5):
            value=copy.deepcopy(self.payload);value["snapshot"]["in_flight_leases"]=count
            candidates.append((value,"E_HIA_RANGE"))
        for changes in ({"target_slot":"other"},{"active_artifact":None},
                        {"snapshot_is_adoption_authority":True}):
            value=copy.deepcopy(self.payload);value["snapshot"].update(changes)
            candidates.append((value,"E_HIA_SLOT_STATUS"))
        for candidate,code in candidates:
            with self.subTest(snapshot=candidate["snapshot"]):
                observed=self.call(candidate)
                self.assertEqual(observed,self.expected(candidate))
                self.assertEqual(observed["error"]["code"],code)

    def test_original_payload_and_nested_snapshot_are_not_mutated(self):
        before=copy.deepcopy(self.payload)
        observed=self.call(self.payload)
        self.assertEqual(self.payload,before)
        observed["result"]["active_artifact"]["nested"].append(2)
        self.assertEqual(self.payload,before)
        self.assertEqual(self.proof["oracle_calls"],1)

    def test_current_service_initializer_is_not_used(self):
        with patch.object(HIAAgentService,"__init__",side_effect=AssertionError("oracle invoked service initialization")):
            self.assertEqual(self.call(self.payload),self.expected(self.payload))

    def test_changed_complete_service_or_result_support_is_refused(self):
        raw=read(helper/"qualify_slot_result.py")
        for original,current in ((raw+b"\n",service_source),(raw,service_source+b"\n")):
            with self.subTest(original_bytes=len(original),current_bytes=len(current)):
                with self.assertRaises(ValueError):
                    result_oracle.current_result_owner(result_support,original,HIAAgentService,current)

    def test_an_unselected_method_cannot_become_the_oracle(self):
        with self.assertRaises(ValueError):
            self.selected.foreign_oracle(lambda *args:None,self.payload,self.schema)
        self.assertEqual(self.proof["oracle_calls"],0)

    def test_changed_reference_binding_is_refused(self):
        with patch.object(HIAAgentService,"_reference_slot_status_result",lambda *args:None):
            with self.assertRaises(ValueError):self.call(self.payload)
        self.assertEqual(self.proof["oracle_calls"],0)

    def test_original_oracle_code_and_native_transaction_objects_are_preserved(self):
        preserved=inspect.getclosurevars(self.selected.foreign_oracle).nonlocals["preserved"]
        self.assertIs(preserved.__code__,result_support.foreign_oracle.__code__)
        self.assertIs(self.selected.transaction_suite,result_support.transaction_suite)
        self.assertIs(self.selected.ResultCaller,result_support.ResultCaller)
        self.assertIs(self.selected.ERRORS,result_support.ERRORS)
        self.call(self.payload)
        self.assertEqual(vars(result_support),self.before)
        self.assertIs(result_support.SimpleNamespace,types.SimpleNamespace)

suite=unittest.TestSuite([
    unittest.defaultTestLoader.loadTestsFromTestCase(CurrentCatalogControls),
    unittest.defaultTestLoader.loadTestsFromTestCase(CurrentResultOracleControls),
    unittest.defaultTestLoader.loadTestsFromTestCase(custody.CapturedSourceTests)])
expected=28
assert suite.countTestCases()==expected

observations=[]
report={"schema":"hia.current-protocol-v2-binding-controls.v2","status":"RUNNING",
        "expected_tests":expected,"native_target_entries_loaded":False,"native_calls":0,
        "original_custody_control_bodies_preserved":True,
        "custody_control_targets_explicitly_bound_to_v2":True,
        "protocol_invoke_derivation":derivation}
try:
    actual=unittest.TextTestRunner(stream=sys.stdout,verbosity=2).run(suite)
    strict.admit_result(actual,expected,observations)
    for path,raw in captured.items():assert path.read_bytes()==raw,str(path)
    report.update(status="PASS",actual_unittest_result=observations[0],
                  captured_sources={str(path):pin(raw) for path,raw in captured.items()})
finally:
    report["actual_results"]=observations
    if report["status"]!="PASS":report["status"]="FAIL"
    (output/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"status":report["status"],"expected_tests":expected,"native_calls":0}),flush=True)
