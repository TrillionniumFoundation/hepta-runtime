# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Routing tests: synthetic checkpoint/context identities are never admissions.
The Laya graph and six parameter names come from the reviewed real binding.
Fit53's small graph is an explicitly labelled host-adapter fixture.
"""
import argparse, hashlib, io, json, time, unittest
from dataclasses import replace
from pathlib import Path
from behavior_context import (
 BINDING_SCHEMA, CONTEXT_SCHEMA, CONTEXT_SHA_FIELDS, BehaviorContext, CacheRecord,
 CheckpointIdentity, DependencyBinding, INVALID, ModelFamily, NativeScope8,
 OwnerArtifact, Rejected, canonical_bytes, digest, parse_json, prepare_evaluation)

def H(x): return hashlib.sha256(("TEST_FIXTURE_ONLY:"+x).encode()).hexdigest()

LAYA={
 "schema":BINDING_SCHEMA,"model_family":"laya",
 "nodes":["encoder","raw_PRICE","ACT","PRICE_calibrator","served_PRICE","raw_Brier_utility","native_neuron","bootstrap_comparator"],
 "graph_u64_decimal":"36028797287412742",
 "parameter_nodes":{"model.act_head.2.A":2,"model.act_head.2.B":2,"model.scorer.1.A":1,"model.scorer.1.B":1,"model.scorer.3.A":1,"model.scorer.3.B":1},
 "cache_nodes":{"scorer_input":0,"scorer1_pre_input":0,"scorer3_pre_input":1,"raw_price_logits":1,"raw_price_probabilities":1,"act_logits":2,"act_correct_probabilities":2,"price_calibration_profile":3,"served_price_probabilities":4,"raw_price_brier":5,"predictive_raw_brier_utility":5,"native_neuron_activations":6,"bootstrap_point_bps":7},
 "claim_nodes":{"raw_price_logits":1,"raw_price_probabilities":1,"raw_price_cross_entropy":1,"act_logits":2,"act_correct_probability":2,"calibrated_price_probabilities":4,"calibrated_price_brier":4,"raw_price_brier":5,"predictive_raw_brier_utility":5,"native_neuron_activation":6,"bootstrap_point_bps":7}}
def fit53():
 edges=[(0,1),(1,2),(1,4),(2,3),(3,5),(4,5),(5,6),(6,7)]
 return DependencyBinding(BINDING_SCHEMA,ModelFamily.FIT53,
  ("body","H49","Belief","terminal_Q","continuation_Q","scores","policy","trajectory_value"),
  str(sum(1<<(s*8+d) for s,d in edges)),{"W1":0,"B49":2,"Q147":4},
  {"H49":1,"Belief":2,"terminal_Q":3,"continuation_Q":4,"trajectory":7},
  {"policy":6,"trajectory_value":7,"Belief":2})
def context(b,composite=False):
 c=CheckpointIdentity("single_file",H("parent"),{},None)
 if composite:
  parts={"base_model.safetensors":H("base"),"adapter.safetensors":H("parent")}
  c=CheckpointIdentity("component_manifest",digest(parts),parts,"adapter.safetensors")
 values={n:H(n) for n in CONTEXT_SHA_FIELDS};values["dependency_binding_sha256"]=b.sha256
 return BehaviorContext(CONTEXT_SCHEMA,b.model_family,c,**values)
def owner(c,names=("model.act_head.2.A",)):
 return OwnerArtifact(c.checkpoint.artifact_sha256,H("candidate"),tuple(names),{
  "code_sha256":c.loader_code_sha256,"tensor_map_sha256":c.tensor_map_sha256,
  "data_manifest_sha256":c.data_manifest_sha256,"objective_sha256":c.objective_sha256,
  "dependency_manifest_sha256":c.dependency_binding_sha256})
def cache(c,n):
 return CacheRecord(n,c.model_family,c.checkpoint.sha256,c.semantic_sha256,H("cache:"+n))
class Oracle:
 backend="host_test_oracle_only";kernel_sha256=None
 def __call__(self,g,c,m):
  if not c or not m or c>>8 or m>>8:return INVALID
  seen={i for i in range(8) if c&(1<<i)};q=list(seen)
  while q:
   s=q.pop(0)
   for d in range(8):
    if g&(1<<(s*8+d)) and d not in seen:seen.add(d);q.append(d)
  z=sum(1<<i for i in seen);return z|((m&~z)<<8)
ENGINE=Oracle()
CALLS=0
class Spy:
 def __init__(self,target=None):
  self.calls=0;self.target=target or ENGINE
  self.backend=getattr(self.target,"backend","deliberately_bad_test_callable")
  self.kernel_sha256=getattr(self.target,"kernel_sha256",None)
 def __call__(self,*a):
  global CALLS
  self.calls+=1
  if self.target is ENGINE:CALLS+=1
  return self.target(*a)

class ContextTests(unittest.TestCase):
 def setUp(self):
  self.binding=DependencyBinding.from_dict(LAYA);self.base=context(self.binding)
  self.subject=owner(self.base);self.loaded=self.base.candidate(self.subject.target_sha256)
  self.engine=Spy()
 def plan(self,**kw):
  a=dict(subject=self.subject,baseline=self.base,loaded=self.loaded,binding=self.binding,
   claims=["act_logits"],caches=[],native_scope=self.engine)
  a.update(kw);return prepare_evaluation(**a)
 def rejected(self,code,**kw):
  with self.assertRaises(Rejected) as caught:self.plan(**kw)
  self.assertEqual(caught.exception.code,code);self.assertEqual(self.engine.calls,0)

 def test_act_only_cannot_repair_raw_brier_or_utility(self):
  p=self.plan(claims=["raw_price_brier","predictive_raw_brier_utility"])
  self.assertFalse(p["scope_admitted"]);self.assertEqual(p["closure_mask"],4)
  self.assertEqual(p["missing_mask"],32);self.assertFalse(p["model_quality_proven"])
  self.assertFalse(p["production_eligible"])
 def test_act_scope_is_necessary_only(self):
  p=self.plan();self.assertTrue(p["scope_admitted"])
  self.assertTrue(p["scope_is_necessary_only"]);self.assertFalse(p["model_quality_proven"])
 def test_price_edit_invalidates_act_and_utility_but_not_encoder(self):
  names=["scorer_input","scorer3_pre_input","act_logits","predictive_raw_brier_utility","native_neuron_activations"]
  p=self.plan(subject=owner(self.base,["model.scorer.3.B"]),claims=["raw_price_brier"],
   caches=[cache(self.base,n) for n in names])
  self.assertEqual(p["closure_mask"],54)
  self.assertEqual({x["cache"]:x["reuse"] for x in p["cache_decisions"]},
   dict(zip(names,[True,False,False,False,True])))
 def test_all_owner_tensors_contribute_scope(self):
  p=self.plan(subject=owner(self.base,["model.act_head.2.A","model.scorer.1.A"]),claims=["raw_price_brier"])
  self.assertEqual(p["changed_mask"],6);self.assertTrue(p["scope_admitted"])
 def test_composite_checkpoint_does_not_mean_adapter_only(self):
  b=context(self.binding,True);o=owner(b)
  p=self.plan(baseline=b,loaded=b.candidate(o.target_sha256),subject=o)
  self.assertTrue(p["scope_admitted"]);self.assertNotEqual(p["target_checkpoint_sha256"],o.target_sha256)
 def test_composite_changed_base_rejected(self):
  b=context(self.binding,True);o=owner(b);parts=dict(b.candidate(o.target_sha256).checkpoint.components)
  parts["base_model.safetensors"]=H("wrong base")
  bad=replace(b.candidate(o.target_sha256),checkpoint=CheckpointIdentity("component_manifest",digest(parts),parts,"adapter.safetensors"))
  self.rejected("CHECKPOINT_IDENTITY_MISMATCH",baseline=b,subject=o,loaded=bad)
 def test_single_file_cannot_replace_composite(self):
  b=context(self.binding,True);o=owner(b)
  bad=replace(b,checkpoint=CheckpointIdentity("single_file",o.target_sha256,{},None))
  self.rejected("CHECKPOINT_IDENTITY_MISMATCH",baseline=b,subject=o,loaded=bad)
 def test_cross_family_laya_fit53_rejected(self):
  self.rejected("MODEL_FAMILY_MISMATCH",loaded=replace(self.loaded,model_family=ModelFamily.FIT53))
 def test_reset_observation_objective_and_all_context_mismatches_reject(self):
  for name in CONTEXT_SHA_FIELDS:
   with self.subTest(field=name):
    self.rejected("CONTEXT_IDENTITY_MISMATCH",loaded=replace(self.loaded,**{name:H("wrong "+name)}))
 def test_owner_objective_mismatch_rejects_before_native(self):
  v=dict(self.subject.identity);v["objective_sha256"]=H("wrong objective")
  self.rejected("OWNER_CONTEXT_MISMATCH",subject=replace(self.subject,identity=v))
 def test_owner_source_mismatch(self):
  self.rejected("SOURCE_ARTIFACT_MISMATCH",subject=replace(self.subject,source_sha256=H("other")))
 def test_unbound_tensor_never_guessed(self):
  self.rejected("UNBOUND_PARAMETER",subject=owner(self.base,["model.unknown.weight"]))
 def test_bare_ndu_pnl_and_global_return_are_not_registered_claims(self):
  for c in ["ndu","P&L","global_return"]:
   with self.subTest(claim=c):self.rejected("UNBOUND_CLAIM",claims=[c])
 def test_binding_changed_without_context_rejected(self):
  self.rejected("DEPENDENCY_BINDING_MISMATCH",binding=replace(self.binding,graph_u64_decimal="0"))
 def test_semantically_stale_cache_recomputed(self):
  c=replace(cache(self.base,"scorer_input"),behavior_semantic_sha256=H("old reset"))
  d=self.plan(caches=[c])["cache_decisions"][0]
  self.assertFalse(d["reuse"]);self.assertEqual(d["reason"],"behavior_context_changed")
 def test_unknown_checkpoint_cache_recomputed(self):
  c=replace(cache(self.base,"scorer_input"),producer_checkpoint_sha256=H("other candidate"))
  self.assertEqual(self.plan(caches=[c])["cache_decisions"][0]["reason"],"different_checkpoint")
 def test_candidate_cache_can_be_reused(self):
  d=self.plan(caches=[cache(self.loaded,"act_logits")])["cache_decisions"][0]
  self.assertTrue(d["reuse"]);self.assertEqual(d["reason"],"already_computed_for_candidate")
 def test_cross_family_cache_rejected(self):
  c=replace(cache(self.base,"act_logits"),model_family=ModelFamily.FIT53)
  self.rejected("CACHE_MODEL_MISMATCH",caches=[c])
 def test_fit53_q_edit_requires_new_policy_trajectory_not_new_h(self):
  g=fit53();b=context(g);o=owner(b,["Q147"])
  p=self.plan(baseline=b,loaded=b.candidate(o.target_sha256),subject=o,binding=g,
   claims=["trajectory_value"],caches=[cache(b,n) for n in ["H49","Belief","continuation_Q","trajectory"]])
  self.assertEqual({x["cache"]:x["reuse"] for x in p["cache_decisions"]},
   {"H49":True,"Belief":True,"continuation_Q":False,"trajectory":False})
  self.assertFalse(p["model_quality_proven"])
 def test_fit53_body_edit_invalidates_whole_saved_chain(self):
  g=fit53();b=context(g);o=owner(b,["W1"])
  p=self.plan(baseline=b,loaded=b.candidate(o.target_sha256),subject=o,binding=g,
   claims=["trajectory_value"],caches=[cache(b,n) for n in g.cache_nodes])
  self.assertEqual(p["closure_mask"],255);self.assertTrue(all(not x["reuse"] for x in p["cache_decisions"]))
 def test_graph_integer_or_float_wire_is_rejected(self):
  for v in [36028797287412742,36028797287412744.0,True]:
   with self.subTest(value=str(v)),self.assertRaises(Rejected) as got:
    DependencyBinding.from_dict({**LAYA,"graph_u64_decimal":v})
   self.assertEqual(got.exception.code,"GRAPH_WIRE_TYPE")
 def test_graph_53_bit_boundary_roundtrip_exact(self):
  b=DependencyBinding.from_dict(parse_json(canonical_bytes(self.binding.to_dict())))
  self.assertEqual(b.graph,36028797287412742);self.assertEqual(b.graph,0x80000010003406)
  self.assertEqual(b.sha256,"e9344f8e367da3c4adf66369bb897e364d26ecc0a1b9b6d2adad663feb275a6b")
 def test_noncanonical_decimal_and_u64_overflow_rejected(self):
  for v in ["01","-1","1.0","18446744073709551616"]:
   with self.subTest(value=v),self.assertRaises(Rejected):
    DependencyBinding.from_dict({**LAYA,"graph_u64_decimal":v})
 def test_ninth_node_rejected(self):
  with self.assertRaises(Rejected) as got:
   DependencyBinding.from_dict({**LAYA,"nodes":LAYA["nodes"]+["ninth"]})
  self.assertEqual(got.exception.code,"NODE_COUNT")
 def test_partial_context_and_unknown_field_rejected(self):
  v=self.base.to_dict();del v["reset_law_sha256"]
  with self.assertRaises(Rejected):BehaviorContext.from_dict(v)
  v=self.base.to_dict();v["trust_me"]=True
  with self.assertRaises(Rejected):BehaviorContext.from_dict(v)
 def test_immutable_binding_and_context_roundtrip(self):
  with self.assertRaises(TypeError):self.binding.parameter_nodes["new"]=7
  c=BehaviorContext.from_dict(parse_json(canonical_bytes(self.base.to_dict())))
  self.assertEqual(c.semantic_sha256,self.base.semantic_sha256)
 def test_duplicate_json_field_rejected(self):
  with self.assertRaises(Rejected) as got:parse_json('{"x":1,"x":2}')
  self.assertEqual(got.exception.code,"DUPLICATE_FIELD")
 def test_invalid_reserved_or_inconsistent_native_results_rejected(self):
  for v,code in [(INVALID,"NATIVE_INVALID_INPUT"),(1<<16,"NATIVE_RESULT_RESERVED"),
                 (4|(32<<8),"NATIVE_RESULT_CONTRACT"),(True,"NATIVE_RESULT_TYPE")]:
   with self.subTest(value=v),self.assertRaises(Rejected) as got:
    self.plan(native_scope=Spy(lambda *_:v))
   self.assertEqual(got.exception.code,code)
 def test_noop_owner_does_not_claim_edit(self):
  with self.assertRaises(Rejected) as got:replace(self.subject,target_sha256=self.subject.source_sha256)
  self.assertEqual(got.exception.code,"NO_CHECKPOINT_CHANGE")
 def test_raw_brier_and_calibrated_brier_stay_distinct(self):
  self.assertNotEqual(self.binding.claim_nodes["raw_price_brier"],self.binding.claim_nodes["calibrated_price_brier"])
  self.assertNotIn("ndu",self.binding.claim_nodes)

 def test_ctypes_bridge_rejects_non_u64_python_values_before_call(self):
  bridge=object.__new__(NativeScope8);called=[]
  bridge._function=lambda *v:called.append(v) or INVALID
  for value in [-1,1<<64,True,1.0,"1",None]:
   for position in range(3):
    args=[0,1,1];args[position]=value
    with self.subTest(value=repr(value),position=position),self.assertRaises(Rejected) as got:
     bridge(*args)
    self.assertEqual(got.exception.code,"NATIVE_ARGUMENT_RANGE")
  self.assertEqual(called,[])
 def test_ctypes_bridge_preserves_uint64_and_native_mask_domain(self):
  bridge=object.__new__(NativeScope8);called=[]
  bridge._function=lambda *v:called.append(v) or INVALID
  self.assertEqual(bridge((1<<64)-1,0,256),INVALID)
  self.assertEqual(called,[((1<<64)-1,0,256)])
 def test_actual_kernel_rejects_zero_and_high_masks(self):
  self.assertEqual(self.engine(self.binding.graph,0,1),INVALID)
  self.assertEqual(self.engine(self.binding.graph,1,256),INVALID)

if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--native-library");p.add_argument("--native-sha256")
 p.add_argument("--result",required=True);a=p.parse_args()
 if bool(a.native_library)!=bool(a.native_sha256):p.error("native path and SHA required together")
 if a.native_library:ENGINE=NativeScope8(a.native_library,a.native_sha256)
 destination=Path(a.result)
 if destination.exists():raise RuntimeError("retained receipt exists; use a new execution identity")
 cpu,wall=time.process_time(),time.monotonic();log=io.StringIO()
 suite=unittest.defaultTestLoader.loadTestsFromTestCase(ContextTests)
 r=unittest.TextTestRunner(stream=log,verbosity=2).run(suite)
 source={n:hashlib.sha256((Path(__file__).parent/n).read_bytes()).hexdigest()
  for n in ["behavior_context.py","test_behavior_context.py"]}
 receipt={"schema":"hepta.weight.behavior-context-tests.v1","success":r.wasSuccessful(),
  "tests_run":r.testsRun,"failures":len(r.failures),"errors":len(r.errors),
  "backend":ENGINE.backend,"kernel_sha256":ENGINE.kernel_sha256,"scope_kernel_calls":CALLS,
  "model_or_solver_or_training_calls":0,"synthetic_contexts_not_real_model_admissions":True,
  "fixture_laya_binding_sha256":DependencyBinding.from_dict(LAYA).sha256,
  "source_sha256":source,"CPU_seconds":time.process_time()-cpu,
  "wall_seconds":time.monotonic()-wall,"test_log":log.getvalue()}
 destination.write_bytes(canonical_bytes(receipt))
 print(json.dumps({k:v for k,v in receipt.items() if k!="test_log"},sort_keys=True))
 if not r.wasSuccessful():print(log.getvalue());raise SystemExit(1)
