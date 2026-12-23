"""Recovery r2: formal HIA worker + original 196-word owner and sealed LP49."""
import argparse,hashlib,json,resource,struct,sys,time
from pathlib import Path
from wsp_parameter_owner import SnapshotOwner,wire
from word_patch import TARGET,pack,finite
from service_worker import Worker
from quality_contract import quality_report,PARENT_SHA,LP_SHA,LAYOUT_SHA

DOMAIN=tuple(range(144,192))+(195,)
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def save(path,obj):
 raw=obj if isinstance(obj,bytes) else wire(obj)+b"\n"
 with path.open("xb") as f:f.write(raw)
 return pin(raw)
def edits_for(parent,child):
 if len(parent)!=1568 or len(child)!=1568:raise ValueError("complete original 196-word objects required")
 before,after=struct.unpack("<196Q",parent),struct.unpack("<196Q",child)
 if not all(finite(x) for x in before+after):raise ValueError("finite words required")
 edits=[[i,a,b] for i,(a,b) in enumerate(zip(before,after)) if a!=b]
 if not 1<=len(edits)<=49 or any(i not in DOMAIN for i,_,_ in edits):raise ValueError("original Actor Belief domain violated")
 return edits
def domain_tests(parent,child):
 results=[];base=list(struct.unpack("<196Q",parent))
 for name,indices,admit in [("actual_belief49",None,True),("belief_bias195",[195],True),("legacy_read49_wrong",list(range(49,98)),False),("protected_weight143",[143],False),("protected_bias194",[194],False)]:
  candidate=child
  if indices is not None:
   changed=base[:]
   for i in indices:changed[i]^=1
   candidate=struct.pack("<196Q",*changed)
  try:edits_for(parent,candidate);ok=True
  except ValueError:ok=False
  assert ok==admit;results.append({"case":name,"expected_admitted":admit,"admitted":ok,"passed":True})
 return results
def main():
 p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--compiler-identity",type=Path,required=True);p.add_argument("--evidence",type=Path,required=True);p.add_argument("--archive-manifest",type=Path,required=True);p.add_argument("--interval-result",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
 a.compiler=a.compiler.resolve();a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=False);start,cpu=time.monotonic(),time.process_time()
 identity=json.loads(a.compiler_identity.read_bytes())
 def check_sources():
  for rel,want in identity["files"].items():assert pin((a.compiler/rel).read_bytes())==want,rel
 check_sources();sys.path.insert(0,str(a.compiler))
 from hepta.hia_agent_contract import installation_manifest
 from hepta.hia_agent_service import HIAAgentService
 from tools.hia_agent_native_qualification import Session,ToolClient
 installation=installation_manifest()
 report,bindings=quality_report(a.evidence,a.archive_manifest,a.interval_result)
 parent=(a.evidence/"candidates/parent.f64le").read_bytes();child=(a.evidence/"candidates/lp49.f64le").read_bytes()
 assert pin(parent)["sha256"]==PARENT_SHA and pin(child)["sha256"]==LP_SHA
 edits=edits_for(parent,child);assert len(edits)==49;inverse=[[i,n,o] for i,o,n in edits]
 domains=domain_tests(parent,child);save(a.output/"DOMAIN_REGRESSIONS.json",{"passed":True,"mutable_domain":DOMAIN,"cases":domains,"native_calls":0,"model_forward_calls":0})
 own=Path(__file__).parent;sources={p.name:pin(p.read_bytes()) for p in own.iterdir() if p.suffix in (".py",".hepta")}
 inputs=a.output/"inputs";inputs.mkdir()
 save(inputs/"parent.f64le",parent)
 noop_request={"schema":"hepta.wsp.quality-r2.v1","kind":"exact-complete-byte-identity","parent_sha256":PARENT_SHA,"candidate_sha256":PARENT_SHA}
 reject_request={"schema":"hepta.wsp.quality-r2.v1","kind":"sealed-original-lp49","parent_sha256":PARENT_SHA,"candidate_sha256":LP_SHA,"bindings":bindings}
 save(inputs/"noop.json",noop_request);save(inputs/"candidate.json",reject_request)
 save(a.output/"PROTOCOL.json",{"schema":"hepta.wsp.owner-recovery-r2.v1","compiler":identity["provenance"],"compiler_manifest":pin(a.compiler_identity.read_bytes()),"installation":installation,"sources":sources,"bindings":bindings,"parent":pin(parent),"candidate":pin(child),"mutable_domain":DOMAIN,"body_permutation_performed":False,"layout_source":{"bytes":9491,"sha256":LAYOUT_SHA},"policy_and_measured_quality":report,"model_forward_calls":0,"gradient_steps":0,"production_deployment":False})
 before,after=struct.unpack("<196Q",parent),struct.unpack("<196Q",child)
 cases=[("noop",pack(before,before,[])),("forward",pack(before,before,edits)),("inverse",pack(after,after,inverse))]
 worker=Worker(a.compiler,a.output,inputs,installation);session=Session(ToolClient(worker.call),prefix="wsp-joint-owner-recovery-r2-7b12")
 workload={"schema":"hepta.hia.agent.workload.v2","foreign_buffer_exports":[{"function":TARGET,"max_buffer_bytes":155712}],"cases":[{"function":TARGET,"arguments":[{"bytes_hex":raw.hex()},{"byte_length":1568,"fill_byte":165}],"expected":{"status":"returned","values":[0]}} for _,raw in cases],"warmup_iterations":0,"repetitions":1}
 session.freeze(workload)
 source=(own/"word_patch.hepta").read_text();base=session.import_program(source,format="hia-asm.v1");candidate=session.import_program(source,format="hia-asm.v1")
 admitted=session.verify(candidate);base_build=session.emit(base);built=session.emit(candidate,receipts=[admitted["verification_receipt"]]);encoded=session.encoding(candidate,built)
 assert encoded["checks"][0]["status"]=="proved"
 receipts=[admitted["verification_receipt"],encoded["verification_receipt"]]
 evaluated=session.evaluate(base_build,built,receipts=receipts);assert evaluated["outcome"]=="unchanged" and evaluated["planned_workload_complete"]
 slot="wsp-joint-owner-recovery-r2/7b12/word-patch"
 adopted=session.client.result("hia_adopt",session.arguments(target_slot=slot,expected_current={"generation":"0","epoch":"0"},candidate_artifact=built["native_artifact"],evaluation_receipt=evaluated["evaluation_receipt"],verification_receipts=receipts))
 def capture(name):
  path=inputs/name
  return session.client.result("hia_artifact",session.arguments(context=False,artifact_profile=session.profiles["artifact"],source={"kind":"path","path":str(path),"expected_sha256":pin(path.read_bytes())["sha256"],"max_bytes":1048576}))["artifact"]
 parent_ref,noop_ref,reject_ref=capture("parent.f64le"),capture("noop.json"),capture("candidate.json")
 service=HIAAgentService(str(worker.state),artifact_roots=(str(inputs),))
 class Backend:
  attempts=0;reads=0;quality_calls=0;unavailable=False
  def read(self,ref):
   if self.unavailable:raise RuntimeError("evidence unavailable for completed replay negative control")
   self.reads+=1;return service.store.get(ref)[0]
  def invoke(self,lease,function,args):
   if self.unavailable:raise RuntimeError("native unavailable for completed replay")
   self.attempts+=1;return service.invoke_lease(lease,function,args)
 backend=Backend()
 def validator(raw):
  if backend.unavailable:raise RuntimeError("quality callback unavailable for completed replay")
  backend.quality_calls+=1;request=json.loads(raw)
  if request==noop_request:
   assert parent==struct.pack("<196Q",*before)
   return {"accepted":True,"evaluation_complete":True,"candidate_sha256":PARENT_SHA,"parent_sha256":PARENT_SHA,"basis":"complete 196-word byte identity; functional acceptance only"}
  assert request==reject_request
  current,current_bindings=quality_report(a.evidence,a.archive_manifest,a.interval_result)
  assert current_bindings==bindings and current==report
  return current
 owner=SnapshotOwner(a.output/"owner.sqlite3",backend,quality_validator=validator)
 head0=owner.initialize(parent_ref);lease=service.acquire_slot(target_slot=slot)
 noop_stage=owner.stage("noop-stage",head0,lease,[],candidate_sha256=PARENT_SHA);assert noop_stage["status"]=="staged"
 noop_done=owner.decide("noop-accept",noop_stage["head"],noop_ref);assert noop_done["status"]=="quality_accepted";assert backend.read(noop_done["head"]["artifact"])==parent
 stage=owner.stage("actual-lp49-stage",noop_done["head"],lease,edits,candidate_sha256=LP_SHA);assert stage["status"]=="staged";assert backend.read(stage["head"]["artifact"])==child
 decision=owner.decide("actual-lp49-reject",stage["head"],reject_ref);assert decision["status"]=="quality_rejected_rolled_back" and decision["complete_parent_restored"]
 assert backend.read(decision["head"]["artifact"])==parent
 assert decision["invocation"]["generation"]==lease["generation"]==stage["code_lease"]["generation"]
 owner.close();before_replay=(backend.attempts,backend.reads,backend.quality_calls);backend.unavailable=True
 cold=SnapshotOwner(a.output/"owner.sqlite3",backend,quality_validator=validator)
 replay=cold.decide("actual-lp49-reject",stage["head"],reject_ref);assert replay==decision
 assert (backend.attempts,backend.reads,backend.quality_calls)==before_replay
 cold.close();backend.unavailable=False
 released=service.release_slot(lease=lease);service.close()
 save(a.output/"TRANSACTIONS.private.json",{"adopted":adopted,"lease":lease,"noop_stage":noop_stage,"noop_done":noop_done,"stage":stage,"decision":decision,"released":released})
 check_sources();assert installation_manifest()==installation
 for name,want in sources.items():assert pin((own/name).read_bytes())==want
 result={"schema":"hepta.wsp.owner-recovery-r2.result.v1","completed":True,"compiler":identity["provenance"],"installation":installation,"source_pins":sources,"parent":pin(parent),"candidate":pin(child),"mutable_domain":DOMAIN,"parameter_words":196,"modified_words":len(edits),"preserved_words":196-len(edits),"body_permutation_performed":False,"accepted_noop_by_complete_byte_identity":True,"complete_parent_restored":True,"same_code_lease_at_stage_and_inverse":True,"parameter_generations":[head0["generation"],noop_stage["head"]["generation"],stage["head"]["generation"],decision["head"]["generation"]],"quality":report,"official_worker_tool_calls":worker.sequence,"qualification_workload_cases":len(cases),"owner_native_invocations":backend.attempts,"quality_callback_calls":backend.quality_calls,"cold_replay_native_invocations":0,"cold_replay_evidence_reads":0,"cold_replay_quality_calls":0,"model_forward_calls":0,"gradient_steps":0,"production_deployment":False,"default_backend_replaced":False,"self_hosted_controller":False,"wall_seconds":time.monotonic()-start,"cpu_seconds":time.process_time()-cpu,"children_cpu_seconds":resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime+resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime,"max_rss_kib":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
 save(a.output/"RESULT.json",result);print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
