"""Nine metadata-only fixtures. No original grader predicate or model is invoked."""
import copy,json,sys,tempfile,time,hashlib,resource
from pathlib import Path
sys.dont_write_bytecode=True
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score_saved_cells_once as worker
from grader_io import pin,write_json
def main():
 out=Path(sys.argv[1]);out.mkdir(parents=True,exist_ok=False)
 start,cpu=time.monotonic(),time.process_time();cases=[]
 with tempfile.TemporaryDirectory(prefix="qwen-grade-metadata-") as tmp:
  r=Path(tmp)
  def save(name,v):
   p=r/name;p.write_text(json.dumps(v,sort_keys=True)+"\n");return pin(p)
  questions=[{"index":index,"question":"synthetic-question-"+str(i),"question_sha256":worker.sha(("synthetic-question-"+str(i)).encode())} for i,index in enumerate(worker.INDICES)]
  gold=[{"index":x["index"],"answer":"0","question_sha256":x["question_sha256"]} for x in questions]
  active={"ordinal":0,"arm":"base","batch_id":0,"seed":0,"question_indices":list(worker.INDICES[:4])}
  protocol={"active_cell":active,"questions":questions,"status":"FROZEN_APPROVED","event_key":"metadata-fixture"}
  pp=save("protocol.json",protocol)
  identity={"event_key":protocol["event_key"],"protocol_sha256":pp["sha256"],"active_cell":active}
  owner=dict(identity,status="COMPLETE_ONE_FIXED_CELL",child_exit_code=0,benchmark_generation_completed=True,collection_complete=True,final_owner_wall_within3570=True)
  result=dict(identity,status="COMPLETE_ONE_FIXED_CELL_GENERATION",counts={"benchmark_examples":4,"generation_calls_completed":1},generation={"full_model_restored":True,"rows_completed":4})
  rows=[]
  for i,index in enumerate(worker.INDICES[:4]):
   rows.append(save("row"+str(i)+".json",{"arm":"base","batch_id":0,"batch_row":i,"seed":0,"question_index":index,"grading_status":"NOT_GRADED_GENERATION_ONLY","gold_in_model_payload":False,"finish_reason":"stop","generated_token_ids_including_EOS":[1,2],"text":"synthetic-response"}))
  cell={"ordinal":0,"protocol_pin":pp,"owner_pin":save("owner.json",owner),"worker_result_pin":save("worker.json",result),"retained_file_manifest_pin":save("files.json",{"files":rows}),"slots":[{"batch_row":i,"response_pin":p,"missing_reason":None} for i,p in enumerate(rows)],"terminal_scope":"SYNTHETIC_METADATA"}
  def accepted(name,fn):
   fn();cases.append({"name":name,"passed":True})
  def refused(name,fragment,fn):
   try:fn()
   except RuntimeError as e:
    assert fragment in str(e),(name,str(e));cases.append({"name":name,"passed":True,"expected_refusal":fragment})
   else:raise AssertionError("unexpected acceptance:"+name)
  def full():
   rs=worker.inspect_cell(cell,0,pp,gold);assert len(rs)==4 and all(x["qualified_cell"] for x in rs)
  accepted("complete_four_identity_bound_slots",full)
  c=copy.deepcopy(cell);c["slots"][1]["response_pin"]=None
  refused("qualified_missing_response","QUALIFIED_CELL_MISSING_RESPONSE",lambda:worker.inspect_cell(c,0,pp,gold))
  c=copy.deepcopy(cell);c["owner_pin"]=save("failed_owner.json",dict(owner,status="FAILED_OR_INCOMPLETE_NO_RETRY",benchmark_generation_completed=False))
  c["slots"][2]["response_pin"]=None;c["slots"][3]["response_pin"]=None
  def partial():
   rs=worker.inspect_cell(c,0,pp,gold);assert sum(x["row"] is not None for x in rs)==2 and not any(x["qualified_cell"] for x in rs)
  accepted("failed_cell_retains_two_completed_responses_and_two_missing",partial)
  wrong=copy.deepcopy(gold);wrong[0]["question_sha256"]="0"*64
  refused("changed_question_binding","GOLD_QUESTION_IDENTITY",lambda:worker.inspect_cell(cell,0,pp,wrong))
  c=copy.deepcopy(cell);bad=json.loads(Path(rows[0]["path"]).read_text());bad["seed"]=1
  rp=save("wrong_seed.json",bad);c["slots"][0]["response_pin"]=rp
  c["retained_file_manifest_pin"]=save("wrong_seed_files.json",{"files":[rp]+rows[1:]})
  refused("wrong_response_seed","RESPONSE_IDENTITY",lambda:worker.inspect_cell(c,0,pp,gold))
  c=copy.deepcopy(cell);c["retained_file_manifest_pin"]=save("missing_file.json",{"files":rows[1:]})
  refused("unlisted_response","RESPONSE_NOT_IN_RETAINED_MANIFEST",lambda:worker.inspect_cell(c,0,pp,gold))
  c=copy.deepcopy(cell);bad=json.loads(Path(rows[0]["path"]).read_text());bad["generated_token_ids_including_EOS"]=[]
  rp=save("zero_tokens.json",bad);c["slots"][0]["response_pin"]=rp
  c["retained_file_manifest_pin"]=save("zero_tokens_files.json",{"files":[rp]+rows[1:]})
  refused("no_generated_tokens","RESPONSE_BOUNDS",lambda:worker.inspect_cell(c,0,pp,gold))
  scored=[{"arm":"base","question_index":worker.INDICES[0],"status":"GRADED","qualified_cell":True,"correct":False,"lenient_correct":False},
  {"arm":"published_edit","question_index":worker.INDICES[0],"status":"GRADED","qualified_cell":True,"correct":True,"lenient_correct":True},
  {"arm":"published_edit","question_index":worker.INDICES[1],"status":"GRADED","qualified_cell":False,"correct":True,"lenient_correct":True},
  {"arm":"base","question_index":worker.INDICES[1],"status":"MISSING_RESPONSE_UNSCORED","qualified_cell":False}]
  def summary():
   s=worker.summarize(scored,True);a=s["arms"]
   assert a[0]["planned_n"]==8 and a[0]["available_n"]==1 and a[0]["correct"]==0
   assert a[1]["available_n"]==1 and a[1]["correct"]==1
   assert a[2]["available_accuracy"] is None and a[2]["missing_or_unqualified_n"]==8
   assert len(s["all_six_predeclared_pairwise_contrasts"])==6
   first=s["all_six_predeclared_pairwise_contrasts"][0]
   assert first["paired_n"]==1 and first["right_better"]==1
   assert worker.summarize(scored,False)["arms"][1]["available_n"]==2
  accepted("all_fixed_denominators_and_only_available_pair_intersections",summary)
  refused("duplicate_scored_slot","DUPLICATE_GRADED_SLOT",lambda:worker.summarize(scored+[scored[0]],True))
 assert len(cases)==9
 forbidden=[n for n in sys.modules if n in ("math_verify","latex2sympy2_extended","sympy","mpmath","torch","jax","numpy")]
 assert not forbidden,forbidden
 value={"status":"PASSED_METADATA_ONLY","cases":cases,"case_count":9,"original_grader_predicate_calls":0,"old_24_fixture_reruns":0,"model_calls":0,"loaded_scientific_packages":forbidden,"cpu_before_receipt":time.process_time()-cpu,"wall_before_receipt":time.monotonic()-start,"cost_excludes_final_receipt_write":True,"source_pins":[pin(p) for p in sorted(Path(__file__).parent.glob("*.py"))]}
 write_json(out/"RESULT.json",value);print(json.dumps(value))
if __name__=="__main__":main()
