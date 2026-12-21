"""Transparent fixed-call capture around the unmodified official evaluator."""
import io,json,time,traceback
from pathlib import Path
from byte_binding import CASES,need,pin
from compare_results import compare_network,compare_auc

class Capture:
 def __init__(self,np,rounds,network,official,parts):
  self.np=np;self.rounds=rounds;self.network=network;self.official=Path(official);self.parts=parts
  self.original={k:getattr(rounds,k) for k in ("run_build","load_task","load_program","auc")}
  self.original_forward=network.forward;self.original_to_npz=network.to_npz
  self.counts={k:0 for k in ("evaluate_started","evaluate_returned","program_load_started","program_load_returned","task_load_started","task_load_returned","build_started","build_returned","run_build_started","run_build_returned","forward_started","forward_returned","auc_started","auc_returned","model_serialize_started","model_serialize_returned","serialized_model_readbacks","locked_model_loads")}
  self.calls=[];self.case_reports=[];self.active=None
  self.stage_cost={k:{"cpu_ns":0,"wall_ns":0,"calls":0} for k in ("load_program","load_task","build","run_build_inclusive","forward","auc","serialization","comparison")}
 def charge(self,stage,cpu,wall):
  d=self.stage_cost[stage];d["cpu_ns"]+=time.process_time_ns()-cpu;d["wall_ns"]+=time.monotonic_ns()-wall;d["calls"]+=1
 def event(self,stage,**extra):
  self.parts.event({"stage":stage,"case":None if self.active is None else self.active["id"],"counts_snapshot":dict(self.counts),**extra})
 def load_program(self,path):
  a=self.active;need(Path(path)==a["directory"]/"program.py","fixed official program path")
  need(a["program_loaded"]==0,"one official loader per case")
  self.event("before_load_program");self.counts["program_load_started"]+=1
  cpu=time.process_time_ns();wall=time.monotonic_ns()
  try:build=self.original["load_program"](path)
  finally:self.charge("load_program",cpu,wall)
  a["program_loaded"]+=1;self.counts["program_load_returned"]+=1;self.event("load_program_returned")
  return build
 def load_task(self,path):
  a=self.active;need(Path(path)==a["directory"] and a["task_loaded"]==0,"one exact task load")
  self.event("before_load_task");self.counts["task_load_started"]+=1
  cpu=time.process_time_ns();wall=time.monotonic_ns()
  try:x,y,folds,meta=self.original["load_task"](path)
  finally:self.charge("load_task",cpu,wall)
  self.counts["task_load_returned"]+=1
  np=self.np
  need(len(x)==len(y)==len(folds)==a["rows"] and y.shape==folds.shape==(a["rows"],),"fixed original row shapes")
  need(meta["n_rows"]==a["rows"] and meta["n_folds"]==5 and not meta.get("soft_labels"),"original binary five-fold metadata")
  need(list(x.columns)==list(meta["columns"]),"original column order")
  need(y.dtype==np.dtype("int64") and folds.dtype==np.dtype("int8") and bool(np.isin(y,(0,1)).all()),"original binary label/fold dtypes")
  need(np.unique(folds).tolist()==[0,1,2,3,4],"five fixed original folds")
  a["folds"]=folds.copy();a["labels"]=y.copy();a["task_loaded"]=1
  a["fold_positions"]=[np.flatnonzero(folds==k).astype("<i8") for k in range(5)]
  rows=[]
  for k,positions in enumerate(a["fold_positions"]):
   yy=y[folds==k];need(len(yy)>0 and 0<int(yy.sum())<len(yy),"both labels in each held-out fold")
   rows.append({"fold":k,"held_out_rows":len(yy),"train_rows":a["rows"]-len(yy),"held_out_positive_labels":int(yy.sum()),"positions_le_i64":pin(positions.tobytes())})
  a["loaded_binding"]={"rows":a["rows"],"columns":list(x.columns),"pandas_dtypes":[str(v) for v in x.dtypes],"folds":rows,"original_y_sha256":pin(np.ascontiguousarray(y,dtype="<i8").tobytes()),"no_new_fold_assignment":True}
  self.event("load_task_bound",binding=a["loaded_binding"])
  return x,y,folds,meta
 def serialize(self,net,ordinal):
  a=self.active;need(0<=ordinal<6,"fixed six model slots")
  label=("fold_%d"%ordinal) if ordinal<5 else "full_development"
  self.counts["model_serialize_started"]+=1
  cpu=time.process_time_ns();wall=time.monotonic_ns()
  try:
   buf=io.BytesIO();self.original_to_npz(net,buf);raw=buf.getvalue()
  finally:self.charge("serialization",cpu,wall)
  self.counts["model_serialize_returned"]+=1
  record=self.parts.put(a["id"]+"/models/"+label+".npz",raw)
  cpu=time.process_time_ns();wall=time.monotonic_ns()
  try:
   np=self.np
   with np.load(io.BytesIO(raw),allow_pickle=False) as z:
    names={"pre_json"}|{c+str(i) for i in range(len(net["layers"])) for c in ("W","b")}
    need(set(z.files)==names,"complete serialized model members")
    need(str(z["pre_json"])==json.dumps(net["pre"],default=float),"original serializer preprocessing text")
    for i,L in enumerate(net["layers"]):
     for component in ("W","b"):
      expected=np.asarray(L[component],float)
      if component=="b":expected=expected.reshape(-1)
      actual=z[component+str(i)]
      need(actual.shape==expected.shape and actual.dtype==expected.dtype and actual.tobytes()==expected.tobytes(),"serialized full parameter words")
   self.counts["serialized_model_readbacks"]+=1
  finally:self.charge("serialization",cpu,wall)
  self.event("complete_returned_model_retained",ordinal=ordinal,logical_original=record)
  return record
 def run_build(self,build,x,y):
  a=self.active;ordinal=a["builds"];need(ordinal<6,"no seventh build")
  if ordinal<5:need(len(x)==len(y)==a["rows"]-len(a["fold_positions"][ordinal]),"fixed fold training size")
  else:need(len(x)==len(y)==a["rows"] and a["forwards"]==5 and a["aucs"]==6,"all-development build after official CV")
  a["builds"]+=1;holder={};record={"case":a["id"],"kind":"build","ordinal":ordinal,"train_rows":len(y)}
  self.event("before_official_run_build",ordinal=ordinal,meaning="durable intent; an interruption here does not prove build began")
  self.counts["run_build_started"]+=1
  def actual_build(xx,yy):
   need("attempted" not in holder,"one delegate invocation")
   holder["attempted"]=True;self.counts["build_started"]+=1
   cpu=time.process_time_ns();wall=time.monotonic_ns()
   try:
    net=build(xx,yy);holder["net"]=net;self.counts["build_returned"]+=1;return net
   finally:
    record["target_build_cpu_ns"]=time.process_time_ns()-cpu
    record["target_build_wall_ns"]=time.monotonic_ns()-wall
    self.charge("build",cpu,wall)
  cpu=time.process_time_ns();wall=time.monotonic_ns();failure=None;ret=None
  try:
   ret=self.original["run_build"](actual_build,x,y);self.counts["run_build_returned"]+=1
  except BaseException as e:
   failure=(e,e.__traceback__);record["official_error"]={"type":type(e).__name__,"message":str(e)[:2000]}
  finally:self.charge("run_build_inclusive",cpu,wall)
  record["actual_build_attempted"]=holder.get("attempted",False)
  record["actual_build_returned"]="net" in holder
  if "net" in holder:record["model"]=self.serialize(holder["net"],ordinal)
  self.calls.append(record);self.event("official_run_build_finished",record=record)
  if failure is not None:raise failure[0].with_traceback(failure[1])
  need(ret is not None and holder.get("attempted"),"one actual successful build")
  a["last_net"]=ret[0]
  return ret
 def forward(self,net,x,*args,**kwargs):
  a=self.active;k=a["forwards"];need(k<5 and not args and not kwargs,"exact held-out forward signature")
  need(net is a["last_net"] and a["builds"]==k+1 and len(x)==len(a["fold_positions"][k]),"one forward of just-built fold model")
  a["forwards"]+=1;self.event("before_forward",fold=k)
  self.counts["forward_started"]+=1;cpu=time.process_time_ns();wall=time.monotonic_ns()
  try:s=self.original_forward(net,x)
  finally:self.charge("forward",cpu,wall)
  self.counts["forward_returned"]+=1
  np=self.np;need(isinstance(s,np.ndarray),"official forward returns ndarray")
  raw=np.ascontiguousarray(s).tobytes()
  rec=self.parts.put(a["id"]+"/fold_%d_logits.bin"%k,raw)
  self.event("forward_original_retained",fold=k,dtype=str(s.dtype),shape=list(s.shape),logical_original=rec)
  need(s.dtype==np.dtype("float64") and s.shape==(len(x),),"exact original forward numeric layout")
  a["scores"][k]=raw
  self.calls.append({"case":a["id"],"kind":"forward","fold":k,"rows":len(x),"dtype":str(s.dtype),"original":rec})
  return s
 def auc(self,y,s):
  a=self.active;k=a["aucs"];need(k<6 and a["forwards"]==5,"six AUC calls only after all five held-out forwards")
  np=self.np
  if k<5:
   mask=a["folds"]==k
   need(np.asarray(s).tobytes()==a["scores"][k] and np.asarray(y).tobytes()==a["labels"][mask].tobytes(),"AUC consumes original held-out scores/labels")
  else:
   need(np.asarray(y).tobytes()==a["labels"].tobytes(),"pooled AUC original labels")
   for j in range(5):need(np.asarray(s)[a["folds"]==j].tobytes()==a["scores"][j],"pooled AUC contains each original fold output")
  a["aucs"]+=1;self.event("before_auc",ordinal=k)
  self.counts["auc_started"]+=1;cpu=time.process_time_ns();wall=time.monotonic_ns()
  try:value=self.original["auc"](y,s)
  finally:self.charge("auc",cpu,wall)
  self.counts["auc_returned"]+=1;self.calls.append({"case":a["id"],"kind":"auc","ordinal":k,"rows":len(y),"value":value})
  self.event("auc_returned",ordinal=k,value=value)
  return value
 def install(self):
  self.rounds.load_program=self.load_program;self.rounds.load_task=self.load_task
  self.rounds.run_build=self.run_build;self.rounds.auc=self.auc;self.network.forward=self.forward
 def restore(self):
  for key,value in self.original.items():setattr(self.rounds,key,value)
  self.network.forward=self.original_forward
  need(all(getattr(self.rounds,k) is v for k,v in self.original.items()) and self.network.forward is self.original_forward,"original function objects restored")
 def evaluate_case(self,index):
  case_id,relative,n=CASES[index];directory=self.official/relative
  self.active={"id":case_id,"directory":directory,"rows":n,"program_loaded":0,"task_loaded":0,
               "builds":0,"forwards":0,"aucs":0,"scores":{}}
  a=self.active;self.event("before_official_evaluate",case_index=index)
  self.counts["evaluate_started"]+=1
  out,oof,net=self.rounds.evaluate(directory/"program.py",directory,full=True)
  self.counts["evaluate_returned"]+=1
  need(a["builds"]==6 and a["forwards"]==5 and a["aucs"]==6 and a["program_loaded"]==a["task_loaded"]==1,"fixed official complete case counts")
  np=self.np;need(oof.dtype==np.dtype("float64") and oof.shape==(n,),"original OOF array")
  oof_rec=self.parts.put(case_id+"/oof_logits.bin",np.ascontiguousarray(oof).tobytes())
  for j in range(5):need(oof[a["folds"]==j].tobytes()==a["scores"][j],"full OOF exact original fold composition")
  summary=json.loads((directory/"summary.json").read_text())
  self.counts["locked_model_loads"]+=1
  locked=self.network.from_npz(directory/"network.npz")
  cpu=time.process_time_ns();wall=time.monotonic_ns()
  try:
   auc_report=compare_auc(out,summary)
   model_report=compare_network(np,net,locked,out["network"],summary)
  finally:self.charge("comparison",cpu,wall)
  comparison={"case":case_id,"official_summary_path":relative+"/summary.json",
              "official_locked_network_path":relative+"/network.npz",
              "AUC":auc_report,"full_development_model":model_report,
              "official_summary_ok":summary.get("ok"),"official_flags":summary.get("flags"),
              "reported_flags_equal":out.get("flags")==summary.get("flags"),
              "no_extra_locked_model_forward":True}
  comparison_pin=self.parts.json(case_id+"/COMPARISON.json",comparison)
  report={"case":case_id,"row_binding":a["loaded_binding"],"original_evaluator_output":out,
          "oof_original":oof_rec,"comparison_original":comparison_pin,
          "actual_fixed_counts":{"build":6,"forward":5,"AUC":6},
          "AUC_words_equal":auc_report["all_f64_words_equal"],
          "AUC_absolute_tolerance_passed":auc_report["abs_tolerance_passed"],
          "full_model_words_equal":model_report["structure_and_all_numeric_words_equal"],
          "full_model_absolute_tolerance_passed":model_report["structure_and_abs_tolerance_passed"],
          "comparison_failure_does_not_change_remaining_fixed_cases":True,
          "official_timer_is_instrumented_not_an_unmodified_paper_speed_measurement":True}
  self.parts.json(case_id+"/SUMMARY.json",report);self.case_reports.append(report)
  self.event("official_case_completed",result=report)
  self.active=None
  return report


