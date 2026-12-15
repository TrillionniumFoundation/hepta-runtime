function auditDiagnosis(input){
 const {selections,tests,manifest,result,uncertainty,seal,complete}=input;
 let assertions=0;const checks=[];const need=(ok,label)=>{assertions++;if(!ok)throw Error(label);};
 const near=(a,b,label)=>need(Number.isFinite(a)&&Number.isFinite(b)&&Math.abs(a-b)<=2e-12,label);
 const mean=a=>a.reduce((s,x)=>s+x,0)/a.length;
 function metric(m,n,label){
  need(m.confusion.length===10&&m.confusion.every(r=>r.length===10&&r.every(x=>Number.isInteger(x)&&x>=0)),label+" confusion");
  const totals=m.confusion.map(r=>r.reduce((s,x)=>s+x,0));need(totals.reduce((a,b)=>a+b,0)===n,label+" sample total");
  const recalls=totals.map((v,j)=>m.confusion[j][j]/v);
  recalls.forEach((v,j)=>near(v,m.recall[j],label+" recall"));
  near(mean(recalls),m.balanced_accuracy,label+" BA");
  const correct=m.confusion.reduce((s,r,j)=>s+r[j],0);near(correct/n,m.accuracy,label+" accuracy");
  need(Number.isFinite(m.CE)&&m.CE>=0&&Number.isFinite(m.Brier_sum_classes)&&m.Brier_sum_classes>=0,label+" losses");
  return{recalls,correct,totals,BA:mean(recalls)};
 }
 const eligible=(source,current)=>current.balanced_accuracy>source.balanced_accuracy&&Math.max(...source.recall.map((v,j)=>v-current.recall[j]))<=0.02;
 need(selections.length===9&&tests.length===9&&seal.cases.length===9,"nine cases");
 need(result.status==="COMPLETE"&&complete.status==="COMPLETE"&&complete.counts_exact===true,"completion");
 const methods=result.methods;need(methods.length===7,"seven methods");
 const expectedMenus={analytical_all_full:2,analytical_row_full:2,analytical_row_damped:8,adam_all_weights:9,adam_row:9,qp_full:1,qp_damped:4};
 const caseSummaries=[];let selectedArtifacts=0,validationCandidates=0,validationScreens=0;
 for(const sr of selections){
  const s=sr.data,id=s.case.id,tr=tests.find(x=>x.data.case_id===id);need(!!tr,id+" matching test");const t=tr.data;
  const sealed=seal.cases.find(x=>x.case_id===id);need(sealed.sha256===sr.sha256&&sealed.bytes===sr.bytes,id+" pretest seal bytes");
  const sm=manifest.files["science/cases/"+id+"/SELECTION.json"];need(sm.sha256===sr.sha256&&sm.bytes===sr.bytes,id+" selection manifest");
  const tm=manifest.files["science/cases/"+id+"/TEST_RESULTS.json"];need(tm.sha256===tr.sha256&&tm.bytes===tr.bytes,id+" test manifest");
  need(s.test_inference_so_far===0&&s.target_metadata_used_for_diagnosis===false,id+" no test selection");
  need(s.diagnosed_row===s.repair_before.recall.indexOf(Math.min(...s.repair_before.recall)),id+" diagnosis from repair");
  need(s.cached_representation.repair_shape[0]===200&&s.cached_representation.repair_shape[1]===32,id+" repair shape");
  const vn=s.cached_representation.validation_shape[0];need(vn===(s.case.dataset==="MNIST"?5979:5980),id+" validation size");
  metric(s.source_validation,vn,id+" source validation");
  const base=metric(t.methods.source.metrics,10000,id+" source test");
  need(t.source_checkpoint_sha256===s.case.source_sha256,id+" checkpoint identity");
  need(t.same_batch_full_feature_equivalence_all_bytes===true,id+" retained actual-H equivalence flag");
  const unique=Object.keys(s.artifacts);need(unique.length===new Set(Object.values(s.selected)).size&&unique.length===t.unique_full_model_artifacts,id+" full artifact count");selectedArtifacts+=unique.length;
  const prefix=s.artifacts[s.selected.source].full_tensor_identity;
  for(const [sha,a]of Object.entries(s.artifacts)){
   need(a.classifier_weight_sha256===sha&&a.full_tensor_identity["classifier.weight"].sha256===sha,id+" full artifact head identity");
   const mf=manifest.files["science/"+a.path];need(mf&&mf.bytes===a.bytes&&mf.sha256===a.sha256,id+" serialized checkpoint manifest");
   for(const k of Object.keys(prefix))if(k!=="classifier.weight")need(JSON.stringify(a.full_tensor_identity[k])===JSON.stringify(prefix[k]),id+" frozen prefix identity");
  }
  const armSummaries={};
  for(const arm of methods){
   const a=s.arms[arm];need(a.candidate_count===expectedMenus[arm]&&a.all_candidates.length===a.candidate_count,id+" candidate menu "+arm);
   validationCandidates+=a.candidate_count;validationScreens+=a.actual_new_validation_head_evaluations;
   const candidates=a.all_candidates.filter(x=>x.changed&&x.construction_valid&&eligible(s.source_validation,x.validation));
   const chosen=candidates.sort((x,y)=>y.validation.balanced_accuracy-x.validation.balanced_accuracy||x.L2-y.L2||x.order-y.order)[0];
   need(a.accepted_on_validation===!!chosen&&a.selected===(chosen?chosen.id:"source"),id+" frozen choice "+arm);
   need(a.selected_weight_sha256===(chosen?chosen.weight_sha256:s.selected.source),id+" chosen hash "+arm);
   for(const c of a.all_candidates)if(c.validation)metric(c.validation,vn,id+" candidate "+arm+"/"+c.id);
   const out=t.methods[arm],m=metric(out.metrics,10000,id+" test "+arm);
   need(out.weight_sha256===s.selected[arm]&&out.weight_sha256===a.selected_weight_sha256,id+" tested chosen head");
   near(100*(m.BA-base.BA),out.balanced_accuracy_gain_pp,id+" BA difference");
   need(out.test_gate_diagnostic_only===eligible(t.methods.source.metrics,out.metrics),id+" heldout diagnostic gate");
   need(m.correct-base.correct===out.original_wrong_repaired-out.original_correct_lost,id+" paired count conservation");
   need(out.original_wrong_repaired>=0&&out.original_correct_lost>=0,id+" paired nonnegative");
   out.per_class_recall_delta.forEach((v,j)=>near(v,m.recalls[j]-base.recalls[j],id+" class delta"));
   armSummaries[arm]={selected:a.selected,validation_accepted:a.accepted_on_validation,test_gain_pp:out.balanced_accuracy_gain_pp,test_gate:out.test_gate_diagnostic_only,CE:out.metrics.CE,Brier:out.metrics.Brier_sum_classes,lost:out.original_correct_lost,repaired:out.original_wrong_repaired};
  }
  caseSummaries.push({case:id,diagnosed_row:s.diagnosed_row,source_BA:base.BA,source_CE:t.methods.source.metrics.CE,source_Brier:t.methods.source.metrics.Brier_sum_classes,unique_artifacts:unique.length,arms:armSummaries});
 }
 need(selectedArtifacts===47&&result.counts.test_model_artifacts===47&&result.counts.test_full_batches===470,"47 actual full models / 470 batches");
 need(validationCandidates===315,"315 preregistered candidate menu entries");
 const aggregate={};
 for(const arm of methods){
  const per=caseSummaries.map(c=>c.arms[arm]);const original=result.aggregates[arm];
  const values={validation_accepts:per.filter(v=>v.validation_accepted).length,test_positive:per.filter(v=>v.test_gain_pp>0).length,test_gate_pass:per.filter(v=>v.test_gate).length,mean_gain_pp:mean(per.map(v=>v.test_gain_pp)),mean_CE:mean(per.map(v=>v.CE)),mean_Brier:mean(per.map(v=>v.Brier)),total_lost:per.reduce((s,v)=>s+v.lost,0),total_repaired:per.reduce((s,v)=>s+v.repaired,0)};
  need(values.validation_accepts===original.validation_accepts&&values.test_positive===original.test_positive_balanced_accuracy&&values.test_gate_pass===original.test_retention_and_positive_diagnostic,arm+" aggregate counts");
  near(values.mean_gain_pp,original.mean_test_balanced_accuracy_gain_pp,arm+" mean gain");
  near(values.mean_CE,original.mean_test_CE,arm+" mean CE");near(values.mean_Brier,original.mean_test_Brier_sum_classes,arm+" mean Brier");
  near(values.mean_gain_pp,uncertainty.arms[arm].mean_balanced_accuracy_gain_pp,arm+" bootstrap point estimate");
  aggregate[arm]=values;
 }
 for(const c of uncertainty.contrasts)near(aggregate[c.first].mean_gain_pp-aggregate[c.second].mean_gain_pp,c.mean_difference_pp,"paired contrast");
 need(result.counts.adam_attempted===72000&&result.counts.adam_returned===72000&&result.counts.QP_attempted===9&&result.counts.QP_returned===9&&result.counts.ridge_returned===18&&result.counts.pinv_returned===18,"declared operation counts");
 need(result.LLM_editor_or_judge_calls===0&&result.source_training_runs===0&&result.fresh_holdout_claim===false,"claim scope");
 return{schema:"independent-ninecase-JSON-arithmetic-and-choice-audit-v1",status:"PASS",assertions,validation_candidate_entries:validationCandidates,actual_new_validation_screens:validationScreens,unique_model_artifacts:selectedArtifacts,baseline:{mean_BA:mean(caseSummaries.map(c=>c.source_BA)),mean_CE:mean(caseSummaries.map(c=>c.source_CE)),mean_Brier:mean(caseSummaries.map(c=>c.source_Brier))},aggregate,cases:caseSummaries,scope:["Independent JavaScript reconstruction of confusion-matrix metrics, candidate-menu selection, paired count conservation, aggregate point estimates, manifest and pretest-seal linkage.","Retained checkpoint tensor identity flags are cross-linked, not re-executed.","No independent bootstrap resampling or logits/NPZ tensor decoding in this audit."],new_model_forwards:0,new_solver_calls:0,new_training_steps:0,new_hyperparameter_selection:0};
}
