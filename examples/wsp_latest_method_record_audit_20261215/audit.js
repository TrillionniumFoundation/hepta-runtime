function auditPublicRecords(input, hash) {
 const start=Date.now();let checks=0;
 const need=(v,m)=>{checks++;if(!v)throw Error(m)};
 const close=(a,b,m)=>need(Math.abs(a-b)<=Math.max(1e-30,1e-12*Math.max(Math.abs(a),Math.abs(b))),m);
 const gcd=(a,b)=>{while(b){const r=a%b;a=b;b=r}return a};
 function exactP(f,b){const n=f+b;if(!n)return {p:1,exact:"1"};let c=1n,tail=1n;for(let k=1;k<=Math.min(f,b);k++){c=c*BigInt(n-k+1)/BigInt(k);tail+=c}let a=2n*tail,d=1n<<BigInt(n);if(a>d)a=d;const g=gcd(a,d);return {p:Number(a)/Number(d),exact:String(a/g)+(d/g===1n?"":"/"+String(d/g))}}
 function compare(rows){let base=0,cand=0,fixed=0,broke=0;for(const r of rows){need(Array.isArray(r)&&r.length===2&&r.every(x=>typeof x==="boolean"),"pair schema");base+=+r[0];cand+=+r[1];fixed+=+(!r[0]&&r[1]);broke+=+(r[0]&&!r[1])}const p=exactP(fixed,broke);return {n:rows.length,base,cand,fixed,broke,both_success:base-broke,both_fail:rows.length-base-fixed,difference:(cand-base)/rows.length,p:p.p,p_exact:p.exact}}
 need(input.manifest.files.length===16,"sixteen inputs");
 const raw={};
 for(const f of input.manifest.files){need(Object.prototype.hasOwnProperty.call(input.files,f.file),"input presence");const t=input.files[f.file],id=hash(t);need(id.bytes===f.bytes&&id.sha256===f.sha256,"input identity "+f.file);raw[f.file]=t}
 const obj=n=>JSON.parse(raw[n]);
 const names=["paired_primary","paired_image","paired_glasses","paired_left","blind_ctb","blind_glasses","blind_mustard","blind_stack"];
 const paired={},original={};let pairs=0;
 for(const name of names){
  const v=obj(name+".json"),s=v.summary,r=v.per_slot,keys=Object.keys(r).sort((a,b)=>Number(a)-Number(b));
  need(keys.length===s.slots[1]-s.slots[0]+1&&keys.every((x,i)=>Number(x)===s.slots[0]+i),"contiguous pair slots "+name);
  const c=compare(keys.map(k=>r[k]));
  for(const[a,b]of [["n","paired_n"],["base","base_success"],["cand","cand_success"],["fixed","fixed"],["broke","broke"]])need(c[a]===s[b],name+" "+a);
  close(c.p,s.mcnemar_exact_p,name+" p");
  paired[name]={...c,task:s.task,candidate:s.cand,slots:s.slots};original[name]=r;pairs+=c.n;
 }
 const ctr=obj("random_results.json"),reported=obj("random_analysis.json");
 const slots=Array.from({length:64},(_,i)=>90000+i);
 const arms={base_A:{},edit_full:{},base_B:{},edit_016:{}};
 for(const k of slots){arms.base_A[k]=original.paired_primary[k][0];arms.edit_full[k]=original.paired_primary[k][1];arms.base_B[k]=original.paired_image[k][0];arms.edit_016[k]=original.paired_image[k][1]}
 for(const a of ["rand","teacher"]){const r=ctr.per_arm[a];need(Object.keys(r).length===64&&slots.every(k=>r[k]?.ok===true&&typeof r[k].success==="boolean"),"control complete "+a);arms[a]=Object.fromEntries(slots.map(k=>[k,r[k].success]))}
 for(const[a,r]of Object.entries(arms))need(Object.values(r).filter(Boolean).length===reported.success[a],"control total "+a);
 const controls=[];
 for(const r of reported.comparisons){const c=compare(slots.map(k=>[arms[r.ref][k],arms[r.cand][k]]));for(const[a,b]of [["n","n"],["base","ref_succ"],["cand","cand_succ"],["fixed","fixed"],["broke","broke"]])need(c[a]===r[b],"control "+r.ref+"/"+r.cand+" "+a);close(c.p,r.mcnemar_p,"control p");controls.push({...c,reference:r.ref,candidate:r.cand})}
 need(controls.length===11,"eleven controls");
 const benchmark={};let nall=0,mall=0;const submissions=new Set();
 for(const key of ["math","gsm","ifeval"]){
  const s=obj(key+"_summary.json"),text=raw[key+"_samples.jsonl"];
  need(hash(text).sha256===s.provenance.finished_metrics.samples_sha256,"source sample SHA "+key);
  const rows=text.trimEnd().split("\n").map(JSON.parse),groups=new Map();let correct=0,tokens=0,finished=0,fc=0;
  for(const r of rows){
   need(typeof r.correct==="boolean"&&Number.isSafeInteger(r.token_count)&&r.token_count>=0,"label/token schema");
   need(["stop","length"].includes(r.finish_reason)&&Number.isInteger(r.sample_index),"finish/index schema");
   need(typeof r.raw_sha256==="string"&&/^[0-9a-f]{64}$/.test(r.raw_sha256),"raw hash syntax only");
   if(!groups.has(r.problem_id))groups.set(r.problem_id,new Map());
   const g=groups.get(r.problem_id);need(!g.has(r.sample_index),"unique sample");g.set(r.sample_index,r.correct);
   correct+=+r.correct;tokens+=r.token_count;if(r.finish_reason==="stop"){finished++;fc+=+r.correct}
  }
  const n=rows.length,k=s.samples_per_problem,m=groups.size;
  for(const g of groups.values())need(g.size===k&&Array.from({length:k},(_,i)=>i).every(i=>g.has(i)),"all repeats");
  for(const[a,b]of [[n,s.n],[correct,s.correct],[finished,s.finished_n],[fc,s.finished_correct]])need(a===b,"summary count");
  const p=correct/n,independentSE=Math.sqrt(p*(1-p)/n);
  for(const[a,b]of [[p,s.accuracy],[tokens/n,s.mean_tokens],[1-finished/n,s.cut_share],[fc/finished,s.accuracy_finished],[independentSE,s.standard_error]])close(a,b,"source metric");
  let sumsq=0;const histogram={};for(const g of groups.values()){const c=Array.from(g.values()).filter(Boolean).length;histogram[c]=(histogram[c]||0)+1;sumsq+=(c/k-p)**2}
  benchmark[key]={benchmark:s.benchmark,n,correct,problems:m,repeats:k,accuracy:p,cut_n:n-finished,finished_n:finished,finished_correct:fc,finished_accuracy:fc/finished,mean_tokens:tokens/n,tokens_total:tokens,reported_independent_sample_se:independentSE,problem_cluster_se:Math.sqrt(sumsq/(m*(m-1))),problem_success_count_histogram:histogram,score_validation:"Recount of authors' public correct booleans; raw generations not rejudged.",cluster_scope:"Descriptive sensitivity treating distinct problems as independent units, not a new generalization guarantee."};
  nall+=n;mall+=m;submissions.add(s.provenance.submission_sha256);
 }
 need(nall===5720&&mall===2360&&submissions.size===1,"complete benchmark common submission");
 return {schema:"latest-wsp-public-record-audit-v1",status:"PASS",checks,input_files:16,input_bytes:input.manifest.files.reduce((a,b)=>a+b.bytes,0),paired_rows_in_eight_files:pairs,new_control_outcome_rows:128,control_recomparisons:11,benchmark_rows:nall,benchmark_distinct_problems:mall,submission_sha256:[...submissions][0],weightsmith:paired,random_control:controls,openwsp:benchmark,blind_ctb_bonferroni_seven:Math.min(1,7*paired.blind_ctb.p),multiplicity_scope:"Illustrative seven-task correction; not correction for all development choices. Stacking follow-up is separate from original blind submissions.",new_model_forwards:0,new_simulator_episodes:0,new_gradient_steps:0,new_provider_calls:0,raw_generation_rejudges:0,paper_method_end_to_end_reproduced:false,elapsed_wall_ms:Date.now()-start,execution:"One synchronous code-mode JavaScript evaluation with fixed in-memory inputs, exact BigInt McNemar tails; no tools or network passed to function."};
}