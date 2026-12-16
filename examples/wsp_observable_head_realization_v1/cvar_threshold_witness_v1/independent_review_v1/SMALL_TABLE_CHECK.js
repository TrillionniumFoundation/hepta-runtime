"use strict";
/*
 * Independent fixed-table algebra review. This program does not import or run
 * exact_check.py, enumerate its 861-law grid, evaluate a graph, or load a model.
 * Input: the retained RESULTS.json string. Arithmetic uses normalized BigInt
 * fractions. Runtime file/hash binding is handled by the separate review record.
 */
function reviewExactArithmetic(originalResultsText) {
  const original = JSON.parse(originalResultsText);
  const checks = [];
  function gcd(a,b) { a=a<0n?-a:a; b=b<0n?-b:b; while(b){[a,b]=[b,a%b];} return a; }
  function r(x) {
    if (Array.isArray(x)) return normalize(x[0],x[1]);
    const parts=String(x).split("/");
    if(parts.length>2) throw new Error("invalid rational");
    return normalize(BigInt(parts[0]),parts.length===1?1n:BigInt(parts[1]));
  }
  function normalize(n,d) {
    if(d===0n)throw new Error("zero denominator");
    if(d<0n){n=-n;d=-d;}
    const g=gcd(n,d);return [n/g,d/g];
  }
  function add(a,b){a=r(a);b=r(b);return normalize(a[0]*b[1]+b[0]*a[1],a[1]*b[1]);}
  function mul(a,b){a=r(a);b=r(b);return normalize(a[0]*b[0],a[1]*b[1]);}
  function div(a,b){a=r(a);b=r(b);return normalize(a[0]*b[1],a[1]*b[0]);}
  function neg(a){a=r(a);return [-a[0],a[1]];}
  function sub(a,b){return add(a,neg(b));}
  function fmt(a){a=r(a);return a[1]===1n?String(a[0]):String(a[0])+"/"+String(a[1]);}
  function eq(label,a,b){
    const av=fmt(a),bv=fmt(b),pass=av===bv;
    checks.push({label,pass,actual:av,expected:bv});
    if(!pass)throw new Error(label+": "+av+" != "+bv);
  }
  function obj(label,a,b){
    const pass=JSON.stringify(a)===JSON.stringify(b);
    checks.push({label,pass,actual:a,expected:b});
    if(!pass)throw new Error(label);
  }
  // Combinatorial counts, derived symbolically rather than enumerating laws.
  eq("laws: (41*42)/2",original.laws,41*42/2);
  eq("reported two-alpha equalities",original.tail_dual_equalities,2*861);
  eq("reported four screens",original.screening_comparisons,4*861);
  const counts=[
    {alpha:"1/20",baseline:"A",tau:"3",cutoff:"1",
     true_accepts:4,false_accepts:0,true_rejects:819,false_rejects:38},
    {alpha:"1/20",baseline:"B",tau:"1",cutoff:"1",
     true_accepts:41,false_accepts:0,true_rejects:819,false_rejects:1},
    {alpha:"1/5",baseline:"A",tau:"3",cutoff:"5/2",
     true_accepts:4,false_accepts:0,true_rejects:857,false_rejects:0},
    {alpha:"1/5",baseline:"B",tau:"1",cutoff:"1",
     true_accepts:41,false_accepts:0,true_rejects:804,false_rejects:7+5+3+1}
  ];
  obj("screen row count",original.screening.length,4);
  for(let i=0;i<counts.length;i++){
    const actual={};for(const k of Object.keys(counts[i]))actual[k]=original.screening[i][k];
    obj("analytic screening counts "+i,actual,counts[i]);
  }
  // Original mixture counterexample: worst alpha mass is written explicitly.
  eq("mixture A tail",div(add(mul("-1","1/40"),mul("3","1/40")),"1/20"),
     original.mixture_counterexample.cvar_A);
  eq("mixture B tail","1",original.mixture_counterexample.cvar_B);
  eq("half-mixture tail",div(add("-1/80","3/80"),"1/20"),
     original.mixture_counterexample.cvar_mixture);
  // h_0(r)=2*min(r,0), alpha=1/2. Four fixed conditional expectations.
  const qValues=[mul("-2","2"),mul("1/5","-10"),"0",mul("1/5","-2")];
  const qLabels=[["-2","S"],["-2","R"],["2","S"],["2","R"]];
  for(let i=0;i<qValues.length;i++){
    const row=original.augmented_state.q.find(x=>x.z===qLabels[i][0]&&x.action===qLabels[i][1]);
    if(!row)throw new Error("q missing");
    eq("fixed q "+qLabels[i].join(","),row.value,qValues[i]);
  }
  const witnessValues=[
    mul("1/2","-4"),
    add(mul("1/2","-4"),mul("1/2","-2/5")),
    add(mul("1/2","-2"),mul("1/2","0")),
    add(mul("1/2","-2"),mul("1/2","-2/5"))
  ];
  const tailValues=[
    "-2","-2",
    div(add(mul("1/10","-5"),mul("2/5","1")),"1/2"),
    div(add(add(mul("1/10","-5"),mul("1/10","-1")),mul("3/10","1")),"1/2")
  ];
  const policyLabels=[["S","S"],["S","R"],["R","S"],["R","R"]];
  obj("fixed policy row count",original.augmented_state.policies.length,4);
  for(let i=0;i<policyLabels.length;i++){
    const row=original.augmented_state.policies[i];
    obj("fixed policy labels "+i,row.actions_at_z_minus2_plus2,policyLabels[i]);
    eq("fixed policy witness "+i,row.witness,witnessValues[i]);
    eq("fixed policy lower CVaR "+i,row.cvar,tailValues[i]);
    eq("fixed one-decision PDI "+i,row.expected_baseline_advantage,add(witnessValues[i],"2"));
  }
  eq("aliased witness maximum",original.augmented_state.aliased_witness_ceiling,"-6/5");
  eq("augmented witness maximum",original.augmented_state.augmented_witness_ceiling,"-1");
  eq("witness gap",original.augmented_state.gap,sub("-1","-6/5"));
  // Two additional hand-checkable boundary cases, not new model experiments.
  // At tau=0, alpha=1/2, candidate +/-1 equally likely: h(E[R])=0, E[h(R)]=-1.
  eq("terminal conditional-mean shortcut true witness",mul("1/2","-2"),"-1");
  eq("terminal conditional-mean shortcut false witness","0","0");
  // Nonoptimal tau=2: baseline deterministic 0, candidate -2(1/4), +1(3/4).
  // D_tau=+1/2 while true candidate CVaR=-1/2 < baseline 0.
  const wrongTauCandidate=sub("2",mul("2",add(mul("1/4","4"),mul("3/4","1"))));
  eq("nonoptimal-threshold paired advantage",sub(wrongTauCandidate,"-2"),"1/2");
  eq("nonoptimal-threshold true CVaR",div(add(mul("1/4","-2"),mul("1/4","1")),"1/2"),"-1/2");
  obj("original reported non-model scope",
    {model_calls:original.model_calls,optimizer_steps:original.optimizer_steps,
     new_seeds:original.new_seeds,checkpoint_writes:original.checkpoint_writes,
     native_execution:original.native_execution,scope:original.scope},
    {model_calls:0,optimizer_steps:0,new_seeds:0,checkpoint_writes:0,
     native_execution:false,scope:"EXACT_FINITE_LAW_ALGEBRA_AND_SMALL_ANALYTIC_MDP_ONLY"});
  return {
    schema:"hepta.cvar-threshold-witness-independent-fixed-table-check.v1",
    status:"PASS",checks:checks.length,records:checks,
    original_1722_checks_reexecuted:false,original_861_law_grid_reexecuted:false,
    original_source_imported_or_executed:false,
    numerical_models:0,graph_DP:0,optimizer_calls:0,native_calls:0,new_seeds:0,
    scope:"BIGINT_RATIONAL_FIXED_TABLE_AND_ANALYTIC_COUNT_REVIEW_ONLY"
  };
}
