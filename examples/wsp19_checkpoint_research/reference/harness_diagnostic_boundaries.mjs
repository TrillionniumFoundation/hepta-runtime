export function verifyDiagnosticBoundaries() {
  const require=(x,m)=>{if(!x)throw new Error(m);};
  // Exact binary-representable synthetic RMS example, not a model execution.
  const eps=3, h=[1,1], parts=[[0.25,0.25],[0.75,0.75]], direction=[1,0];
  const rms=x=>x.map(v=>v/Math.sqrt(x.reduce((s,a)=>s+a*a,0)/x.length+eps));
  const gain=rms([1,1]);
  const scale=Math.sqrt(h.reduce((s,a)=>s+a*a,0)/h.length+eps);
  const actual=rms(h).reduce((s,a,i)=>s+a*direction[i],0);
  const shares=parts.map(p=>p.reduce((s,a,i)=>s+a/scale*gain[i]*direction[i],0));
  const sum=shares.reduce((a,b)=>a+b,0);
  require(parts.every(p=>p.length===h.length),"dimensions");
  require(h.every((v,i)=>parts.reduce((s,p)=>s+p[i],0)===v),"residual recomposition");
  require(actual===0.5&&sum===0.25,"normalization-probe counterexample");
  // For one positive and one negative with equal scores, both possible
  // distinct rank permutations disagree with the conventional tie-aware AUC.
  const tiedScore=7;
  const positiveScores=[tiedScore],negativeScores=[tiedScore];
  const reference=(positiveScores[0]>negativeScores[0]?1:positiveScores[0]===negativeScores[0]?0.5:0);
  const inverseRankPermutations=[[1,2],[2,1]];
  const rankSumValues=inverseRankPermutations.map(r=>(r[0]-1)/(1*1));
  require(reference===0.5&&rankSumValues.every(v=>v!==reference),"AUC equal-key permutations");
  return {
    schema:"wsp-harness-static-formula-boundary-qualification-v1",
    status:"PASS_TWO_SOURCE_LEVEL_COUNTEREXAMPLES",
    rms:{epsilon:eps,residual_recomposition_passes:true,actual_gap:actual,formula_using_norm_of_ones:sum,
      component_shares:shares,ratio:sum/actual,
      mathematical_general_factor:"1/sqrt(1+epsilon), under standard RMSNorm with fixed per-coordinate gain"},
    auc:{positive_scores:positiveScores,negative_scores:negativeScores,possible_rank_permutations:inverseRankPermutations,
      rank_sum_values:rankSumValues,tie_aware_reference:reference,
      torch_sort_order_assumed:false},
    execution:{pytorch_imports:0,checkpoint_loads:0,model_calls:0,optimizer_calls:0,native_calls:0,parameter_edits:0},
    scope:"Synthetic algebraic checks of code formulas, not execution of the upstream Torch scripts or reproduction of its benchmark scores."
  };
}
