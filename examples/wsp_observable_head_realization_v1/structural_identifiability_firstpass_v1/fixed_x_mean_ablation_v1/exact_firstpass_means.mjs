// SPDX-License-Identifier: Apache-2.0
// Deterministic exact rational first-passage mean benchmark; no IO/model execution.
export function exactFirstPassageMeans(){
 const started=Date.now();let arithmetic=0,checks=0;
 function F(n,d=1n){arithmetic++;n=BigInt(n);d=BigInt(d);if(!d)throw Error("zero denominator");if(d<0n){n=-n;d=-d;}let a=n<0n?-n:n,b=d;while(b){[a,b]=[b,a%b];}return[n/a,d/a];}
 const add=(a,b)=>F(a[0]*b[1]+b[0]*a[1],a[1]*b[1]),sub=(a,b)=>F(a[0]*b[1]-b[0]*a[1],a[1]*b[1]),mul=(a,b)=>F(a[0]*b[0],a[1]*b[1]),div=(a,b)=>F(a[0]*b[1],a[1]*b[0]);
 const cmp=(a,b)=>{const x=a[0]*b[1]-b[0]*a[1];return x<0n?-1:x>0n?1:0;},eq=(a,b)=>a[0]===b[0]&&a[1]===b[1];
 const fs=a=>a[1]===1n?a[0].toString():a[0]+"/"+a[1];
 const decimal=(a,k=18)=>{const sign=a[0]<0n?"-":"",z=(a[0]<0n?-a[0]:a[0])*10n**BigInt(k)/a[1],s=z.toString().padStart(k+1,"0");return sign+s.slice(0,-k)+"."+s.slice(-k);};
 const need=(v,m)=>{checks++;if(!v)throw Error(m);};
 const zero=F(0),one=F(1),two=F(2),sigma2=F(9,100),D=F(9,200),mu=F(3,200),L=F(4,5),x=F(1,20);
 function expBound(r){
  need(cmp(r,zero)>=0&&cmp(r,one)<0,"positive small reference exponent");
  let term=one,sum=one;for(let k=1;k<=64;k++){term=div(mul(term,r),F(k));sum=add(sum,term);}
  const next=div(mul(term,r),F(65)),tail=div(next,sub(one,div(r,F(66))));
  return {lower:sum,upper:add(sum,tail),terms:65,next_index:65,remainder:tail};
 }
 const e1=expBound(F(4,15)),e2=expBound(F(1,4)),scale=F(200),offset=F(10,3);
 const referenceLower=sub(mul(scale,sub(e1.lower,e2.upper)),offset),referenceUpper=sub(mul(scale,sub(e1.upper,e2.lower)),offset);
 need(cmp(referenceLower,zero)>0&&cmp(referenceUpper,referenceLower)>0,"continuous mean strict enclosure");
 need(cmp(sub(referenceUpper,referenceLower),F(1,10n**120n))<0,"reference width below1e-120");
 const schemes=["original_upwind","double_kill_only","matched_first_boundary","matched_all_centers"];
 const cases=[];let recurrences=0,forward=0,residualRows=0;
 for(const n of [8,24,72]){
  const h=div(L,F(n)),a=div(h,two),ratio=n/8,initial=(ratio-1)/2;
  need(Number.isInteger(initial)&&eq(mul(F(2*initial+1,2),h),x),"same physical initial state");
  for(const scheme of schemes){
   const oldDown=div(D,mul(h,h)),oldUp=add(oldDown,div(mu,h));
   const centralDown=sub(oldDown,div(mu,mul(two,h))),centralUp=add(oldDown,div(mu,mul(two,h)));
   const qL=Array.from({length:n},()=>scheme==="matched_all_centers"?centralDown:oldDown);
   const qR=Array.from({length:n},()=>scheme==="matched_all_centers"?centralUp:oldUp);
   if(scheme==="double_kill_only")qL[0]=mul(two,oldDown);
   if(scheme==="matched_first_boundary"||scheme==="matched_all_centers"){
    qL[0]=div(sub(sigma2,mul(mu,h)),mul(a,add(a,h)));
    qR[0]=div(add(sigma2,mul(mu,a)),mul(h,add(a,h)));
   }
   qR[n-1]=zero;
   for(let i=0;i<n;i++)need(cmp(qL[i],zero)>0&&cmp(qR[i],zero)>=0,"admissible finite CTMC rates");
   const delta=new Array(n),m=new Array(n);
   for(let i=n-1;i>=0;i--){delta[i]=div(add(one,i+1<n?mul(qR[i],delta[i+1]):zero),qL[i]);recurrences++;}
   let sum=zero;for(let i=0;i<n;i++){sum=add(sum,delta[i]);m[i]=sum;forward++;}
   for(let i=0;i<n;i++){
    let v=mul(qL[i],sub(i?m[i-1]:zero,m[i]));
    if(i+1<n)v=add(v,mul(qR[i],sub(m[i+1],m[i])));
    need(eq(v,F(-1))&&cmp(m[i],zero)>0,"independent original generator equation Lm=-1");residualRows++;
   }
   const estimate=m[initial];
   let errorLower,errorUpper;
   if(cmp(estimate,referenceLower)<0){errorLower=sub(referenceLower,estimate);errorUpper=sub(referenceUpper,estimate);}
   else if(cmp(estimate,referenceUpper)>0){errorLower=sub(estimate,referenceUpper);errorUpper=sub(estimate,referenceLower);}
   else {errorLower=zero;const d1=sub(estimate,referenceLower),d2=sub(referenceUpper,estimate);errorUpper=cmp(d1,d2)>0?d1:d2;}
   cases.push({scheme,n,h_exact:fs(h),physical_x_exact:fs(x),initial_index:initial,expected_time_exact:fs(estimate),expected_time_decimal:decimal(estimate),absolute_error_lower_exact:fs(errorLower),absolute_error_upper_exact:fs(errorUpper),absolute_error_decimal:decimal(errorUpper),q_left_exact:qL.map(fs),q_right_exact:qR.map(fs),all_expected_times_exact:m.map(fs),residual_rows:n,residuals_all_exact_zero:true});
  }
 }
 const comparisons=[];
 for(const n of [8,24,72]){
  const rows=cases.filter(c=>c.n===n),parse=s=>{const z=s.split("/");return F(z[0],z[1]||1);},old=rows[0];
  for(const candidate of rows.slice(1))comparisons.push({n,scheme:candidate.scheme,error_strictly_smaller_than_original:cmp(parse(candidate.absolute_error_upper_exact),parse(old.absolute_error_lower_exact))<0,comparison_uses_disjoint_exact_intervals:true});
 }
 need(cases.length===12&&recurrences===416&&forward===416&&residualRows===416,"frozen operation extents");
 return {schema:"firstpass-fixed-physical-x-mean-structure-ablation-v1",status:"COMPLETE_EXACT12_GENERATOR_COMPARISON",scope:"Expected first passage to0 of fixed finite birth-death generators versus constant-drift diffusion on[0,4/5], absorbing0/reflectingL, same physical x=1/20. No reset returns, no task policy or trained checkpoint.",
 parameters:{sigma2:"9/100",D:"9/200",mu:"3/200",L:"4/5",x:"1/20"},
 reference:{formula:"200*(exp(4/15)-exp(1/4))-10/3",lower_exact:fs(referenceLower),upper_exact:fs(referenceUpper),lower_decimal:decimal(referenceLower),upper_decimal:decimal(referenceUpper),width_exact:fs(sub(referenceUpper,referenceLower)),exp_series_max_power:64,tail_proof:"positive-term exp remainder <= next_term/(1-r/(N+2)), N=64, r in{4/15,1/4}",width_below:"1e-120",continuous_generator_boundary_conditions:["m(0)=0","m'(4/5)=0","(9/200)m''+(3/200)m'=-1"]},
 cases,comparisons,counts:{deterministic_generator_cases:12,backward_mean_recursions:recurrences,forward_sums:forward,independent_generator_residual_rows:residualRows,exact_checks:checks,normalized_rational_constructions:arithmetic,exp_terms:130},
 wall_milliseconds:Date.now()-started,
 no_calls:{Torch:0,NumPy:0,Actor:0,training:0,random_seed:0,original_world_value_DP:0,provider:0,checkpoint_edit:0},
 limits:"This proves a finite benchmark of mean-first-passage accuracy, not all-time CDF dominance, higher moments, full grid convergence, unchanged float implementations or end-to-end NDU improvement."};
}
