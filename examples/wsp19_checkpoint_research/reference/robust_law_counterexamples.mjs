export function verifyLawCoupling() {
"use strict";
// Exact rational structural counterexample. No checkpoint, model, optimizer or native call.
const abs = x => x < 0n ? -x : x;
const gcd = (a,b) => { a=abs(a); b=abs(b); while(b){const r=a%b;a=b;b=r;} return a; };
const Q = (n,d=1n) => {n=BigInt(n);d=BigInt(d);if(!d)throw Error("zero denominator");if(d<0n){n=-n;d=-d;}const g=gcd(n,d);return {n:n/g,d:d/g};};
const add=(a,b)=>Q(a.n*b.d+b.n*a.d,a.d*b.d);
const neg=a=>Q(-a.n,a.d);
const sub=(a,b)=>add(a,neg(b));
const mul=(a,b)=>Q(a.n*b.n,a.d*b.d);
const div=(a,b)=>Q(a.n*b.d,a.d*b.n);
const equal=(a,b)=>a.n*b.d===b.n*a.d;
const str=a=>a.n.toString()+"/"+a.d.toString();
const expect=(v,w)=>v.reduce((s,x,i)=>add(s,mul(x,w[i])),Q(0));
const check=(v,msg)=>{if(!v)throw Error(msg);};
const half=Q(1,2), one=Q(1), tenth=Q(1,10);
// State 1: law A favors submit1 by 1; law B favors submit0 by 1/10.
// State 2: law A favors submit0 by 1/10; law B favors submit1 by 1.
// Every STOP reward is zero and each pair of submit rewards is antisymmetric.
const rewards=[
  [[Q(0),Q(-1,2),Q(1,2)],[Q(0),Q(1,20),Q(-1,20)]],
  [[Q(0),Q(1,20),Q(-1,20)],[Q(0),Q(-1,2),Q(1,2)]]
];
const q=Q(10,11), pointwise=[Q(0),sub(one,q),q], coupled=[Q(0),Q(0),one];
const oracle=Q(11,40);
const policyValues=p=>[0,1].map(l=>mul(half,add(expect(rewards[0][l],p),expect(rewards[1][l],p))));
const pointVals=policyValues(pointwise), globalVals=policyValues(coupled);
const pointReg=pointVals.map(v=>sub(oracle,v)), globalReg=globalVals.map(v=>sub(oracle,v));
for(const r of pointReg)check(equal(r,Q(1,11)),"pointwise regret");
for(const r of globalReg)check(equal(r,Q(1,20)),"coupled regret");
// Lower certificate: under law weights (1/2,1/2), each state's
// minimum weighted action-regret is 1/20 at submit1.
// Fixed uniform state mass then gives a lower bound of 1/20 for every policy,
// and the common all-submit1 policy attains it in both laws.
const dualActionRegrets=rewards.map((state,i)=>[0,1,2].map(a=>{
 const maxima=i===0?[half,Q(1,20)]:[Q(1,20),half];
 return mul(half,add(sub(maxima[0],state[0][a]),sub(maxima[1],state[1][a])));
}));
for(const row of dualActionRegrets){check(equal(row[2],Q(1,20)),"dual equality");for(const v of row)check(v.n*20n>=v.d,"dual lower bound");}
// A second finite example: fixed law has two rewards that cancel.
const lawReturns=[add(Q(1),Q(-1)),add(Q(-1),Q(1))];
for(const v of lawReturns)check(equal(v,Q(0)),"fixed law cancellation");
const less=(a,b)=>a.n*b.d<b.n*a.d;
const minimum=vs=>vs.reduce((a,b)=>less(a,b)?a:b);
const stageRewards=[[Q(1),Q(-1)],[Q(-1),Q(1)]];
const switchingPaths=[];
for(let first=0;first<2;first++)for(let second=0;second<2;second++){
 switchingPaths.push({laws:[first,second],value:add(stageRewards[first][0],stageRewards[second][1])});
}
const fixedWorst=minimum(lawReturns), switchingWorst=minimum(switchingPaths.map(x=>x.value)), safe=Q(-1);
check(equal(fixedWorst,Q(0)),"fixed worst value");
check(equal(switchingWorst,Q(-2)),"four-path switching worst");
const fixedAction=less(safe,fixedWorst)?"CONTINUE":"SAFE";
const rectangularAction=less(safe,switchingWorst)?"CONTINUE":"SAFE";
check(fixedAction==="CONTINUE"&&rectangularAction==="SAFE","initial action comparison");
const wrongPolicyFixedValue=rectangularAction==="SAFE"?safe:fixedWorst;
const policyLoss=sub(fixedWorst,wrongPolicyFixedValue);
check(equal(policyLoss,Q(1)),"fixed-law loss from rectangular policy");
return {
 schema:"wsp-exact-static-law-coupling-counterexamples-v1",
 status:"PASS_EXACT_RATIONAL_CERTIFICATES",
 finite_terminal_example:{
  states:2,laws:2,actions:3,state_mass:["1/2","1/2"],
  stop_rewards_zero:true,submit_rewards_antisymmetric:true,law_hidden_fixed_across_states:true,
  pointwise_submit1_probability:str(q),
  pointwise_minimax_regret:pointReg.map(str),
  coupled_policy:"submit1 at both states",
  coupled_minimax_regret:globalReg.map(str),
  fixed_law_dual_weights:["1/2","1/2"],
  dual_weighted_action_regrets:dualActionRegrets.map(r=>r.map(str)),
  pointwise_payoff:pointVals.map(str),coupled_payoff:globalVals.map(str),
  fully_observed_per_law_oracle_payoff:str(oracle),
  exact_improvement_in_worst_law_regret:str(sub(Q(1,11),Q(1,20)))
 },
 time_coupling_example:{
  contract:"One initial SAFE/CONTINUE decision; CONTINUE commits to both subsequent rewards and has no later exit action.",
  fixed_law_rewards:stageRewards.map(r=>r.map(str)),
  enumerated_switching_paths:switchingPaths.map(x=>({laws:x.laws,total:str(x.value)})),
  continue_fixed_law_value:str(fixedWorst),continue_stagewise_switching_value:str(switchingWorst),
  immediate_safe_option:str(safe),
  fixed_law_optimum_action:fixedAction,stagewise_rectangular_optimum_action:rectangularAction,
  wrong_objective_policy_value_loss_under_fixed_law:str(policyLoss)
 },
 budget:{checkpoint_loads:0,model_calls:0,optimizer_calls:0,native_calls:0,parameter_writes:0},
 scope:"Synthetic structural counterexamples with exact rational certificates; no Hepta checkpoint, deployment, generalization or model-quality measurement."
};
}
