function runResetRankOneExact() {
"use strict";
const counts={rational_constructions:0,inverse_identity_entries:0,backward_residual_scalar_checks:0,rank_one_value_components:0,global_identity_checks:0,denominator_positive_checks:0,state_direction_sign_checks:0,ordering_adjacent_checks:0,fixed_exact_witness_checks:0,risk_counterexample_checks:0};
const abs=n=>n<0n?-n:n;function gcd(a,b){a=abs(a);b=abs(b);while(b){const t=a%b;a=b;b=t}return a}
function Q(n,d=1n){counts.rational_constructions++;n=BigInt(n);d=BigInt(d);if(d===0n)throw Error("zero denominator");if(d<0n){n=-n;d=-d}const g=gcd(n,d);return [n/g,d/g]}
const add=(a,b)=>Q(a[0]*b[1]+b[0]*a[1],a[1]*b[1]),neg=a=>Q(-a[0],a[1]),sub=(a,b)=>add(a,neg(b)),mul=(a,b)=>Q(a[0]*b[0],a[1]*b[1]),div=(a,b)=>Q(a[0]*b[1],a[1]*b[0]),eq=(a,b)=>a[0]===b[0]&&a[1]===b[1],cmp=(a,b)=>{const z=a[0]*b[1]-b[0]*a[1];return z<0n?-1:z>0n?1:0},str=a=>a[0]+"/"+a[1];
const Z=Q(0),O=Q(1),half=Q(1,2);function check(x,k){counts[k]++;if(!x)throw Error(k)}
function inv(a){const d=sub(mul(a[0][0],a[1][1]),mul(a[0][1],a[1][0]));return [[div(a[1][1],d),div(neg(a[0][1]),d)],[div(neg(a[1][0]),d),div(a[0][0],d)]]}
function dot(a,b){return add(mul(a[0],b[0]),mul(a[1],b[1]))}
function mv(a,x){return a.map(row=>dot(row,x))}
function Iminus(m){return m.map((row,i)=>row.map((v,j)=>sub(i===j?O:Z,v)))}
const a=Q(3,4),M=[[Q(21,32),Q(3,32)],[Q(3,32),Q(21,32)]],r=[Q(1,10),Q(-1,20)],rho=[half,half],F=inv(Iminus(M)),q=mv(F,r),J=dot(rho,q);
const f=[F[0][0],F[1][0]],v=[a,neg(a)],d=dot(v,f),adv=dot(v,q),C=mul(dot(rho,f),adv);
check(eq(J,Q(1,10)),"fixed_exact_witness_checks");check(eq(d,Q(12,7)),"fixed_exact_witness_checks");check(eq(C,Q(18,35)),"fixed_exact_witness_checks");
const deltas=[Q(-7,8),Q(-1,16),Z,Q(1,16),Q(1,8)],rows=[];
for(const delta of deltas){
 const Mp=M.map(row=>row.slice());Mp[0][0]=add(Mp[0][0],mul(delta,a));Mp[0][1]=sub(Mp[0][1],mul(delta,a));
 if(Mp.some(row=>row.some(x=>cmp(x,Z)<0))||Mp.some(row=>!eq(add(row[0],row[1]),a)))throw Error("admissible kernel");
 const A=Iminus(Mp),Fp=inv(A),qp=mv(Fp,r),Jp=dot(rho,qp),den=sub(O,mul(delta,d));
 check(cmp(den,Z)>0,"denominator_positive_checks");
 for(let i=0;i<2;i++)for(let j=0;j<2;j++)check(eq(dot(A[i],[Fp[0][j],Fp[1][j]]),i===j?O:Z),"inverse_identity_entries");
 const residual=mv(A,qp);for(let i=0;i<2;i++)check(eq(residual[i],r[i]),"backward_residual_scalar_checks");
 for(let i=0;i<2;i++){const predicted=add(q[i],div(mul(mul(delta,f[i]),adv),den));check(eq(qp[i],predicted),"rank_one_value_components");check(cmp(sub(qp[i],q[i]),Z)===cmp(delta,Z),"state_direction_sign_checks")}
 check(eq(sub(Jp,J),div(mul(delta,C),den)),"global_identity_checks");
 rows.push({delta:str(delta),M:Mp.map(row=>row.map(str)),F:Fp.map(row=>row.map(str)),q:qp.map(str),J:str(Jp),gain:str(sub(Jp,J)),denominator:str(den),derivative:str(div(C,mul(den,den)))});
}
for(let i=1;i<rows.length;i++){const parse=s=>{const [n,d]=s.split("/");return Q(n,d)};check(cmp(parse(rows[i].J),parse(rows[i-1].J))>0,"ordering_adjacent_checks")}
const witness=rows[3];for(const [got,want]of[[witness.q[0],"41/125"],[witness.q[1],"-7/125"],[witness.J,"17/125"],[witness.gain,"9/250"],[witness.denominator,"25/28"],[rows[0].J,"-2/25"],[rows[4].J,"2/11"]])check(got===want,"fixed_exact_witness_checks");
const p=Q(1,100),alpha=Q(1,20),bad=Q(-10),good=Q(2),safe=O,mean=add(mul(p,bad),mul(sub(O,p),good)),cvar=div(add(mul(p,bad),mul(sub(alpha,p),good)),alpha);
check(cmp(mean,safe)>0&&eq(mean,Q(47,25)),"risk_counterexample_checks");check(cmp(cvar,safe)<0&&eq(cvar,Q(-2,5)),"risk_counterexample_checks");check(cmp(p,Z)>0,"risk_counterexample_checks");
return {schema:"renewal-reset-rank-one-exact-validation-v1",status:"PASS",scope:"illustrative exact 2-state expected-utility algebra; no actual model gain",baseline:{M:M.map(row=>row.map(str)),r:r.map(str),F:F.map(row=>row.map(str)),q:q.map(str),rho:rho.map(str),J:str(J)},constant_numerator:str(C),denominator_slope:str(d),rows,risk_counterexample:{safe_return:str(safe),edited_return_distribution:[{p:str(p),return:str(bad)},{p:str(sub(O,p)),return:str(good)}],edited_mean:str(mean),lower_tail_CVaR_alpha:str(alpha),edited_CVaR:str(cvar),edited_Ploss:str(p)},counts,actual_checkpoint_forwards:0,actual_parameter_edits:0,training_steps:0,native_HIA_calls:0,new_worlds:0};
}
