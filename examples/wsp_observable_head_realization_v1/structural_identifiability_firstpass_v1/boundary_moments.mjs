// SPDX-License-Identifier: Apache-2.0
// Exact declared-real-parameter identities; no model or floating kernel execution.
export function verifyBoundaryMoments(){
 let checks=0;
 const abs=x=>x<0n?-x:x;
 const gcd=(a,b)=>{a=abs(a);b=abs(b);while(b){[a,b]=[b,a%b];}return a;};
 const F=(n,d=1n)=>{n=BigInt(n);d=BigInt(d);if(!d)throw Error("zero denominator");if(d<0n){n=-n;d=-d;}const g=gcd(n,d);return {n:n/g,d:d/g};};
 const add=(a,b)=>F(a.n*b.d+b.n*a.d,a.d*b.d),neg=a=>F(-a.n,a.d),sub=(a,b)=>add(a,neg(b));
 const mul=(a,b)=>F(a.n*b.n,a.d*b.d),div=(a,b)=>F(a.n*b.d,a.d*b.n),eq=(a,b)=>a.n===b.n&&a.d===b.d;
 const ge=(a,b)=>a.n*b.d>=b.n*a.d,show=a=>a.n+"/"+a.d,check=(b,m)=>{checks++;if(!b)throw Error(m);};
 const sq=a=>mul(a,a),zero=F(0),one=F(1),two=F(2);
 const baselineSigma=F(3,10),baselineMu=sub(F(3,50),div(sq(baselineSigma),two)),h=F(1,10),a=div(h,two),x=a;
 const currentUp=add(div(sq(baselineSigma),mul(two,sq(h))),div(baselineMu,h));
 const currentKill=div(sq(baselineSigma),mul(two,sq(h)));
 const linear=(ql,qr,aa,bb)=>sub(mul(qr,bb),mul(ql,aa));
 const quad=(ql,qr,aa,bb,xx)=>add(mul(ql,sub(sq(sub(xx,aa)),sq(xx))),mul(qr,sub(sq(add(xx,bb)),sq(xx))));
 const targetQuad=add(sq(baselineSigma),mul(mul(two,baselineMu),x));
 const oldLin=linear(currentKill,currentUp,a,h),oldQuad=quad(currentKill,currentUp,a,h,x);
 check(eq(currentUp,F(93,20)),"old upward");check(eq(currentKill,F(9,2)),"old killing");
 check(eq(oldLin,F(6,25)),"old linear moment");check(eq(oldQuad,F(327,4000)),"old quadratic moment");
 check(eq(sub(oldLin,baselineMu),F(9,40)),"linear mismatch");
 check(eq(sub(oldQuad,targetQuad),F(-39,4000)),"quadratic mismatch");
 const doubledKill=mul(two,currentKill),doubledLin=linear(doubledKill,currentUp,a,h),doubledQuad=quad(doubledKill,currentUp,a,h,x);
 check(eq(doubledLin,baselineMu),"doubling killing fixes only linear moment");
 check(eq(doubledQuad,F(141,2000)),"doubling killing quadratic");
 check(eq(sub(doubledQuad,targetQuad),F(-21,1000)),"doubling worsens quadratic error");
 const cases=[];
 for(const n of [8,16,32,64]){
  const hh=div(F(4,5),F(n)),aa=div(hh,two);
  for(const sigma of [F(3,20),F(1,5),F(3,10),F(7,20),F(2,5)]){
   const sigma2=sq(sigma),mu=sub(F(3,50),div(sigma2,two));
   const qL=div(sub(sigma2,mul(mu,hh)),mul(aa,add(aa,hh)));
   const qR=div(add(sigma2,mul(mu,aa)),mul(hh,add(aa,hh)));
   check(ge(qL,zero)&&ge(qR,zero),"positive rates");
   check(eq(linear(qL,qR,aa,hh),mu),"exact linear moment");
   check(eq(quad(qL,qR,aa,hh,aa),add(sigma2,mul(mul(two,mu),aa))),"exact quadratic moment");
   cases.push({grid_n:n,sigma:show(sigma),mu:show(mu),left_distance:show(aa),right_distance:show(hh),q_left:show(qL),q_right:show(qR),linear_residual:"0/1",quadratic_residual:"0/1"});
  }
 }
 const qL=div(sub(sq(baselineSigma),mul(baselineMu,h)),mul(a,add(a,h)));
 const qR=div(add(sq(baselineSigma),mul(baselineMu,a)),mul(h,add(a,h)));
 check(eq(qL,F(59,5))&&eq(qR,F(121,20)),"baseline moment-matched rates");
 const rho=F(3,4),same=add(F(1,2),mul(F(1,2),rho));
 check(eq(same,F(7,8)),"keep plus redraw same probability");
 check(eq(div(sub(F(3,4),F(1,2)),F(1,2)),F(1,2)),"inverse same target");
 // Uniform bound across sigma in [3/20,2/5], and n>=8 at L=4/5.
 const sigma2Min=F(9,400),muAbsMax=F(39,800),distanceMax=F(1,10);
 check(ge(sigma2Min,mul(muAbsMax,distanceMax)),"uniform left numerator nonnegative");
 check(ge(sigma2Min,mul(muAbsMax,div(distanceMax,two))),"uniform right numerator nonnegative");
 return {schema:"finite-ctmc-first-boundary-exact-rational-review-v1",status:"PASS_EXACT_DECLARED_REAL_PARAMETER_IDENTITIES",
 arithmetic:"normalized BigInt fractions; no binary64 or Torch claim",checks,
 baseline:{sigma:show(baselineSigma),mu:show(baselineMu),h:show(h),x0:show(x),current_q_up:show(currentUp),current_q_kill:show(currentKill),current_Lx:show(oldLin),continuous_Lx:show(baselineMu),linear_error:show(sub(oldLin,baselineMu)),current_Lx2:show(oldQuad),continuous_Lx2:show(targetQuad),quadratic_error:show(sub(oldQuad,targetQuad)),double_kill_Lx2:show(doubledQuad),double_kill_quadratic_error:show(sub(doubledQuad,targetQuad)),moment_matched_q_left:show(qL),moment_matched_q_right:show(qR)},
 cases,uniform_positivity_bound:{sigma2_lower:show(sigma2Min),mu_abs_upper:show(muAbsMax),right_distance_upper:show(distanceMax),valid_grids:"n>=8, L=4/5, first cell centered"},
 reset:{keep_probability:show(rho),actual_same_probability:show(same),required_keep_if_target_same_is_three_quarters:"1/2",current_contract_not_assumed_wrong:true},
 actual_calls:{model:0,Torch:0,DP:0,training:0,provider:0,checkpoint_edit:0},
 conclusion:"Local generator consistency defect proved for declared real baseline. Repair matches first two moments but does not establish full first-passage equality, convergence, new checkpoint quality or production activation."};
}
