export function deriveRadiusAndRelaxation(audit) {
  const f=(n,d=1n)=>{n=BigInt(n);d=BigInt(d);if(d===0n)throw Error("zero denominator");if(d<0n){n=-n;d=-d;}let a=n<0n?-n:n,b=d;while(b){let t=a%b;a=b;b=t;}return {n:n/a,d:d/a};};
  const read=x=>f(x.numerator,x.denominator);
  const add=(a,b)=>f(a.n*b.d+b.n*a.d,a.d*b.d);
  const sub=(a,b)=>f(a.n*b.d-b.n*a.d,a.d*b.d);
  const div=(a,b)=>f(a.n*b.d,a.d*b.n);
  const out=q=>({numerator:String(q.n),denominator:String(q.d),approximate:Number(q.n)/Number(q.d)});
  const tau=f(1n,1048576n),cases={};
  for(const [name,c]of Object.entries(audit.cases)){
    const m=read(c.target_term_lambda_dot_m),l1=read(c.coefficient_l1_norm);
    const qt=read(c.coefficient_dot_parent),u=read(c.independent_upper);
    if(l1.n<=0n||sub(qt,m).n<=0n)throw Error("bound-domain assumption failed");
    const verified=add(m,l1);if(verified.n!==u.n||verified.d!==u.d)throw Error("upstream equality");
    cases[name]={minimum_radius_necessary_under_original_retention:out(div(sub(tau,m),l1)),
      minimum_alpha_necessary_at_radius_one:out(div(sub(tau,u),sub(qt,m))),
      multiplier_dot_original_protected_margins:out(sub(qt,m)),
      sufficient_for_feasibility:false,quality_or_improvement_claim:false};
  }
  return {schema:"wsp31-same-dual-radius-and-relaxation-v1",
    input_audit_sha256:"b4cfb2f6cd003eff2b47c31528e5d2fcebaf04e1a2a81312922ab5702398e822",
    target_margin:out(tau),
    derivation:"With q=A^T lambda+C^T nu, C*d>=-alpha*C*theta and ||d||inf<=rho imply t<=lambda^T*m+alpha*(q^T*theta-lambda^T*m)+rho*||q||1.",
    alpha_domain:"0<=alpha<=1; alpha=0 is original all-margin nondecrease; alpha=1 is weak nonnegative final margins. First-max tie inequalities may be stricter.",
    radius_rule:"Necessary rho >= (tau-lambda^T*m)/||q||1 at alpha=0, using the same fixed nonnegative normalized certificate.",
    alpha_rule:"Necessary alpha >= (tau-U_at_radius_one)/(nu^T*C*theta) at rho=1, since the measured denominator is strictly positive.",
    no_new_solver_or_forward:true,not_an_experiment_or_reoptimized_dual:true,cases};
}
