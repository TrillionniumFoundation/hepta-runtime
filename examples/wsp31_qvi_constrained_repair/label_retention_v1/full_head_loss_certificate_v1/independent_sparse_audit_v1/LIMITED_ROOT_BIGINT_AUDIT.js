function audit(certificates){
const gcd=(a,b)=>{a=a<0n?-a:a;b=b<0n?-b:b;while(b){let t=a%b;a=b;b=t;}return a;};
const rat=(n,d=1n)=>{n=BigInt(n);d=BigInt(d);if(d<=0n)throw Error("denominator");const g=gcd(n,d);return[n/g,d/g];};
const f=x=>rat(x.numerator,x.denominator);
const add=(a,b)=>rat(a[0]*b[1]+b[0]*a[1],a[1]*b[1]);
const mul=(a,b)=>rat(a[0]*b[0],a[1]*b[1]);
const eq=(a,b)=>a[0]===b[0]&&a[1]===b[1];
const lt=(a,b)=>a[0]*b[1]<b[0]*a[1];
const sum=xs=>xs.reduce(add,rat(0));
let checks=0;const need=(a,m)=>{checks++;if(!a)throw Error(m);};
const w=certificates["MULTIPLIER_WITNESS.json"],t=certificates["TARGET.json"];
const layout={R:[0,61128],E:[61128,61137],CE:[61137,67929],Brier:[67929,74721]};
let role={R:0,E:0,CE:0,Brier:0},lambda=[],target=[];
for(const m of w.nonzero_normalized_multipliers){const [a,b]=layout[m.role];need(m.solver_row_index>=a&&m.solver_row_index<b,"layout");need(f(m.normalized)[0]>0n,"positive witness");role[m.role]++;if(m.role==="E"){lambda.push(f(m.normalized));target.push(mul(f(m.normalized),f(t.original_margins[m.solver_row_index-a])));}}
need(eq(sum(lambda),rat(1)),"lambda exact simplex");need(eq(f(w.lambda_sum),rat(1)),"reported lambda");
for(let j=0;j<t.comparator_classes.length;j++){need(eq(add(f(t.parent_logits[t.label]),mul(rat(-1),f(t.parent_logits[t.comparator_classes[j]]))),f(t.original_margins[j])),"target original margins");}
const results=[];
for(const name of ["DUAL_JOINT.json","DUAL_CE_ONLY.json"]){const c=certificates[name];need(c.q.length===90,"q dimensions");const l1=sum(c.q.map(x=>{let r=f(x);return[r[0]<0n?-r[0]:r[0],r[1]];}));const support=mul(f(t.radius),l1);need(eq(support,f(c.box_support)),"L1 support reconstructed");need(eq(sum(target),f(c.terms.target)),"target term independently reconstructed");need(eq(sum([...Object.values(c.terms).map(f),support]),f(c.upper_bound)),"exact upper arithmetic");need(eq(f(c.tau),f(t.tau)),"tau");need(eq(f(c.lambda_sum),rat(1)),"certificate lambda");
for(const r of Object.keys(role))need(c.nonzero_multipliers_by_role[r]===(name==="DUAL_CE_ONLY.json"&&r==="Brier"?0:role[r]),"role counts");
if(name==="DUAL_CE_ONLY.json")need(f(c.terms.Brier_RHS)[0]===0n,"Brier zero");
need(lt(f(c.upper_bound),f(c.tau))===c.strictly_below_tau,"exact threshold");
results.push({certificate:name,upper_bound:c.upper_bound,strictly_below_tau:c.strictly_below_tau,L1_reconstructed:true,all_reported_terms_summed_exactly:true});}
return{status:"PASS_LIMITED_INDEPENDENT_BIGINT_ARITHMETIC_AUDIT",checks,results,scope:"Independent stored-q L1, exact sums, target margins, nonnegative normalized witness and row layout. Does not reconstruct gradient coefficients or independently verify exp enclosures; not the full certificate audit.",new_model_calls:0,new_solver_calls:0,new_exp_calls:0};}